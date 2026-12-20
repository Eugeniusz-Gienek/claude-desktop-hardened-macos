// Claude Hardened - one run of Claude in its sandbox.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import AppKit

/// Grants that last until Claude quits and need a restart to take effect
/// (Seatbelt profiles cannot change while a process runs).
struct SessionOverrides {
    var microphone = false
    var openLinks = false
    /// Network mode for this start only (Restart with Local Network Access).
    var network: NetworkMode? = nil
}

/// What the sandbox of the current run looks like; written to the state
/// folder so that "claude-sandbox stop" works without the manager.
struct SessionRecord: Codable {
    var nonce: String
    var check: String
    var claudePID: Int32
    var managerPID: Int32
    var started: Date
}

final class SandboxSession {
    let paths: Paths
    let settings: Settings
    let plan: SharePlan
    let app: ClaudeAppInfo
    let overrides: SessionOverrides
    let policy: NetPolicy
    let nonce: String
    /// A path this sandbox does not deny; a process that is denied both
    /// paths is in some other sandbox, not this one.
    let checkPath: String
    private(set) var proxy: FilterProxy?
    private(set) var process: Process?
    private(set) var claudePID: pid_t = 0
    private(set) var chromiumSandbox = true
    private(set) var nestingWorks = false
    private(set) var profileText = ""
    private(set) var running = false
    private(set) var warnings: [String] = []
    /// Process isolation without the rule on other processes' details, used
    /// when programs crash with the full rules (see prepare()).
    private(set) var reducedProcessIsolation = false
    /// How the start-up check ended ("ok", or what went wrong).
    private(set) var selfTestResult = "not run"
    private var exitSource: DispatchSourceProcess?
    /// Carries Claude's output to app.log (kept while Claude runs).
    private var outputPipe: Pipe?
    private var listenerCache: (Date, Set<Int>) = (.distantPast, [])
    private let cacheLock = NSLock()
    /// Called on the main thread when Claude has ended (after any restart of
    /// its own was waited for).
    var onEnded: ((Int32) -> Void)?
    /// Called on a background thread for every attempt the filter blocked.
    var onBlocked: ((BlockedAttempt) -> Void)?
    /// Called on a background thread the first time a grant is used for a destination.
    var onGrantUsed: ((Int, IPAddr, Int) -> Void)?

    var micAllowed: Bool { settings.mic == .allow || overrides.microphone }
    var openAllowed: Bool { settings.open == .allow || overrides.openLinks }

    init(paths: Paths, settings configured: Settings, app: ClaudeAppInfo, overrides: SessionOverrides) throws {
        var settings = configured
        if let n = overrides.network { settings.network = n }
        self.paths = paths
        self.settings = settings
        self.app = app
        self.overrides = overrides
        self.plan = try SharePlan.make(settings: settings, paths: paths)
        self.policy = NetPolicy(mode: settings.network)
        self.nonce = SandboxSession.randomToken()
        self.checkPath = ProfileBuilder.checkPath(SandboxSession.randomToken(), base: paths.base)
        warnings = plan.warnings
    }

    static func randomToken() -> String {
        var bytes = [UInt8](repeating: 0, count: 8)
        for i in 0..<bytes.count { bytes[i] = UInt8.random(in: 0...255) }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    var markerPath: String { ProfileBuilder.markerPath(nonce, base: paths.base) }

    /// Creates the two files of the sandbox check (see ProfileBuilder.markerPath).
    private func createMembershipFiles() throws {
        try FileSystem.makePrivateDirectory(ProfileBuilder.membershipDir(base: paths.base))
        try FileSystem.writeString("", to: markerPath, mode: 0o644)
        try FileSystem.writeString("", to: checkPath, mode: 0o644)
    }

    private func removeMembershipFiles() {
        try? FileManager.default.removeItem(atPath: markerPath)
        try? FileManager.default.removeItem(atPath: checkPath)
    }

    // MARK: - Preparing

    /// Claude's home folder: a temporary folder, links to the read-only parts
    /// of your home and to workspaces below your home (so ~/ClaudeWorkspace
    /// works inside too), a .zprofile with Homebrew's PATH.
    func prepareHome() throws {
        let home = plan.privateHome
        let fm = FileManager.default
        try FileSystem.makePrivateDirectory(home + "/.tmp")
        try FileSystem.makePrivateDirectory(home + "/Library")
        func link(_ rel: String, to target: String) {
            let p = home + "/" + rel
            if FileSystem.isSymlink(p) {
                if (try? fm.destinationOfSymbolicLink(atPath: p)) == target { return }
                try? fm.removeItem(atPath: p)
            } else if FileSystem.exists(p) {
                return   // the app made its own file or folder there; it stays
            }
            try? fm.createDirectory(atPath: (p as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            try? fm.createSymbolicLink(atPath: p, withDestinationPath: target)
        }
        if let k = plan.keychainDir { link("Library/Keychains", to: k) }
        for s in plan.shared where FileSystem.isInside(s.path, paths.realHome) {
            let rel = String(s.path.dropFirst(paths.realHome.count + 1))
            if !rel.isEmpty { link(rel, to: s.path) }
        }
        copyGlobalPreferences(to: home)
        let zprofile = home + "/.zprofile"
        if !FileSystem.exists(zprofile) && !FileSystem.isSymlink(zprofile) {
            let text = """
            # Created by Claude Hardened. This is Claude's own home folder, not yours:
            # programs Claude starts read this file instead of your ~/.zprofile.
            if [ -x /opt/homebrew/bin/brew ]; then eval "$(/opt/homebrew/bin/brew shellenv)"
            elif [ -x /usr/local/bin/brew ]; then eval "$(/usr/local/bin/brew shellenv)"; fi
            export PATH="$HOME/.local/bin:$HOME/.npm-global/bin:$PATH"

            """
            try? FileSystem.writeString(text, to: zprofile, mode: 0o644)
        }
    }

    /// Global settings that change how Claude looks and formats text:
    /// language and region, units, light or dark appearance, accent colour,
    /// scroll bars, text corrections. Claude's home has its own preferences,
    /// so these are copied from yours at every start (only these keys; for
    /// example your recent folders are not).
    static let globalPreferenceKeys = [
        "AppleLanguages", "AppleLocale", "AppleMeasurementUnits", "AppleMetricUnits", "AppleTemperatureUnit",
        "AppleICUForce12HourTime", "AppleICUForce24HourTime", "AppleFirstWeekday", "AppleICUDateFormatStrings",
        "AppleICUNumberSymbols", "AppleInterfaceStyle", "AppleInterfaceStyleSwitchesAutomatically",
        "AppleAccentColor", "AppleHighlightColor", "AppleAquaColorVariant", "AppleShowScrollBars",
        "AppleReduceDesktopTinting", "AppleKeyboardUIMode", "AppleScrollerPagingBehavior",
        "com.apple.swipescrolldirection", "AppleEnableSwipeNavigateWithScrolls",
        "NSAutomaticSpellingCorrectionEnabled", "NSAutomaticCapitalizationEnabled",
        "NSAutomaticPeriodSubstitutionEnabled", "NSAutomaticQuoteSubstitutionEnabled",
        "NSAutomaticDashSubstitutionEnabled", "WebAutomaticSpellingCorrectionEnabled",
    ]

    private func copyGlobalPreferences(to home: String) {
        guard let all = UserDefaults.standard.persistentDomain(forName: UserDefaults.globalDomain) else { return }
        var selected: [String: Any] = [:]
        for k in SandboxSession.globalPreferenceKeys { if let v = all[k] { selected[k] = v } }
        let dir = home + "/Library/Preferences"
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let file = dir + "/.GlobalPreferences.plist"
        if FileSystem.isSymlink(file) { try? FileManager.default.removeItem(atPath: file) }
        if let data = try? PropertyListSerialization.data(fromPropertyList: selected, format: .binary, options: 0) {
            try? data.write(to: URL(fileURLWithPath: file), options: .atomic)
        }
    }

    func startProxy() throws {
        guard settings.network == .internet || settings.network == .lan else { return }
        let p = FilterProxy(policy: policy)
        p.onBlocked = { [weak self] b in self?.onBlocked?(b) }
        p.onGrantUsed = { [weak self] g, a, port in self?.onGrantUsed?(g, a, port) }
        policy.isSandboxListener = { [weak self] addr, port in self?.isSandboxListener(port: port) ?? false }
        for entry in settings.lanAllow {
            if let t = try? NetTarget.parse(entry) { policy.addGrant(target: t, lifetime: .always) }
        }
        var wanted = settings.proxyPort ?? Int(FileSystem.readString(paths.proxyPortFile)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "") ?? 0
        do {
            try p.start(port: wanted)
        } catch {
            guard settings.proxyPort == nil, wanted != 0 else { throw error }
            wanted = 0
            try p.start(port: 0)
        }
        if settings.proxyPort == nil { try? FileSystem.writeString("\(p.port)\n", to: paths.proxyPortFile) }
        proxy = p
        Log.launcher.write("filter proxy on 127.0.0.1:\(p.port), network mode \(settings.network.rawValue)")
    }

    func writeProfile() throws {
        var opts = ProfileOptions(proxyPort: proxy?.port, nonce: nonce, micAllowed: micAllowed, openAllowed: openAllowed)
        if settings.sshAgent, let sock = SandboxSession.sshAgentSocket() { opts.sshAgentSocket = sock }
        opts.reducedProcessIsolation = reducedProcessIsolation
        opts.base = paths.base
        opts.checkPath = checkPath
        profileText = ProfileBuilder.build(settings: settings, paths: paths, plan: plan, options: opts)
        try FileSystem.writeString(profileText, to: paths.profileFile)
    }

    /// sandbox-exec compiles the profile before it runs anything; a profile
    /// macOS does not accept stops the start here, with macOS's message.
    func validateProfile() throws {
        let r = Shell.run("/usr/bin/sandbox-exec", ["-f", paths.profileFile, "/usr/bin/true"], timeout: 30)
        guard r.ok else {
            throw HardenedError("macOS does not accept the sandbox profile (\(paths.profileFile)): \(r.stderr.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
    }

    /// Runs a small system program in the sandbox. A rule that breaks what
    /// every program does when it starts (logging, preferences) makes such a
    /// program crash at once, and Claude with it. Only a crash or a hang
    /// counts: a program the configuration does not allow simply does not
    /// start, which says nothing about the rules.
    func selfTest() -> CommandResult {
        return Shell.run("/usr/bin/sandbox-exec", ["-f", paths.profileFile, "/usr/bin/sw_vers"],
                         environment: environment(), currentDirectory: plan.privateHome, timeout: 30)
    }

    /// Whether a sandbox can be applied inside this sandbox. macOS normally
    /// refuses that, and Chromium's own sandbox is such a nested sandbox.
    func testNesting() -> Bool {
        let r = Shell.run("/usr/bin/sandbox-exec", ["-f", paths.profileFile, "/usr/bin/sandbox-exec", "-p",
                                                     "(version 1)(allow default)", "/usr/bin/true"], timeout: 30)
        nestingWorks = r.ok
        return r.ok
    }

    /// The SSH agent of your session (from launchd's environment).
    static func sshAgentSocket() -> String? {
        guard let s = ProcessInfo.processInfo.environment["SSH_AUTH_SOCK"], !s.isEmpty else { return nil }
        return FileSystem.canonicalPath(s) ?? s
    }

    func environment() -> [String: String] {
        let home = plan.privateHome
        let pe = ProcessInfo.processInfo.environment
        let user = NSUserName()
        var path = [home + "/.local/bin", home + "/.npm-global/bin"] + settings.path
        path = path.reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
        var env: [String: String] = [
            "HOME": home,
            "CFFIXED_USER_HOME": home,
            "TMPDIR": home + "/.tmp/",
            "USER": user,
            "LOGNAME": user,
            "SHELL": "/bin/zsh",
            "PATH": path.joined(separator: ":"),
            "LANG": pe["LANG"] ?? "en_US.UTF-8",
            "NPM_CONFIG_PREFIX": home + "/.npm-global",
            "CLAUDE_HARDENED": "1",
            "CLAUDE_DESKTOP_SANDBOX": "1",
        ]
        if let enc = pe["__CF_USER_TEXT_ENCODING"] { env["__CF_USER_TEXT_ENCODING"] = enc }
        if settings.sshAgent, let sock = SandboxSession.sshAgentSocket() { env["SSH_AUTH_SOCK"] = sock }
        if let p = proxy?.port {
            let http = "http://127.0.0.1:\(p)"
            for k in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "npm_config_proxy", "npm_config_https_proxy"] {
                env[k] = http
            }
            env["ALL_PROXY"] = "socks5h://127.0.0.1:\(p)"
            env["all_proxy"] = "socks5h://127.0.0.1:\(p)"
            env["NODE_USE_ENV_PROXY"] = "1"
            env["CLAUDE_HARDENED_PROXY_PORT"] = String(p)
        }
        for k in settings.passEnv { if let v = pe[k] { env[k] = v } }
        // Java ignores the proxy variables, and its IPv6 sockets reach
        // 127.0.0.1 as ::ffff:127.0.0.1, which the sandbox does not count as
        // this Mac's own address.
        var java = ["-Djava.net.preferIPv4Stack=true"]
        if let p = proxy?.port {
            java += ["-Dhttp.proxyHost=127.0.0.1", "-Dhttp.proxyPort=\(p)", "-Dhttps.proxyHost=127.0.0.1", "-Dhttps.proxyPort=\(p)"]
        }
        env["JAVA_TOOL_OPTIONS"] = ([env["JAVA_TOOL_OPTIONS"]].compactMap { $0 }.filter { !$0.isEmpty } + java).joined(separator: " ")
        return env
    }

    func arguments() -> [String] {
        // Claude's data stays in its own home also if macOS ignores the home
        // folder set in the environment (CFFIXED_USER_HOME).
        var args = ["--user-data-dir=" + plan.privateHome + "/Library/Application Support/Claude"]
        if let p = proxy?.port {
            args += ["--proxy-server=http://127.0.0.1:\(p)", "--proxy-bypass-list=<-loopback>",
                     "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]
        }
        if !chromiumSandbox { args.append("--no-sandbox") }
        return args + settings.appArgs
    }

    // MARK: - Running

    /// Everything before Claude starts: home folder, filter, profile.
    func prepare() throws {
        try FileSystem.makePrivateDirectory(paths.state)
        try prepareHome()
        try createMembershipFiles()
        try startProxy()
        try writeProfile()
        // Sandbox rules are not supported by Apple and can change with a macOS
        // update. When programs crash under the full rules on other processes,
        // Claude starts with the rules that are known not to crash, and says so.
        var problem: String?
        do { try validateProfile() } catch { problem = "\(error)" }
        if problem == nil {
            let r = selfTest()
            if r.signal != 0 || r.timedOut { problem = "a system program (sw_vers) \(r.ending) in the sandbox" }
        }
        guard let p = problem else { selfTestResult = "ok"; return }
        guard settings.processIsolation, !reducedProcessIsolation else {
            selfTestResult = p
            throw HardenedError(p)
        }
        Log.launcher.write("\(p); trying again with reduced process isolation")
        reducedProcessIsolation = true
        try writeProfile()
        try validateProfile()
        let r = selfTest()
        if r.signal != 0 || r.timedOut {
            selfTestResult = "sw_vers \(r.ending), also with reduced process isolation"
            throw HardenedError("Programs crash in the sandbox on this macOS (sw_vers \(r.ending)), also with reduced process isolation. Please collect Diagnostics and send them to the maintainer of Claude Hardened.")
        }
        selfTestResult = "ok with reduced process isolation (\(p))"
        Log.launcher.write("running with reduced process isolation")
        warnings.append("Reduced process isolation: on this macOS, programs crashed with the full rules on other processes, so programs in the sandbox can see details of processes outside it. Please collect Diagnostics and send them to the maintainer of Claude Hardened.")
    }

    /// Runs a command in this sandbox, with Claude's environment (for checks
    /// and the tests on the build machine).
    func runInSandbox(_ argv: [String], timeout: TimeInterval = 120) -> CommandResult {
        return Shell.run("/usr/bin/sandbox-exec", ["-f", paths.profileFile] + argv,
                         environment: environment(), currentDirectory: plan.privateHome, timeout: timeout)
    }

    func start() throws {
        try prepare()
        switch settings.chromiumSandbox {
        case .on: chromiumSandbox = true; _ = testNesting()
        case .off: chromiumSandbox = false; _ = testNesting()
        case .auto: chromiumSandbox = testNesting()
        }
        Log.launcher.write("nested sandbox \(nestingWorks ? "works" : "is refused by macOS"); Chromium's own sandbox \(chromiumSandbox ? "on" : "off (--no-sandbox)")")
        let log = LogFile(path: paths.appLog, category: "app")
        log.rotate()
        FileSystem.append("---- \(ISO8601DateFormatter().string(from: Date())) Claude \(app.versionText) starts in the sandbox\n", to: paths.appLog)
        guard let out = FileHandle(forWritingAtPath: paths.appLog) else { throw HardenedError("cannot write \(paths.appLog)") }
        out.seekToEndOfFile()
        // Claude's output reaches app.log through a pipe. Handing Claude the
        // file itself would put a file of the hidden state folder into the
        // sandbox; macOS then refuses even fstat() on it, and Node.js aborts
        // when it checks its standard output at start (seen on macOS 26).
        let pipe = Pipe()
        pipe.fileHandleForReading.readabilityHandler = { h in
            let d = h.availableData
            if d.isEmpty { h.readabilityHandler = nil; return }
            out.write(d)
        }
        outputPipe = pipe

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/sandbox-exec")
        p.arguments = ["-f", paths.profileFile, app.executable] + arguments()
        p.environment = environment()
        p.currentDirectoryURL = URL(fileURLWithPath: plan.privateHome)
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = pipe
        p.standardError = pipe
        p.terminationHandler = { [weak self] proc in
            let crashed = proc.terminationReason == .uncaughtSignal
            if crashed { Log.launcher.write("Claude process ended by signal \(proc.terminationStatus) (\(Shell.signalName(proc.terminationStatus)))") }
            let status = crashed ? 128 + proc.terminationStatus : proc.terminationStatus
            DispatchQueue.main.async { self?.childExited(status) }
        }
        try p.run()
        process = p
        claudePID = p.processIdentifier
        running = true
        saveRecord()
        Log.launcher.write("started Claude \(app.versionText) (process \(claudePID)) with \(paths.profileFile)")
        Log.audit.write("sandbox started: network \(settings.network.rawValue), microphone \(micAllowed ? "allowed" : "denied"), links \(openAllowed ? "allowed" : "blocked"), workspaces \(plan.shared.filter { $0.kind == "workspace" }.map { $0.path + ($0.readOnly ? " (read-only)" : "") }.joined(separator: ", "))")
    }

    private func saveRecord() {
        let rec = SessionRecord(nonce: nonce, check: checkPath, claudePID: claudePID, managerPID: getpid(), started: Date())
        if let d = try? JSONEncoder().encode(rec) { try? d.write(to: URL(fileURLWithPath: paths.state + "/session.json")) }
    }

    /// Claude's process ended. When Claude restarts itself (its own Restart
    /// command, or after an update), a new Claude process appears in the same
    /// sandbox; it is adopted instead of ending the session.
    private func childExited(_ status: Int32) {
        Log.launcher.write("Claude process \(claudePID) ended with status \(status)")
        waitForSuccessor(deadline: Date().addingTimeInterval(15), status: status)
    }

    private func waitForSuccessor(deadline: Date, status: Int32) {
        if let pid = findClaudeMain(), pid != claudePID {
            adopt(pid)
            return
        }
        if Date() < deadline {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
                self?.waitForSuccessor(deadline: deadline, status: status)
            }
            return
        }
        ended(status)
    }

    private func adopt(_ pid: pid_t) {
        Log.launcher.write("Claude restarted itself inside the sandbox (process \(pid))")
        claudePID = pid
        saveRecord()
        let src = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: .main)
        src.setEventHandler { [weak self] in
            src.cancel()
            self?.childExited(0)
        }
        src.resume()
        exitSource = src
    }

    private func ended(_ status: Int32) {
        guard running else { return }
        running = false
        proxy?.stop()
        removeMembershipFiles()
        try? FileManager.default.removeItem(atPath: paths.state + "/session.json")
        Log.audit.write("sandbox ended")
        onEnded?(status)
    }

    /// Asks Claude to quit, as its own Quit command does; Claude may ask you
    /// first if it is still working.
    func requestQuit() {
        if let app = NSRunningApplication(processIdentifier: claudePID) {
            app.terminate()
        } else {
            kill(claudePID, SIGTERM)
        }
    }

    /// Ends Claude and everything in its sandbox at once.
    func forceStop() {
        for _ in 0..<5 {
            let pids = processesInSandbox()
            if pids.isEmpty { break }
            for p in pids { kill(p, SIGKILL) }
            usleep(200_000)
        }
        Log.audit.write("stopped: every process in the sandbox was ended")
    }

    /// Stops the network filter and forgets the session (used when the
    /// manager quits while Claude still runs: Claude loses its network).
    func detach() {
        proxy?.stop()
        removeMembershipFiles()
    }

    // MARK: - Processes in this sandbox

    // Which processes are in this sandbox: those macOS says are (they may not
    // read this sandbox's marker path), and the descendants of the processes
    // this session started in it, for a macOS version that does not answer
    // such questions about other processes. Descendants that detach from
    // their parent are found only the first way.

    /// Further processes this session started in the sandbox (tests).
    private var rootProcesses: [Process] = []

    func addRoot(_ p: Process) { rootProcesses.append(p) }

    /// The processes this session started in the sandbox that still run.
    /// Foundation keeps a child's process ID until it has ended, so these IDs
    /// cannot belong to another program; an adopted Claude is checked by path.
    private func rootPIDs() -> [pid_t] {
        var r = rootProcesses.filter { $0.isRunning }.map { $0.processIdentifier }
        if let p = process, p.isRunning, p.processIdentifier == claudePID {
            r.append(claudePID)
        } else if claudePID > 0, let path = SandboxSession.path(of: claudePID),
                  path == app.executable || path == FileSystem.canonicalPath(app.executable) {
            r.append(claudePID)
        }
        return r
    }

    func isInSandbox(_ pid: pid_t) -> Bool {
        if ch_sandbox_denies_read(pid, markerPath) == 1 && ch_sandbox_denies_read(pid, checkPath) == 0 { return true }
        let roots = Set(rootPIDs())
        var p = pid
        for _ in 0..<64 {
            if roots.contains(p) { return true }
            let parent = ch_parent_pid(p)
            if parent <= 1 { return false }
            p = parent
        }
        return false
    }

    func processesInSandbox() -> [pid_t] {
        return SandboxSession.processes(marker: markerPath, check: checkPath, roots: rootPIDs())
    }

    static func processes(marker: String, check: String, roots: [pid_t] = []) -> [pid_t] {
        var buf = [pid_t](repeating: 0, count: 8192)
        let n = Int(ch_list_user_pids(&buf, Int32(buf.count)))
        let me = getpid()
        let all = buf[0..<n].filter { $0 != me }
        var found = all.filter { ch_sandbox_denies_read($0, marker) == 1 && ch_sandbox_denies_read($0, check) == 0 }
        guard !roots.isEmpty else { return found }
        var children: [pid_t: [pid_t]] = [:]
        for p in all {
            let parent = ch_parent_pid(p)
            if parent > 1 { children[parent, default: []].append(p) }
        }
        let alive = Set(all)
        var seen = Set(found)
        var queue = roots.filter { alive.contains($0) }
        while let p = queue.popLast() {
            if !seen.contains(p) { seen.insert(p); found.append(p) }
            queue += (children[p] ?? []).filter { !seen.contains($0) }
        }
        return found
    }

    /// How macOS answers the sandbox question about Claude's process, and how
    /// many processes each way finds (smoke test and diagnostics).
    func membershipReport() -> String {
        var buf = [CChar](repeating: 0, count: 512)
        _ = ch_sandbox_debug(claudePID, markerPath, &buf, Int32(buf.count))
        let check = ch_sandbox_denies_read(claudePID, checkPath)
        let byMacOS = SandboxSession.processes(marker: markerPath, check: checkPath).count
        let all = processesInSandbox().count
        return "marker check for Claude (process \(claudePID)): \(String(cString: buf)); check file: answer \(check) (0 expected); processes found by macOS's answer: \(byMacOS), with the descendants of the started processes: \(all)"
    }

    static func path(of pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: 4096)
        return ch_process_path(pid, &buf, Int32(buf.count)) > 0 ? String(cString: buf) : nil
    }

    /// The main Claude process in this sandbox, if one runs.
    func findClaudeMain() -> pid_t? {
        let exe = FileSystem.canonicalPath(app.executable) ?? app.executable
        return processesInSandbox().first { p in
            guard let path = SandboxSession.path(of: p) else { return false }
            return path == exe || path == app.executable
        }
    }

    /// The TCP servers of the processes in this sandbox, with their addresses.
    func listeners() -> [Listener] {
        var out: [Listener] = []
        var buf = [ch_listener](repeating: ch_listener(), count: 256)
        for p in processesInSandbox() {
            let n = Int(ch_listeners(p, &buf, Int32(buf.count)))
            for i in 0..<n {
                let l = buf[i]
                let bytes = withUnsafeBytes(of: l.addr) { Array($0) }
                if let x = Listener(pid: p, port: Int(l.port), family: Int(l.family), bytes: bytes) { out.append(x) }
            }
        }
        return out
    }

    /// Network servers in the sandbox that other computers could reach.
    private(set) var networkListeners: [Listener] = []
    private var listenerTracker = ListenerTracker()

    /// One scan for CLAUDE_NETWORK_SERVERS (called by the manager every few
    /// seconds): returns the servers to act on now.
    func scanListeners() -> [Listener] {
        let all = listeners()
        networkListeners = all.filter { !$0.localOnly }
        return listenerTracker.update(all) { SandboxSession.path(of: $0) ?? "process \($0)" }
    }

    /// A TCP port that a process inside this sandbox listens on.
    func isSandboxListener(port: Int) -> Bool {
        cacheLock.lock()
        let (when, cached) = listenerCache
        cacheLock.unlock()
        if Date().timeIntervalSince(when) < 2 { return cached.contains(port) }
        var ports = Set<Int>()
        for p in processesInSandbox() {
            var buf = [Int32](repeating: 0, count: 256)
            let n = Int(ch_listening_ports(p, &buf, Int32(buf.count)))
            for i in 0..<n { ports.insert(Int(buf[i])) }
        }
        cacheLock.lock()
        listenerCache = (Date(), ports)
        cacheLock.unlock()
        return ports.contains(port)
    }

    // MARK: - Status

    func status(claudeRunning: Bool) -> StatusReport {
        let grants = policy.activeGrants().map { GrantInfo(id: $0.id, target: $0.target.description, lifetime: $0.lifetimeText) }
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        let blocked = policy.recentlyBlocked().map {
            BlockedInfo(target: $0.target, kind: $0.addressClass.rawValue, time: df.string(from: $0.time), grantText: $0.grantText)
        }
        let mic: String
        switch settings.mic {
        case .allow: mic = "allowed (CLAUDE_MIC=allow)"
        case .deny: mic = "denied (CLAUDE_MIC=deny)"
        case .ask: mic = overrides.microphone ? "allowed until Claude quits" : "off; allow it from the menu (restarts Claude)"
        }
        let open: String
        switch settings.open {
        case .allow: open = "allowed (CLAUDE_OPEN=allow): what Claude opens runs outside the sandbox"
        case .deny: open = "blocked (CLAUDE_OPEN=deny)"
        case .ask: open = overrides.openLinks ? "allowed until Claude quits" : "blocked; allow it from the menu (restarts Claude), or use Open Link from Clipboard"
        }
        let programs: String
        switch settings.programs {
        case .all: programs = "all, except \(settings.programsBlocked.joined(separator: " "))"
        case .allow: programs = "\(settings.programsProfile) profile" + (settings.programsAllow.isEmpty ? "" : " plus \(settings.programsAllow.joined(separator: " "))")
        case .deny: programs = "all except \(settings.programsDeny.joined(separator: " "))"
        }
        let net: String
        switch settings.network {
        case .internet: net = "internet only (this Mac's services and the local network are blocked)"
        case .lan: net = "internet and local network (this Mac's services are blocked)"
        case .host: net = "no isolation"
        case .none: net = "none"
        }
        return StatusReport(
            running: claudeRunning, claudePID: claudeRunning ? claudePID : nil, claudeVersion: app.versionText,
            network: net, proxyPort: proxy?.port,
            microphone: mic, camera: settings.camera ? "allowed (CLAUDE_CAMERA=1)" : "denied",
            openLinks: open, appleEvents: settings.appleEvents ? "allowed (CLAUDE_APPLE_EVENTS=1)" : "blocked",
            cowork: settings.cowork ? "on (its virtual machine runs outside this sandbox, see the documentation)" : "off",
            keychain: settings.keychain ? "login keychain; Claude sees only its own entries without asking you" : "off",
            programs: programs,
            chromiumSandbox: chromiumSandbox ? "on" : "off (macOS does not allow a sandbox inside this one)",
            workspaces: plan.shared.filter { $0.kind == "workspace" && !$0.readOnly }.map { $0.path },
            readOnly: plan.shared.filter { $0.readOnly }.map { $0.path },
            grants: grants, blocked: blocked, warnings: warnings, home: plan.privateHome,
            config: paths.userConfig, activeConnections: proxy?.activeConnections ?? 0,
            networkServers: networkListeners.map { l in
                let name = SandboxSession.path(of: l.pid).map { ($0 as NSString).lastPathComponent } ?? "?"
                return "\(name) (process \(l.pid)) port \(l.port) on \(l.addressText)"
            })
    }
}
