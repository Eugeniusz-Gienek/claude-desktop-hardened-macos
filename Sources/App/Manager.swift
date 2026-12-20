// Claude Hardened - the sandbox manager: menu bar shield, prompts, grants.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The manager starts with Claude, runs outside the sandbox and ends with
// Claude. It hosts the network filter, asks you when Claude tries to reach a
// local address, the microphone or another app, and lets you grant and
// withdraw access while Claude runs.

import AppKit
import ServiceManagement
import UniformTypeIdentifiers

enum AppVersion {
    static var text: String {
        let v = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "development"
        let b = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
        return b.isEmpty || b == v ? v : "\(v) (\(b))"
    }
}

final class Manager: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let paths = Paths.current()
    private(set) var settings: Settings?
    private(set) var session: SandboxSession?
    private var overrides = SessionOverrides()
    private var statusItem: NSStatusItem?
    private var control: ControlServer?
    private var watcher: LogWatcher?
    private var pendingURLs: [URL] = []
    private var denyUntil: [String: Date] = [:]
    private var lastAudit: [String: Date] = [:]
    private var restarting = false
    private var restartTimer: Timer?
    private var starting = false
    private var updateAvailable: String?
    private var updateState: String?
    private var pendingInstall: Updater.Downloaded?
    private var watchTimer: Timer?
    private var listenerTimer: Timer?
    private var warnedUnconfined = Set<pid_t>()
    private var sessionStarted = Date.distantPast

    // MARK: - Application

    func applicationDidFinishLaunching(_ notification: Notification) {
        try? FileSystem.makePrivateDirectory(paths.base)
        try? FileSystem.makePrivateDirectory(paths.state)
        Log.setUp(paths: paths)
        if ControlClient.isRunning(path: paths.controlSocket) {
            // A manager runs already (started another way): hand over and end.
            for u in pendingURLs {
                _ = try? ControlClient.send(ControlRequest(command: "open-url", args: [u.absoluteString]), path: paths.controlSocket)
            }
            _ = try? ControlClient.send(ControlRequest(command: "activate"), path: paths.controlSocket)
            NSApp.terminate(nil)
            return
        }
        Log.launcher.write("Claude Hardened \(AppVersion.text) starting")
        begin()
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for u in urls { deliver(u) }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        activateClaude()
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        watcher?.stop()
        control?.stop()
        session?.detach()
    }

    private func quit() {
        DispatchQueue.main.async { NSApp.terminate(nil) }
    }

    // MARK: - Starting

    /// Reads the configuration, checks the installed app and starts Claude
    /// in a new sandbox. Used at start and after Restart Claude.
    private func begin() {
        guard !starting else { return }
        starting = true
        setUpStatusItem()
        setIcon(busy: true)
        let s: Settings
        do {
            s = try ConfigLoader.load(paths: paths)
        } catch {
            starting = false
            Log.launcher.write("configuration error: \(error)")
            let r = UI.alert("Claude Hardened cannot start", "\(error)", buttons: ["Open My Configuration", "Quit"])
            if r == 0 { openConfiguration() }
            quit()
            return
        }
        settings = s
        let info: ClaudeAppInfo
        do {
            info = try ClaudeAppInfo.read(s.app)
        } catch {
            starting = false
            let r = UI.alert("Claude is not installed", "\(error).\n\nDownload Claude from claude.ai/download, move it to the Applications folder, then open Claude Hardened again. Claude Hardened does not include the Claude app; it starts the one you install.",
                             buttons: ["Open the Download Page", "Quit"])
            if r == 0 { NSWorkspace.shared.open(URL(string: "https://claude.ai/download")!) }
            quit()
            return
        }
        if !handleRunningClaude() { starting = false; quit(); return }

        let paths = self.paths
        let deepMarker = paths.state + "/verified-\(info.versionText.replacingOccurrences(of: " ", with: "_"))"
        let deep = !FileSystem.exists(deepMarker)
        DispatchQueue.global(qos: .userInitiated).async {
            let sig = Signature.verify(app: s.app, teamID: s.teamID, deep: deep)
            let review = Review.check(app: s.app, paths: paths)
            DispatchQueue.main.async {
                self.afterChecks(s, info, sig, review, deepMarker: deep ? deepMarker : nil)
            }
        }
    }

    private func afterChecks(_ s: Settings, _ info: ClaudeAppInfo, _ sig: Signature.Result,
                             _ review: (Review.Outcome, String, String), deepMarker: String?) {
        guard sig.ok else {
            starting = false
            Log.launcher.write("refused: \(sig.message)")
            UI.alert("Claude did not pass the check", "\(sig.message)\n\nClaude Hardened starts only Anthropic's own, unmodified app. Install Claude again from claude.ai/download.",
                     style: .critical)
            quit()
            return
        }
        Log.launcher.write("Claude \(info.versionText): \(sig.message)")
        if let m = deepMarker {
            for old in (try? FileManager.default.contentsOfDirectory(atPath: paths.state)) ?? [] where old.hasPrefix("verified-") {
                try? FileManager.default.removeItem(atPath: paths.state + "/" + old)
            }
            _ = FileManager.default.createFile(atPath: m, contents: nil)
        }
        if case .changed(let previous, let current) = review.0 {
            Log.launcher.write("Claude's review fingerprint is \(review.2), not one reviewed before")
            let r = UI.alert("This version of Claude has changed parts that can run outside the sandbox",
                             "Claude \(info.versionText) differs from the versions reviewed for Claude Hardened in its URL schemes, document types, login items, extensions, helper programs or entitlements. macOS can start such parts outside the sandbox.\n\nThe differences are listed below. Start Claude only if you trust this change; to be safe, ask the maintainer of Claude Hardened to review it (fingerprint \(review.2.prefix(16))…).",
                             buttons: ["Start Claude", "Quit"], details: Review.difference(previous, current))
            guard r == 0 else { starting = false; quit(); return }
            Review.accept(text: current, paths: paths)
            Log.launcher.write("you accepted review fingerprint \(review.2)")
        }
        startSession(s, info)
    }

    /// Claude must not run already: outside the sandbox it would take over
    /// Claude's links, and two copies would share nothing.
    private func handleRunningClaude() -> Bool {
        let running = NSRunningApplication.runningApplications(withBundleIdentifier: ClaudeAppInfo.bundleID)
        guard let other = running.first else { return true }
        var oldSandbox = false
        if let d = FileManager.default.contents(atPath: paths.state + "/session.json"),
           let rec = try? JSONDecoder().decode(SessionRecord.self, from: d) {
            oldSandbox = ch_sandbox_denies_read(other.processIdentifier, ProfileBuilder.markerPath(rec.nonce, base: paths.base)) == 1
                && ch_sandbox_denies_read(other.processIdentifier, rec.check) == 0
        }
        let text = oldSandbox
            ? "Claude still runs in the sandbox of an earlier start, but without its network filter. Stop it and start again?"
            : "Claude is already running outside the sandbox. Quit it, then Claude starts again in the sandbox."
        let r = UI.alert("Claude is already running", text, buttons: [oldSandbox ? "Stop It and Start Again" : "Quit Claude and Continue", "Cancel"])
        guard r == 0 else { return false }
        for app in running {
            if oldSandbox { app.forceTerminate() } else { app.terminate() }
        }
        let deadline = Date().addingTimeInterval(oldSandbox ? 10 : 120)
        while Date() < deadline && running.contains(where: { !$0.isTerminated }) {
            RunLoop.current.run(until: Date().addingTimeInterval(0.25))
        }
        if running.contains(where: { !$0.isTerminated }) {
            UI.alert("Claude is still running", "Quit Claude first, then open Claude Hardened again.")
            return false
        }
        return true
    }

    private func startSession(_ s: Settings, _ info: ClaudeAppInfo) {
        let ses: SandboxSession
        do {
            ses = try SandboxSession(paths: paths, settings: s, app: info, overrides: overrides)
            ses.onEnded = { [weak self] status in self?.sessionEnded(status) }
            ses.onBlocked = { [weak self] b in DispatchQueue.main.async { self?.blocked(b) } }
            ses.onGrantUsed = { g, a, port in Log.audit.write("used grant #\(g): \(a.hostText):\(port)") }
            try ses.start()
        } catch {
            starting = false
            Log.launcher.write("start failed: \(error)")
            let r = UI.alert("Claude could not be started in the sandbox", "\(error)",
                             buttons: ["Collect Diagnostics", "Open My Configuration", "Quit"], style: .critical)
            if r == 0 { collectDiagnostics(session: nil, wait: true) }
            if r == 1 { openConfiguration() }
            quit()
            return
        }
        session = ses
        sessionStarted = Date()
        starting = false
        setUpStatusItem()
        startControl()
        startWatcher()
        setIcon(busy: false)
        if !ses.warnings.isEmpty {
            notice("Claude Hardened", ses.warnings.joined(separator: "\n"))
        }
        activateWhenReady(attempt: 0)
        deliverPending(attempt: 0)
        firstStartAndHandler(s)
        checkForUpdate(s, info, quiet: true)
        watchTimer?.invalidate()
        watchTimer = Timer.scheduledTimer(withTimeInterval: 20, repeats: true) { [weak self] _ in self?.watchUnconfined() }
        listenerTimer?.invalidate()
        listenerTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in self?.checkNetworkServers() }
    }

    /// macOS's sandbox cannot keep servers in the sandbox off the network
    /// (see Listener.swift); this acts on the ones that listen on more than
    /// this Mac's loopback address, as CLAUDE_NETWORK_SERVERS says.
    private func checkNetworkServers() {
        guard let ses = session, ses.running, let s = settings else { return }
        for l in ses.scanListeners() {
            let name = SandboxSession.path(of: l.pid).map { ($0 as NSString).lastPathComponent } ?? "process \(l.pid)"
            let what = "\(name) (process \(l.pid)) listens on port \(l.port) on \(l.addressText)"
            Log.audit.write("network server: \(what)")
            if s.networkServers == .allow { continue }
            if l.pid == ses.claudePID {
                notice("Claude is reachable from your network", "\(what). Other computers on your network can connect to it.")
                continue
            }
            if s.networkServers == .stop {
                stopProgram(l.pid, name: name)
                Log.audit.write("stopped network server: \(what)")
                notice("A server was stopped", "\(what), so other computers on your network could connect to it. Claude Hardened stopped it (CLAUDE_NETWORK_SERVERS=stop). Servers for this Mac only can listen on 127.0.0.1 instead.")
                continue
            }
            guard PromptPanel.count < 3 else { continue }
            PromptPanel(title: "A server is reachable from your network",
                        message: "\(what). Other computers on your network can connect to it. Servers for this Mac only can listen on 127.0.0.1 instead.",
                        reviewTitle: "Stop It", denyTitle: "Keep Running", timeout: 120,
                        onReview: { [weak self] in
                            self?.stopProgram(l.pid, name: name)
                            Log.audit.write("stopped network server at your request: \(what)")
                        },
                        onDeny: { unanswered in
                            Log.audit.write("network server kept running\(unanswered ? " (not answered)" : ""): \(what)")
                        }).show()
        }
    }

    /// Ends a program in the sandbox: asks it to quit, then stops it.
    private func stopProgram(_ pid: pid_t, name: String) {
        guard let ses = session, ses.isInSandbox(pid) else { return }
        kill(pid, SIGTERM)
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
            guard let ses = self?.session, ses.isInSandbox(pid),
                  SandboxSession.path(of: pid).map({ ($0 as NSString).lastPathComponent }) == name else { return }
            kill(pid, SIGKILL)
        }
    }

    private func sessionEnded(_ status: Int32) {
        restartTimer?.invalidate()
        StatusWindow.refreshIfOpen()
        if let d = pendingInstall {
            pendingInstall = nil
            installUpdate(d)
            return
        }
        if restarting {
            restarting = false
            Log.launcher.write("restarting Claude")
            begin()
            return
        }
        // Ended within a short time of its start: most likely something in the
        // sandbox stopped it, which the diagnostics show.
        if Date().timeIntervalSince(sessionStarted) < 45 {
            Log.launcher.write("Claude ended \(Int(Date().timeIntervalSince(sessionStarted))) s after its start (status \(status))")
            let r = UI.alert("Claude ended right after it started",
                             "Claude stopped \(Int(Date().timeIntervalSince(sessionStarted))) seconds after it was started in the sandbox (status \(status)). The diagnostics show what the sandbox refused; please send them to the maintainer of Claude Hardened.",
                             buttons: ["Collect Diagnostics", "Quit"], style: .critical)
            if r == 0 { collectDiagnostics(session: session, wait: true) }
        }
        Log.launcher.write("Claude ended; the sandbox manager ends too")
        quit()
    }

    private func firstStartAndHandler(_ s: Settings) {
        if s.urlHandler, let probe = URL(string: "claude://hardened-check"),
           NSWorkspace.shared.urlForApplication(toOpen: probe)?.standardizedFileURL != Bundle.main.bundleURL.standardizedFileURL {
            let asked = paths.state + "/url-handler-asked"
            if !FileSystem.exists(asked) {
                _ = FileManager.default.createFile(atPath: asked, contents: nil)
                NSWorkspace.shared.setDefaultApplication(at: Bundle.main.bundleURL, toOpenURLsWithScheme: "claude") { err in
                    if let e = err { Log.launcher.write("claude:// links stay with the Claude app: \(e.localizedDescription)") }
                    else { Log.launcher.write("claude:// links now open Claude in the sandbox") }
                }
            }
        }
        guard s.notifyFirstStart, !FileSystem.exists(paths.firstStartMarker) else { return }
        _ = FileManager.default.createFile(atPath: paths.firstStartMarker, contents: nil)
        let ws = session?.plan.shared.filter { $0.kind == "workspace" }.map { "  " + $0.path + ($0.readOnly ? " (read-only)" : "") }.joined(separator: "\n") ?? ""
        let r = UI.alert("Claude runs in a sandbox",
                         "Claude sees its own home folder and these workspaces:\n\(ws)\n\nIt reaches the internet, but not this Mac's services or your local network unless you allow them. It cannot start other apps, change other apps' settings or use the microphone unless you allow it in the shield menu.\n\nYou sign in to Claude once more: the sandbox keeps its own sign-in. Start Claude from Claude Hardened from now on; the normal Claude icon starts it without the sandbox.",
                         buttons: ["OK", "About Hardened Mode"], style: .informational)
        if r == 1 { openAbout() }
    }

    // MARK: - Menu bar

    private func setUpStatusItem() {
        if statusItem == nil {
            let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            let menu = NSMenu()
            menu.delegate = self
            menu.autoenablesItems = false
            item.menu = menu
            statusItem = item
        }
        setIcon(busy: false)
    }

    private func setIcon(busy: Bool) {
        guard let button = statusItem?.button else { return }
        let extra = hasExtraAccess()
        let name = busy ? "shield" : (extra ? "exclamationmark.shield.fill" : "checkmark.shield.fill")
        let color: NSColor = busy ? .secondaryLabelColor : (extra ? .systemYellow : .systemGreen)
        let config = NSImage.SymbolConfiguration(pointSize: 14, weight: .regular).applying(NSImage.SymbolConfiguration(paletteColors: [color]))
        if let img = NSImage(systemSymbolName: name, accessibilityDescription: "Claude Hardened")?.withSymbolConfiguration(config) {
            img.isTemplate = false
            button.image = img
        } else {
            button.title = "CH"
        }
        button.toolTip = "Claude Hardened sandbox manager"
    }

    private func hasExtraAccess() -> Bool {
        guard let s = settings, let ses = session else { return false }
        return !ses.policy.activeGrants().filter({ if case .always = $0.lifetime { return false }; return true }).isEmpty
            || overrides.microphone || overrides.openLinks || ses.settings.network == .host || ses.settings.network == .lan
            || s.open == .allow || s.mic == .allow || s.sshAgent
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        guard let ses = session, let s = settings else {
            menu.addHeader("Claude Hardened is starting…")
            return
        }
        let running = ses.running
        menu.addHeader(running ? "Claude \(ses.app.versionText) is running in the sandbox" : "Claude is not running")
        let st = ses.status(claudeRunning: running)
        menu.addHeader("Network: " + st.network)
        menu.addItem(.separator())

        let grants = ses.policy.activeGrants()
        menu.addHeader(grants.isEmpty ? "No local servers allowed" : "Allowed local servers:")
        for g in grants {
            let item = NSMenuItem(title: "  \(g.target) - \(g.lifetimeText)", action: nil, keyEquivalent: "")
            let sub = NSMenu()
            sub.autoenablesItems = false
            sub.add("Revoke") { [weak self] in self?.revoke(grantID: g.id) }
            item.submenu = sub
            menu.addItem(item)
        }
        let blocked = ses.policy.recentlyBlocked()
        if !blocked.isEmpty {
            menu.addHeader("Recently blocked (choose one to allow it):")
            for b in blocked.prefix(8) {
                menu.add("  \(b.target) (\(b.addressClass.rawValue))") { [weak self] in self?.reviewGrant(b.grantText, why: "Claude tried to reach \(b.target).") }
            }
        }
        menu.addItem(.separator())

        switch (s.mic, ses.micAllowed) {
        case (.deny, _): menu.addHeader("Microphone: denied (CLAUDE_MIC=deny)")
        case (_, true): menu.add("Microphone: allowed - Turn Off (restarts Claude)") { [weak self] in self?.withdrawMicrophone() }
        default: menu.add("Microphone: off - Allow… (restarts Claude)") { [weak self] in self?.allowMicrophone() }
        }
        switch (s.open, ses.openAllowed) {
        case (.deny, _): menu.addHeader("Links and files: blocked (CLAUDE_OPEN=deny)")
        case (_, true): menu.add("Links and files: allowed - Block Again (restarts Claude)") { [weak self] in self?.withdrawOpen() }
        default: menu.add("Links and files: blocked - Allow… (restarts Claude)") { [weak self] in self?.allowOpen() }
        }
        menu.add("Open Link from Clipboard") { [weak self] in self?.openLinkFromClipboard() }
        menu.addItem(.separator())

        if ses.settings.network == .internet || ses.settings.network == .lan {
            menu.add("Allow a Local Server…") { [weak self] in self?.reviewGrant("", why: "Allow Claude to reach a server or device on this Mac or your local network.") }
        }
        if overrides.network != nil {
            menu.add("Restart with the Configured Network (\(s.network.rawValue))") { [weak self] in
                self?.overrides.network = nil
                self?.restart()
            }
        } else if s.network == .internet {
            menu.add("Restart with Local Network Access") { [weak self] in
                self?.overrides.network = .lan
                Log.audit.write("local network allowed for this start; restarting Claude")
                self?.restart()
            }
        }
        menu.add("Share Files with Claude…") { [weak self] in self?.shareFiles() }
        menu.add("Add a Workspace Folder…") { [weak self] in self?.addWorkspace() }
        menu.add("Sandbox Permissions…") { [weak self] in self?.showStatus() }
        menu.add("Open Claude's Home Folder") { [weak self] in self?.openHome() }
        menu.add("Open My Configuration") { [weak self] in self?.openConfiguration() }
        menu.addItem(.separator())
        if let state = updateState {
            menu.addHeader(state)
        } else if let v = updateAvailable {
            menu.add("Update Claude to \(v)…") { [weak self] in self?.updateClaude() }
        } else {
            menu.add("Check for Claude Updates…") { [weak self] in
                guard let self = self, let s = self.settings, let ses = self.session else { return }
                self.checkForUpdate(s, ses.app, quiet: false)
            }
        }
        menu.add("Collect Diagnostics…") { [weak self] in self?.collectDiagnostics(session: self?.session, wait: false) }
        menu.add("About Hardened Mode") { [weak self] in self?.openAbout() }
        let login = SMAppService.mainApp.status == .enabled
        menu.add("Start Claude Hardened at Login", state: login ? .on : .off) { [weak self] in self?.toggleLogin() }
        menu.addItem(.separator())
        menu.add("Restart Claude") { [weak self] in self?.restart(endSessionGrants: true) }
        menu.add("Stop Claude Now") { [weak self] in self?.stopNow(confirm: true) }
        menu.addItem(.separator())
        menu.addHeader("Claude Hardened sandbox manager \(AppVersion.text)")
    }

    // MARK: - Network prompts and grants

    private func blocked(_ b: BlockedAttempt) {
        let key = "\(b.address)|\(b.port)"
        let now = Date()
        if (lastAudit[key] ?? .distantPast).addingTimeInterval(60) < now {
            lastAudit[key] = now
            Log.audit.write("blocked: \(b.target), \(b.addressClass.rawValue)")
        }
        StatusWindow.refreshIfOpen()
        if let until = denyUntil[key], until > now { return }
        guard PromptPanel.count < 3 else { return }
        denyUntil[key] = now.addingTimeInterval(65)   // one open question per destination
        let kind: String
        switch b.addressClass {
        case .loopback, .thisMac: kind = "a service on this Mac"
        case .privateNet, .localSubnet, .linkLocal: kind = "a device on your local network"
        default: kind = "an address outside the internet (\(b.addressClass.rawValue))"
        }
        PromptPanel(title: "Claude Hardened", message: "Claude tried to reach \(b.target), \(kind).",
                    onReview: { [weak self] in
                        self?.denyUntil[key] = nil
                        self?.reviewGrant(b.grantText, why: "Claude tried to reach \(b.target), \(kind).")
                    },
                    onDeny: { [weak self] unanswered in
                        self?.denyUntil[key] = Date().addingTimeInterval(unanswered ? 60 : 300)
                        if !unanswered { Log.audit.write("denied: \(b.target)") }
                    }).show()
    }

    private func reviewGrant(_ target: String, why: String) {
        GrantWindow.show(target: target, explanation: why) { [weak self] text, index in
            self?.grant(text, durationIndex: index)
        }
    }

    @discardableResult
    private func grant(_ text: String, durationIndex: Int) -> String {
        guard let ses = session else { return "Claude is not running" }
        guard let t = try? NetTarget.parse(text) else { return "'\(text)' is not a destination" }
        let lifetime: Grant.Lifetime
        switch durationIndex {
        case 0: lifetime = .until(Date().addingTimeInterval(15 * 60))
        case 1: lifetime = .until(Date().addingTimeInterval(3600))
        case 2: lifetime = .until(Date().addingTimeInterval(8 * 3600))
        case 3: lifetime = .untilQuit
        default: lifetime = .always
        }
        return grant(t, lifetime: lifetime, session: ses)
    }

    private func grant(_ t: NetTarget, lifetime: Grant.Lifetime, session ses: SandboxSession) -> String {
        if case .always = lifetime {
            do {
                try ConfigWriter.appendAlways(paths: paths, line: "CLAUDE_LAN_ALLOW+=( \(ConfigWriter.bashQuote(t.configText)) )",
                                              reason: "allowed always from the menu")
            } catch {
                UI.alert("Cannot save the permission", "\(error)")
            }
        }
        let g = ses.policy.addGrant(target: t, lifetime: lifetime)
        if t.isName && g.addresses.isEmpty {
            notice("Claude Hardened", "\(t.host) does not resolve on this Mac right now. The permission applies when it does.")
        }
        Log.audit.write("allowed: \(t) (\(g.lifetimeText), grant #\(g.id))")
        setIcon(busy: false)
        StatusWindow.refreshIfOpen()
        return "allowed \(t) (\(g.lifetimeText), #\(g.id))"
    }

    @discardableResult
    private func revoke(grantID: Int) -> String {
        guard let ses = session else { return "Claude is not running" }
        let removed = ses.policy.revoke { $0.id == grantID }
        ses.proxy?.cutConnections(grantIDs: Set(removed.map { $0.id }))
        for g in removed {
            Log.audit.write("revoked: \(g.target) (grant #\(g.id))")
            if case .always = g.lifetime {
                notice("Claude Hardened", "\(g.target) is withdrawn until Claude restarts. It is saved in your configuration (CLAUDE_LAN_ALLOW); remove it there to withdraw it for good.")
            }
        }
        setIcon(busy: false)
        StatusWindow.refreshIfOpen()
        return removed.isEmpty ? "no permission #\(grantID)" : "revoked " + removed.map { $0.target.description }.joined(separator: ", ")
    }

    // MARK: - Microphone and links (need a restart)

    private func allowMicrophone(answer: Int? = nil) {
        guard let s = settings else { return }
        if s.mic == .deny {
            UI.alert("The microphone is denied in your configuration", "CLAUDE_MIC=deny. Change it in your configuration (Open My Configuration), then restart Claude.")
            return
        }
        let r = answer ?? UI.alert("Allow the microphone?",
                                   "Claude must restart for this: macOS applies the sandbox when a program starts. Claude may ask before it quits if it is still working.\n\nmacOS may then ask you once more whether Claude Hardened may use the microphone; while Claude records, macOS shows the microphone indicator in the menu bar.",
                                   buttons: ["Allow Until Claude Quits", "Always", "Cancel"])
        switch r {
        case 0:
            overrides.microphone = true
        case 1:
            try? ConfigWriter.appendAlways(paths: paths, line: "CLAUDE_MIC=allow", reason: "microphone allowed always from the menu")
        default:
            return
        }
        Log.audit.write("microphone allowed (\(r == 1 ? "always" : "until Claude quits")); restarting Claude")
        restart()
    }

    private func withdrawMicrophone() {
        if settings?.mic == .allow {
            try? ConfigWriter.appendAlways(paths: paths, line: "CLAUDE_MIC=ask", reason: "microphone withdrawn from the menu")
        }
        overrides.microphone = false
        Log.audit.write("microphone withdrawn; restarting Claude")
        restart()
    }

    private func allowOpen(answer: Int? = nil) {
        guard let s = settings else { return }
        if s.open == .deny {
            UI.alert("Opening links and files is blocked in your configuration", "CLAUDE_OPEN=deny. Change it in your configuration (Open My Configuration), then restart Claude.")
            return
        }
        let r = answer ?? UI.alert("Allow Claude to open links and files?",
                                   "With this, Claude and the programs it runs can open web links in your browser, but also files and other apps. What they open runs outside the sandbox.\n\nFor a single link, Open Link from Clipboard in the shield menu is the safer way: copy the link in Claude, then choose it.\n\nClaude must restart for this.",
                                   buttons: ["Allow Until Claude Quits", "Always", "Cancel"])
        switch r {
        case 0:
            overrides.openLinks = true
        case 1:
            try? ConfigWriter.appendAlways(paths: paths, line: "CLAUDE_OPEN=allow", reason: "links and files allowed always from the menu")
        default:
            return
        }
        Log.audit.write("opening links and files allowed (\(r == 1 ? "always" : "until Claude quits")); restarting Claude")
        restart()
    }

    private func withdrawOpen() {
        if settings?.open == .allow {
            try? ConfigWriter.appendAlways(paths: paths, line: "CLAUDE_OPEN=ask", reason: "links and files blocked again from the menu")
        }
        overrides.openLinks = false
        Log.audit.write("opening links and files blocked again; restarting Claude")
        restart()
    }

    private func openLinkFromClipboard() {
        let text = NSPasteboard.general.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard var comps = URLComponents(string: text), let scheme = comps.scheme?.lowercased(),
              ["http", "https", "mailto"].contains(scheme), text.count < 4096 else {
            UI.alert("No link on the clipboard", "Copy a web link (http or https) or an e-mail address link (mailto) in Claude, then choose Open Link from Clipboard again.")
            return
        }
        if scheme == "mailto" { comps.query = nil }   // no attachments or other parameters
        guard let url = comps.url else { return }
        let r = UI.alert("Open this link?", url.absoluteString, buttons: ["Open", "Cancel"], style: .informational)
        if r == 0 {
            NSWorkspace.shared.open(url)
            Log.audit.write("opened from the clipboard: \(scheme)://\(url.host ?? "")")
        }
    }

    // MARK: - Watching the system log

    private func startWatcher() {
        guard watcher == nil else { return }
        let w = LogWatcher()
        w.onDenial = { [weak self] d in DispatchQueue.main.async { self?.denial(d) } }
        w.start()
        watcher = w
    }

    private func denial(_ d: SandboxDenial) {
        guard let ses = session, let s = settings else { return }
        let ours = ses.isInSandbox(d.pid) || d.process.hasPrefix("Claude")
        guard ours else { return }
        let now = Date()
        switch d.operation {
        case "device-microphone":
            guard s.mic == .ask, !ses.micAllowed else { return }
            ask(key: "mic", title: "Claude Hardened", message: "Claude tried to use the microphone.") { [weak self] in self?.allowMicrophone() }
        case "lsopen":
            guard s.open == .ask, !ses.openAllowed else { return }
            ask(key: "open", title: "Claude Hardened", message: "Claude tried to open a link, a file or another app. In the sandbox this is blocked.") { [weak self] in self?.allowOpen() }
        case "appleevent-send", "job-creation":
            if (lastAudit[d.operation] ?? .distantPast).addingTimeInterval(60) < now {
                lastAudit[d.operation] = now
                Log.audit.write("refused: \(d.process) (\(d.pid)) \(d.operation) \(d.detail)")
            }
        case let op where op.hasPrefix("network-outbound"):
            let key = "net|" + d.detail
            if (lastAudit[key] ?? .distantPast).addingTimeInterval(60) < now {
                lastAudit[key] = now
                Log.audit.write("refused direct connection (not through the filter): \(d.process) \(d.detail)")
            }
        case let op where op.hasPrefix("file-") && !s.terminals && (d.detail == "/dev/ptmx" || d.detail.hasPrefix("/dev/ttys")):
            guard lastAudit["terminals"] == nil else { return }
            lastAudit["terminals"] = now
            Log.audit.write("refused a terminal: \(d.process) \(d.operation) \(d.detail) (CLAUDE_TERMINALS=0)")
            notice("A program wanted a terminal",
                   "\(d.process) tried to open a pseudo-terminal, which the sandbox refuses (CLAUDE_TERMINALS=0): macOS cannot tell new terminals from those of your Terminal windows. If the program needs one, set CLAUDE_TERMINALS=1 in your configuration and restart Claude.")
        default:
            break
        }
    }

    private func ask(key: String, title: String, message: String, review: @escaping () -> Void) {
        let now = Date()
        if let until = denyUntil[key], until > now { return }
        guard PromptPanel.count < 3 else { return }
        denyUntil[key] = now.addingTimeInterval(65)
        Log.audit.write("asked: \(message)")
        PromptPanel(title: title, message: message, onReview: { [weak self] in
            self?.denyUntil[key] = nil
            review()
        }, onDeny: { [weak self] unanswered in
            self?.denyUntil[key] = Date().addingTimeInterval(unanswered ? 60 : 300)
        }).show()
    }

    private func notice(_ title: String, _ message: String) {
        PromptPanel(title: title, message: message, reviewTitle: "Details…", denyTitle: "OK", timeout: 30,
                    onReview: { [weak self] in self?.showStatus() }, onDeny: { _ in }).show()
    }

    private func watchUnconfined() {
        guard let ses = session, ses.running else { return }
        for app in NSRunningApplication.runningApplications(withBundleIdentifier: ClaudeAppInfo.bundleID) {
            let pid = app.processIdentifier
            guard !ses.isInSandbox(pid), !warnedUnconfined.contains(pid) else { continue }
            warnedUnconfined.insert(pid)
            Log.launcher.write("Claude also runs outside the sandbox (process \(pid))")
            PromptPanel(title: "Claude Hardened", message: "A second Claude runs outside the sandbox (started from the normal Claude icon?).",
                        reviewTitle: "Quit It", denyTitle: "Ignore", timeout: 120,
                        onReview: { app.terminate() }, onDeny: { _ in }).show()
        }
    }

    // MARK: - Actions

    /// Restarts Claude in a new sandbox. From the Restart Claude command the
    /// permissions granted for the session end (Always permissions stay);
    /// after a new grant that needs a restart, the session grants are kept.
    private func restart(endSessionGrants: Bool = false) {
        if endSessionGrants { overrides = SessionOverrides() }
        guard let ses = session, ses.running else { begin(); return }
        restarting = true
        Log.launcher.write("restart requested")
        ses.requestQuit()
        restartTimer?.invalidate()
        restartTimer = Timer.scheduledTimer(withTimeInterval: 300, repeats: false) { [weak self] _ in
            guard let self = self, self.restarting else { return }
            self.restarting = false
            self.pendingInstall = nil
            Log.launcher.write("restart dropped: Claude did not quit within five minutes")
        }
    }

    private func stopNow(confirm: Bool) {
        if confirm {
            let r = UI.alert("Stop Claude now?", "This ends Claude and everything in its sandbox at once, without asking Claude. Work Claude has not saved is lost.",
                             buttons: ["Stop Now", "Cancel"])
            guard r == 0 else { return }
        }
        restarting = false
        session?.forceStop()
    }

    private func activateClaude() {
        guard let ses = session, let app = NSRunningApplication(processIdentifier: ses.claudePID) else { return }
        if #available(macOS 14.0, *) { _ = app.activate(options: []) } else { _ = app.activate(options: [.activateIgnoringOtherApps]) }
    }

    /// Claude is started directly, not by Launch Services, so it does not
    /// always come to the front by itself.
    private func activateWhenReady(attempt: Int) {
        guard let ses = session, ses.running, attempt < 60 else { return }
        if let app = NSRunningApplication(processIdentifier: ses.claudePID), app.isFinishedLaunching {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in self?.activateClaude() }
            return
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in self?.activateWhenReady(attempt: attempt + 1) }
    }

    private func deliver(_ url: URL) {
        guard url.scheme?.lowercased() == "claude" else { return }
        guard let ses = session, ses.running, ses.isInSandbox(ses.claudePID),
              let app = NSRunningApplication(processIdentifier: ses.claudePID), app.isFinishedLaunching else {
            pendingURLs.append(url)
            return
        }
        let cfg = NSWorkspace.OpenConfiguration()
        cfg.activates = true
        NSWorkspace.shared.open([url], withApplicationAt: URL(fileURLWithPath: ses.app.bundlePath), configuration: cfg) { _, err in
            if let e = err { Log.launcher.write("cannot pass a claude:// link to Claude: \(e.localizedDescription)") }
        }
    }

    private func deliverPending(attempt: Int) {
        guard !pendingURLs.isEmpty else { return }
        guard let ses = session, ses.running else { return }
        if let app = NSRunningApplication(processIdentifier: ses.claudePID), app.isFinishedLaunching || attempt > 60 {
            let urls = pendingURLs
            pendingURLs = []
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
                for u in urls { self?.deliver(u) }
            }
            return
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in self?.deliverPending(attempt: attempt + 1) }
    }

    private func showStatus() {
        StatusWindow.show(provider: { [weak self] in
            guard let ses = self?.session else { return "Claude is not running." }
            var t = ses.status(claudeRunning: ses.running).text
            if let w = self?.watcher, !w.available {
                t += "\nPrompts for the microphone and for links are not shown: \(w.problem ?? "the system log is not available"). Use the shield menu instead.\n"
            }
            return t
        }, allowServer: { [weak self] in
            self?.reviewGrant("", why: "Allow Claude to reach a server or device on this Mac or your local network.")
        }, restart: { [weak self] in self?.restart(endSessionGrants: true) }, openHome: { [weak self] in self?.openHome() })
    }

    private func openHome() {
        guard let home = session?.plan.privateHome ?? settings?.homeDir else { return }
        NSWorkspace.shared.open(URL(fileURLWithPath: home))
    }

    func openConfiguration() {
        let template = Bundle.main.url(forResource: "hardened", withExtension: "conf").flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
        do {
            try ConfigWriter.complete(paths: paths, template: template)
        } catch {
            UI.alert("Cannot prepare your configuration", "\(error)")
            return
        }
        let url = URL(fileURLWithPath: paths.userConfig)
        let editor = NSWorkspace.shared.urlForApplication(toOpen: UTType.plainText)
            ?? URL(fileURLWithPath: "/System/Applications/TextEdit.app")
        NSWorkspace.shared.open([url], withApplicationAt: editor, configuration: NSWorkspace.OpenConfiguration()) { _, err in
            if let e = err { Log.launcher.write("cannot open the configuration: \(e.localizedDescription)") }
        }
    }

    private func openAbout() {
        if let u = Bundle.main.url(forResource: "hardened", withExtension: "html") {
            NSWorkspace.shared.open(u)
        }
    }

    private func shareFiles() {
        guard let ses = session else { return }
        guard let ws = ses.plan.shared.first(where: { $0.kind == "workspace" && !$0.readOnly }) else {
            UI.alert("No writable workspace", "Add a writable workspace folder first.")
            return
        }
        UI.activate()
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.prompt = "Share with Claude"
        panel.message = "The files are copied into \(ws.path)/Inbox. Claude gets a copy; the folder the original is in stays hidden."
        guard panel.runModal() == .OK else { return }
        let inbox = ws.path + "/Inbox"
        try? FileManager.default.createDirectory(atPath: inbox, withIntermediateDirectories: true)
        var copied: [String] = []
        for u in panel.urls {
            var dest = inbox + "/" + u.lastPathComponent
            var n = 1
            while FileManager.default.fileExists(atPath: dest) || FileSystem.isSymlink(dest) {
                dest = inbox + "/" + u.lastPathComponent + ".~\(n)~"
                n += 1
            }
            do {
                try FileManager.default.copyItem(atPath: u.path, toPath: dest)
                copied.append(dest)
            } catch {
                UI.alert("Cannot copy \(u.lastPathComponent)", error.localizedDescription)
            }
        }
        if !copied.isEmpty { Log.audit.write("shared copies: \(copied.joined(separator: ", "))") }
    }

    private func addWorkspace() {
        UI.activate()
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.prompt = "Add Workspace"
        panel.message = "Claude can read and change everything in this folder."
        guard panel.runModal() == .OK, let u = panel.url, let real = FileSystem.canonicalPath(u.path) else { return }
        do {
            let home = FileSystem.canonicalPathAllowingMissing(settings?.homeDir ?? "")
            try SharePlan.check(real, given: real, what: "workspace", realHome: paths.realHome,
                                base: FileSystem.canonicalPathAllowingMissing(paths.base), privateHome: home)
            try ConfigWriter.appendAlways(paths: paths, line: "CLAUDE_WORKSPACES+=( \(ConfigWriter.bashQuote(real)) )", reason: "workspace added from the menu")
        } catch {
            UI.alert("This folder cannot be a workspace", "\(error)")
            return
        }
        Log.audit.write("workspace added: \(real)")
        let r = UI.alert("Workspace added", "\(real) is shared from the next start. Restart Claude now?", buttons: ["Restart Claude", "Later"], style: .informational)
        if r == 0 { restart() }
    }

    private func toggleLogin() {
        do {
            if SMAppService.mainApp.status == .enabled { try SMAppService.mainApp.unregister() }
            else { try SMAppService.mainApp.register() }
        } catch {
            UI.alert("Cannot change the login item", error.localizedDescription)
        }
    }

    private func collectDiagnostics(session ses: SandboxSession?, wait: Bool) {
        let s = settings
        let st = ses.map { $0.status(claudeRunning: $0.running) }
        let paths = self.paths
        let work = {
            let r = Diagnostics.collect(paths: paths, session: ses, settings: s, status: st)
            DispatchQueue.main.async {
                switch r {
                case .success(let p):
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: p)])
                    UI.alert("Diagnostics collected", "\(p)\n\nLook through it before you send it to anyone: it contains your settings, folder names and the names of servers Claude reached, but no conversations.", style: .informational)
                case .failure(let e):
                    UI.alert("Cannot collect diagnostics", "\(e)")
                }
            }
        }
        if wait { work() } else { DispatchQueue.global().async(execute: work) }
    }

    // MARK: - Updates of Claude

    private func checkForUpdate(_ s: Settings, _ info: ClaudeAppInfo, quiet: Bool) {
        if quiet {
            guard s.updates == .check else { return }
            if let d = (try? FileManager.default.attributesOfItem(atPath: paths.lastUpdateCheck))?[.modificationDate] as? Date,
               Date().timeIntervalSince(d) < 86400 { return }
        }
        _ = FileManager.default.createFile(atPath: paths.lastUpdateCheck, contents: nil)
        Updater.checkLatest { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self else { return }
                switch result {
                case .success(let latest):
                    if ClaudeAppInfo.isNewer(latest.version, than: info.version) {
                        self.updateAvailable = latest.version
                        Log.launcher.write("Claude \(latest.version) is available (installed: \(info.versionText))")
                        self.notice("Claude Hardened", "Claude \(latest.version) is available. Choose Update Claude in the shield menu to install it.")
                    } else if !quiet {
                        UI.alert("Claude is up to date", "The latest Claude is \(latest.version); you have \(info.versionText).", style: .informational)
                    }
                case .failure(let e):
                    Log.launcher.write("update check failed: \(e.localizedDescription)")
                    if !quiet { UI.alert("Cannot check for updates", e.localizedDescription) }
                }
            }
        }
    }

    private func updateClaude() {
        guard settings != nil, session != nil, updateState == nil else { return }
        updateState = "Checking for the Claude update…"
        Updater.checkLatest { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self else { return }
                switch result {
                case .failure(let e):
                    self.updateState = nil
                    Log.launcher.write("update check failed: \(e)")
                    UI.alert("Cannot check for updates", "\(e)")
                case .success(let latest):
                    self.downloadUpdate(latest)
                }
            }
        }
    }

    private func downloadUpdate(_ latest: Updater.Latest) {
        guard let s = settings, let ses = session else { updateState = nil; return }
        guard ClaudeAppInfo.isNewer(latest.version, than: ses.app.version) else {
            updateState = nil
            updateAvailable = nil
            UI.alert("Claude is up to date", "The latest Claude is \(latest.version); you have \(ses.app.versionText).", style: .informational)
            return
        }
        updateState = "Downloading Claude \(latest.version)…"
        Updater.download(latest, teamID: s.teamID, paths: paths, progress: { [weak self] step in
            DispatchQueue.main.async {
                switch step {
                case .downloading(let done, let total):
                    self?.updateState = total > 0 ? "Downloading Claude \(latest.version)… \(done * 100 / total)%" : "Downloading Claude \(latest.version)…"
                case .checking: self?.updateState = "Checking Claude \(latest.version)…"
                case .installing: self?.updateState = "Installing Claude \(latest.version)…"
                }
            }
        }, completion: { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.updateState = nil
                switch result {
                case .failure(let e):
                    Log.launcher.write("update failed: \(e)")
                    UI.alert("The update could not be downloaded or checked", "\(e)")
                case .success(let d):
                    guard ClaudeAppInfo.isNewer(d.info.version, than: ses.app.version) else {
                        Updater.discard(d)
                        self.updateAvailable = nil
                        UI.alert("Claude is up to date", "The download is Claude \(d.info.versionText); you have \(ses.app.versionText).", style: .informational)
                        return
                    }
                    Log.launcher.write("update checked: Claude \(d.info.versionText), \(d.signature)")
                    let r = UI.alert("Install Claude \(d.info.versionText)?", "The update is Anthropic's signed and notarized app. Claude quits, is replaced and starts again in the sandbox.",
                                     buttons: ["Install and Restart", "Cancel"], style: .informational)
                    guard r == 0 else { Updater.discard(d); return }
                    self.pendingInstall = d
                    if ses.running { ses.requestQuit() } else { self.sessionEnded(0) }
                }
            }
        })
    }

    private func installUpdate(_ d: Updater.Downloaded) {
        guard let s = settings else { quit(); return }
        updateState = "Installing the Claude update…"
        DispatchQueue.global().async {
            let r = Updater.install(d, over: s.app, teamID: s.teamID)
            DispatchQueue.main.async {
                self.updateState = nil
                switch r {
                case .success(let v):
                    self.updateAvailable = nil
                    Log.launcher.write("Claude updated to \(v)")
                case .failure(let e):
                    Log.launcher.write("update not installed: \(e)")
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: d.appInArchive)])
                    UI.alert("The update was not installed", "\(e)\n\nThe checked Claude app is shown in Finder: drag it to the Applications folder and replace the old one, then open Claude Hardened again.")
                }
                self.begin()
            }
        }
    }

    // MARK: - Command line

    private func startControl() {
        guard control == nil else { return }
        let c = ControlServer(path: paths.controlSocket) { [weak self] req in
            var response = ControlResponse(ok: false, message: "Claude Hardened is ending", status: nil)
            DispatchQueue.main.sync {
                if let self = self { response = self.handle(req) }
            }
            return response
        }
        do { try c.start() } catch { Log.launcher.write("command line not available: \(error)") }
        control = c
    }

    private func handle(_ req: ControlRequest) -> ControlResponse {
        let a = req.args
        switch req.command {
        case "ping":
            return ControlResponse(ok: true, message: "running", status: nil)
        case "status":
            guard let ses = session else { return ControlResponse(ok: false, message: "starting", status: nil) }
            return ControlResponse(ok: true, message: "", status: ses.status(claudeRunning: ses.running))
        case "show":
            showStatus()
            return ControlResponse(ok: true, message: "status window opened", status: nil)
        case "activate":
            activateClaude()
            return ControlResponse(ok: true, message: "", status: nil)
        case "open-url":
            for u in a.compactMap(URL.init(string:)) { deliver(u) }
            return ControlResponse(ok: true, message: "", status: nil)
        case "allow-host":
            guard let ses = session, let target = a.first else { return ControlResponse(ok: false, message: "usage: allow host NAME|ADDRESS[:PORT] [--for DURATION|--until-quit|--always]", status: nil) }
            guard let t = try? NetTarget.parse(target) else { return ControlResponse(ok: false, message: "'\(target)' is not a destination", status: nil) }
            let lifetime: Grant.Lifetime
            switch a.count > 1 ? a[1] : "1h" {
            case "always": lifetime = .always
            case "until-quit": lifetime = .untilQuit
            case let d: guard let secs = Durations.parse(d) else { return ControlResponse(ok: false, message: "bad duration '\(d)'", status: nil) }
                lifetime = .until(Date().addingTimeInterval(secs))
            }
            return ControlResponse(ok: true, message: grant(t, lifetime: lifetime, session: ses), status: nil)
        case "allow-mic":
            allowMicrophone(answer: a.first == "always" ? 1 : 0)
            return ControlResponse(ok: true, message: "microphone allowed; Claude restarts", status: nil)
        case "allow-open":
            allowOpen(answer: a.first == "always" ? 1 : 0)
            return ControlResponse(ok: true, message: "links and files allowed; Claude restarts", status: nil)
        case "revoke":
            guard let ses = session, let what = a.first else { return ControlResponse(ok: false, message: "usage: revoke mic|open|all|ID|DESTINATION", status: nil) }
            switch what {
            case "mic":
                withdrawMicrophone()
                return ControlResponse(ok: true, message: "microphone withdrawn; Claude restarts", status: nil)
            case "open":
                withdrawOpen()
                return ControlResponse(ok: true, message: "links and files blocked again; Claude restarts", status: nil)
            case "all":
                let ids = ses.policy.activeGrants().map { $0.id }
                return ControlResponse(ok: true, message: ids.map { revoke(grantID: $0) }.joined(separator: "\n"), status: nil)
            default:
                if let id = Int(what) { return ControlResponse(ok: true, message: revoke(grantID: id), status: nil) }
                let matching = ses.policy.activeGrants().filter { $0.target.description == what || $0.target.host == what.lowercased() }
                guard !matching.isEmpty else { return ControlResponse(ok: false, message: "no permission for \(what)", status: nil) }
                return ControlResponse(ok: true, message: matching.map { revoke(grantID: $0.id) }.joined(separator: "\n"), status: nil)
            }
        case "restart":
            restart(endSessionGrants: true)
            return ControlResponse(ok: true, message: "Claude restarts", status: nil)
        case "stop":
            stopNow(confirm: false)
            return ControlResponse(ok: true, message: "Claude and its sandbox were stopped", status: nil)
        case "config":
            openConfiguration()
            return ControlResponse(ok: true, message: paths.userConfig, status: nil)
        case "about":
            openAbout()
            return ControlResponse(ok: true, message: "", status: nil)
        case "diagnostics":
            let r = Diagnostics.collect(paths: paths, session: session, settings: settings, status: session.map { $0.status(claudeRunning: $0.running) })
            switch r {
            case .success(let p): return ControlResponse(ok: true, message: p, status: nil)
            case .failure(let e): return ControlResponse(ok: false, message: "\(e)", status: nil)
            }
        case "update":
            if let s = settings, let ses = session {
                if updateAvailable != nil { updateClaude() } else { checkForUpdate(s, ses.app, quiet: false) }
            }
            return ControlResponse(ok: true, message: "see the dialog of Claude Hardened", status: nil)
        default:
            return ControlResponse(ok: false, message: "unknown command \(req.command)", status: nil)
        }
    }
}
