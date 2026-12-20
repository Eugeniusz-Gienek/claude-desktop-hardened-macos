// Claude Hardened - tests of the platform-independent core.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Build and run (macOS or Linux):  scripts/test-core.sh
// The tests use bash, curl and python3 from PATH.

import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

var failures = 0
var checks = 0

func check(_ cond: @autoclosure () -> Bool, _ what: String, file: String = #file, line: Int = #line) {
    checks += 1
    if !cond() {
        failures += 1
        print("FAIL \(URL(fileURLWithPath: file).lastPathComponent):\(line): \(what)")
    }
}

func expectThrows(_ what: String, _ body: () throws -> Void, line: Int = #line) {
    checks += 1
    do {
        try body()
        failures += 1
        print("FAIL line \(line): expected an error: \(what)")
    } catch {}
}

/// Test folders live in /tmp: on macOS the per-user temporary folder is inside
/// /private/var/folders, which the share rules refuse on purpose.
func tempDir(_ name: String) -> String {
    let base = "/tmp/chtest-\(getpid())-\(name)"
    try? FileManager.default.removeItem(atPath: base)
    try! FileManager.default.createDirectory(atPath: base, withIntermediateDirectories: true)
    return FileSystem.canonicalPath(base)!
}

// MARK: - Addresses

func testAddresses() {
    func cls(_ s: String) -> AddressClass { AddressRanges.classify(IPAddr(s)!) }
    check(cls("8.8.8.8") == .publicInternet, "8.8.8.8 is public")
    check(cls("10.1.2.3") == .privateNet, "10/8 private")
    check(cls("172.31.255.1") == .privateNet, "172.16/12 private")
    check(cls("172.32.0.1") == .publicInternet, "172.32 public")
    check(cls("192.168.1.1") == .privateNet, "192.168/16 private")
    check(cls("100.64.0.1") == .privateNet, "CGNAT private")
    check(cls("127.0.0.1") == .loopback, "loopback")
    check(cls("169.254.1.53") == .linkLocal, "link-local")
    check(cls("224.0.0.251") == .multicast, "multicast")
    check(cls("255.255.255.255") == .reserved, "broadcast reserved")
    check(cls("192.0.2.5") == .reserved, "TEST-NET reserved")
    check(cls("0.1.2.3") == .reserved, "0/8 reserved")
    check(cls("::1") == .loopback, "::1 loopback")
    check(cls("::") == .reserved, ":: reserved")
    check(cls("::ffff:192.168.0.10") == .privateNet, "v4-mapped private")
    check(cls("::ffff:1.1.1.1") == .publicInternet, "v4-mapped public")
    check(cls("64:ff9b::a00:1") == .privateNet, "NAT64 of 10.0.0.1")
    check(cls("2002:c0a8:0101::1") == .privateNet, "6to4 of 192.168.1.1")
    check(cls("fe80::1") == .linkLocal, "fe80 link-local")
    check(cls("fd12:3456::1") == .privateNet, "ULA private")
    check(cls("2001:db8::1") == .reserved, "doc prefix reserved")
    check(cls("2606:4700:4700::1111") == .publicInternet, "global unicast public")
    check(cls("ff02::1") == .multicast, "v6 multicast")
    check(cls("3fff::1") == .publicInternet, "3fff:: in 2000::/3")
    check(cls("4000::1") == .reserved, "outside 2000::/3")
    check(IPAddr("[2001:db8::1]")?.description == "2001:db8::1", "brackets stripped")
    check(IPAddr("fe80::1%en0")?.description == "fe80::1", "zone stripped")
    check(IPAddr("1.2.3") == nil, "bad v4")
    check(CIDR("192.168.1.77/24")!.description == "192.168.1.0/24", "host bits cleared")
    check(CIDR("10.0.0.0/8")!.contains(IPAddr("10.200.1.1")!), "cidr contains")
    check(!CIDR("10.0.0.0/8")!.contains(IPAddr("11.0.0.1")!), "cidr excludes")
    check(CIDR("fd00::/8")!.contains(IPAddr("fdff::1")!), "v6 cidr contains")
    check(!CIDR("10.0.0.0/8")!.contains(IPAddr("::ffff:10.0.0.1")!), "family mismatch")

    var local = LocalNetworkInfo()
    local.ownAddresses = [IPAddr("192.168.1.20")!, IPAddr("10.8.0.5")!]
    local.subnets = [CIDR("192.168.1.0/24")!, CIDR("81.2.3.0/24")!]
    check(local.classify(IPAddr("192.168.1.20")!) == .thisMac, "own address")
    check(local.classify(IPAddr("::ffff:10.8.0.5")!) == .thisMac, "own v4-mapped")
    check(local.classify(IPAddr("81.2.3.4")!) == .localSubnet, "public address in connected subnet")
    check(local.classify(IPAddr("81.2.4.4")!) == .publicInternet, "public elsewhere")
}

// MARK: - Targets, policy, durations

func testPolicy() {
    do {
        let t = try NetTarget.parse("nas.lan:8080")
        check(t.host == "nas.lan" && t.port == 8080 && t.isName, "name:port")
        let a = try NetTarget.parse("192.168.1.40")
        check(a.range != nil && a.port == nil, "address")
        let n = try NetTarget.parse("10.20.0.0/16:3128")
        check(n.range?.prefix == 16 && n.port == 3128, "network:port")
        let v6 = try NetTarget.parse("[fd00::5]:8080")
        check(v6.port == 8080 && v6.range != nil && v6.description == "[fd00::5]:8080", "v6 with port: \(v6.description)")
        let v6net = try NetTarget.parse("fd00::/8")
        check(v6net.port == nil && v6net.range?.prefix == 8, "v6 network")
        let upper = try NetTarget.parse("NAS.Lan")
        check(upper.host == "nas.lan", "names lower-cased")
    } catch {
        check(false, "parse threw \(error)")
    }
    expectThrows("bad port") { _ = try NetTarget.parse("host:99999") }
    expectThrows("bad name") { _ = try NetTarget.parse("bad name") }
    expectThrows("empty") { _ = try NetTarget.parse("") }
    expectThrows("bad v6 bracket") { _ = try NetTarget.parse("[fd00::1:80") }

    var local = LocalNetworkInfo()
    local.ownAddresses = [IPAddr("192.168.1.20")!]
    local.subnets = [CIDR("192.168.1.0/24")!]
    let p = NetPolicy(mode: .internet, local: local)
    check(p.verdict(for: IPAddr("1.1.1.1")!, port: 443, name: nil) == .allowed, "internet allowed")
    check(p.verdict(for: IPAddr("192.168.1.30")!, port: 80, name: nil) == .blocked(.privateNet), "LAN blocked")
    check(p.verdict(for: IPAddr("127.0.0.1")!, port: 11434, name: nil) == .blocked(.loopback), "loopback blocked")
    let g = p.addGrant(target: try! NetTarget.parse("192.168.1.30:80"), lifetime: .untilQuit)
    check(p.verdict(for: IPAddr("192.168.1.30")!, port: 80, name: nil) == .allowedByGrant(g.id), "granted")
    check(p.verdict(for: IPAddr("192.168.1.30")!, port: 81, name: nil) == .blocked(.privateNet), "other port still blocked")
    let gn = p.addGrant(target: try! NetTarget.parse("printer.local"), lifetime: .until(Date().addingTimeInterval(-1)))
    check(p.verdict(for: IPAddr("192.168.1.31")!, port: 631, name: "printer.local") == .blocked(.privateNet), "expired grant ignored")
    check(!p.isGrantActive(gn.id), "expired grant inactive")
    let gn2 = p.addGrant(target: try! NetTarget.parse("printer.local"), lifetime: .until(Date().addingTimeInterval(600)))
    check(p.verdict(for: IPAddr("192.168.1.31")!, port: 631, name: "PRINTER.local") == .allowedByGrant(gn2.id), "name grant matches request name")
    let removed = p.revoke { $0.id == g.id }
    check(removed.count == 1 && p.verdict(for: IPAddr("192.168.1.30")!, port: 80, name: nil) == .blocked(.privateNet), "revoked")
    p.isSandboxListener = { a, port in a.description == "127.0.0.1" && port == 5173 }
    check(p.verdict(for: IPAddr("127.0.0.1")!, port: 5173, name: nil) == .allowed, "sandbox listener allowed")
    check(p.verdict(for: IPAddr("127.0.0.1")!, port: 5174, name: nil) == .blocked(.loopback), "other loopback port blocked")

    let lan = NetPolicy(mode: .lan, local: local)
    check(lan.verdict(for: IPAddr("192.168.1.30")!, port: 80, name: nil) == .allowed, "lan mode allows LAN")
    check(lan.verdict(for: IPAddr("192.168.1.20")!, port: 22, name: nil) == .blocked(.thisMac), "lan mode blocks this Mac")
    check(lan.verdict(for: IPAddr("127.0.0.1")!, port: 22, name: nil) == .blocked(.loopback), "lan mode blocks loopback")
    check(lan.verdict(for: IPAddr("224.0.0.1")!, port: 22, name: nil) == .blocked(.multicast), "lan mode blocks multicast")
    let none = NetPolicy(mode: .none, local: local)
    check(none.verdict(for: IPAddr("1.1.1.1")!, port: 443, name: nil) == .blocked(.publicInternet), "none blocks all")

    check(Durations.parse("15m") == 900, "15m")
    check(Durations.parse("1h") == 3600, "1h")
    check(Durations.parse("2h30m") == 9000, "2h30m")
    check(Durations.parse("45") == 2700, "bare minutes")
    check(Durations.parse("x") == nil && Durations.parse("") == nil, "bad durations")
}

// MARK: - Configuration

func testConfig() {
    let home = tempDir("home")
    let paths = Paths(realHome: home)
    try! FileSystem.makePrivateDirectory(paths.base)
    do {
        let s = try ConfigLoader.load(paths: paths)
        check(s.network == .internet && s.mic == .ask && s.open == .ask, "defaults")
        check(s.networkServers == .ask && !s.terminals, "defaults: network servers ask, no terminals")
        check(s.workspaces == [Workspace(path: home + "/ClaudeWorkspace", readOnly: false)], "default workspace \(s.workspaces)")
        check(s.homeDir == home + "/Library/ClaudeHardened/home", "default home")
        check(s.teamID == "Q6L2SF6YDW", "team id")
        check(s.roHomePaths.contains("Library/Keyboard Layouts"), "array with spaces")
        check(s.programsBlocked.contains("osascript"), "blocked programs")
        check(s.proxyPort == nil, "auto proxy port")
    } catch {
        check(false, "load defaults: \(error)")
    }
    let conf = """
    CLAUDE_WORKSPACES+=( "${HOME}/projects/web site" "${HOME}/specs:ro" )
    CLAUDE_NETWORK=lan
    CLAUDE_LAN_ALLOW=( "10.20.0.5:3128" "nas.lan" )
    CLAUDE_SANDBOX_PORTS=( 3000 5173 )
    CLAUDE_MIC=allow
    CLAUDE_COWORK=0
    CLAUDE_PROXY_PORT=41234
    CLAUDE_MACH_ALLOW=( com.example.inputmethod.* )
    """
    try! FileSystem.writeString(conf, to: paths.userConfig)
    do {
        let s = try ConfigLoader.load(paths: paths)
        check(s.workspaces.count == 3, "workspaces appended")
        check(s.workspaces[1] == Workspace(path: home + "/projects/web site", readOnly: false), "path with space")
        check(s.workspaces[2] == Workspace(path: home + "/specs", readOnly: true), "read-only suffix")
        check(s.network == .lan && s.mic == .allow && !s.cowork, "scalars")
        check(s.lanAllow == ["10.20.0.5:3128", "nas.lan"] && s.sandboxPorts == [3000, 5173], "arrays")
        check(s.proxyPort == 41234, "proxy port")
        check(s.machAllow == ["com.example.inputmethod.*"], "mach allow")
    } catch {
        check(false, "load user config: \(error)")
    }
    try! FileSystem.writeString("CLAUDE_NETWORK=wifi\n", to: paths.userConfig)
    expectThrows("bad network mode") { _ = try ConfigLoader.load(paths: paths) }
    try! FileSystem.writeString("CLAUDE_SANDBOX_PORTS=( 70000 )\n", to: paths.userConfig)
    expectThrows("bad port") { _ = try ConfigLoader.load(paths: paths) }
    try! FileSystem.writeString("CLAUDE_LAN_ALLOW=( 'bad name' )\n", to: paths.userConfig)
    expectThrows("bad LAN entry") { _ = try ConfigLoader.load(paths: paths) }
    try! FileSystem.writeString("this is not bash (\n", to: paths.userConfig)
    expectThrows("syntax error") { _ = try ConfigLoader.load(paths: paths) }
    try! FileSystem.writeString("CLAUDE_MIC=deny\n", to: paths.userConfig)
    _ = chmod(paths.userConfig, 0o666)
    expectThrows("world-writable config refused") { _ = try ConfigLoader.load(paths: paths) }
    _ = chmod(paths.userConfig, 0o600)

    // Always lines and completion.
    try! ConfigWriter.appendAlways(paths: paths, line: "CLAUDE_LAN_ALLOW+=( \"nas.lan:8080\" )", reason: "test")
    let s2 = try? ConfigLoader.load(paths: paths)
    check(s2?.lanAllow == ["nas.lan:8080"] && s2?.mic == .deny, "always line applied")
    let template = "# Claude Hardened\n# --- Files ---\n#CLAUDE_NETWORK=internet\nCLAUDE_MIC=ask\n"
    try! ConfigWriter.complete(paths: paths, template: template)
    let completed = FileSystem.readString(paths.userConfig) ?? ""
    check(completed.contains("#CLAUDE_MIC=ask"), "template lines commented")
    check(completed.contains(ConfigWriter.ownSettingsMarker + "\nCLAUDE_MIC=deny"), "own lines kept after marker")
    check(FileSystem.exists(paths.userConfig + ".orig"), "backup written")
    try! ConfigWriter.complete(paths: paths, template: template + "#CLAUDE_NEW=1\n")
    let again = FileSystem.readString(paths.userConfig) ?? ""
    check(again.contains("#CLAUDE_NEW=1") && again.components(separatedBy: ConfigWriter.ownSettingsMarker).count == 2, "completion idempotent")
    check((try? ConfigLoader.load(paths: paths))?.mic == .deny, "completed file still loads")
    check(ConfigWriter.bashQuote("a\"b$c`d\\") == "\"a\\\"b\\$c\\`d\\\\\"", "bash quoting")
}

// MARK: - Shared folders and profile

func settingsFor(home: String, extra: String = "") -> (Paths, Settings) {
    let paths = Paths(realHome: home)
    try! FileSystem.makePrivateDirectory(paths.base)
    try! FileSystem.writeString(extra, to: paths.userConfig)
    return (paths, try! ConfigLoader.load(paths: paths))
}

func testSharePlanAndProfile() {
    let home = tempDir("share")
    try! FileManager.default.createDirectory(atPath: home + "/Library/Keychains", withIntermediateDirectories: true)
    try! FileManager.default.createDirectory(atPath: home + "/specs", withIntermediateDirectories: true)
    _ = FileManager.default.createFile(atPath: home + "/.gitconfig", contents: Data("[user]\n".utf8))
    var (paths, s) = settingsFor(home: home, extra: "CLAUDE_WORKSPACES+=( \"${HOME}/specs:ro\" \"${HOME}/missing\" )\n")
    do {
        let plan = try SharePlan.make(settings: s, paths: paths)
        check(FileSystem.isDirectory(home + "/ClaudeWorkspace"), "default workspace created")
        check(plan.shared.contains(SharedPath(path: home + "/ClaudeWorkspace", readOnly: false, kind: "workspace", configured: home + "/ClaudeWorkspace")), "workspace shared")
        check(plan.shared.contains { $0.path == home + "/specs" && $0.readOnly }, "read-only workspace")
        check(plan.shared.contains { $0.path == home + "/.gitconfig" && $0.readOnly }, "gitconfig read-only")
        check(plan.skipped == [home + "/missing"], "missing skipped")
        check(plan.keychainDir == home + "/Library/Keychains", "keychain dir")

        let profile = ProfileBuilder.build(settings: s, paths: paths, plan: plan,
                                           options: ProfileOptions(proxyPort: 40123, nonce: "abc123", micAllowed: false, openAllowed: false))
        check(profile.hasPrefix("(version 1)"), "version line")
        check(profile.contains("(deny file-write* (subpath \"/\"))"), "writes denied")
        check(profile.contains("(allow file-read* file-write* (subpath \"\(home)/ClaudeWorkspace\"))"), "workspace rule")
        check(profile.contains("(allow file-read* (subpath \"\(home)/specs\"))\n(deny file-write* (subpath \"\(home)/specs\"))"), "ro rule")
        check(profile.contains("(allow network-outbound (remote ip \"localhost:40123\"))"), "proxy rule")
        check(profile.contains("(deny network-inbound)\n(allow network-inbound (local ip \"localhost:*\")"), "inbound rules")
        check(!profile.contains("network-bind"), "servers may bind any address")
        check(profile.contains("(deny lsopen)") && profile.contains("(deny job-creation)") && profile.contains("(deny appleevent-send)"), "launch rules")
        check(profile.contains("(deny device-microphone)") && profile.contains("(deny device-camera)"), "device rules")
        check(profile.contains("(deny file-read-data (literal \"\(paths.base)/membership/marker-abc123\"))"), "marker")
        check(profile.contains("(allow file-read-metadata (regex #\"^/private/var/folders/[^/]+/[^/]+/[CT]$\"))"), "cache folders visible, not their contents")
        var withCheck = ProfileOptions(proxyPort: 40123, nonce: "abc123", micAllowed: false, openAllowed: false)
        withCheck.checkPath = paths.base + "/membership/check-x"
        let checked = ProfileBuilder.build(settings: s, paths: paths, plan: plan, options: withCheck)
        if let m = checked.range(of: "/membership/marker-abc123"), let c = checked.range(of: "(allow file-read* (literal \"\(paths.base)/membership/check-x\"))") {
            check(c.lowerBound > m.lowerBound && checked.hasSuffix("check-x\"))\n"), "check file readable, as the last rule")
        } else { check(false, "membership rules present") }
        check(profile.contains("(subpath \"\(paths.state)\")"), "state protected")
        check(!profile.contains("xpc-service-name"), "cowork allowed by default")
        check(profile.contains("(deny file-read* file-write* (literal \"/dev/ptmx\") (regex #\"^/dev/ttys[0-9]+$\"))")
              && !profile.contains("(allow file-write* (literal \"/dev/ptmx\")"), "no terminals by default")
        check(profile.contains("(deny file-read* file-write* (regex #\"^/dev/(bpf|nsmb)\"))"), "packet capture and SMB devices denied")
        check(profile.contains("(deny file-mount)"), "mounting denied")
        check(profile.contains("(deny mach-task-name)"), "task name ports denied")
        // Every program looks up its own process record when it starts; the
        // rule on other processes must not cover the process itself.
        // macOS lets a deny of named operations win over a later allow of
        // process-info*, so the allows must name the same operations.
        let ops = "process-info-pidinfo process-info-pidfdinfo process-info-pidfileportinfo\n  process-info-setcontrol process-info-dirtycontrol process-info-rusage process-info-codesignature"
        if let deny = profile.range(of: "(deny " + ops + ")"), let selfAllow = profile.range(of: "(allow " + ops + " (target self))"),
           let sameAllow = profile.range(of: "(allow " + ops + " (target same-sandbox))") {
            check(selfAllow.lowerBound > deny.lowerBound && sameAllow.lowerBound > deny.lowerBound,
                  "own process record allowed after the rule on other processes")
        } else { check(false, "process-info rules present") }
        check(!profile.contains("(allow process-info*"), "no wildcard allow, which macOS would not apply")
        check(profile.contains("(global-name-regex #\"^Q6L2SF6YDW\\.com\\.anthropic\\.\")"), "team-prefixed services of the app (Chromium rendezvous)")
        check(profile.contains("(allow signal (target self))") && profile.contains("(allow mach-priv-task-port (target self))"), "signals and task port to itself")
        var reducedOpts = ProfileOptions(proxyPort: 40123, nonce: "r", micAllowed: false, openAllowed: false)
        reducedOpts.reducedProcessIsolation = true
        let reduced = ProfileBuilder.build(settings: s, paths: paths, plan: plan, options: reducedOpts)
        check(!reduced.contains("process-info-pidinfo") && !reduced.contains("(target self)") && !reduced.contains("mach-task-name")
              && reduced.contains("(deny signal)\n(allow signal (target same-sandbox))") && balanced(reduced), "reduced process isolation keeps only tested rules")
        check(profile.range(of: "(deny file-read* file-write* (literal \"/dev/ptmx\")")!.lowerBound
              > profile.range(of: "(allow file-write* (literal \"/dev/null\")")!.lowerBound, "terminal rule after device writes")
        check(balanced(profile), "parentheses balanced")
        check(profile.range(of: "(deny lsopen)")!.lowerBound > profile.range(of: "(allow default)")!.lowerBound, "deny after allow default")

        let open = ProfileBuilder.build(settings: s, paths: paths, plan: plan,
                                        options: ProfileOptions(proxyPort: 40123, nonce: "n", micAllowed: true, openAllowed: true))
        check(!open.contains("(deny lsopen)") && !open.contains("(deny device-microphone)"), "session grants")
    } catch {
        check(false, "share plan: \(error)")
    }

    // Variants: every mode and switch produces a balanced profile.
    let variants = [
        "CLAUDE_NETWORK=host", "CLAUDE_NETWORK=none", "CLAUDE_NETWORK=lan\nCLAUDE_SANDBOX_PORTS=( 3000 )",
        "CLAUDE_COWORK=0\nCLAUDE_KEYCHAIN=0", "CLAUDE_SANDBOX_PORTS=( \"*\" 3000 )", "CLAUDE_PROGRAMS=allow\nCLAUDE_PROGRAMS_PROFILE=developer\nCLAUDE_PROGRAMS_ALLOW=( htop )",
        "CLAUDE_PROGRAMS=deny\nCLAUDE_PROGRAMS_DENY=( ssh curl )", "CLAUDE_MACH_FILTER=0\nCLAUDE_PREFERENCES_FILTER=0\nCLAUDE_PROCESS_ISOLATION=0",
        "CLAUDE_MACH_ALLOW=( com.example.ime com.example.other.* )\nCLAUDE_UNIX_SOCKETS_ALLOW=( /tmp/x.sock )\nCLAUDE_PRINTING=1",
        "CLAUDE_PROFILE_EXTRA=( '(deny file-read* (subpath \"/opt\"))' )\nCLAUDE_APPLE_EVENTS=1\nCLAUDE_CAMERA=1",
        "CLAUDE_TERMINALS=1",
    ]
    for v in variants {
        (paths, s) = settingsFor(home: home, extra: v + "\n")
        guard let plan = try? SharePlan.make(settings: s, paths: paths) else { check(false, "plan for \(v)"); continue }
        let prof = ProfileBuilder.build(settings: s, paths: paths, plan: plan,
                                        options: ProfileOptions(proxyPort: s.network == .internet || s.network == .lan ? 4000 : nil, nonce: "x", micAllowed: false, openAllowed: false))
        check(balanced(prof), "balanced for: \(v.replacingOccurrences(of: "\n", with: "; "))")
        if v.hasPrefix("CLAUDE_NETWORK=host") { check(!prof.contains("(deny network-outbound)"), "host mode open") }
        if v.hasPrefix("CLAUDE_NETWORK=none") { check(prof.contains("(deny network-outbound)") && !prof.contains("localhost:4000") && !prof.contains("mDNSResponder"), "none mode closed") }
        if v.hasPrefix("CLAUDE_SANDBOX_PORTS") { check(prof.contains("(allow network-outbound (remote ip \"localhost:*\"))") && !prof.contains("localhost:3000"), "all ports") }
        if v.hasPrefix("CLAUDE_COWORK=0") { check(prof.contains("xpc-service-name \"com.apple.Virtualization.VirtualMachine\""), "cowork denied") }
        if v.hasPrefix("CLAUDE_MACH_FILTER=0") { check(!prof.contains("mach-lookup (global-name-regex #\"^\")") && !prof.contains("user-preference-write") && !prof.contains("(deny signal)"), "filters off") }
        if v.hasPrefix("CLAUDE_TERMINALS=1") {
            check(prof.contains("(allow file-write* (literal \"/dev/ptmx\") (regex #\"^/dev/ttys[0-9]+$\"))")
                  && !prof.contains("(deny file-read* file-write* (literal \"/dev/ptmx\")"), "terminals allowed")
        }
        if v.hasPrefix("CLAUDE_MACH_ALLOW") { check(prof.contains("(global-name \"com.example.ime\")") && prof.contains("(global-name-regex #\"^com\\.example\\.other\\.\")"), "mach allow entries") }
    }

    // Refusals.
    let refusals: [(String, String)] = [
        ("CLAUDE_WORKSPACES=( \"${HOME}\" )", "whole home"),
        ("CLAUDE_WORKSPACES=( \"${HOME}/Library\" )", "Library"),
        ("CLAUDE_WORKSPACES=( \"${HOME}/Library/ClaudeHardened\" )", "launcher base"),
        ("CLAUDE_WORKSPACES=( \"${HOME}/Library/ClaudeHardened/home/x\" )", "inside Claude's home"),
        ("CLAUDE_EXTRA_RO_PATHS=( / )", "root"),
        ("CLAUDE_HOME_DIR=\"${HOME}\"", "home dir is your home"),
    ]
    try? FileManager.default.createDirectory(atPath: home + "/Library/ClaudeHardened/home/x", withIntermediateDirectories: true)
    for (conf, what) in refusals {
        (paths, s) = settingsFor(home: home, extra: conf + "\n")
        expectThrows("refused: \(what)") { _ = try SharePlan.make(settings: s, paths: paths) }
    }
}

/// Parentheses outside strings, regular expressions and comments are balanced.
func balanced(_ text: String) -> Bool {
    var depth = 0
    var inString = false, inComment = false, escape = false
    for ch in text {
        if inComment { if ch == "\n" { inComment = false }; continue }
        if inString {
            if escape { escape = false } else if ch == "\\" { escape = true } else if ch == "\"" { inString = false }
            continue
        }
        switch ch {
        case ";": inComment = true
        case "\"": inString = true
        case "(": depth += 1
        case ")": depth -= 1; if depth < 0 { return false }
        default: break
        }
    }
    return depth == 0 && !inString
}

// MARK: - Proxy, end to end with curl

func run(_ args: [String]) -> (Int32, String) {
    let r = Shell.run("/usr/bin/env", args, timeout: 30)
    return (r.status, r.output)
}

func testProxy() {
    // A local web server stands in for a service on this computer.
    let dir = tempDir("www")
    try! FileSystem.writeString("hello from the local server\n", to: dir + "/index.html")
    let server = Process()
    server.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    let webPort = 20000 + Int(getpid() % 20000)
    server.arguments = ["python3", "-m", "http.server", String(webPort), "--bind", "127.0.0.1", "--directory", dir]
    server.standardOutput = FileHandle.nullDevice
    server.standardError = FileHandle.nullDevice
    try! server.run()
    defer { server.terminate() }
    for _ in 0..<50 { if run(["curl", "-s", "-o", "/dev/null", "http://127.0.0.1:\(webPort)/"]).0 == 0 { break }; usleep(100_000) }

    let policy = NetPolicy(mode: .internet)
    let proxy = FilterProxy(policy: policy)
    var blockedSeen: [BlockedAttempt] = []
    let lock = NSLock()
    proxy.onBlocked = { b in lock.lock(); blockedSeen.append(b); lock.unlock() }
    do { try proxy.start(port: 0) } catch { check(false, "proxy start: \(error)"); return }
    defer { proxy.stop() }
    let px = "http://127.0.0.1:\(proxy.port)"
    let url = "http://127.0.0.1:\(webPort)/index.html"

    var r = run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--noproxy", "", "-x", px, url])
    check(r.1 == "403", "plain HTTP to loopback blocked (got \(r.1))")
    r = run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--noproxy", "", "-p", "-x", px, url])
    check(r.0 != 0 || r.1 == "403", "CONNECT to loopback blocked")
    r = run(["curl", "-s", "--noproxy", "", "--socks5-hostname", "127.0.0.1:\(proxy.port)", url])
    check(r.0 != 0, "SOCKS5 to loopback blocked")
    lock.lock(); let n = blockedSeen.count; lock.unlock()
    check(n >= 3, "blocked attempts reported (\(n))")
    check(policy.recentlyBlocked().first?.port == webPort, "recently blocked list")

    let g = policy.addGrant(target: try! NetTarget.parse("127.0.0.1:\(webPort)"), lifetime: .untilQuit)
    r = run(["curl", "-s", "--noproxy", "", "-x", px, url])
    check(r.1 == "hello from the local server\n", "plain HTTP after grant (got \(r.1.debugDescription))")
    r = run(["curl", "-s", "--noproxy", "", "-p", "-x", px, url])
    check(r.1 == "hello from the local server\n", "CONNECT tunnel after grant")
    r = run(["curl", "-s", "--noproxy", "", "--socks5-hostname", "127.0.0.1:\(proxy.port)", url])
    check(r.1 == "hello from the local server\n", "SOCKS5 after grant")
    r = run(["curl", "-s", "--noproxy", "", "--socks5", "127.0.0.1:\(proxy.port)", url])
    check(r.1 == "hello from the local server\n", "SOCKS5 with address after grant")
    check(policy.recentlyBlocked().isEmpty, "grant clears matching blocked entries")
    check(proxy.connectedHosts()["127.0.0.1"] ?? 0 >= 4, "host statistics")

    _ = policy.revoke { $0.id == g.id }
    r = run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--noproxy", "", "-x", px, url])
    check(r.1 == "403", "blocked again after revoke")

    // Garbage and unsupported requests do not crash the proxy.
    r = run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--noproxy", "", "-x", px, "ftp://127.0.0.1/x"])
    _ = r
    let raw = """
    import socket
    s = socket.create_connection(("127.0.0.1", \(proxy.port)), timeout=5)
    s.sendall(b"NONSENSE\\r\\n\\r\\n")
    print(s.recv(100).decode("latin-1"), end="")
    """
    r = run(["python3", "-c", raw])
    check(r.1.hasPrefix("HTTP/1.1 400"), "bad request answered with 400 (got \(r.1.prefix(40).debugDescription))")
    r = run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--noproxy", "", "-x", px, "http://no-such-host.invalid/"])
    check(r.1 == "502", "unresolvable host gives 502 (got \(r.1))")
    check(FilterProxy.splitHostPort("[::1]:8080", defaultPort: 80)! == ("::1", 8080), "split v6")
    check(FilterProxy.splitHostPort("example.com", defaultPort: 443)! == ("example.com", 443), "split default port")
    check(FilterProxy.splitHostPort("a:b:c", defaultPort: 1) == nil, "split rejects junk")
}

// MARK: - Documented defaults

/// Every setting appears in Resources/hardened.conf, commented out, with the
/// same default as the loader uses.
func testTemplate() {
    guard let text = FileSystem.readString("Resources/hardened.conf") else {
        check(false, "Resources/hardened.conf not found (run from the repository root)")
        return
    }
    for spec in SettingsSchema.specs {
        let line = "#\(spec.name)=\(spec.defaultValue)"
        check(text.contains(line + "\n"), "template documents \(line)")
    }
    let home = tempDir("tpl")
    let paths = Paths(realHome: home)
    try! FileSystem.makePrivateDirectory(paths.base)
    try! ConfigWriter.complete(paths: paths, template: text)
    check((try? ConfigLoader.load(paths: paths)) != nil, "completed template loads")
}

// MARK: - Control socket

func testControl() {
    let dir = tempDir("ctl")
    let path = dir + "/c.sock"
    let server = ControlServer(path: path) { req in
        ControlResponse(ok: req.command == "ping", message: "pong " + req.args.joined(separator: ","), status: nil)
    }
    do { try server.start() } catch { check(false, "control start: \(error)"); return }
    defer { server.stop() }
    let r = try? ControlClient.send(ControlRequest(command: "ping", args: ["a", "b"]), path: path)
    check(r?.ok == true && r?.message == "pong a,b", "control round trip")
    check(ControlClient.isRunning(path: path), "isRunning")
    server.stop()
    check(!ControlClient.isRunning(path: dir + "/none.sock"), "not running")
}

func testListeners() {
    func l(_ pid: Int32, _ port: Int, _ a: String) -> Listener { Listener(pid: pid, port: port, address: IPAddr(a)!) }
    check(l(1, 80, "127.0.0.1").localOnly && l(1, 80, "127.5.0.1").localOnly && l(1, 80, "::1").localOnly
          && l(1, 80, "::ffff:127.0.0.1").localOnly, "loopback listeners are local only")
    check(!l(1, 80, "0.0.0.0").localOnly && !l(1, 80, "::").localOnly && !l(1, 80, "192.168.1.20").localOnly
          && !l(1, 80, "fe80::1").localOnly, "wildcard and network listeners are reachable from the network")
    check(l(1, 80, "0.0.0.0").addressText == "all addresses" && l(1, 80, "::").addressText == "all addresses"
          && l(1, 80, "10.0.0.2").addressText == "10.0.0.2", "address text")
    check(Listener(pid: 1, port: 3000, family: 4, bytes: [0, 0, 0, 0] + [UInt8](repeating: 0, count: 12))?.addressText == "all addresses", "shim IPv4 bytes")
    check(Listener(pid: 1, port: 3000, family: 6, bytes: [UInt8](repeating: 0, count: 15) + [1])?.localOnly == true, "shim IPv6 bytes")
    check(Listener(pid: 1, port: 3000, family: 9, bytes: [UInt8](repeating: 0, count: 16)) == nil, "unknown family")

    var t = ListenerTracker()
    let prog: (Int32) -> String = { "/usr/bin/prog\($0 % 2)" }
    let wide = l(3, 3000, "0.0.0.0")
    check(t.update([wide, l(3, 5000, "127.0.0.1")], program: prog).isEmpty, "not reported at the first sight")
    check(t.update([wide], program: prog) == [wide], "reported when seen twice in a row")
    check(t.update([wide], program: prog).isEmpty, "reported once")
    check(t.update([l(5, 3000, "::")], program: prog).isEmpty && t.update([l(5, 3000, "::")], program: prog).isEmpty,
          "same program and port in a new process: not again")
    check(t.update([l(4, 3000, "::")], program: prog).isEmpty && t.update([l(4, 3000, "::")], program: prog).count == 1,
          "another program on the same port: reported")
    check(t.update([l(6, 8080, "0.0.0.0")], program: prog).isEmpty && t.update([], program: prog).isEmpty
          && t.update([l(6, 8080, "0.0.0.0")], program: prog).isEmpty, "a server seen in two separate scans is not reported")
    t.forget(program: "/usr/bin/prog1", port: 3000)
    check(t.update([wide], program: prog).isEmpty && t.update([wide], program: prog) == [wide], "reported again after forget")
}

testAddresses()
testListeners()
testPolicy()
testConfig()
testSharePlanAndProfile()
testProxy()
testTemplate()
testControl()
print("\(checks) checks, \(failures) failures")
exit(failures == 0 ? 0 : 1)
