// Claude Hardened - the Seatbelt profile.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// macOS applies this profile (sandbox-exec) to the official Claude app and to
// everything it starts: Claude Code, MCP servers, shells. The profile starts
// from "allow" and takes away what the app must not reach: your files, other
// drives, the network (except the filter proxy), launching programs outside
// the sandbox, other programs' services and preferences, other processes,
// microphone and camera. Later rules win over earlier ones.

import Foundation

struct ProfileOptions {
    /// Port of the filter proxy (internet and lan modes).
    var proxyPort: Int?
    /// Random text that marks this sandbox, see markerPath.
    var nonce: String
    /// The launcher's folder (~/Library/ClaudeHardened), where the marker
    /// files of the sandbox check are.
    var base: String = ""
    /// The file this sandbox may read, see checkPath.
    var checkPath: String? = nil
    /// Microphone allowed for this start (CLAUDE_MIC=allow or a session grant).
    var micAllowed: Bool
    /// Opening links and files with other apps allowed for this start.
    var openAllowed: Bool
    /// Your SSH agent's socket (canonical path), shared with CLAUDE_SSH_AGENT=1.
    var sshAgentSocket: String? = nil
    /// Leaves out the rule against inspecting other processes. Used only when
    /// programs crash with it (see SandboxSession.selfTest): a macOS version
    /// may treat it differently from the ones this was tested on.
    var reducedProcessIsolation = false
    var user: String = NSUserName()
    var date: Date = Date()
}

enum ProfileBuilder {
    /// Two files decide whether a process is in this sandbox (the launcher
    /// asks macOS with sandbox_check): this sandbox may not read the marker
    /// file and may read the check file. Unconfined processes may read both,
    /// processes in other sandboxes may read neither. Both files exist, so
    /// the answer comes from the rules, not from a missing file.
    static func membershipDir(base: String) -> String { base + "/membership" }
    static func markerPath(_ nonce: String, base: String) -> String { membershipDir(base: base) + "/marker-\(nonce)" }
    static func checkPath(_ token: String, base: String) -> String { membershipDir(base: base) + "/check-\(token)" }

    static func q(_ s: String) -> String { "\"\(s)\"" }

    /// Escapes a path for a regular expression in the profile.
    static func rx(_ s: String) -> String {
        var out = ""
        for ch in s {
            if ".[]()*+?{}|^$\\".contains(ch) { out.append("\\") }
            out.append(ch)
        }
        return out
    }

    /// The Electron and Anthropic bundle identifiers whose preferences the app may write.
    static let ownPreferenceDomains = [
        "com.anthropic.claudefordesktop", "com.anthropic.claudefordesktop.helper",
        "com.anthropic.claudefordesktop.helper.Renderer", "com.anthropic.claudefordesktop.helper.GPU",
        "com.anthropic.claudefordesktop.helper.Plugin", "com.anthropic.claudefordesktop.ShipIt",
        "com.anthropic.claude-code",
    ]

    /// Non-Apple service names the app itself uses: Anthropic's own, and
    /// Electron's process rendezvous and crash reporter.
    static let ownMachPrefixes = ["com.anthropic.", "com.googlecode.crashpad.", "com.github.Electron.", "org.chromium."]

    /// Apple services that would act outside the sandbox on the app's behalf.
    static let deniedAppleServices: [(String, Bool)] = [
        ("com.apple.backgroundtaskmanagement", true),        // login items, background agents
        ("com.apple.coreservices.sharedfilelistd", false),   // legacy login items
        ("com.apple.shortcuts", true),                       // running Shortcuts
        ("com.apple.WorkflowKit", true),
        ("com.apple.installd", false),                       // installing packages
        ("com.apple.installer", true),
        ("com.apple.PackageKit", true),
        ("com.apple.authd", false),                          // administrator password dialogs
    ]

    static func build(settings s: Settings, paths: Paths, plan: SharePlan, options o: ProfileOptions) -> String {
        var p: [String] = []
        func add(_ line: String) { p.append(line) }
        func section(_ title: String) { add(""); add(";; ---- \(title) " + String(repeating: "-", count: max(3, 66 - title.count))) }

        let stamp = ISO8601DateFormatter().string(from: o.date)
        add("(version 1)")
        add(";; Claude Hardened sandbox profile for \(o.user), written \(stamp).")
        add(";; Generated from your configuration at every start; changes here are lost.")
        add("(debug deny)")
        add("(allow default)")

        // ---------------------------------------------------------------- files
        section("files")
        add(";; Nothing may be written or linked, except in the places allowed below.")
        add("(deny file-write* (subpath \"/\"))")
        add("(deny file-link (subpath \"/\"))")
        add(";; Hidden: every home folder (yours included), other drives, the shared")
        add(";; temporary folders, and the cache and temporary folders of other programs.")
        var hidden = ["(subpath \"/Users\")"]
        if !FileSystem.isInside(paths.realHome, "/Users") { hidden.append("(subpath \(q(paths.realHome)))") }
        hidden += ["(subpath \"/Volumes\")", "(subpath \"/private/tmp\")", "(subpath \"/private/var/tmp\")",
                   "(regex #\"^/private/var/folders/[^/]+/[^/]+/[CT](/|$)\")",
                   "(regex #\"^/private/var/folders/[^/]+/[^/]+/0/com\\.apple\\.notificationcenter(/|$)\")"]
        add("(deny file-read*")
        for h in hidden { add("  " + h) }
        p[p.count - 1] += ")"
        add(";; Programs may see that the cache and temporary folders exist (not what is in them).")
        add("(allow file-read-metadata (regex #\"^/private/var/folders/[^/]+/[^/]+/[CT]$\"))")

        var visible = [plan.privateHome] + plan.shared.map { $0.path }
        if let k = plan.keychainDir { visible.append(k) }
        if !plan.appBundle.isEmpty { visible.append(plan.appBundle) }
        var ancestors: [String] = []
        for v in visible {
            for a in FileSystem.ancestors(of: v) where !ancestors.contains(a) && a != "/" { ancestors.append(a) }
        }
        if !ancestors.isEmpty {
            add(";; The way to the folders below: names and attributes only, no listing.")
            add("(allow file-read-metadata")
            for a in ancestors.sorted() { add("  (literal \(q(a)))") }
            p[p.count - 1] += ")"
        }

        add(";; Claude's own home folder: sign-in, settings, MCP servers, Claude Code, Cowork.")
        add("(allow file-read* file-write* (subpath \(q(plan.privateHome))))")
        add("(allow file-link (subpath \(q(plan.privateHome))))")
        add(";; Claude's own cache and temporary folders (graphics shader caches and similar).")
        add("(allow file-read* file-write* (regex #\"^/private/var/folders/[^/]+/[^/]+/[CT0]/com\\.anthropic\\.\"))")
        if FileSystem.isInside(plan.appBundle, "/Users") || !FileSystem.isInside(paths.realHome, "/Users") && FileSystem.isInside(plan.appBundle, paths.realHome) {
            add(";; The official app itself (installed in your home folder).")
            add("(allow file-read* (subpath \(q(plan.appBundle))))")
        }
        if let k = plan.keychainDir {
            add(";; Login keychain files. macOS lets the app use only its own entries; for any")
            add(";; other entry it asks you in a dialog that names the app.")
            add("(allow file-read* file-write* (subpath \(q(k))))")
        }
        let rw = plan.shared.filter { !$0.readOnly }
        let ro = plan.shared.filter { $0.readOnly }
        if !rw.isEmpty {
            add(";; Workspaces, writable.")
            for w in rw {
                add("(allow file-read* file-write* (subpath \(q(w.path))))")
                add("(allow file-link (subpath \(q(w.path))))")
            }
        }
        if !ro.isEmpty {
            add(";; Shared read-only.")
            for r in ro {
                add("(allow file-read* (subpath \(q(r.path))))")
                add("(deny file-write* (subpath \(q(r.path))))")
                add("(deny file-link (subpath \(q(r.path))))")
            }
        }
        add(";; Devices that programs write to.")
        add("(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\")")
        add("  (literal \"/dev/urandom\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\")")
        add("  (regex #\"^/dev/fd/[0-9]+$\"))")
        if s.terminals {
            add(";; Pseudo-terminals (CLAUDE_TERMINALS=1). macOS cannot tell them from the")
            add(";; terminals of your Terminal windows, which programs here can open too.")
            add("(allow file-write* (literal \"/dev/ptmx\") (regex #\"^/dev/ttys[0-9]+$\"))")
        } else {
            add(";; No pseudo-terminals: they include the terminals of your Terminal windows,")
            add(";; where a program could read what you type (CLAUDE_TERMINALS=0).")
            add("(deny file-read* file-write* (literal \"/dev/ptmx\") (regex #\"^/dev/ttys[0-9]+$\"))")
        }
        add(";; No packet capture (Wireshark's helper opens these to your user) and no")
        add(";; connections of the system's SMB client, which bypass the network filter.")
        add("(deny file-read* file-write* (regex #\"^/dev/(bpf|nsmb)\"))")
        add(";; No mounting: a mounted network share would bypass the network filter,")
        add(";; and anything mounted appears outside the sandbox too.")
        add("(deny file-mount)")

        // -------------------------------------------------------------- network
        section("network: \(s.network.rawValue)")
        let ownSockets = [plan.privateHome] + rw.map { $0.path }
        let ownSocketFilters = ownSockets.map { "(path-regex #\"^\(rx($0))/\")" }
        switch s.network {
        case .host:
            add(";; No network isolation (CLAUDE_NETWORK=host).")
        case .internet, .lan, .none:
            add("(deny network-outbound)")
            if s.network != .none, let port = o.proxyPort {
                add(";; The filter proxy outside the sandbox: internet, and local addresses you allow.")
                add("(allow network-outbound (remote ip \"localhost:\(port)\"))")
                add(";; Name resolution.")
                add("(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))")
            }
            add("(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/syslog\")))")
            add(";; Sockets of programs inside the sandbox (in Claude's home and the workspaces).")
            for f in ownSocketFilters { add("(allow network-outbound (remote unix-socket \(f)))") }
            if s.network != .none && s.sandboxAllPorts {
                add(";; Every port of this Mac (CLAUDE_SANDBOX_PORTS=( \"*\" )): this Mac's own services are reachable.")
                add("(allow network-outbound (remote ip \"localhost:*\"))")
            } else if s.network != .none && !s.sandboxPorts.isEmpty {
                add(";; Ports on this Mac shared by the sandbox and this Mac (CLAUDE_SANDBOX_PORTS).")
                for port in s.sandboxPorts { add("(allow network-outbound (remote ip \"localhost:\(port)\"))") }
            }
            if s.printing {
                add(";; Printing (CLAUDE_PRINTING=1).")
                add("(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/cupsd\")))")
            }
            if s.sshAgent, let agent = o.sshAgentSocket, SharePlan.safePath(agent) {
                add(";; Your SSH agent (CLAUDE_SSH_AGENT=1).")
                add("(allow network-outbound (remote unix-socket (path-literal \(q(agent)))))")
            }
            for sock in s.unixSocketsAllow {
                let real = FileSystem.canonicalPathAllowingMissing(sock)
                if SharePlan.safePath(real) {
                    add("(allow network-outbound (remote unix-socket (path-literal \(q(real)))))  ; CLAUDE_UNIX_SOCKETS_ALLOW")
                }
            }
            add(";; Servers inside the sandbox may listen on any address; UNIX sockets only in")
            add(";; Claude's home and the workspaces. macOS cannot limit TCP servers to this Mac")
            add(";; (\"localhost\" also matches all addresses): the launcher watches for servers")
            add(";; that other computers can reach (CLAUDE_NETWORK_SERVERS).")
            add("(deny network-inbound)")
            let inbound = ["(local ip \"localhost:*\")"] + ownSocketFilters.map { "(local unix-socket \($0))" }
            add("(allow network-inbound " + inbound.joined(separator: " ") + ")")
        }

        // ------------------------------------------------- acting outside the sandbox
        section("starting programs outside the sandbox")
        if o.openAllowed {
            add(";; Opening links and files with other apps is allowed for this start (CLAUDE_OPEN).")
            add(";; Apps opened this way run outside the sandbox.")
        } else {
            add(";; No links, files or apps opened through Launch Services: what they open runs")
            add(";; outside the sandbox.")
            add("(deny lsopen)")
        }
        add(";; No launchd jobs: login items, agents and scheduled jobs run outside the sandbox.")
        add("(deny job-creation)")
        if s.appleEvents {
            add(";; Apple Events to other apps allowed (CLAUDE_APPLE_EVENTS=1).")
        } else {
            add(";; No Apple Events to other apps (\"tell application Terminal to ...\").")
            add("(deny appleevent-send)")
        }

        // --------------------------------------------------------------- services
        if s.machFilter {
            section("services of other programs")
            add(";; Only Apple's system services, Claude's own and those you list (CLAUDE_MACH_ALLOW).")
            add("(deny mach-lookup (global-name-regex #\"^\"))")
            var allows = ["(global-name-regex #\"^com\\.apple\\.\")"]
            allows += ownMachPrefixes.map { "(global-name-regex #\"^\(rx($0))\")" }
            // Chromium names its process rendezvous after the app's team:
            // Q6L2SF6YDW.com.anthropic.claudefordesktop.MachPortRendezvousServer.<pid>
            if !s.teamID.isEmpty { allows.append("(global-name-regex #\"^\(rx(s.teamID))\\.com\\.anthropic\\.\")") }
            for m in s.machAllow {
                if m.hasSuffix("*") { allows.append("(global-name-regex #\"^\(rx(String(m.dropLast())))\")") }
                else { allows.append("(global-name \(q(m)))") }
            }
            add("(allow mach-lookup")
            for a in allows { add("  " + a) }
            p[p.count - 1] += ")"
            add(";; Apple services that would act outside the sandbox: login items, Shortcuts,")
            add(";; package installation, administrator password dialogs.")
            add("(deny mach-lookup")
            for (name, isPrefix) in deniedAppleServices {
                add(isPrefix ? "  (global-name-regex #\"^\(rx(name))\")" : "  (global-name \(q(name)))")
            }
            p[p.count - 1] += ")"
        }
        if !s.cowork {
            add(";; Cowork's virtual machine (CLAUDE_COWORK=0).")
            add("(deny mach-lookup (xpc-service-name \"com.apple.Virtualization.VirtualMachine\") (global-name-regex #\"^com\\.apple\\.Virtualization\"))")
        }
        if !s.keychain {
            add(";; No keychain (CLAUDE_KEYCHAIN=0).")
            add("(deny mach-lookup (global-name \"com.apple.SecurityServer\") (global-name \"com.apple.securityd.xpc\"))")
        }

        if s.preferencesFilter {
            section("preferences")
            add(";; The app may change only its own preferences, not those of other programs.")
            add("(deny user-preference-write)")
            add("(allow user-preference-write")
            for d in ownPreferenceDomains { add("  (preference-domain \(q(d)))") }
            p[p.count - 1] += ")"
        }

        if s.processIsolation {
            section("other processes")
            add(";; Signals, process details and task ports only within this sandbox. \"same-sandbox\"")
            add(";; does not include the process itself, which every program asks about when it")
            add(";; starts (its logging needs its own process record), hence \"self\". The allow")
            add(";; rules name the same operations as the deny rule: macOS lets a deny of a named")
            add(";; operation win over a later allow written as process-info*.")
            if o.reducedProcessIsolation {
                // Only rules that ran on macOS 15 and 26 without crashing any program.
                add(";; Reduced process isolation: programs crashed on this macOS with the full")
                add(";; rules (see launcher.log). Details of other processes are not limited.")
                add("(deny signal)")
                add("(allow signal (target same-sandbox))")
                add("(deny mach-priv-task-port)")
                add("(allow mach-priv-task-port (target same-sandbox))")
            } else {
                add("(deny signal)")
                add("(allow signal (target self))")
                add("(allow signal (target same-sandbox))")
                let ops = "process-info-pidinfo process-info-pidfdinfo process-info-pidfileportinfo\n"
                    + "  process-info-setcontrol process-info-dirtycontrol process-info-rusage process-info-codesignature"
                add("(deny " + ops + ")")
                add("(allow " + ops + " (target self))")
                add("(allow " + ops + " (target same-sandbox))")
                add("(deny mach-priv-task-port)")
                add("(allow mach-priv-task-port (target self))")
                add("(allow mach-priv-task-port (target same-sandbox))")
                add(";; Name ports of other processes (their memory use and running times).")
                add("(deny mach-task-name)")
            }
        }

        section("devices")
        if o.micAllowed { add(";; Microphone allowed for this start.") } else { add("(deny device-microphone)") }
        if s.camera { add(";; Camera allowed (CLAUDE_CAMERA=1).") } else { add("(deny device-camera)") }

        // --------------------------------------------------------------- programs
        section("programs")
        let devDirs = Programs.developerToolDirs.filter { FileSystem.isDirectory($0) }
        switch s.programs {
        case .all:
            add(";; All programs (CLAUDE_PROGRAMS=all), except the blocked ones below.")
        case .allow:
            add(";; Only the \(s.programsProfile) profile and CLAUDE_PROGRAMS_ALLOW (CLAUDE_PROGRAMS=allow).")
            add("(deny process-exec " + Programs.allowModeClosedDirs.map { "(subpath \(q($0)))" }.joined(separator: " ") + ")")
            var allowed: [String] = []
            for name in Programs.profileList(s.programsProfile) + s.programsAllow {
                for path in Programs.resolve(name) where !allowed.contains(path) && SharePlan.safePath(path) { allowed.append(path) }
            }
            if !allowed.isEmpty {
                add("(allow process-exec")
                for a in allowed { add("  (literal \(q(a)))") }
                p[p.count - 1] += ")"
            }
            if s.programsProfile == "developer" && !devDirs.isEmpty {
                add("(allow process-exec " + devDirs.map { "(subpath \(q($0)))" }.joined(separator: " ") + ")")
            }
        case .deny:
            add(";; All programs except CLAUDE_PROGRAMS_DENY (CLAUDE_PROGRAMS=deny).")
            var denied: [String] = []
            for name in s.programsDeny {
                for path in Programs.resolve(name) where !denied.contains(path) && SharePlan.safePath(path) { denied.append(path) }
            }
            if !denied.isEmpty {
                add("(deny process-exec")
                for d in denied { add("  (literal \(q(d)))") }
                p[p.count - 1] += ")"
            }
        }
        var blocked: [String] = []
        for name in s.programsBlocked {
            for path in Programs.resolve(name) where !blocked.contains(path) && SharePlan.safePath(path) { blocked.append(path) }
        }
        if !blocked.isEmpty {
            add(";; Programs that ask macOS to act outside the sandbox (CLAUDE_PROGRAMS_BLOCKED).")
            add("(deny process-exec")
            for b in blocked { add("  (literal \(q(b)))") }
            p[p.count - 1] += ")"
        }

        if !s.profileExtra.isEmpty {
            section("your additions (CLAUDE_PROFILE_EXTRA)")
            for line in s.profileExtra { add(line) }
        }

        section("always last")
        add(";; The launcher's configuration and state are never visible, whatever is shared.")
        add("(deny file-read* file-write* (subpath \(q(paths.state))) (subpath \(q(paths.diagnostics)))")
        add("  (regex #\"^\(rx(paths.userConfig))\"))")
        add(";; Marker of this sandbox (see the launcher's sandbox check).")
        add("(deny file-read-data (literal \(q(markerPath(o.nonce, base: o.base.isEmpty ? paths.base : o.base)))))")
        if let c = o.checkPath { add("(allow file-read* (literal \(q(c))))") }
        return p.joined(separator: "\n") + "\n"
    }
}
