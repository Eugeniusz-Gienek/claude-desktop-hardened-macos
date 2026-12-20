// Claude Hardened - the command line (claude-sandbox).
// SPDX-License-Identifier: GPL-2.0-or-later

import AppKit

enum CLI {
    static let commands: Set<String> = ["status", "show", "allow", "revoke", "restart", "stop", "config", "about",
                                        "diagnostics", "update", "profile", "check", "probe", "smoke-test", "share",
                                        "version", "help", "--help", "-h", "--version"]

    static let usage = """
    Usage: claude-sandbox COMMAND

      status [--json]           what Claude may access now
      show                      open the status window
      allow host NAME|ADDRESS[:PORT] [--for 15m|1h|8h | --until-quit | --always]
                                allow a local server (default: one hour)
      allow mic [--always]      allow the microphone (restarts Claude)
      allow open [--always]     allow opening links and files (restarts Claude)
      revoke mic|open|all|ID|DESTINATION
                                withdraw a permission at once
      restart                   restart Claude and its sandbox, reading the configuration again
      stop                      end Claude and everything in its sandbox at once
      share FILE|FOLDER...      copy files into the Inbox folder of the first writable workspace
      config                    complete your configuration with all settings and open it
      about                     open the description of hardened mode
      diagnostics               collect a report for troubleshooting
      update                    check for and install a Claude update
      profile [--print]         write the sandbox profile from your configuration, without starting
      check                     check configuration, app signature and profile, without starting
      version                   show versions

    Claude Hardened is started from its icon; these commands talk to it while it runs.
    """

    static func run(_ args: [String]) -> Int32 {
        let paths = Paths.current()
        try? FileSystem.makePrivateDirectory(paths.state)
        Log.setUp(paths: paths)
        guard let cmd = args.first else { print(usage); return 0 }
        let rest = Array(args.dropFirst())
        switch cmd {
        case "help", "--help", "-h":
            print(usage)
            return 0
        case "version", "--version":
            print("Claude Hardened \(AppVersion.text)")
            if let s = try? ConfigLoader.load(paths: paths), let info = try? ClaudeAppInfo.read(s.app) {
                print("Claude \(info.versionText) at \(s.app)")
            }
            return 0
        case "config":
            if let r = try? ControlClient.send(ControlRequest(command: "config"), path: paths.controlSocket) {
                print(r.message)
                return 0
            }
            let template = Bundle.main.url(forResource: "hardened", withExtension: "conf").flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
            do { try ConfigWriter.complete(paths: paths, template: template) } catch { return fail("\(error)") }
            print(paths.userConfig)
            _ = Shell.run("/usr/bin/open", ["-t", paths.userConfig])
            return 0
        case "about":
            if let u = Bundle.main.url(forResource: "hardened", withExtension: "html") {
                _ = Shell.run("/usr/bin/open", [u.path])
                print(u.path)
            }
            return 0
        case "profile":
            return profile(paths: paths, print: rest.contains("--print"))
        case "check":
            return check(paths: paths)
        case "probe":
            return probe(paths: paths, rest)
        case "share":
            return share(paths: paths, rest)
        case "smoke-test":
            return SmokeTest.run(paths: paths, rest)
        case "stop":
            if let r = try? ControlClient.send(ControlRequest(command: "stop"), path: paths.controlSocket) {
                print(r.message)
                return r.ok ? 0 : 1
            }
            return stopWithoutManager(paths: paths)
        default:
            break
        }
        // Commands for the running manager.
        var req: ControlRequest
        switch cmd {
        case "status": req = ControlRequest(command: "status")
        case "show": req = ControlRequest(command: "show")
        case "restart": req = ControlRequest(command: "restart")
        case "diagnostics": req = ControlRequest(command: "diagnostics")
        case "update": req = ControlRequest(command: "update")
        case "revoke":
            guard let what = rest.first else { return fail("usage: revoke mic|open|all|ID|DESTINATION") }
            req = ControlRequest(command: "revoke", args: [what])
        case "allow":
            guard let kind = rest.first else { return fail("usage: allow host|mic|open ...") }
            let opts = Array(rest.dropFirst())
            switch kind {
            case "host":
                guard let target = opts.first, !target.hasPrefix("--") else { return fail("usage: allow host NAME|ADDRESS[:PORT] [--for DURATION|--until-quit|--always]") }
                var duration = "1h"
                var i = 1
                while i < opts.count {
                    switch opts[i] {
                    case "--for":
                        guard i + 1 < opts.count else { return fail("--for needs a duration such as 15m, 1h or 8h") }
                        duration = opts[i + 1]
                        i += 1
                    case "--until-quit": duration = "until-quit"
                    case "--always": duration = "always"
                    default: return fail("unknown option \(opts[i])")
                    }
                    i += 1
                }
                req = ControlRequest(command: "allow-host", args: [target, duration])
            case "mic": req = ControlRequest(command: "allow-mic", args: [opts.contains("--always") ? "always" : "until-quit"])
            case "open": req = ControlRequest(command: "allow-open", args: [opts.contains("--always") ? "always" : "until-quit"])
            default: return fail("usage: allow host|mic|open ...")
            }
        default:
            print(usage)
            return 2
        }
        do {
            let r = try ControlClient.send(req, path: paths.controlSocket)
            if cmd == "status", let st = r.status {
                if rest.contains("--json") {
                    let enc = JSONEncoder()
                    enc.outputFormatting = [.prettyPrinted, .sortedKeys]
                    if let d = try? enc.encode(st) { print(String(decoding: d, as: UTF8.self)) }
                } else {
                    print(st.text, terminator: "")
                }
            } else if !r.message.isEmpty {
                print(r.message)
            }
            return r.ok ? 0 : 1
        } catch {
            return fail("\(error)")
        }
    }

    static func fail(_ message: String) -> Int32 {
        FileHandle.standardError.write(Data("claude-sandbox: \(message)\n".utf8))
        return 1
    }

    static func loadSession(paths: Paths) throws -> (Settings, ClaudeAppInfo, SandboxSession) {
        let s = try ConfigLoader.load(paths: paths)
        let info = try ClaudeAppInfo.read(s.app)
        let ses = try SandboxSession(paths: paths, settings: s, app: info, overrides: SessionOverrides())
        return (s, info, ses)
    }

    static func profile(paths: Paths, print printIt: Bool) -> Int32 {
        do {
            let s = try ConfigLoader.load(paths: paths)
            let plan = try SharePlan.make(settings: s, paths: paths)
            let text = ProfileBuilder.build(settings: s, paths: paths, plan: plan,
                                            options: ProfileOptions(proxyPort: s.network == .internet || s.network == .lan ? (s.proxyPort ?? 1) : nil,
                                                                    nonce: "preview", micAllowed: s.mic == .allow, openAllowed: s.open == .allow))
            let out = paths.state + "/profile-preview.sb"
            try FileSystem.writeString(text, to: out)
            if printIt { print(text, terminator: "") } else { print(out) }
            for w in plan.warnings { FileHandle.standardError.write(Data("warning: \(w)\n".utf8)) }
            return 0
        } catch {
            return fail("\(error)")
        }
    }

    static func check(paths: Paths) -> Int32 {
        do {
            let (s, info, ses) = try loadSession(paths: paths)
            print("configuration: ok (\(paths.userConfig))")
            print("Claude: \(info.versionText) at \(s.app)")
            let sig = Signature.verify(app: s.app, teamID: s.teamID, deep: true)
            print("signature: \(sig.ok ? "ok" : "NOT OK"): \(sig.message)")
            let (outcome, _, fp) = Review.check(app: s.app, paths: paths)
            switch outcome {
            case .reviewed: print("review: reviewed build (\(fp))")
            case .acceptedBefore: print("review: accepted by you before (\(fp))")
            case .changed: print("review: NOT reviewed (\(fp)); Claude Hardened asks you at the next start")
            }
            try ses.prepare()
            print("profile: accepted by macOS (\(paths.profileFile))")
            print("start-up check (a system program in the sandbox): \(ses.selfTestResult)")
            print("nested sandbox: \(ses.testNesting() ? "works" : "refused by macOS (Chromium's own sandbox is turned off)")")
            for w in ses.warnings { print("warning: \(w)") }
            ses.detach()
            return sig.ok ? 0 : 1
        } catch {
            return fail("\(error)")
        }
    }

    /// Runs a command in the sandbox with the filter running:
    /// probe [--allow DESTINATION]... -- COMMAND ARGS
    static func probe(paths: Paths, _ args: [String]) -> Int32 {
        guard let dash = args.firstIndex(of: "--"), dash + 1 < args.count else {
            return fail("usage: probe [--allow DESTINATION]... -- COMMAND [ARGS]")
        }
        do {
            let (_, _, ses) = try loadSession(paths: paths)
            try ses.prepare()
            var i = 0
            while i < dash {
                if args[i] == "--allow", i + 1 < dash, let t = try? NetTarget.parse(args[i + 1]) {
                    ses.policy.addGrant(target: t, lifetime: .untilQuit)
                    i += 1
                }
                i += 1
            }
            let argv = Array(args[(dash + 1)...])
            let r = ses.runInSandbox(argv)
            FileHandle.standardOutput.write(r.stdout)
            FileHandle.standardError.write(Data(r.stderr.utf8))
            // A program that crashes prints nothing itself; say how it ended,
            // so a crash is not mistaken for a refusal.
            if r.signal != 0 || r.timedOut {
                FileHandle.standardError.write(Data("probe: \(argv[0]) ended: \(r.ending)\n".utf8))
            }
            ses.detach()
            return r.timedOut ? 124 : r.status
        } catch {
            return fail("\(error)")
        }
    }

    /// Copies files into the Inbox of the first writable workspace. Claude
    /// gets a copy; the folder the original is in stays hidden.
    static func share(paths: Paths, _ files: [String]) -> Int32 {
        guard !files.isEmpty else { return fail("usage: share FILE|FOLDER...") }
        do {
            let s = try ConfigLoader.load(paths: paths)
            let plan = try SharePlan.make(settings: s, paths: paths)
            guard let ws = plan.shared.first(where: { $0.kind == "workspace" && !$0.readOnly }) else {
                return fail("no writable workspace")
            }
            let inbox = ws.path + "/Inbox"
            try FileManager.default.createDirectory(atPath: inbox, withIntermediateDirectories: true)
            var status: Int32 = 0
            for f in files {
                let name = (f as NSString).lastPathComponent
                var dest = inbox + "/" + name
                var n = 1
                while FileManager.default.fileExists(atPath: dest) || FileSystem.isSymlink(dest) {
                    dest = inbox + "/" + name + ".~\(n)~"
                    n += 1
                }
                do {
                    try FileManager.default.copyItem(atPath: f, toPath: dest)
                    print(dest)
                    Log.audit.write("shared a copy: \(dest)")
                } catch {
                    FileHandle.standardError.write(Data("claude-sandbox: \(f): \(error.localizedDescription)\n".utf8))
                    status = 1
                }
            }
            return status
        } catch {
            return fail("\(error)")
        }
    }

    static func stopWithoutManager(paths: Paths) -> Int32 {
        guard let d = FileManager.default.contents(atPath: paths.state + "/session.json"),
              let rec = try? JSONDecoder().decode(SessionRecord.self, from: d) else {
            print("no Claude sandbox is running")
            return 0
        }
        let marker = ProfileBuilder.markerPath(rec.nonce, base: paths.base)
        // Claude's own process counts when it still runs the Claude executable
        // (its process ID could belong to another program by now).
        var roots: [pid_t] = []
        if let s = try? ConfigLoader.load(paths: paths), let info = try? ClaudeAppInfo.read(s.app),
           let path = SandboxSession.path(of: rec.claudePID),
           path == info.executable || path == FileSystem.canonicalPath(info.executable) {
            roots.append(rec.claudePID)
        }
        var n = 0
        for _ in 0..<5 {
            let pids = SandboxSession.processes(marker: marker, check: rec.check, roots: roots)
            if pids.isEmpty { break }
            for p in pids { kill(p, SIGKILL); n += 1 }
            usleep(200_000)
        }
        try? FileManager.default.removeItem(atPath: paths.state + "/session.json")
        try? FileManager.default.removeItem(atPath: marker)
        try? FileManager.default.removeItem(atPath: rec.check)
        print(n > 0 ? "Claude and its sandbox were stopped" : "no Claude sandbox is running")
        return 0
    }
}
