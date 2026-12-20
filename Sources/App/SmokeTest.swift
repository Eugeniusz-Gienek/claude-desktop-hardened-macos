// Claude Hardened - start Claude in the sandbox for a while and report.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Used by the GitHub workflow on a macOS runner with the official Claude app
// installed: it shows whether Claude starts and stays up in the sandbox,
// whether it reaches Anthropic through the filter, and which operations the
// sandbox refused (the material for adjusting the profile).

import AppKit

enum SmokeTest {
    static func run(paths: Paths, _ args: [String]) -> Int32 {
        var seconds = 60
        var reportDir = paths.diagnostics + "/smoke-test"
        var i = 0
        while i < args.count {
            if args[i] == "--seconds", i + 1 < args.count, let n = Int(args[i + 1]) { seconds = n; i += 1 }
            else if args[i] == "--report", i + 1 < args.count { reportDir = args[i + 1]; i += 1 }
            i += 1
        }
        try? FileManager.default.createDirectory(atPath: reportDir, withIntermediateDirectories: true)
        let started = Date()
        var report = "Claude Hardened smoke test, \(ISO8601DateFormatter().string(from: started))\n"
        func say(_ s: String) { print(s); report += s + "\n" }
        let loaded: (Settings, ClaudeAppInfo, SandboxSession)
        do {
            loaded = try CLI.loadSession(paths: paths)
        } catch {
            say("FAIL: \(error)")
            try? FileSystem.writeString(report, to: reportDir + "/summary.txt")
            return 1
        }
        let (s, info, ses) = loaded
        say("Claude \(info.versionText) at \(s.app)")
        let sig = Signature.verify(app: s.app, teamID: s.teamID, deep: true)
        say("signature: \(sig.ok ? "ok" : "NOT OK"): \(sig.message)")
        let reviewText = Review.text(app: s.app)
        say("review fingerprint: \(Review.fingerprint(reviewText))")
        try? FileSystem.writeString(reviewText, to: reportDir + "/review.txt")

        var ended = false
        var exitStatus: Int32 = 0
        ses.onEnded = { st in ended = true; exitStatus = st }
        do {
            try ses.start()
        } catch {
            say("FAIL: Claude could not be started: \(error)")
            copyFiles(paths: paths, to: reportDir)
            try? FileSystem.writeString(report, to: reportDir + "/summary.txt")
            return 1
        }
        say("start-up check (a system program in the sandbox): \(ses.selfTestResult)")
        say("nested sandbox: \(ses.nestingWorks ? "works" : "refused"); Chromium's own sandbox: \(ses.chromiumSandbox ? "on" : "off")")
        say("Claude started (process \(ses.claudePID)); waiting \(seconds) seconds")
        let deadline = Date().addingTimeInterval(TimeInterval(seconds))
        var nextSample = Date().addingTimeInterval(10)
        while Date() < deadline && !ended {
            RunLoop.main.run(until: Date().addingTimeInterval(0.5))
            if Date() >= nextSample {
                nextSample = Date().addingTimeInterval(10)
                let hosts = ses.proxy?.connectedHosts().keys.sorted().joined(separator: " ") ?? ""
                say(String(format: "  t+%3.0fs: %ld processes in the sandbox; hosts: %@", Date().timeIntervalSince(started),
                           ses.processesInSandbox().count, hosts))
            }
        }
        // The launcher's check for servers that other computers could reach
        // (CLAUDE_NETWORK_SERVERS): a server on all addresses in the sandbox
        // must show up in its scans.
        var serversNoticed = true
        let pythons = ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"]
        if let py = pythons.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) {
            let srv = Process()
            srv.executableURL = URL(fileURLWithPath: "/usr/bin/sandbox-exec")
            srv.arguments = ["-f", paths.profileFile, py, "-I", "-c",
                             "import socket, time\ns = socket.socket()\ns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\ns.bind(('0.0.0.0', 18093))\ns.listen(4)\ntime.sleep(20)\n"]
            srv.environment = ses.environment()
            srv.currentDirectoryURL = URL(fileURLWithPath: ses.plan.privateHome)
            srv.standardOutput = FileHandle.nullDevice
            srv.standardError = FileHandle.nullDevice
            if (try? srv.run()) != nil {
                ses.addRoot(srv)
                var found: [Listener] = []
                for _ in 0..<5 {
                    RunLoop.main.run(until: Date().addingTimeInterval(2))
                    found += ses.scanListeners()
                }
                serversNoticed = found.contains { $0.port == 18093 && !$0.localOnly }
                say("server on all addresses in the sandbox noticed by the launcher: \(serversNoticed ? "yes" : "NO")"
                    + (found.isEmpty ? "" : " (" + found.map { "port \($0.port) on \($0.addressText)" }.joined(separator: ", ") + ")"))
                srv.terminate()
            }
        } else {
            say("server check skipped: no python3 found")
        }

        say("processes in the sandbox: \(ses.membershipReport())")
        let alive = !ended && kill(ses.claudePID, 0) == 0
        let procs = ses.processesInSandbox()
        let hosts = ses.proxy?.connectedHosts() ?? [:]
        let reached = hosts.keys.contains { $0.hasSuffix("claude.ai") || $0.hasSuffix("anthropic.com") || $0.hasSuffix("claude.com") }
        say("Claude still running after \(seconds) s: \(alive ? "yes" : "NO (ended with status \(exitStatus))")")
        say("processes in the sandbox: \(procs.count)")
        for p in procs { report += "  \(p) \(SandboxSession.path(of: p) ?? "?")\n" }
        say("hosts reached through the filter: " + (hosts.isEmpty ? "none" : hosts.sorted { $0.key < $1.key }.map { "\($0.key) (\($0.value))" }.joined(separator: ", ")))
        say("reached Anthropic through the filter: \(reached ? "yes" : "NO")")
        let blocked = ses.policy.recentlyBlocked()
        if !blocked.isEmpty { say("blocked by the filter: " + blocked.map { $0.target }.joined(separator: ", ")) }

        if !ended {
            ses.requestQuit()
            let quitBy = Date().addingTimeInterval(20)
            while Date() < quitBy && !ended { RunLoop.main.run(until: Date().addingTimeInterval(0.5)) }
            if !ended {
                say("Claude did not quit within 20 s; stopping the sandbox")
                ses.forceStop()
                let stopBy = Date().addingTimeInterval(20)
                while Date() < stopBy && !ended { RunLoop.main.run(until: Date().addingTimeInterval(0.5)) }
            }
        }

        // Crash reports written since the start.
        let reports = paths.realHome + "/Library/Logs/DiagnosticReports"
        var crashes: [String] = []
        for f in (try? FileManager.default.contentsOfDirectory(atPath: reports)) ?? [] where f.contains("Claude") {
            let p = reports + "/" + f
            if let m = (try? FileManager.default.attributesOfItem(atPath: p))?[.modificationDate] as? Date, m >= started {
                crashes.append(f)
                try? FileManager.default.copyItem(atPath: p, toPath: reportDir + "/" + f)
            }
        }
        say("crash reports: \(crashes.isEmpty ? "none" : crashes.joined(separator: ", "))")

        // What the sandbox refused, grouped.
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd HH:mm:ss"
        let log = Shell.run("/usr/bin/log", ["show", "--start", df.string(from: started.addingTimeInterval(-5)), "--style", "compact",
                                             "--predicate", "eventMessage BEGINSWITH \"Sandbox: \" AND eventMessage CONTAINS \" deny(\""], timeout: 300)
        var groups: [String: Int] = [:]
        var lines: [String] = []
        for line in log.output.split(separator: "\n") {
            guard let r = line.range(of: "Sandbox: ") else { continue }
            let msg = String(line[r.lowerBound...])
            guard let d = LogWatcher.parse(msg) else { continue }
            let key = "\(d.process) \(d.operation) \(simplify(d.detail))"
            groups[key, default: 0] += 1
            if lines.count < 2000 { lines.append(msg) }
        }
        let grouped = groups.sorted { $0.value > $1.value }.map { "\(String(format: "%5d", $0.value))  \($0.key)" }.joined(separator: "\n")
        try? FileSystem.writeString("Refusals grouped (count, process, operation, detail):\n\(grouped)\n\nFirst \(lines.count) refusals:\n\(lines.joined(separator: "\n"))\n",
                                    to: reportDir + "/sandbox-denials.txt")
        say("sandbox refusals: \(groups.values.reduce(0, +)) in \(groups.count) kinds (see sandbox-denials.txt)")
        if !log.ok { say("log show failed: \(log.stderr)") }
        copyFiles(paths: paths, to: reportDir)
        // The full rules must hold on the tested macOS versions: a start with
        // reduced process isolation counts as a failure here.
        let ok = sig.ok && alive && reached && crashes.isEmpty && ses.selfTestResult == "ok" && serversNoticed
        say(ok ? "RESULT: PASS" : "RESULT: FAIL")
        try? FileSystem.writeString(report, to: reportDir + "/summary.txt")
        return ok ? 0 : 1
    }

    /// Groups paths by their first folders, so thousands of refusals become a readable list.
    static func simplify(_ detail: String) -> String {
        guard detail.hasPrefix("/") else { return detail }
        let comps = detail.split(separator: "/").prefix(4)
        return "/" + comps.joined(separator: "/") + (detail.split(separator: "/").count > 4 ? "/…" : "")
    }

    static func copyFiles(paths: Paths, to dir: String) {
        for f in [paths.profileFile, paths.launcherLog, paths.auditLog, paths.appLog] where FileManager.default.fileExists(atPath: f) {
            let dest = dir + "/" + (f as NSString).lastPathComponent
            try? FileManager.default.removeItem(atPath: dest)
            try? FileManager.default.copyItem(atPath: f, toPath: dest)
        }
    }
}
