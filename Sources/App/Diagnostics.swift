// Claude Hardened - a report for troubleshooting.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Collects what is needed to see why something was refused or did not work:
// versions, the effective settings, the generated profile, the logs of the
// launcher and of the sandbox, the refusals macOS logged for Claude's
// processes, and recent crash reports. It does not collect conversations;
// Claude's own log may contain names of files and servers, so look through
// the folder before you send it to anyone.

import Foundation

enum Diagnostics {
    static func collect(paths: Paths, session: SandboxSession?, settings: Settings?, status: StatusReport?,
                        minutes: Int = 30) -> Result<String, Error> {
        let fm = FileManager.default
        let df = DateFormatter()
        df.dateFormat = "yyyyMMdd-HHmmss"
        let name = "claude-hardened-diagnostics-" + df.string(from: Date())
        let dir = paths.diagnostics + "/" + name
        do {
            try fm.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } catch {
            return .failure(error)
        }
        var summary = "Claude Hardened diagnostics, \(ISO8601DateFormatter().string(from: Date()))\n\n"
        summary += "Claude Hardened: \(AppVersion.text)\n"
        summary += "macOS: \(Shell.run("/usr/bin/sw_vers", []).output.replacingOccurrences(of: "\n", with: "; "))\n"
        summary += "Hardware: \(Shell.run("/usr/bin/uname", ["-m"]).output.trimmingCharacters(in: .whitespacesAndNewlines))\n"
        summary += "Administrator account: \(Shell.run("/usr/bin/id", ["-Gn"]).output.split(separator: " ").contains("admin") ? "yes" : "no")\n"
        if let s = settings {
            if let info = try? ClaudeAppInfo.read(s.app) {
                summary += "Claude: \(info.versionText) at \(s.app)\n"
                let sig = Signature.verify(app: s.app, teamID: s.teamID, deep: false)
                summary += "Signature: \(sig.ok ? "ok" : "NOT OK"): \(sig.message)\n"
                let rt = Review.text(app: s.app)
                summary += "Review fingerprint: \(Review.fingerprint(rt))\n\n\(rt)\n"
            } else {
                summary += "Claude: not found at \(s.app)\n"
            }
            summary += "\nEffective settings:\n"
            for n in SettingsSchema.names {
                let v = s.raw[n] ?? []
                summary += "  \(n)=" + (v.count == 1 ? v[0] : "( " + v.map { "\"\($0)\"" }.joined(separator: " ") + " )") + "\n"
            }
        }
        if let st = status { summary += "\nStatus:\n\(st.text)\n" }
        if let ses = session {
            summary += "Nested sandbox test: \(ses.nestingWorks ? "works" : "refused by macOS")\n"
            summary += "Processes in the sandbox:\n"
            for p in ses.processesInSandbox() {
                summary += "  \(p) \(SandboxSession.path(of: p) ?? "?")\n"
            }
            if let hosts = ses.proxy?.connectedHosts(), !hosts.isEmpty {
                summary += "Hosts reached through the filter: " + hosts.sorted { $0.key < $1.key }.map { "\($0.key) (\($0.value))" }.joined(separator: ", ") + "\n"
            }
        }
        try? FileSystem.writeString(summary, to: dir + "/summary.txt")

        for f in [paths.profileFile, paths.launcherLog, paths.launcherLog + ".1", paths.auditLog, paths.appLog, paths.appLog + ".1"] where fm.fileExists(atPath: f) {
            try? fm.copyItem(atPath: f, toPath: dir + "/" + (f as NSString).lastPathComponent)
        }
        if let s = settings {
            let claudeLogs = s.homeDir + "/Library/Logs/Claude"
            for f in (try? fm.contentsOfDirectory(atPath: claudeLogs)) ?? [] where f == "main.log" || f.hasPrefix("main") {
                try? fm.copyItem(atPath: claudeLogs + "/" + f, toPath: dir + "/claude-" + f)
            }
        }
        let denials = Shell.run("/usr/bin/log", ["show", "--last", "\(minutes)m", "--style", "compact", "--predicate",
                                                 "eventMessage BEGINSWITH \"Sandbox: \" AND eventMessage CONTAINS \" deny(\""], timeout: 180)
        let relevant = denials.output.split(separator: "\n").filter {
            $0.contains("Claude") || $0.contains("claude") || $0.contains("node") || $0.contains("zsh") || $0.contains("bash")
        }.joined(separator: "\n")
        try? FileSystem.writeString(denials.ok ? relevant + "\n" : "log show failed (an administrator account is needed): \(denials.stderr)\n",
                                    to: dir + "/sandbox-denials.txt")
        let reports = paths.realHome + "/Library/Logs/DiagnosticReports"
        let dayAgo = Date().addingTimeInterval(-86400)
        for f in (try? fm.contentsOfDirectory(atPath: reports)) ?? [] where f.lowercased().hasPrefix("claude") {
            let p = reports + "/" + f
            if let m = (try? fm.attributesOfItem(atPath: p))?[.modificationDate] as? Date, m > dayAgo {
                try? fm.copyItem(atPath: p, toPath: dir + "/" + f)
            }
        }
        let zip = dir + ".zip"
        let z = Shell.run("/usr/bin/ditto", ["-c", "-k", "--sequesterRsrc", "--keepParent", dir, zip], timeout: 120)
        return z.ok ? .success(zip) : .success(dir)
    }
}
