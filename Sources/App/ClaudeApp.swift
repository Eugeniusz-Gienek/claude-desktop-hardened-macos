// Claude Hardened - the official Claude app: version, signature, review.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
import CryptoKit

struct ClaudeAppInfo {
    static let bundleID = "com.anthropic.claudefordesktop"

    let bundlePath: String
    let executable: String
    let version: String
    let build: String
    let identifier: String

    var versionText: String { build.isEmpty || build == version ? version : "\(version) (\(build))" }

    static func read(_ bundle: String) throws -> ClaudeAppInfo {
        let plistPath = bundle + "/Contents/Info.plist"
        guard let data = FileManager.default.contents(atPath: plistPath),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw HardenedError("Claude is not installed at \(bundle)")
        }
        let exe = plist["CFBundleExecutable"] as? String ?? "Claude"
        let info = ClaudeAppInfo(bundlePath: bundle, executable: bundle + "/Contents/MacOS/" + exe,
                                 version: plist["CFBundleShortVersionString"] as? String ?? "?",
                                 build: plist["CFBundleVersion"] as? String ?? "",
                                 identifier: plist["CFBundleIdentifier"] as? String ?? "")
        guard info.identifier == bundleID else {
            throw HardenedError("\(bundle) is not Claude Desktop (bundle identifier \(info.identifier))")
        }
        guard FileManager.default.isExecutableFile(atPath: info.executable) else {
            throw HardenedError("\(info.executable) is missing")
        }
        return info
    }

    /// Compares dotted version numbers (1.2.10 > 1.2.9).
    static func isNewer(_ a: String, than b: String) -> Bool {
        let pa = a.split(whereSeparator: { !$0.isNumber }).compactMap { Int($0) }
        let pb = b.split(whereSeparator: { !$0.isNumber }).compactMap { Int($0) }
        for i in 0..<max(pa.count, pb.count) {
            let x = i < pa.count ? pa[i] : 0, y = i < pb.count ? pb[i] : 0
            if x != y { return x > y }
        }
        return false
    }
}

enum Signature {
    struct Result {
        let ok: Bool
        let message: String
        let teamID: String?
    }

    /// Checks that the app is sealed, signed with a Developer ID of the
    /// expected team and accepted by Gatekeeper (notarized). `deep` also
    /// checks every nested helper and framework, which takes a few seconds.
    static func verify(app: String, teamID: String, deep: Bool) -> Result {
        var req = "anchor apple generic and identifier \"\(ClaudeAppInfo.bundleID)\""
        req += " and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13]"
        if !teamID.isEmpty { req += " and certificate leaf[subject.OU] = \"\(teamID)\"" }
        var args = ["--verify", "--strict"]
        if deep { args.append("--deep") }
        args += ["-R=" + req, app]
        let v = Shell.run("/usr/bin/codesign", args, timeout: 300)
        let found = signerTeam(app)
        guard v.ok else {
            let why = v.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return Result(ok: false, message: "the signature of \(app) is not valid or not from the expected developer\(teamID.isEmpty ? "" : " (team \(teamID))")\(found.map { "; it is signed by team \($0)" } ?? ""): \(why)", teamID: found)
        }
        let g = Shell.run("/usr/sbin/spctl", ["--assess", "--type", "execute", "-vv", app], timeout: 120)
        guard g.ok else {
            return Result(ok: false, message: "Gatekeeper does not accept \(app): \(g.stderr.trimmingCharacters(in: .whitespacesAndNewlines))", teamID: found)
        }
        let source = g.stderr.split(separator: "\n").first { $0.hasPrefix("source=") }.map { String($0.dropFirst(7)) } ?? "accepted"
        return Result(ok: true, message: "signed by team \(found ?? "?"), \(source)", teamID: found)
    }

    static func signerTeam(_ app: String) -> String? {
        let r = Shell.run("/usr/bin/codesign", ["-dv", "--verbose=2", app], timeout: 60)
        for line in r.stderr.split(separator: "\n") where line.hasPrefix("TeamIdentifier=") {
            let t = String(line.dropFirst("TeamIdentifier=".count))
            return t == "not set" ? nil : t
        }
        return nil
    }
}

/// The parts of Claude.app that macOS can start outside the sandbox: URL
/// schemes and document types (Launch Services), services, login items and
/// launch agents, XPC services, app extensions, Quick Look and Spotlight
/// plug-ins, helper programs, and the app's entitlements. The text is the
/// same for every build that changes none of these; its SHA-256 is compared
/// with the builds already reviewed (the macOS counterpart of
/// HARDENED_REVIEWED in the Gentoo ebuild).
enum Review {
    static func text(app: String) -> String {
        var out = "Claude.app review (parts that can run outside the sandbox)\n"
        let plistPath = app + "/Contents/Info.plist"
        let plist = (FileManager.default.contents(atPath: plistPath)).flatMap {
            try? PropertyListSerialization.propertyList(from: $0, format: nil) as? [String: Any]
        } ?? [:]
        out += "identifier: \(plist["CFBundleIdentifier"] as? String ?? "?")\n"
        let schemes = ((plist["CFBundleURLTypes"] as? [[String: Any]]) ?? [])
            .flatMap { ($0["CFBundleURLSchemes"] as? [String]) ?? [] }.sorted()
        out += "url schemes: \(schemes.joined(separator: " "))\n"
        let docTypes = ((plist["CFBundleDocumentTypes"] as? [[String: Any]]) ?? []).map { d -> String in
            let exts = ((d["CFBundleTypeExtensions"] as? [String]) ?? []).sorted().joined(separator: ",")
            let utis = ((d["LSItemContentTypes"] as? [String]) ?? []).sorted().joined(separator: ",")
            let role = d["CFBundleTypeRole"] as? String ?? ""
            return "\(role):\(exts)/\(utis)"
        }.sorted()
        out += "document types: \(docTypes.joined(separator: " "))\n"
        let exported = ((plist["UTExportedTypeDeclarations"] as? [[String: Any]]) ?? [])
            .compactMap { $0["UTTypeIdentifier"] as? String }.sorted()
        out += "exported types: \(exported.joined(separator: " "))\n"
        for key in ["NSServices", "LSEnvironment", "SMPrivilegedExecutables", "SMAuthorizedClients", "LSUIElement", "LSBackgroundOnly"] {
            if let v = plist[key] { out += "\(key): \(String(describing: v))\n" }
        }
        let dirs = ["Contents/Library/LoginItems", "Contents/Library/LaunchAgents", "Contents/Library/LaunchDaemons",
                    "Contents/Library/LaunchServices", "Contents/XPCServices", "Contents/PlugIns",
                    "Contents/Library/QuickLook", "Contents/Library/Spotlight", "Contents/Library/SystemExtensions",
                    "Contents/Helpers", "Contents/MacOS", "Contents/Resources/bin"]
        for d in dirs {
            let items = (try? FileManager.default.contentsOfDirectory(atPath: app + "/" + d))?.sorted() ?? []
            out += "\(d): \(items.joined(separator: " "))\n"
        }
        let ent = Shell.run("/usr/bin/codesign", ["-d", "--entitlements", "-", "--xml", app], timeout: 60)
        if let p = try? PropertyListSerialization.propertyList(from: ent.stdout, format: nil) as? [String: Any] {
            out += "entitlements: \(p.keys.sorted().joined(separator: " "))\n"
        } else {
            out += "entitlements: ?\n"
        }
        return out
    }

    static func fingerprint(_ text: String) -> String {
        return SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Fingerprints reviewed by the maintainers, shipped in the app bundle
    /// (Resources/reviewed-claude.txt: one per line, "# comments" allowed).
    static func shippedFingerprints() -> Set<String> {
        guard let url = Bundle.main.url(forResource: "reviewed-claude", withExtension: "txt"),
              let text = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        return Set(text.split(separator: "\n").compactMap { line in
            let t = line.split(separator: "#").first?.trimmingCharacters(in: .whitespaces) ?? ""
            return t.count == 64 ? t : nil
        })
    }

    enum Outcome {
        case reviewed            // shipped list
        case acceptedBefore      // you accepted this one earlier
        case changed(previous: String?, current: String)
    }

    static func check(app: String, paths: Paths) -> (Outcome, String, String) {
        let t = text(app: app)
        let fp = fingerprint(t)
        if shippedFingerprints().contains(fp) { return (.reviewed, t, fp) }
        let accepted = FileSystem.readString(paths.reviewFile)
        if let a = accepted, fingerprint(a) == fp { return (.acceptedBefore, t, fp) }
        return (.changed(previous: accepted, current: t), t, fp)
    }

    static func accept(text: String, paths: Paths) {
        try? FileSystem.makePrivateDirectory(paths.state)
        try? FileSystem.writeString(text, to: paths.reviewFile)
    }

    /// Lines that differ between two review texts.
    static func difference(_ old: String?, _ new: String) -> String {
        guard let old = old else { return new }
        let o = Set(old.split(separator: "\n")), n = Set(new.split(separator: "\n"))
        var out = ""
        for l in old.split(separator: "\n") where !n.contains(l) { out += "- \(l)\n" }
        for l in new.split(separator: "\n") where !o.contains(l) { out += "+ \(l)\n" }
        return out.isEmpty ? "(no differences)" : out
    }
}
