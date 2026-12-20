// Claude Hardened - which of your folders the app can see.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

struct SharedPath: Equatable {
    let path: String        // canonical
    let readOnly: Bool
    let kind: String        // "workspace", "read-only home path", "extra path"
    let configured: String  // as written in the configuration
}

/// The folders the sandbox shares, checked against the rules of the Linux
/// version: never your whole home directory, never the launcher's own
/// configuration or state, never Claude's home folder itself, and never a
/// folder where programs outside the sandbox keep their sockets.
struct SharePlan {
    var shared: [SharedPath] = []
    var warnings: [String] = []
    var skipped: [String] = []
    var privateHome: String = ""
    var keychainDir: String?
    var appBundle: String = ""

    /// Folders where programs outside the sandbox keep sockets and other
    /// handles: a share that contains one or lies inside one is refused.
    static let socketDirs = ["/private/var/run", "/private/var/folders", "/dev", "/private/var/db"]
    /// Refused as a whole (a folder inside them may be shared).
    static let wholeOnly = ["/private/tmp", "/private/var/tmp", "/Volumes", "/Users", "/private/var", "/private", "/Library", "/System", "/Applications"]

    static func make(settings: Settings, paths: Paths, createDefaultWorkspace: Bool = true) throws -> SharePlan {
        var plan = SharePlan()
        try FileSystem.makePrivateDirectory(settings.homeDir)
        guard let home = FileSystem.canonicalPath(settings.homeDir) else {
            throw HardenedError("Claude's home folder \(settings.homeDir) cannot be created")
        }
        let realHome = paths.realHome
        let base = FileSystem.canonicalPathAllowingMissing(paths.base)
        if FileSystem.isInside(realHome, home) || home == realHome {
            throw HardenedError("CLAUDE_HOME_DIR '\(settings.homeDir)' contains your whole home directory")
        }
        if FileSystem.isInside(paths.state, home) || FileSystem.isInside(paths.userConfig, home) {
            throw HardenedError("CLAUDE_HOME_DIR '\(settings.homeDir)' contains the launcher configuration or state")
        }
        if FileSystem.isInside(home, FileSystem.canonicalPathAllowingMissing(paths.state)) {
            throw HardenedError("CLAUDE_HOME_DIR '\(settings.homeDir)' is inside the launcher state")
        }
        plan.privateHome = try safe(home, "CLAUDE_HOME_DIR")

        let defaultWS = realHome + "/ClaudeWorkspace"
        for ws in settings.workspaces {
            var path = ws.path
            if path.hasSuffix("/") && path.count > 1 { path.removeLast() }
            if !FileSystem.exists(path) && createDefaultWorkspace
                && FileSystem.canonicalPathAllowingMissing(path) == defaultWS {
                try FileSystem.makePrivateDirectory(path)
            }
            guard FileSystem.isDirectory(path), let real = FileSystem.canonicalPath(path) else {
                plan.warnings.append("workspace '\(ws.path)' does not exist, skipped")
                plan.skipped.append(ws.path)
                continue
            }
            try check(real, given: ws.path, what: "workspace", realHome: realHome, base: base, privateHome: home)
            plan.warnSockets(real, given: ws.path, what: "workspace")
            plan.add(SharedPath(path: try safe(real, "CLAUDE_WORKSPACES"), readOnly: ws.readOnly, kind: "workspace", configured: ws.path))
        }
        for rel in settings.roHomePaths {
            let p = realHome + "/" + rel
            guard FileSystem.exists(p), let real = FileSystem.canonicalPath(p) else { continue }
            try check(real, given: "~/" + rel, what: "read-only home path", realHome: realHome, base: base, privateHome: home)
            plan.add(SharedPath(path: try safe(real, "CLAUDE_RO_HOME_PATHS"), readOnly: true, kind: "read-only home path", configured: "~/" + rel))
        }
        for p in settings.extraROPaths {
            guard FileSystem.exists(p), let real = FileSystem.canonicalPath(p) else {
                plan.warnings.append("extra path '\(p)' does not exist, skipped")
                plan.skipped.append(p)
                continue
            }
            try check(real, given: p, what: "extra path", realHome: realHome, base: base, privateHome: home)
            plan.warnSockets(real, given: p, what: "extra path")
            plan.add(SharedPath(path: try safe(real, "CLAUDE_EXTRA_RO_PATHS"), readOnly: true, kind: "extra path", configured: p))
        }
        if settings.keychain, let k = FileSystem.canonicalPath(realHome + "/Library/Keychains") {
            plan.keychainDir = try safe(k, "keychain folder")
        }
        plan.appBundle = try safe(FileSystem.canonicalPath(settings.app) ?? settings.app, "CLAUDE_APP")
        return plan
    }

    private mutating func add(_ s: SharedPath) {
        if let i = shared.firstIndex(where: { $0.path == s.path }) {
            // The same folder twice: writable wins only if both say so.
            if shared[i].readOnly != s.readOnly {
                shared[i] = SharedPath(path: s.path, readOnly: shared[i].readOnly && s.readOnly, kind: shared[i].kind, configured: shared[i].configured)
            }
            return
        }
        shared.append(s)
    }

    /// Paths go into the profile as quoted strings; quotes and control
    /// characters would end them early, so such paths are refused.
    static func safePath(_ p: String) -> Bool {
        return !p.contains("\"") && !p.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7f } && !p.contains("\\")
    }

    private static func safe(_ p: String, _ what: String) throws -> String {
        guard safePath(p) else { throw HardenedError("\(what): '\(p)' contains a quote, a backslash or a control character") }
        return p
    }

    static func check(_ real: String, given: String, what: String, realHome: String, base: String, privateHome: String) throws {
        if FileSystem.isInside(realHome, real) {
            throw HardenedError("\(what) '\(given)' contains your whole home directory")
        }
        if FileSystem.isInside(realHome + "/Library", real) {
            throw HardenedError("\(what) '\(given)' contains your Library folder (keychains, mail, browser data)")
        }
        if FileSystem.isInside(real, privateHome) || FileSystem.isInside(privateHome, real) {
            throw HardenedError("\(what) '\(given)' is or contains Claude's own home folder")
        }
        if FileSystem.isInside(base, real) || FileSystem.isInside(real, base) {
            throw HardenedError("\(what) '\(given)' contains or is inside the launcher configuration and state (\(base))")
        }
        for d in socketDirs {
            if FileSystem.isInside(d, real) {
                throw HardenedError("\(what) '\(given)' contains \(d), where programs outside the sandbox keep their sockets: the app could talk to them past the sandbox")
            }
            if FileSystem.isInside(real, d) {
                throw HardenedError("\(what) '\(given)' is inside \(d), where programs outside the sandbox keep their sockets: the app could talk to them past the sandbox")
            }
        }
        for d in wholeOnly where real == d || FileSystem.isInside(d, real) {
            throw HardenedError("\(what) '\(given)' contains all of \(d); share a folder inside it instead")
        }
    }

    private mutating func warnSockets(_ real: String, given: String, what: String) {
        if let s = FileSystem.findSocket(below: real, depth: 3) {
            warnings.append("\(what) '\(given)' contains a socket (\(s)); the app can talk to the program behind it")
        }
    }
}
