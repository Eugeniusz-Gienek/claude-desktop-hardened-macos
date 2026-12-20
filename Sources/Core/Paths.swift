// Claude Hardened - fixed locations.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Everything the launcher keeps lives below ~/Library/ClaudeHardened. Only
/// the "home" folder below it is visible to the app; the configuration, the
/// state and the diagnostics stay outside the sandbox.
struct Paths {
    /// Your real home directory (from the user database, not from $HOME).
    let realHome: String
    /// ~/Library/ClaudeHardened
    let base: String
    /// ~/Library/ClaudeHardened/hardened.conf - your settings.
    let userConfig: String
    /// System-wide settings, for example deployed by an MDM. Root-owned.
    let systemConfig: String
    /// ~/Library/ClaudeHardened/state - launcher state and logs.
    let state: String
    /// ~/Library/ClaudeHardened/diagnostics - reports for troubleshooting.
    let diagnostics: String

    var controlSocket: String { state + "/control.sock" }
    var appLog: String { state + "/app.log" }
    var launcherLog: String { state + "/launcher.log" }
    var auditLog: String { state + "/sandbox.log" }
    var profileFile: String { state + "/profile.sb" }
    var proxyPortFile: String { state + "/proxy-port" }
    var reviewFile: String { state + "/reviewed-claude.txt" }
    var firstStartMarker: String { state + "/first-start-done" }
    var updatesDir: String { state + "/updates" }
    var lastUpdateCheck: String { state + "/last-update-check" }

    static let systemConfigPath = "/Library/Application Support/ClaudeHardened/hardened.conf"

    init(realHome: String) {
        self.realHome = realHome
        base = realHome + "/Library/ClaudeHardened"
        userConfig = base + "/hardened.conf"
        systemConfig = Paths.systemConfigPath
        state = base + "/state"
        diagnostics = base + "/diagnostics"
    }

    static func current() -> Paths {
        return Paths(realHome: Paths.userHomeFromPasswd())
    }

    /// The home directory recorded for this user. $HOME is not used: inside
    /// the sandbox it points to Claude's home, and a launcher started with an
    /// unusual environment must still find your real files.
    static func userHomeFromPasswd() -> String {
        var home: String?
        if let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir {
            home = String(cString: dir)
        }
        let raw = home ?? NSHomeDirectory()
        return FileSystem.canonicalPath(raw) ?? raw
    }
}

/// File system helpers shared by the launcher and the profile builder.
enum FileSystem {
    /// The canonical path of an existing file or folder: links resolved, and
    /// on macOS also the letter case as stored on disk. The sandbox compares
    /// paths as the kernel reports them, so rules must use this form.
    static func canonicalPath(_ path: String) -> String? {
        guard let resolved = realPath(path) else { return nil }
        #if canImport(Darwin)
        let fd = open(resolved, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd >= 0 {
            defer { close(fd) }
            var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN) + 1)
            if fcntl(fd, F_GETPATH, &buf) != -1 {
                return String(cString: buf)
            }
        }
        #endif
        return resolved
    }

    static func realPath(_ path: String) -> String? {
        guard let r = realpath(path, nil) else { return nil }
        defer { free(r) }
        return String(cString: r)
    }

    /// Like canonicalPath, for a path that may not exist yet: the longest
    /// existing parent is resolved and the rest appended as given.
    static func canonicalPathAllowingMissing(_ path: String) -> String {
        if let c = canonicalPath(path) { return c }
        let url = URL(fileURLWithPath: path)
        let parent = url.deletingLastPathComponent().path
        if parent == path || parent.isEmpty { return path }
        return canonicalPathAllowingMissing(parent) + "/" + url.lastPathComponent
    }

    static func isDirectory(_ path: String) -> Bool {
        var isDir: ObjCBool = false
        return FileManager.default.fileExists(atPath: path, isDirectory: &isDir) && isDir.boolValue
    }

    static func exists(_ path: String) -> Bool {
        return FileManager.default.fileExists(atPath: path)
    }

    static func isSymlink(_ path: String) -> Bool {
        var st = stat()
        return lstat(path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFLNK
    }

    /// Creates a folder (and parents) with mode 0700 for the last component.
    static func makePrivateDirectory(_ path: String) throws {
        if !isDirectory(path) {
            try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        }
    }

    /// True if `inner` is `outer` or lies below it (both canonical).
    static func isInside(_ inner: String, _ outer: String) -> Bool {
        if outer == "/" { return true }
        return inner == outer || inner.hasPrefix(outer.hasSuffix("/") ? outer : outer + "/")
    }

    /// Every parent folder of a path, from "/" downwards, without the path itself.
    static func ancestors(of path: String) -> [String] {
        var result: [String] = []
        var comps = path.split(separator: "/").map(String.init)
        guard !comps.isEmpty else { return [] }
        comps.removeLast()
        var cur = ""
        for c in comps {
            cur += "/" + c
            result.append(cur)
        }
        return result
    }

    /// The first socket file within `depth` levels below a folder, if any.
    static func findSocket(below root: String, depth: Int) -> String? {
        guard depth >= 0, let items = try? FileManager.default.contentsOfDirectory(atPath: root) else { return nil }
        for name in items {
            let p = root + "/" + name
            var st = stat()
            guard lstat(p, &st) == 0 else { continue }
            let type = st.st_mode & S_IFMT
            if type == S_IFSOCK { return p }
            if type == S_IFDIR, depth > 0, let s = findSocket(below: p, depth: depth - 1) { return s }
        }
        return nil
    }

    static func append(_ text: String, to path: String) {
        let data = Data(text.utf8)
        if let h = FileHandle(forWritingAtPath: path) {
            h.seekToEndOfFile()
            h.write(data)
            h.closeFile()
        } else {
            _ = FileManager.default.createFile(atPath: path, contents: data, attributes: [.posixPermissions: 0o600])
        }
    }

    static func readString(_ path: String) -> String? {
        guard let d = FileManager.default.contents(atPath: path) else { return nil }
        return String(data: d, encoding: .utf8)
    }

    static func writeString(_ text: String, to path: String, mode: Int = 0o600) throws {
        let tmp = path + ".tmp.\(getpid())"
        try Data(text.utf8).write(to: URL(fileURLWithPath: tmp))
        _ = chmod(tmp, mode_t(mode))
        if rename(tmp, path) != 0 {
            let err = String(cString: strerror(errno))
            unlink(tmp)
            throw HardenedError("cannot write \(path): \(err)")
        }
    }
}

/// An error with a message meant for people.
struct HardenedError: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}
