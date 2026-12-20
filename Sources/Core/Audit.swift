// Claude Hardened - logs.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// sandbox.log records every request, grant, denial and revocation (as
// journalctl -t claude-sandbox does on Linux); launcher.log records why the
// launcher did or refused something. On macOS both also go to the unified
// log: log show --predicate 'subsystem == "io.github.eugeniusz-gienek.claudehardened"'

import Foundation
#if canImport(os)
import os
#endif

final class LogFile {
    let path: String
    private let lock = NSLock()
    private let formatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    #if canImport(os)
    private let osLog: OSLog
    #endif
    /// Also print to standard error (command line and tests).
    var echo = false

    init(path: String, category: String) {
        self.path = path
        #if canImport(os)
        osLog = OSLog(subsystem: "io.github.eugeniusz-gienek.claudehardened", category: category)
        #endif
    }

    func write(_ message: String) {
        let line = "\(formatter.string(from: Date())) \(message)\n"
        lock.lock()
        FileSystem.append(line, to: path)
        lock.unlock()
        #if canImport(os)
        os_log("%{public}@", log: osLog, type: .default, message)
        #endif
        if echo { FileHandle.standardError.write(Data(("claude-hardened: " + message + "\n").utf8)) }
    }

    /// Keeps the file below `maxBytes` by moving it to .1 at start.
    func rotate(maxBytes: Int = 2_000_000) {
        if let attrs = try? FileManager.default.attributesOfItem(atPath: path),
           let size = attrs[.size] as? Int, size > maxBytes {
            _ = try? FileManager.default.removeItem(atPath: path + ".1")
            _ = try? FileManager.default.moveItem(atPath: path, toPath: path + ".1")
        }
    }
}

enum Log {
    static var launcher = LogFile(path: "/dev/null", category: "launcher")
    static var audit = LogFile(path: "/dev/null", category: "sandbox")

    static func setUp(paths: Paths) {
        launcher = LogFile(path: paths.launcherLog, category: "launcher")
        audit = LogFile(path: paths.auditLog, category: "sandbox")
        launcher.rotate()
        audit.rotate()
    }
}
