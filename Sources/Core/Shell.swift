// Claude Hardened - running helper programs.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation

struct CommandResult {
    let status: Int32
    let stdout: Data
    let stderr: String
    /// The signal that ended the program (0: it exited by itself).
    var signal: Int32 = 0
    /// The program was stopped because it ran longer than allowed.
    var timedOut = false
    var output: String { String(data: stdout, encoding: .utf8) ?? "" }
    var ok: Bool { status == 0 && signal == 0 && !timedOut }

    /// How the program ended, for reports: "exit 0", "signal 5 (Trace/BPT trap)".
    var ending: String {
        if timedOut { return "stopped after the time limit" }
        if signal != 0 { return "signal \(signal) (\(Shell.signalName(signal)))" }
        return "exit \(status)"
    }
}

/// Holds output read on another thread; read only after the group is done.
final class DataBox: @unchecked Sendable {
    var data = Data()
}

enum Shell {
    /// Runs a program with the given arguments and waits for it. Output is
    /// collected in memory; meant for short helpers (codesign, bash, hdiutil).
    @discardableResult
    static func run(_ path: String, _ args: [String], environment: [String: String]? = nil,
                    currentDirectory: String? = nil, timeout: TimeInterval = 600) -> CommandResult {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        if let env = environment { p.environment = env }
        if let dir = currentDirectory { p.currentDirectoryURL = URL(fileURLWithPath: dir) }
        let outPipe = Pipe(), errPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe
        p.standardInput = FileHandle.nullDevice
        do {
            try p.run()
        } catch {
            return CommandResult(status: 127, stdout: Data(), stderr: "cannot run \(path): \(error)")
        }
        // Both pipes are drained at the same time, so a helper that writes a
        // lot to one of them cannot block on a full pipe.
        let outBox = DataBox(), errBox = DataBox()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global().async {
            outBox.data = outPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global().async {
            errBox.data = errPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        let deadline = Date().addingTimeInterval(timeout)
        while p.isRunning && Date() < deadline {
            usleep(20_000)
        }
        var timedOut = false
        if p.isRunning {
            timedOut = true
            p.terminate()
        }
        p.waitUntilExit()
        group.wait()
        let signalled = p.terminationReason == .uncaughtSignal && !timedOut
        return CommandResult(status: signalled ? 128 + p.terminationStatus : p.terminationStatus, stdout: outBox.data,
                             stderr: String(data: errBox.data, encoding: .utf8) ?? "",
                             signal: signalled ? p.terminationStatus : 0, timedOut: timedOut)
    }

    /// "Trace/BPT trap" for 5, as the shell would say it.
    static func signalName(_ sig: Int32) -> String {
        guard let s = strsignal(sig) else { return "signal \(sig)" }
        return String(cString: s)
    }

    /// Quotes a string for display in a shell-like command line.
    static func quote(_ s: String) -> String {
        if !s.isEmpty && s.allSatisfy({ $0.isLetter || $0.isNumber || "-_./=:@%+,".contains($0) }) {
            return s
        }
        return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
