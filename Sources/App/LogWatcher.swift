// Claude Hardened - notices what the sandbox refused.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// macOS writes every refusal of a sandbox to the unified log, for example
//   Sandbox: Claude(4321) deny(1) device-microphone
// The manager follows these messages (log stream) to ask you when Claude
// tries to use the microphone or open a link, and to list direct network
// attempts that did not go through the filter. macOS lets only administrator
// accounts follow the log; on other accounts these prompts are not shown and
// the menu offers the same permissions.

import Foundation

struct SandboxDenial {
    let pid: pid_t
    let process: String
    let operation: String
    let detail: String
}

final class LogWatcher {
    private var process: Process?
    private var buffer = Data()
    private(set) var available = true
    private(set) var problem: String?
    var onDenial: ((SandboxDenial) -> Void)?

    func start() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/log")
        p.arguments = ["stream", "--style", "ndjson", "--level", "default",
                       "--predicate", "eventMessage BEGINSWITH \"Sandbox: \" AND eventMessage CONTAINS \" deny(\""]
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        p.standardInput = FileHandle.nullDevice
        out.fileHandleForReading.readabilityHandler = { [weak self] h in
            let d = h.availableData
            if d.isEmpty { h.readabilityHandler = nil; return }
            self?.consume(d)
        }
        err.fileHandleForReading.readabilityHandler = { [weak self] h in
            let d = h.availableData
            if d.isEmpty { h.readabilityHandler = nil; return }
            let text = String(decoding: d, as: UTF8.self)
            if text.contains("Must be admin") || text.contains("not permitted") {
                self?.available = false
                self?.problem = "following the system log needs an administrator account"
            }
        }
        p.terminationHandler = { [weak self] proc in
            if proc.terminationStatus != 0 && proc.terminationStatus != 15 {
                self?.available = false
                if self?.problem == nil { self?.problem = "log stream ended with status \(proc.terminationStatus)" }
            }
        }
        do {
            try p.run()
            process = p
        } catch {
            available = false
            problem = "cannot run /usr/bin/log: \(error)"
        }
    }

    func stop() {
        process?.terminate()
        process = nil
    }

    private func consume(_ d: Data) {
        buffer.append(d)
        while let nl = buffer.firstIndex(of: 10) {
            let line = buffer[buffer.startIndex..<nl]
            buffer.removeSubrange(buffer.startIndex...nl)
            guard let obj = try? JSONSerialization.jsonObject(with: Data(line)) as? [String: Any],
                  let msg = obj["eventMessage"] as? String,
                  let denial = LogWatcher.parse(msg) else { continue }
            onDenial?(denial)
        }
    }

    /// "Sandbox: Claude Helper (Renderer)(4321) deny(1) device-microphone"
    static func parse(_ msg: String) -> SandboxDenial? {
        guard msg.hasPrefix("Sandbox: "), let denyRange = msg.range(of: ") deny(") else { return nil }
        let head = msg[msg.index(msg.startIndex, offsetBy: 9)..<denyRange.lowerBound]
        guard let open = head.lastIndex(of: "("), let pid = Int32(head[head.index(after: open)...]) else { return nil }
        let name = String(head[..<open])
        var rest = msg[denyRange.upperBound...]
        if let close = rest.firstIndex(of: ")") { rest = rest[rest.index(after: close)...] }
        let parts = rest.trimmingCharacters(in: .whitespaces).split(separator: " ", maxSplits: 1).map(String.init)
        guard let op = parts.first else { return nil }
        return SandboxDenial(pid: pid, process: name, operation: op, detail: parts.count > 1 ? parts[1] : "")
    }
}
