// Claude Hardened - the command line talks to the running sandbox manager.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// One JSON request and one JSON response per connection, over a UNIX socket in
// the launcher state folder. Only your own user may connect; the sandbox
// cannot reach the socket at all.

import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

struct ControlRequest: Codable {
    var command: String
    var args: [String] = []
}

struct GrantInfo: Codable {
    var id: Int
    var target: String
    var lifetime: String
}

struct BlockedInfo: Codable {
    var target: String
    var kind: String
    var time: String
    var grantText: String
}

struct StatusReport: Codable {
    var running: Bool
    var claudePID: Int32?
    var claudeVersion: String
    var network: String
    var proxyPort: Int?
    var microphone: String
    var camera: String
    var openLinks: String
    var appleEvents: String
    var cowork: String
    var keychain: String
    var programs: String
    var chromiumSandbox: String
    var workspaces: [String]
    var readOnly: [String]
    var grants: [GrantInfo]
    var blocked: [BlockedInfo]
    var warnings: [String]
    var home: String
    var config: String
    var activeConnections: Int
    /// Servers in the sandbox that other computers on the network can reach.
    var networkServers: [String]? = nil

    /// The text of claude-sandbox status and of the status window.
    var text: String {
        var t = ""
        t += "Claude: " + (running ? "running" + (claudePID.map { " (process \($0))" } ?? "") : "not running") + "\n"
        if !claudeVersion.isEmpty { t += "Claude version: \(claudeVersion)\n" }
        t += "Network: \(network)" + (proxyPort.map { " (filter on 127.0.0.1:\($0), \(activeConnections) open connections)" } ?? "") + "\n"
        t += "Microphone: \(microphone)\nCamera: \(camera)\n"
        t += "Opening links and files: \(openLinks)\nApple Events: \(appleEvents)\n"
        t += "Cowork: \(cowork)\nKeychain: \(keychain)\nPrograms: \(programs)\n"
        t += "Chromium's own sandbox: \(chromiumSandbox)\n"
        t += "Claude's home folder: \(home)\n"
        t += "Workspaces:\n" + (workspaces.isEmpty ? "  (none)\n" : workspaces.map { "  \($0)\n" }.joined())
        if !readOnly.isEmpty { t += "Shared read-only:\n" + readOnly.map { "  \($0)\n" }.joined() }
        t += "Permissions granted:\n" + (grants.isEmpty ? "  (none)\n" : grants.map { "  #\($0.id) \($0.target) - \($0.lifetime)\n" }.joined())
        t += "Recently blocked:\n" + (blocked.isEmpty ? "  (none)\n" : blocked.map { "  \($0.time) \($0.target) (\($0.kind))\n" }.joined())
        if let ns = networkServers, !ns.isEmpty {
            t += "Servers reachable from the network:\n" + ns.map { "  \($0)\n" }.joined()
        }
        if !warnings.isEmpty { t += "Warnings:\n" + warnings.map { "  \($0)\n" }.joined() }
        t += "Configuration: \(config)\n"
        return t
    }
}

struct ControlResponse: Codable {
    var ok: Bool
    var message: String
    var status: StatusReport?
}

enum UnixSocket {
    static func address(_ path: String) -> sockaddr_un? {
        var addr = sockaddr_un()
        let bytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard bytes.count < capacity else { return nil }
        #if canImport(Darwin)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        #endif
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.copyBytes(from: bytes)
            raw[bytes.count] = 0
        }
        return addr
    }

    static func socketFD() -> Int32 {
        #if canImport(Darwin)
        return socket(AF_UNIX, SOCK_STREAM, 0)
        #else
        return socket(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0)
        #endif
    }

    static func peerUID(_ fd: Int32) -> uid_t? {
        #if canImport(Darwin)
        var uid: uid_t = 0, gid: gid_t = 0
        return getpeereid(fd, &uid, &gid) == 0 ? uid : nil
        #else
        // The Linux build exists only for the unit tests; the socket file
        // itself is mode 0600 there.
        return getuid()
        #endif
    }

    static func readAll(_ fd: Int32, limit: Int = 1_000_000) -> Data {
        var data = Data()
        var buf = [UInt8](repeating: 0, count: 8192)
        while data.count < limit {
            let n = read(fd, &buf, buf.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            data.append(contentsOf: buf[0..<n])
            if data.last == 10 { break }   // one line per message
        }
        return data
    }
}

final class ControlServer {
    let path: String
    private let handler: (ControlRequest) -> ControlResponse
    private var fd: Int32 = -1
    private var running = false
    private let lock = NSLock()

    init(path: String, handler: @escaping (ControlRequest) -> ControlResponse) {
        self.path = path
        self.handler = handler
    }

    func start() throws {
        unlink(path)
        let s = UnixSocket.socketFD()
        guard s >= 0, var addr = UnixSocket.address(path) else { throw HardenedError("control socket: cannot create \(path)") }
        let old = umask(0o077)
        let r = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(s, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        umask(old)
        guard r == 0, listen(s, 16) == 0 else {
            let e = Sock.err()
            close(s)
            throw HardenedError("control socket \(path): \(e)")
        }
        _ = chmod(path, 0o600)
        fd = s
        running = true
        Thread { [weak self] in self?.loop() }.start()
    }

    func stop() {
        lock.lock()
        running = false
        let s = fd
        fd = -1
        lock.unlock()
        if s >= 0 { shutdown(s, Int32(SHUT_RDWR)); close(s) }
        unlink(path)
    }

    private func loop() {
        while true {
            lock.lock(); let s = fd; let run = running; lock.unlock()
            guard run, s >= 0 else { return }
            let c = accept(s, nil, nil)
            if c < 0 {
                if errno == EINTR { continue }
                lock.lock(); let still = running; lock.unlock()
                if !still { return }
                usleep(100_000)
                continue
            }
            Sock.noSigPipe(c)
            Sock.setTimeout(c, seconds: 30)
            Thread { [weak self] in self?.serve(c) }.start()
        }
    }

    private func serve(_ c: Int32) {
        defer { close(c) }
        guard let uid = UnixSocket.peerUID(c), uid == getuid() else { return }
        let data = UnixSocket.readAll(c)
        let response: ControlResponse
        if let req = try? JSONDecoder().decode(ControlRequest.self, from: data) {
            response = handler(req)
        } else {
            response = ControlResponse(ok: false, message: "bad request", status: nil)
        }
        if var out = try? JSONEncoder().encode(response) {
            out.append(10)
            Sock.writeAll(c, Array(out))
        }
    }
}

enum ControlClient {
    /// Sends one request to the running manager. Throws if none runs.
    static func send(_ req: ControlRequest, path: String, timeout: Int = 600) throws -> ControlResponse {
        let s = UnixSocket.socketFD()
        guard s >= 0, var addr = UnixSocket.address(path) else { throw HardenedError("cannot create a socket") }
        defer { close(s) }
        let r = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(s, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard r == 0 else { throw HardenedError("Claude Hardened is not running") }
        Sock.noSigPipe(s)
        Sock.setTimeout(s, seconds: timeout)
        var out = try JSONEncoder().encode(req)
        out.append(10)
        guard Sock.writeAll(s, Array(out)) else { throw HardenedError("cannot send the request") }
        let data = UnixSocket.readAll(s)
        guard !data.isEmpty else { throw HardenedError("no answer from Claude Hardened") }
        return try JSONDecoder().decode(ControlResponse.self, from: data)
    }

    static func isRunning(path: String) -> Bool {
        return (try? send(ControlRequest(command: "ping"), path: path, timeout: 3))?.ok ?? false
    }
}
