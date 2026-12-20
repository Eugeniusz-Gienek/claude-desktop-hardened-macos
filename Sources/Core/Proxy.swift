// Claude Hardened - the network filter.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The sandbox profile lets the app connect to one port on this Mac only: this
// proxy, which runs outside the sandbox. It speaks HTTP (CONNECT and plain
// requests) and SOCKS5 on the same port, resolves names here, and connects
// only to addresses the NetPolicy allows: the internet, and local addresses
// you granted. The address that was checked is the address it connects to,
// so a name that changes its answer in between (DNS rebinding) cannot slip
// through.

import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

final class FilterProxy {
    let policy: NetPolicy
    private(set) var port: Int = 0
    /// Called (on a background thread) for every blocked attempt.
    var onBlocked: ((BlockedAttempt) -> Void)?
    /// Called (on a background thread) the first time a grant is used for a destination.
    var onGrantUsed: ((Int, IPAddr, Int) -> Void)?

    private var listenFD: Int32 = -1
    private let lock = NSLock()
    private var tunnels: [Int: (client: Int32, server: Int32, grant: Int?)] = [:]
    private var nextTunnel = 1
    private var usedGrantDestinations = Set<String>()
    private var hosts: [String: Int] = [:]
    private var running = false
    private var expiryTimer: DispatchSourceTimer?

    init(policy: NetPolicy) {
        self.policy = policy
    }

    /// Binds 127.0.0.1:port (0 = any free port) and starts accepting.
    func start(port wanted: Int) throws {
        signal(SIGPIPE, SIG_IGN)
        let fd = Sock.tcpSocket(family: AF_INET)
        guard fd >= 0 else { throw HardenedError("proxy: socket: \(Sock.err())") }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        guard Sock.bind(fd, IPAddr("127.0.0.1")!, wanted) else {
            let e = Sock.err()
            close(fd)
            throw HardenedError("proxy: cannot listen on 127.0.0.1:\(wanted): \(e)")
        }
        guard listen(fd, 128) == 0 else {
            let e = Sock.err()
            close(fd)
            throw HardenedError("proxy: listen: \(e)")
        }
        listenFD = fd
        port = Sock.localPort(fd)
        running = true
        let t = Thread { [weak self] in self?.acceptLoop() }
        t.start()
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global())
        timer.schedule(deadline: .now() + 10, repeating: 10)
        timer.setEventHandler { [weak self] in self?.cutExpired() }
        timer.resume()
        expiryTimer = timer
    }

    func stop() {
        lock.lock()
        running = false
        let fd = listenFD
        listenFD = -1
        let all = Array(tunnels.keys)
        lock.unlock()
        expiryTimer?.cancel()
        if fd >= 0 { shutdown(fd, Int32(SHUT_RDWR)); close(fd) }
        cut(tunnelIDs: all)
    }

    /// Host names the app connected to through the proxy, with counts.
    func connectedHosts() -> [String: Int] {
        lock.lock(); defer { lock.unlock() }
        return hosts
    }

    var activeConnections: Int {
        lock.lock(); defer { lock.unlock() }
        return tunnels.count
    }

    /// Ends open connections that use the given grants.
    func cutConnections(grantIDs: Set<Int>) {
        lock.lock()
        let ids = tunnels.filter { t in t.value.grant.map { grantIDs.contains($0) } ?? false }.map { $0.key }
        lock.unlock()
        cut(tunnelIDs: ids)
    }

    private func cutExpired() {
        lock.lock()
        let withGrant = tunnels.compactMap { (k, v) -> (Int, Int)? in v.grant.map { (k, $0) } }
        lock.unlock()
        let dead = withGrant.filter { !policy.isGrantActive($0.1) }.map { $0.0 }
        cut(tunnelIDs: dead)
    }

    private func cut(tunnelIDs: [Int]) {
        lock.lock()
        let fds = tunnelIDs.compactMap { tunnels[$0] }
        lock.unlock()
        for t in fds {
            shutdown(t.client, Int32(SHUT_RDWR))
            shutdown(t.server, Int32(SHUT_RDWR))
        }
    }

    private func acceptLoop() {
        while true {
            lock.lock(); let fd = listenFD; let run = running; lock.unlock()
            guard run, fd >= 0 else { return }
            let c = accept(fd, nil, nil)
            if c < 0 {
                if errno == EINTR { continue }
                lock.lock(); let stillRunning = running; lock.unlock()
                if !stillRunning { return }
                usleep(50_000)
                continue
            }
            Sock.noSigPipe(c)
            Sock.setTimeout(c, seconds: 30)
            let t = Thread { [weak self] in
                self?.handle(client: c)
            }
            t.stackSize = 256 * 1024
            t.start()
        }
    }

    // MARK: - One connection

    private func handle(client c: Int32) {
        var buf = [UInt8](repeating: 0, count: 1)
        let n = recv(c, &buf, 1, Int32(MSG_PEEK))
        guard n == 1 else { close(c); return }
        if buf[0] == 0x05 {
            handleSOCKS(c)
        } else {
            handleHTTP(c)
        }
    }

    private func handleHTTP(_ c: Int32) {
        guard let request = Sock.readHead(c, limit: 65536) else {
            Sock.writeAll(c, Array("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".utf8))
            close(c)
            return
        }
        let (head, rest) = request
        let lines = head.components(separatedBy: "\r\n")
        let first = lines.first?.split(separator: " ").map(String.init) ?? []
        guard first.count == 3 else { reply(c, 400, "Bad Request"); return }
        let method = first[0], target = first[1], version = first[2]
        var host: String, port: Int, path = "/"
        if method.uppercased() == "CONNECT" {
            guard let hp = FilterProxy.splitHostPort(target, defaultPort: 443) else { reply(c, 400, "Bad Request"); return }
            (host, port) = hp
        } else {
            guard target.lowercased().hasPrefix("http://") else { reply(c, 400, "Bad Request"); return }
            let afterScheme = String(target.dropFirst(7))
            let authority: String
            if let slash = afterScheme.firstIndex(of: "/") {
                authority = String(afterScheme[..<slash])
                path = String(afterScheme[slash...])
            } else {
                authority = afterScheme
            }
            let hostPart = authority.split(separator: "@").last.map(String.init) ?? authority
            guard let hp = FilterProxy.splitHostPort(hostPart, defaultPort: 80) else { reply(c, 400, "Bad Request"); return }
            (host, port) = hp
        }
        let (server, grant, why) = connectChecked(host: host, port: port)
        guard server >= 0 else {
            if why == .blocked {
                reply(c, 403, "Forbidden", body: "Claude Hardened: \(host):\(port) is not reachable from the sandbox. Allow it in the Claude Hardened menu.\n")
            } else {
                reply(c, 502, "Bad Gateway", body: "Claude Hardened: cannot connect to \(host):\(port)\n")
            }
            return
        }
        if method.uppercased() == "CONNECT" {
            Sock.writeAll(c, Array("HTTP/1.1 200 Connection established\r\n\r\n".utf8))
            if !rest.isEmpty { Sock.writeAll(server, rest) }
        } else {
            var out = "\(method) \(path) \(version)\r\n"
            for line in lines.dropFirst() where !line.isEmpty {
                let lower = line.lowercased()
                if lower.hasPrefix("proxy-connection:") || lower.hasPrefix("proxy-authorization:")
                    || lower.hasPrefix("connection:") || lower.hasPrefix("keep-alive:") { continue }
                out += line + "\r\n"
            }
            out += "Connection: close\r\n\r\n"
            Sock.writeAll(server, Array(out.utf8))
            if !rest.isEmpty { Sock.writeAll(server, rest) }
        }
        relay(client: c, server: server, grant: grant, host: host)
    }

    private func reply(_ c: Int32, _ code: Int, _ text: String, body: String = "") {
        let msg = "HTTP/1.1 \(code) \(text)\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)"
        Sock.writeAll(c, Array(msg.utf8))
        close(c)
    }

    private func handleSOCKS(_ c: Int32) {
        guard let greet = Sock.readExact(c, 2), greet[0] == 5,
              let methods = Sock.readExact(c, Int(greet[1])) else { close(c); return }
        guard methods.contains(0) else {
            Sock.writeAll(c, [5, 0xff])
            close(c)
            return
        }
        Sock.writeAll(c, [5, 0])
        guard let req = Sock.readExact(c, 4), req[0] == 5 else { close(c); return }
        func fail(_ code: UInt8) {
            Sock.writeAll(c, [5, code, 0, 1, 0, 0, 0, 0, 0, 0])
            close(c)
        }
        guard req[1] == 1 else { fail(7); return }   // only CONNECT
        var host = ""
        switch req[3] {
        case 1:
            guard let a = Sock.readExact(c, 4) else { close(c); return }
            host = IPAddr(bytes: a).description
        case 3:
            guard let l = Sock.readExact(c, 1), let name = Sock.readExact(c, Int(l[0])) else { close(c); return }
            host = String(decoding: name, as: UTF8.self)
        case 4:
            guard let a = Sock.readExact(c, 16) else { close(c); return }
            host = IPAddr(bytes: a).description
        default:
            fail(8)
            return
        }
        guard let p = Sock.readExact(c, 2) else { close(c); return }
        let port = Int(p[0]) << 8 | Int(p[1])
        let (server, grant, why) = connectChecked(host: host, port: port)
        guard server >= 0 else { fail(why == .blocked ? 2 : 5); return }
        Sock.writeAll(c, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        relay(client: c, server: server, grant: grant, host: host)
    }

    enum Failure { case none, blocked, unreachable }

    /// Resolves, checks every address and connects to the first allowed one.
    private func connectChecked(host rawHost: String, port: Int) -> (Int32, Int?, Failure) {
        let host = rawHost.hasPrefix("[") && rawHost.hasSuffix("]") ? String(rawHost.dropFirst().dropLast()) : rawHost
        let isLiteral = IPAddr(host) != nil
        let name: String? = isLiteral ? nil : host.lowercased()
        let addrs = Resolver.resolve(host, port: port)
        guard !addrs.isEmpty else { return (-1, nil, .unreachable) }
        var allowed: [(IPAddr, Int?)] = []
        var firstBlocked: (IPAddr, AddressClass)? = nil
        for a in addrs {
            switch policy.verdict(for: a, port: port, name: name) {
            case .allowed: allowed.append((a, nil))
            case .allowedByGrant(let id): allowed.append((a, id))
            case .blocked(let cls): if firstBlocked == nil { firstBlocked = (a, cls) }
            }
        }
        if allowed.isEmpty {
            if let (a, cls) = firstBlocked {
                let b = BlockedAttempt(address: a, port: port, name: name, addressClass: cls, time: Date())
                policy.recordBlocked(b)
                onBlocked?(b)
            }
            return (-1, nil, .blocked)
        }
        for (a, grant) in allowed {
            let fd = Sock.connect(a, port, timeout: 10)
            if fd >= 0 {
                if let g = grant {
                    policy.noteResolution(grantID: g, address: a)
                    let key = "\(g)|\(a)|\(port)"
                    lock.lock()
                    let first = usedGrantDestinations.insert(key).inserted
                    lock.unlock()
                    if first { onGrantUsed?(g, a, port) }
                }
                return (fd, grant, .none)
            }
        }
        return (-1, nil, .unreachable)
    }

    private func relay(client c: Int32, server s: Int32, grant: Int?, host: String) {
        lock.lock()
        let id = nextTunnel
        nextTunnel += 1
        tunnels[id] = (c, s, grant)
        hosts[host.lowercased(), default: 0] += 1
        lock.unlock()
        Sock.setTimeout(c, seconds: 0)
        Sock.setTimeout(s, seconds: 0)
        Sock.noSigPipe(s)
        let ends = [c, s]
        var fds = [pollfd(fd: c, events: Int16(POLLIN), revents: 0),
                   pollfd(fd: s, events: Int16(POLLIN), revents: 0)]
        var open = [true, true]
        var buf = [UInt8](repeating: 0, count: 65536)
        loop: while open[0] || open[1] {
            // A finished direction is left out of poll (fd -1): poll would
            // otherwise report its hang-up again and again.
            for i in 0..<2 { fds[i].fd = open[i] ? ends[i] : -1; fds[i].revents = 0 }
            let r = poll(&fds, 2, 60_000)
            if r < 0 { if errno == EINTR { continue }; break }
            if r == 0 { continue }
            for i in 0..<2 where open[i] && (fds[i].revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 {
                let from = ends[i], to = ends[1 - i]
                let n = read(from, &buf, buf.count)
                if n <= 0 {
                    open[i] = false
                    shutdown(to, Int32(SHUT_WR))
                    if n < 0 { break loop }
                    continue
                }
                if !Sock.writeAll(to, Array(buf[0..<n])) { break loop }
            }
            if (fds[0].revents & Int16(POLLNVAL)) != 0 || (fds[1].revents & Int16(POLLNVAL)) != 0 { break }
        }
        lock.lock()
        tunnels[id] = nil
        lock.unlock()
        close(c)
        close(s)
    }

    /// "host:port", "[v6]:port" or a bare host (default port).
    static func splitHostPort(_ s: String, defaultPort: Int) -> (String, Int)? {
        if s.hasPrefix("[") {
            guard let close = s.firstIndex(of: "]") else { return nil }
            let h = String(s[s.index(after: s.startIndex)..<close])
            let rest = s[s.index(after: close)...]
            if rest.isEmpty { return (h, defaultPort) }
            guard rest.hasPrefix(":"), let p = Int(rest.dropFirst()), (1...65535).contains(p) else { return nil }
            return (h, p)
        }
        let parts = s.split(separator: ":", omittingEmptySubsequences: false)
        if parts.count == 1 { return parts[0].isEmpty ? nil : (String(parts[0]), defaultPort) }
        if parts.count == 2, let p = Int(parts[1]), (1...65535).contains(p), !parts[0].isEmpty { return (String(parts[0]), p) }
        return nil
    }
}

/// Small socket helpers (Darwin and Linux).
enum Sock {
    static func err() -> String { String(cString: strerror(errno)) }

    static func tcpSocket(family: Int32) -> Int32 {
        #if canImport(Darwin)
        return socket(family, SOCK_STREAM, 0)
        #else
        return socket(family, Int32(SOCK_STREAM.rawValue), 0)
        #endif
    }

    static func noSigPipe(_ fd: Int32) {
        #if canImport(Darwin)
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        #endif
    }

    static func setTimeout(_ fd: Int32, seconds: Int) {
        var tv = timeval(tv_sec: seconds, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    /// Calls `body` with a sockaddr for the address and port.
    static func withSockaddr<T>(_ a: IPAddr, _ port: Int, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
        if a.isV4 {
            var sin = sockaddr_in()
            #if canImport(Darwin)
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            #endif
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_port = in_port_t(UInt16(port).bigEndian)
            withUnsafeMutableBytes(of: &sin.sin_addr) { $0.copyBytes(from: a.bytes) }
            return withUnsafePointer(to: &sin) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
        }
        var sin6 = sockaddr_in6()
        #if canImport(Darwin)
        sin6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        #endif
        sin6.sin6_family = sa_family_t(AF_INET6)
        sin6.sin6_port = in_port_t(UInt16(port).bigEndian)
        withUnsafeMutableBytes(of: &sin6.sin6_addr) { $0.copyBytes(from: a.bytes) }
        return withUnsafePointer(to: &sin6) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_in6>.size)) }
        }
    }

    static func bind(_ fd: Int32, _ a: IPAddr, _ port: Int) -> Bool {
        return withSockaddr(a, port) { sa, len in
            #if canImport(Darwin)
            return Darwin.bind(fd, sa, len) == 0
            #else
            return Glibc.bind(fd, sa, len) == 0
            #endif
        }
    }

    static func localPort(_ fd: Int32) -> Int {
        var ss = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let r = withUnsafeMutablePointer(to: &ss) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        guard r == 0 else { return 0 }
        return withUnsafePointer(to: &ss) {
            $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { Int(UInt16(bigEndian: $0.pointee.sin_port)) }
        }
    }

    /// Connects with a timeout; returns the socket or -1.
    static func connect(_ a: IPAddr, _ port: Int, timeout: Int) -> Int32 {
        let fd = tcpSocket(family: a.isV4 ? AF_INET : AF_INET6)
        guard fd >= 0 else { return -1 }
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let r = withSockaddr(a, port) { sa, len -> Int32 in
            #if canImport(Darwin)
            return Darwin.connect(fd, sa, len)
            #else
            return Glibc.connect(fd, sa, len)
            #endif
        }
        if r != 0 && errno != EINPROGRESS { close(fd); return -1 }
        if r != 0 {
            var p = [pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)]
            let pr = poll(&p, 1, Int32(timeout * 1000))
            var soerr: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &len)
            if pr <= 0 || soerr != 0 { close(fd); return -1 }
        }
        _ = fcntl(fd, F_SETFL, flags)
        return fd
    }

    @discardableResult
    static func writeAll(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
        var off = 0
        while off < bytes.count {
            let n = bytes.withUnsafeBytes { raw in
                write(fd, raw.baseAddress!.advanced(by: off), bytes.count - off)
            }
            if n < 0 { if errno == EINTR { continue }; return false }
            if n == 0 { return false }
            off += n
        }
        return true
    }

    static func readExact(_ fd: Int32, _ count: Int) -> [UInt8]? {
        if count == 0 { return [] }
        var buf = [UInt8](repeating: 0, count: count)
        var off = 0
        while off < count {
            let n = buf.withUnsafeMutableBytes { raw in
                read(fd, raw.baseAddress!.advanced(by: off), count - off)
            }
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return nil }
            off += n
        }
        return buf
    }

    /// Reads an HTTP request head; returns it and any bytes read after it.
    static func readHead(_ fd: Int32, limit: Int) -> (String, [UInt8])? {
        var data = [UInt8]()
        var buf = [UInt8](repeating: 0, count: 4096)
        let end: [UInt8] = [13, 10, 13, 10]
        while data.count < limit {
            let n = read(fd, &buf, buf.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return nil }
            let start = max(0, data.count - 3)
            data.append(contentsOf: buf[0..<n])
            var i = start
            while i + 4 <= data.count {
                if data[i] == end[0] && data[i + 1] == end[1] && data[i + 2] == end[2] && data[i + 3] == end[3] {
                    let head = String(decoding: data[0..<i], as: UTF8.self)
                    return (head, Array(data[(i + 4)...]))
                }
                i += 1
            }
        }
        return nil
    }
}
