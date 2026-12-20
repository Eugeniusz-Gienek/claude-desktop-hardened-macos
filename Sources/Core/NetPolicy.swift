// Claude Hardened - which network destinations the sandbox may reach.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// A destination as written in CLAUDE_LAN_ALLOW or a grant:
/// ADDRESS[/PREFIX][:PORT] or NAME[:PORT]; IPv6 with a port in brackets,
/// for example [fd00::5]:8080.
struct NetTarget: Equatable, CustomStringConvertible {
    var host: String          // name or address as written (without brackets)
    var range: CIDR?          // set for addresses and networks
    var port: Int?

    static func parse(_ text: String) throws -> NetTarget {
        let t = text.trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty else { throw HardenedError("empty destination") }
        var hostPart = t
        var port: Int? = nil
        if t.hasPrefix("[") {
            guard let close = t.firstIndex(of: "]") else { throw HardenedError("'\(text)': missing ]") }
            hostPart = String(t[t.index(after: t.startIndex)..<close])
            let rest = t[t.index(after: close)...]
            if rest.hasPrefix(":") {
                port = try parsePort(String(rest.dropFirst()), text)
            } else if !rest.isEmpty {
                throw HardenedError("'\(text)': unexpected text after ]")
            }
        } else if t.filter({ $0 == ":" }).count == 1 {
            let parts = t.split(separator: ":", maxSplits: 1).map(String.init)
            hostPart = parts[0]
            port = try parsePort(parts.count > 1 ? parts[1] : "", text)
        }
        if let r = CIDR(hostPart) {
            return NetTarget(host: hostPart, range: r, port: port)
        }
        let nameOK = hostPart.count <= 253 && !hostPart.isEmpty &&
            hostPart.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
                !label.isEmpty && label.count <= 63 &&
                label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") } &&
                !label.hasPrefix("-") && !label.hasSuffix("-")
            }
        guard nameOK else { throw HardenedError("'\(text)' is not an address, network or host name") }
        return NetTarget(host: hostPart.lowercased(), range: nil, port: port)
    }

    private static func parsePort(_ s: String, _ whole: String) throws -> Int {
        guard let p = Int(s), (1...65535).contains(p) else { throw HardenedError("'\(whole)': bad port") }
        return p
    }

    var isName: Bool { range == nil }

    var description: String {
        let h: String
        if let r = range {
            let single = r.prefix == r.base.bytes.count * 8
            let text = single ? r.base.description : r.description
            h = (!r.base.isV4 && port != nil) ? "[\(text)]" : text
        } else {
            h = host
        }
        return port.map { "\(h):\($0)" } ?? h
    }

    /// Text for a CLAUDE_LAN_ALLOW entry.
    var configText: String { description }
}

/// Resolves host names on this Mac (outside the sandbox).
enum Resolver {
    static func resolve(_ host: String, port: Int = 0) -> [IPAddr] {
        if let a = IPAddr(host) { return [a] }
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        #if canImport(Darwin)
        hints.ai_socktype = SOCK_STREAM
        #else
        hints.ai_socktype = Int32(SOCK_STREAM.rawValue)
        #endif
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, port > 0 ? String(port) : nil, &hints, &res) == 0, let first = res else { return [] }
        defer { freeaddrinfo(res) }
        var out: [IPAddr] = []
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let ai = cur {
            if let sa = ai.pointee.ai_addr, let a = LocalNetworkInfo.ipAddr(from: sa), !out.contains(a) {
                out.append(a)
            }
            cur = ai.pointee.ai_next
        }
        return out
    }
}

/// A permission to reach a local destination.
struct Grant: CustomStringConvertible {
    enum Lifetime: Equatable {
        case until(Date)
        case untilQuit
        case always
    }
    let id: Int
    let target: NetTarget
    /// For names: the addresses the name had when the grant was made, plus
    /// any it resolved to later in a request for that name.
    var addresses: Set<IPAddr>
    let lifetime: Lifetime
    let created: Date

    func matches(_ a: IPAddr, port: Int, requestedName: String?) -> Bool {
        if let p = target.port, p != port { return false }
        if let r = target.range {
            return r.contains(a) || (a.embeddedV4.map { r.contains($0) } ?? false)
        }
        if let n = requestedName, n.lowercased() == target.host { return true }
        return addresses.contains(a)
    }

    func expired(_ now: Date = Date()) -> Bool {
        if case .until(let d) = lifetime { return now >= d }
        return false
    }

    var lifetimeText: String {
        switch lifetime {
        case .always: return "always"
        case .untilQuit: return "until Claude quits"
        case .until(let d):
            let mins = max(0, Int(d.timeIntervalSinceNow / 60.0 + 0.5))
            return mins >= 60 ? "\(mins / 60) h \(mins % 60) min left" : "\(mins) min left"
        }
    }

    var description: String { "\(target) (\(lifetimeText))" }
}

/// A recently blocked attempt, shown in the menu and the status window.
struct BlockedAttempt {
    let address: IPAddr
    let port: Int
    let name: String?
    let addressClass: AddressClass
    let time: Date
    var target: String { (name.map { "\($0) (\(address))" } ?? address.hostText) + ":\(port)" }
    var grantText: String { (name ?? address.hostText) + ":\(port)" }
}

/// The network rules of one sandbox session. Thread-safe.
final class NetPolicy {
    let mode: NetworkMode
    private var local: LocalNetworkInfo
    private var grants: [Grant] = []
    private var nextID = 1
    private var blocked: [BlockedAttempt] = []
    private let lock = NSLock()
    /// Lets the proxy accept connections to servers started inside the
    /// sandbox (development servers of Claude Code). Set by the launcher.
    var isSandboxListener: ((IPAddr, Int) -> Bool)?

    init(mode: NetworkMode, local: LocalNetworkInfo = LocalNetworkInfo.current()) {
        self.mode = mode
        self.local = local
    }

    func refreshLocalNetwork() {
        let info = LocalNetworkInfo.current()
        lock.lock(); defer { lock.unlock() }
        // Addresses this Mac had at any time while the sandbox runs stay
        // blocked: a VPN that disconnects does not make its address public.
        local.ownAddresses.formUnion(info.ownAddresses)
        for s in info.subnets where !local.subnets.contains(s) { local.subnets.append(s) }
    }

    var localInfo: LocalNetworkInfo {
        lock.lock(); defer { lock.unlock() }
        return local
    }

    enum Verdict: Equatable {
        case allowed
        case allowedByGrant(Int)
        case blocked(AddressClass)
    }

    /// Whether one resolved address may be reached.
    func verdict(for a: IPAddr, port: Int, name: String?) -> Verdict {
        lock.lock()
        grants.removeAll { $0.expired() }
        let cls = local.classify(a)
        let grant = grants.first { $0.matches(a, port: port, requestedName: name) }
        lock.unlock()
        if let g = grant { return .allowedByGrant(g.id) }
        switch mode {
        case .host:
            return .allowed
        case .none:
            return .blocked(cls)
        case .internet:
            if cls == .publicInternet { return .allowed }
        case .lan:
            switch cls {
            case .publicInternet, .privateNet, .localSubnet, .linkLocal: return .allowed
            default: break
            }
        }
        if (cls == .loopback || cls == .thisMac), let f = isSandboxListener, f(a, port) {
            return .allowed
        }
        return .blocked(cls)
    }

    @discardableResult
    func addGrant(target: NetTarget, lifetime: Grant.Lifetime) -> Grant {
        var addrs = Set<IPAddr>()
        if target.isName { addrs = Set(Resolver.resolve(target.host)) }
        lock.lock(); defer { lock.unlock() }
        let g = Grant(id: nextID, target: target, addresses: addrs, lifetime: lifetime, created: Date())
        nextID += 1
        grants.append(g)
        blocked.removeAll { b in g.matches(b.address, port: b.port, requestedName: b.name) }
        return g
    }

    /// Remembers an address a granted name resolved to in a request.
    func noteResolution(grantID: Int, address: IPAddr) {
        lock.lock(); defer { lock.unlock() }
        if let i = grants.firstIndex(where: { $0.id == grantID }) { grants[i].addresses.insert(address) }
    }

    /// Removes grants; returns the removed ones (so their connections can be cut).
    func revoke(where predicate: (Grant) -> Bool) -> [Grant] {
        lock.lock(); defer { lock.unlock() }
        let removed = grants.filter(predicate)
        grants.removeAll(where: predicate)
        return removed
    }

    func activeGrants() -> [Grant] {
        lock.lock(); defer { lock.unlock() }
        grants.removeAll { $0.expired() }
        return grants
    }

    func isGrantActive(_ id: Int) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return grants.contains { $0.id == id && !$0.expired() }
    }

    func recordBlocked(_ b: BlockedAttempt) {
        lock.lock(); defer { lock.unlock() }
        blocked.removeAll { $0.address == b.address && $0.port == b.port }
        blocked.insert(b, at: 0)
        if blocked.count > 20 { blocked.removeLast(blocked.count - 20) }
    }

    func recentlyBlocked() -> [BlockedAttempt] {
        lock.lock(); defer { lock.unlock() }
        return blocked
    }
}

/// Parses durations such as 15m, 1h, 8h, 90s, 2h30m.
enum Durations {
    static func parse(_ s: String) -> TimeInterval? {
        var total: TimeInterval = 0
        var num = ""
        var any = false
        for ch in s.lowercased() {
            if ch.isNumber { num.append(ch); continue }
            guard let n = Double(num) else { return nil }
            switch ch {
            case "s": total += n
            case "m": total += n * 60
            case "h": total += n * 3600
            case "d": total += n * 86400
            default: return nil
            }
            num = ""
            any = true
        }
        if !num.isEmpty {
            guard let n = Double(num) else { return nil }
            total += n * 60   // a bare number means minutes
            any = true
        }
        return any && total > 0 ? total : nil
    }
}
