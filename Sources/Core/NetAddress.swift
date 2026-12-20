// Claude Hardened - IP addresses and address ranges.
// SPDX-License-Identifier: GPL-2.0-or-later

import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// An IPv4 (4 bytes) or IPv6 (16 bytes) address.
struct IPAddr: Hashable, CustomStringConvertible, Codable {
    let bytes: [UInt8]

    var isV4: Bool { bytes.count == 4 }

    init(bytes: [UInt8]) {
        precondition(bytes.count == 4 || bytes.count == 16)
        self.bytes = bytes
    }

    /// Parses "192.0.2.1", "2001:db8::1", "[2001:db8::1]" or "fe80::1%en0".
    init?(_ text: String) {
        var s = text
        if s.hasPrefix("[") && s.hasSuffix("]") { s = String(s.dropFirst().dropLast()) }
        if let pct = s.firstIndex(of: "%") { s = String(s[..<pct]) }
        var v4 = in_addr()
        if inet_pton(AF_INET, s, &v4) == 1 {
            self.bytes = withUnsafeBytes(of: &v4) { Array($0) }
            return
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, s, &v6) == 1 {
            self.bytes = withUnsafeBytes(of: &v6) { Array($0) }
            return
        }
        return nil
    }

    var description: String {
        var buf = [CChar](repeating: 0, count: 64)
        var b = bytes
        let ok: Bool = b.withUnsafeMutableBytes { raw -> Bool in
            inet_ntop(isV4 ? AF_INET : AF_INET6, raw.baseAddress, &buf, socklen_t(buf.count)) != nil
        }
        return ok ? String(cString: buf) : "?"
    }

    /// For use in host:port text: IPv6 in brackets.
    var hostText: String { isV4 ? description : "[\(description)]" }

    /// The IPv4 address inside an IPv4-mapped (::ffff:a.b.c.d), NAT64
    /// (64:ff9b::a.b.c.d) or 6to4 (2002:aabb:ccdd::) address.
    var embeddedV4: IPAddr? {
        guard bytes.count == 16 else { return nil }
        if bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xff && bytes[11] == 0xff {
            return IPAddr(bytes: Array(bytes[12..<16]))
        }
        if bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xff && bytes[3] == 0x9b
            && bytes[4..<12].allSatisfy({ $0 == 0 }) {
            return IPAddr(bytes: Array(bytes[12..<16]))
        }
        if bytes[0] == 0x20 && bytes[1] == 0x02 {
            return IPAddr(bytes: Array(bytes[2..<6]))
        }
        return nil
    }
}

/// An address range such as 10.0.0.0/8 or fc00::/7.
struct CIDR: Hashable, CustomStringConvertible, Codable {
    let base: IPAddr
    let prefix: Int

    init?(_ text: String) {
        let parts = text.split(separator: "/", maxSplits: 1).map(String.init)
        guard let a = IPAddr(parts[0]) else { return nil }
        let maxBits = a.bytes.count * 8
        var p = maxBits
        if parts.count == 2 {
            guard let v = Int(parts[1]), v >= 0, v <= maxBits else { return nil }
            p = v
        }
        self.init(base: a, prefix: p)
    }

    init(base: IPAddr, prefix: Int) {
        // Host bits are cleared, so 192.168.1.7/24 means 192.168.1.0/24.
        var b = base.bytes
        for i in 0..<b.count {
            let bitsHere = max(0, min(8, prefix - i * 8))
            b[i] &= bitsHere == 0 ? 0 : UInt8(truncatingIfNeeded: 0xff << (8 - bitsHere))
        }
        self.base = IPAddr(bytes: b)
        self.prefix = prefix
    }

    func contains(_ a: IPAddr) -> Bool {
        guard a.bytes.count == base.bytes.count else { return false }
        var bits = prefix
        for i in 0..<a.bytes.count {
            if bits <= 0 { return true }
            let take = min(8, bits)
            let mask = UInt8(truncatingIfNeeded: 0xff << (8 - take))
            if (a.bytes[i] & mask) != (base.bytes[i] & mask) { return false }
            bits -= take
        }
        return true
    }

    var description: String { "\(base)/\(prefix)" }
}

/// What kind of destination an address is, from the point of view of the
/// sandbox's network rules.
enum AddressClass: String {
    case publicInternet = "internet"
    case loopback = "this Mac (loopback)"
    case thisMac = "this Mac"
    case privateNet = "private network"
    case localSubnet = "local network"
    case linkLocal = "link-local"
    case multicast = "multicast"
    case reserved = "reserved"
}

enum AddressRanges {
    static let v4: [(CIDR, AddressClass)] = table([
        ("0.0.0.0/8", .reserved),
        ("10.0.0.0/8", .privateNet),
        ("100.64.0.0/10", .privateNet),
        ("127.0.0.0/8", .loopback),
        ("169.254.0.0/16", .linkLocal),
        ("172.16.0.0/12", .privateNet),
        ("192.0.0.0/24", .reserved),
        ("192.0.2.0/24", .reserved),
        ("192.88.99.0/24", .reserved),
        ("192.168.0.0/16", .privateNet),
        ("198.18.0.0/15", .reserved),
        ("198.51.100.0/24", .reserved),
        ("203.0.113.0/24", .reserved),
        ("224.0.0.0/4", .multicast),
        ("240.0.0.0/4", .reserved),
    ])

    static let v6: [(CIDR, AddressClass)] = table([
        ("::/128", .reserved),
        ("::1/128", .loopback),
        ("64:ff9b:1::/48", .privateNet),
        ("100::/64", .reserved),
        ("2001::/23", .reserved),
        ("2001:db8::/32", .reserved),
        ("fc00::/7", .privateNet),
        ("fe80::/10", .linkLocal),
        ("fec0::/10", .privateNet),
        ("ff00::/8", .multicast),
    ])

    private static func table(_ rows: [(String, AddressClass)]) -> [(CIDR, AddressClass)] {
        return rows.map { (CIDR($0.0)!, $0.1) }
    }

    static let globalUnicastV6 = CIDR("2000::/3")!

    /// The static class of an address (without this Mac's own addresses and
    /// subnets, see LocalNetworkInfo).
    static func classify(_ a: IPAddr) -> AddressClass {
        if let inner = a.embeddedV4 {
            // ::ffff:10.0.0.1 is 10.0.0.1. A 6to4 address of a public IPv4
            // address stays a (deprecated) public address.
            let c = classify(inner)
            if a.bytes[0] == 0x20 && a.bytes[1] == 0x02 && c == .publicInternet { return .publicInternet }
            return c
        }
        if a.isV4 {
            for (r, c) in v4 where r.contains(a) { return c }
            return .publicInternet
        }
        for (r, c) in v6 where r.contains(a) { return c }
        return globalUnicastV6.contains(a) ? .publicInternet : .reserved
    }
}

/// This Mac's own addresses and the subnets it is directly connected to,
/// read when the sandbox starts and refreshed while it runs.
struct LocalNetworkInfo {
    var ownAddresses: Set<IPAddr> = []
    var subnets: [CIDR] = []

    static func current() -> LocalNetworkInfo {
        var info = LocalNetworkInfo()
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return info }
        defer { freeifaddrs(ifap) }
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let p = cur {
            defer { cur = p.pointee.ifa_next }
            guard let sa = p.pointee.ifa_addr else { continue }
            guard let addr = ipAddr(from: sa) else { continue }
            info.ownAddresses.insert(addr)
            if let nm = p.pointee.ifa_netmask, let mask = ipAddr(from: nm, family: Int32(sa.pointee.sa_family)) {
                let bits = mask.bytes.reduce(0) { $0 + $1.nonzeroBitCount }
                // Point-to-point links (VPN tunnels with /32 or /128) are not
                // a subnet of their own; the address itself is already covered.
                if bits > 0 && bits < mask.bytes.count * 8 {
                    info.subnets.append(CIDR(base: addr, prefix: bits))
                }
            }
        }
        return info
    }

    static func ipAddr(from sa: UnsafeMutablePointer<sockaddr>, family: Int32? = nil) -> IPAddr? {
        let fam = family ?? Int32(sa.pointee.sa_family)
        if fam == AF_INET {
            return sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                var a = sin.pointee.sin_addr
                return IPAddr(bytes: withUnsafeBytes(of: &a) { Array($0) })
            }
        }
        if fam == AF_INET6 {
            return sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                var a = sin6.pointee.sin6_addr
                return IPAddr(bytes: withUnsafeBytes(of: &a) { Array($0) })
            }
        }
        return nil
    }

    func isOwn(_ a: IPAddr) -> Bool {
        if ownAddresses.contains(a) { return true }
        if let v4 = a.embeddedV4, ownAddresses.contains(v4) { return true }
        return false
    }

    func inLocalSubnet(_ a: IPAddr) -> Bool {
        let probe = a.embeddedV4 ?? a
        return subnets.contains { $0.contains(probe) }
    }

    /// The full class, including this Mac's addresses and subnets.
    func classify(_ a: IPAddr) -> AddressClass {
        let c = AddressRanges.classify(a)
        if c == .loopback { return .loopback }
        if isOwn(a) { return .thisMac }
        if c == .publicInternet && inLocalSubnet(a) { return .localSubnet }
        return c
    }
}
