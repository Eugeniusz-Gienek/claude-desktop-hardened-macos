// Claude Hardened - servers of programs in the sandbox.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// macOS's sandbox cannot limit the address a server listens on: its
// "localhost" rule also matches "all addresses" (0.0.0.0 and ::), so a
// server in the sandbox that listens on all addresses can be reached from
// other computers on the network. The launcher therefore looks at the
// servers of the programs in the sandbox and acts on the ones that listen
// on more than this Mac's own loopback address (CLAUDE_NETWORK_SERVERS).

import Foundation

struct Listener: Hashable {
    let pid: Int32
    let port: Int
    /// The local address of the listening socket.
    let address: IPAddr

    /// Only programs on this Mac can connect: the server listens on a
    /// loopback address (127.0.0.0/8, ::1, ::ffff:127.0.0.1).
    var localOnly: Bool { AddressRanges.classify(address) == .loopback }

    /// "all addresses" for 0.0.0.0 and ::, otherwise the address itself.
    var addressText: String {
        address.bytes.allSatisfy { $0 == 0 } ? "all addresses" : address.description
    }

    /// From the shim's family (4 or 6) and address bytes.
    init?(pid: Int32, port: Int, family: Int, bytes: [UInt8]) {
        switch family {
        case 4 where bytes.count >= 4: address = IPAddr(bytes: Array(bytes[0..<4]))
        case 6 where bytes.count >= 16: address = IPAddr(bytes: Array(bytes[0..<16]))
        default: return nil
        }
        self.pid = pid
        self.port = port
    }

    init(pid: Int32, port: Int, address: IPAddr) {
        self.pid = pid
        self.port = port
        self.address = address
    }
}

/// Decides, scan by scan, which servers to report: a server must be seen in
/// two scans in a row (test suites start and stop servers within moments),
/// and each program and port is reported once per session.
struct ListenerTracker {
    struct Key: Hashable {
        let program: String
        let port: Int
    }

    private var seenOnce: Set<Listener> = []
    private(set) var reported: Set<Key> = []

    /// Returns the network listeners to act on now. `program` names the
    /// executable of a process (for "once per program and port").
    mutating func update(_ current: [Listener], program: (Int32) -> String) -> [Listener] {
        let network = Set(current.filter { !$0.localOnly })
        var due: [Listener] = []
        for l in network where seenOnce.contains(l) {
            let key = Key(program: program(l.pid), port: l.port)
            if !reported.contains(key) {
                reported.insert(key)
                due.append(l)
            }
        }
        seenOnce = network
        return due.sorted { ($0.pid, $0.port) < ($1.pid, $1.port) }
    }

    /// Forgets a report, so the same program and port is reported again.
    mutating func forget(program: String, port: Int) {
        reported.remove(Key(program: program, port: port))
    }
}
