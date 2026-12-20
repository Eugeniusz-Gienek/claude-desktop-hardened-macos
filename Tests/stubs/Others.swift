// Stand-ins for ServiceManagement, UniformTypeIdentifiers and CryptoKit on
// Linux (type checking only). Each file is built as its own module by
// scripts/typecheck-linux.sh; the MODULE markers say which.
// SPDX-License-Identifier: GPL-2.0-or-later

// MODULE ServiceManagement
import Foundation
public final class SMAppService {
    public enum Status { case notRegistered, enabled, requiresApproval, notFound }
    public static let mainApp = SMAppService()
    public var status: Status { .notRegistered }
    public func register() throws {}
    public func unregister() throws {}
}

// MODULE UniformTypeIdentifiers
import AppKit
public typealias UTType = UTTypeStub

// MODULE CryptoKit
import Foundation
public struct SHA256Digest: Sequence {
    public func makeIterator() -> Array<UInt8>.Iterator { [UInt8]().makeIterator() }
}
public enum SHA256 {
    public static func hash<D: DataProtocol>(data: D) -> SHA256Digest { SHA256Digest() }
}
