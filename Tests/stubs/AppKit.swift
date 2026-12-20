// Stand-in for the parts of AppKit that Claude Hardened uses, so that the app
// sources can be type-checked on Linux (scripts/typecheck-linux.sh). Nothing
// here runs; the shapes follow Apple's declarations. The real build happens on
// macOS (scripts/build-app.sh).
// SPDX-License-Identifier: GPL-2.0-or-later

@_exported import Foundation
@_exported import FoundationNetworking
@_exported import Dispatch
@_exported import Glibc

public struct Selector { public init(_ s: String) {} }

public enum NSTextAlignment { case left, right, center, natural }
public enum NSUserInterfaceLayoutOrientation { case horizontal, vertical }

open class NSResponder: NSObject {}

open class NSLayoutConstraint: NSObject {
    public enum Attribute { case leading, trailing, top, bottom, centerX, centerY }
    public var isActive = false
    public static func activate(_ c: [NSLayoutConstraint]) {}
}
open class NSLayoutAnchor<T>: NSObject {
    public func constraint(equalTo: NSLayoutAnchor<T>, constant: CGFloat = 0) -> NSLayoutConstraint { NSLayoutConstraint() }
}
open class NSLayoutXAxisAnchor: NSLayoutAnchor<NSLayoutXAxisAnchor> {}
open class NSLayoutYAxisAnchor: NSLayoutAnchor<NSLayoutYAxisAnchor> {}
open class NSLayoutDimension: NSLayoutAnchor<NSLayoutDimension> {
    public func constraint(greaterThanOrEqualToConstant c: CGFloat) -> NSLayoutConstraint { NSLayoutConstraint() }
    public func constraint(equalToConstant c: CGFloat) -> NSLayoutConstraint { NSLayoutConstraint() }
}

open class NSView: NSResponder {
    public var frame = NSRect.zero
    public var translatesAutoresizingMaskIntoConstraints = true
    public var toolTip: String?
    public let leadingAnchor = NSLayoutXAxisAnchor()
    public let trailingAnchor = NSLayoutXAxisAnchor()
    public let topAnchor = NSLayoutYAxisAnchor()
    public let bottomAnchor = NSLayoutYAxisAnchor()
    public let widthAnchor = NSLayoutDimension()
    public let heightAnchor = NSLayoutDimension()
    public override init() {}
    public init(frame: NSRect) { self.frame = frame }
    public func addSubview(_ v: NSView) {}
}

open class NSFont: NSObject {
    public struct Weight { public static let regular = Weight(); public static let bold = Weight() }
    public static func monospacedSystemFont(ofSize: CGFloat, weight: Weight) -> NSFont { NSFont() }
    public static func boldSystemFont(ofSize: CGFloat) -> NSFont { NSFont() }
    public static func systemFont(ofSize: CGFloat) -> NSFont { NSFont() }
    public static var systemFontSize: CGFloat { 13 }
    public static var smallSystemFontSize: CGFloat { 11 }
}

open class NSColor: NSObject {
    public static var secondaryLabelColor: NSColor { NSColor() }
    public static var systemYellow: NSColor { NSColor() }
    public static var systemGreen: NSColor { NSColor() }
}

open class NSControl: NSView {
    public struct StateValue: Equatable { let v: Int; public static let on = StateValue(v: 1); public static let off = StateValue(v: 0) }
    public weak var target: AnyObject?
    public var action: Selector?
    public var isEnabled = true
    public var stringValue = ""
    public var alignment = NSTextAlignment.natural
    public var font: NSFont?
}

open class NSTextField: NSControl {
    public var placeholderString: String?
    public var textColor: NSColor?
    public var preferredMaxLayoutWidth: CGFloat = 0
    public convenience init(wrappingLabelWithString s: String) { self.init(frame: .zero) }
    public convenience init(labelWithString s: String) { self.init(frame: .zero) }
    public convenience init(string s: String) { self.init(frame: .zero) }
}

open class NSButton: NSControl {
    public enum BezelStyle { case rounded }
    public var title = ""
    public var bezelStyle = BezelStyle.rounded
    public var keyEquivalent = ""
    public var image: NSImage?
}
open class NSStatusBarButton: NSButton {}

open class NSPopUpButton: NSButton {
    public init(frame: NSRect, pullsDown: Bool) { super.init(frame: frame) }
    public func addItems(withTitles: [String]) {}
    public func selectItem(at: Int) {}
    public var indexOfSelectedItem: Int { 0 }
}

open class NSScrollView: NSView {
    public var documentView: NSView?
}

open class NSTextView: NSView {
    public var string = ""
    public var isEditable = true
    public var font: NSFont?
    public static func scrollableTextView() -> NSScrollView { NSScrollView() }
}

open class NSStackView: NSView {
    public var orientation = NSUserInterfaceLayoutOrientation.horizontal
    public var alignment = NSLayoutConstraint.Attribute.leading
    public var spacing: CGFloat = 8
    public var views: [NSView] = []
    public convenience init(views: [NSView]) { self.init(frame: .zero) }
}

public protocol NSWindowDelegate: NSObjectProtocol {}
extension NSWindowDelegate { public func windowWillClose(_ notification: Notification) {} }

open class NSWindow: NSResponder {
    public struct StyleMask: OptionSet {
        public let rawValue: UInt
        public init(rawValue: UInt) { self.rawValue = rawValue }
        public static let titled = StyleMask(rawValue: 1), closable = StyleMask(rawValue: 2)
        public static let miniaturizable = StyleMask(rawValue: 4), resizable = StyleMask(rawValue: 8)
        public static let utilityWindow = StyleMask(rawValue: 16), nonactivatingPanel = StyleMask(rawValue: 128)
    }
    public enum BackingStoreType { case buffered }
    public struct Level { public static let floating = Level(), normal = Level() }
    public var title = ""
    public var contentView: NSView?
    public var isReleasedWhenClosed = true
    public weak var delegate: NSWindowDelegate?
    public var level = Level.normal
    public var frame = NSRect.zero
    public init(contentRect: NSRect, styleMask: StyleMask, backing: BackingStoreType, defer flag: Bool) {}
    public func center() {}
    public func makeKeyAndOrderFront(_ sender: Any?) {}
    public func close() {}
    public func orderOut(_ sender: Any?) {}
    public func orderFrontRegardless() {}
    public func setFrameOrigin(_ p: NSPoint) {}
    public func layoutIfNeeded() {}
}

open class NSPanel: NSWindow {
    public var isFloatingPanel = false
    public var hidesOnDeactivate = true
    public var becomesKeyOnlyIfNeeded = false
}

open class NSSavePanel: NSPanel {
    public var canCreateDirectories = false
    public var prompt: String! = ""
    public var message: String! = ""
    public var url: URL?
    public init() { super.init(contentRect: .zero, styleMask: [], backing: .buffered, defer: false) }
    public func runModal() -> NSApplication.ModalResponse { .OK }
}
open class NSOpenPanel: NSSavePanel {
    public var canChooseFiles = true
    public var canChooseDirectories = false
    public var allowsMultipleSelection = false
    public var urls: [URL] = []
}

open class NSScreen: NSObject {
    public static var main: NSScreen? { nil }
    public var visibleFrame = NSRect.zero
}

public protocol NSMenuDelegate: NSObjectProtocol {}

open class NSMenuItem: NSObject {
    public weak var target: AnyObject?
    public var action: Selector?
    public var representedObject: Any?
    public var isEnabled = true
    public var state = NSControl.StateValue.off
    public var submenu: NSMenu?
    public init(title: String, action: Selector?, keyEquivalent: String) {}
    public static func separator() -> NSMenuItem { NSMenuItem(title: "", action: nil, keyEquivalent: "") }
}

open class NSMenu: NSObject {
    public weak var delegate: NSMenuDelegate?
    public var autoenablesItems = true
    public override init() {}
    public func addItem(_ item: NSMenuItem) {}
    public func removeAllItems() {}
}

open class NSImage: NSObject {
    public class SymbolConfiguration: NSObject {
        public init(pointSize: CGFloat, weight: NSFont.Weight) {}
        public init(paletteColors: [NSColor]) {}
        public func applying(_ c: SymbolConfiguration) -> SymbolConfiguration { self }
    }
    public var isTemplate = false
    public init?(systemSymbolName: String, accessibilityDescription: String?) {}
    public func withSymbolConfiguration(_ c: SymbolConfiguration) -> NSImage? { self }
}

open class NSStatusItem: NSObject {
    public static let variableLength: CGFloat = -1
    public var button: NSStatusBarButton?
    public var menu: NSMenu?
}
open class NSStatusBar: NSObject {
    public static var system: NSStatusBar { NSStatusBar() }
    public func statusItem(withLength: CGFloat) -> NSStatusItem { NSStatusItem() }
}

open class NSAlert: NSObject {
    public enum Style { case warning, informational, critical }
    public var messageText = ""
    public var informativeText = ""
    public var alertStyle = Style.warning
    public var accessoryView: NSView?
    @discardableResult public func addButton(withTitle: String) -> NSButton { NSButton() }
    public func runModal() -> NSApplication.ModalResponse { .alertFirstButtonReturn }
}

public protocol NSApplicationDelegate: NSObjectProtocol {}

open class NSApplication: NSResponder {
    public struct ModalResponse: Equatable {
        public let rawValue: Int
        public static let alertFirstButtonReturn = ModalResponse(rawValue: 1000), OK = ModalResponse(rawValue: 1)
    }
    public enum ActivationPolicy { case regular, accessory, prohibited }
    public struct ActivationOptions: OptionSet {
        public let rawValue: UInt
        public init(rawValue: UInt) { self.rawValue = rawValue }
        public static let activateIgnoringOtherApps = ActivationOptions(rawValue: 2)
    }
    public static var shared: NSApplication { NSApplication() }
    public weak var delegate: NSApplicationDelegate?
    @discardableResult public func setActivationPolicy(_ p: ActivationPolicy) -> Bool { true }
    public func run() {}
    public func terminate(_ sender: Any?) {}
    public func activate(ignoringOtherApps: Bool) {}
    public func activate() {}
}
public var NSApp: NSApplication! = NSApplication.shared

open class NSRunningApplication: NSObject {
    public init?(processIdentifier: pid_t) {}
    public class func runningApplications(withBundleIdentifier: String) -> [NSRunningApplication] { [] }
    public var processIdentifier: pid_t { 0 }
    public var isTerminated: Bool { false }
    public var isFinishedLaunching: Bool { true }
    @discardableResult public func terminate() -> Bool { true }
    @discardableResult public func forceTerminate() -> Bool { true }
    public func activate(options: NSApplication.ActivationOptions = []) -> Bool { true }
}

open class NSPasteboard: NSObject {
    public struct PasteboardType { public static let string = PasteboardType() }
    public static var general: NSPasteboard { NSPasteboard() }
    public func string(forType: PasteboardType) -> String? { nil }
}

open class NSWorkspace: NSObject {
    open class OpenConfiguration: NSObject {
        public var activates = true
        public override init() {}
    }
    public static var shared: NSWorkspace { NSWorkspace() }
    @discardableResult public func open(_ url: URL) -> Bool { true }
    public func open(_ urls: [URL], withApplicationAt: URL, configuration: OpenConfiguration,
                     completionHandler: ((NSRunningApplication?, Error?) -> Void)? = nil) {}
    public func urlForApplication(toOpen url: URL) -> URL? { nil }
    public func urlForApplication(toOpen type: UTTypeStub) -> URL? { nil }
    public func setDefaultApplication(at: URL, toOpenURLsWithScheme: String, completionHandler: ((Error?) -> Void)? = nil) {}
    public func activateFileViewerSelecting(_ urls: [URL]) {}
}

/// UTType lives in UniformTypeIdentifiers; the stub module re-exports this.
public struct UTTypeStub { public static let plainText = UTTypeStub() }

extension DispatchSource {
    public struct ProcessEvent: OptionSet {
        public let rawValue: UInt
        public init(rawValue: UInt) { self.rawValue = rawValue }
        public static let exit = ProcessEvent(rawValue: 1)
    }
    public static func makeProcessSource(identifier: pid_t, eventMask: ProcessEvent, queue: DispatchQueue? = nil) -> DispatchSourceProcess {
        fatalError("stub")
    }
}
public protocol DispatchSourceProcess: DispatchSourceProtocol {}
