// Claude Hardened - windows, prompts and small AppKit helpers.
// SPDX-License-Identifier: GPL-2.0-or-later

import AppKit

/// A menu item or button target that runs a closure.
final class ActionTarget: NSObject {
    let handler: () -> Void
    init(_ handler: @escaping () -> Void) { self.handler = handler }
    @objc func fire(_ sender: Any?) { handler() }
}

extension NSMenu {
    @discardableResult
    func add(_ title: String, enabled: Bool = true, state: NSControl.StateValue = .off,
             _ handler: (() -> Void)? = nil) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        if let h = handler, enabled {
            let t = ActionTarget(h)
            item.target = t
            item.action = #selector(ActionTarget.fire(_:))
            item.representedObject = t   // keeps the target alive
        }
        item.isEnabled = enabled && handler != nil
        item.state = state
        addItem(item)
        return item
    }

    func addHeader(_ title: String) {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        addItem(item)
    }
}

final class ClosureButton: NSButton {
    private var actionTarget: ActionTarget?
    convenience init(_ title: String, _ handler: @escaping () -> Void) {
        self.init(frame: .zero)
        self.title = title
        bezelStyle = .rounded
        let t = ActionTarget(handler)
        actionTarget = t
        target = t
        action = #selector(ActionTarget.fire(_:))
    }
}

enum UI {
    static func activate() {
        if #available(macOS 14.0, *) { NSApp.activate() } else { NSApp.activate(ignoringOtherApps: true) }
    }

    /// A modal alert; returns the index of the button pressed (0 = first).
    @discardableResult
    static func alert(_ title: String, _ text: String, buttons: [String] = ["OK"], style: NSAlert.Style = .warning,
                      details: String? = nil) -> Int {
        activate()
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        a.alertStyle = style
        for b in buttons { a.addButton(withTitle: b) }
        if let d = details {
            let scroll = NSTextView.scrollableTextView()
            scroll.frame = NSRect(x: 0, y: 0, width: 520, height: 220)
            if let tv = scroll.documentView as? NSTextView {
                tv.string = d
                tv.isEditable = false
                tv.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
            }
            a.accessoryView = scroll
        }
        let r = a.runModal()
        return r.rawValue - NSApplication.ModalResponse.alertFirstButtonReturn.rawValue
    }

    static func label(_ text: String, bold: Bool = false, small: Bool = false) -> NSTextField {
        let l = NSTextField(wrappingLabelWithString: text)
        if bold { l.font = NSFont.boldSystemFont(ofSize: NSFont.systemFontSize) }
        if small { l.font = NSFont.systemFont(ofSize: NSFont.smallSystemFontSize); l.textColor = .secondaryLabelColor }
        l.preferredMaxLayoutWidth = 420
        return l
    }

    static func vstack(_ views: [NSView], spacing: CGFloat = 10) -> NSStackView {
        let s = NSStackView(views: views)
        s.orientation = .vertical
        s.alignment = .leading
        s.spacing = spacing
        return s
    }

    static func hstack(_ views: [NSView], spacing: CGFloat = 8) -> NSStackView {
        let s = NSStackView(views: views)
        s.orientation = .horizontal
        s.spacing = spacing
        return s
    }

    /// Puts a view into a window's content with margins.
    static func install(_ view: NSView, in window: NSWindow, margin: CGFloat = 18) {
        let content = NSView()
        view.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(view)
        NSLayoutConstraint.activate([
            view.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: margin),
            view.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -margin),
            view.topAnchor.constraint(equalTo: content.topAnchor, constant: margin),
            view.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -margin),
        ])
        window.contentView = content
    }
}

/// A small floating panel at the top right of the screen: "Claude tried to
/// reach ..." with Review... and Deny. It does not take the focus away from
/// what you are doing, and only this app can press its buttons.
final class PromptPanel: NSObject, NSWindowDelegate {
    private static var open: [PromptPanel] = []
    static var count: Int { open.count }

    private let panel: NSPanel
    private var timer: Timer?
    private var answered = false
    private let timeout: TimeInterval
    private let onReview: () -> Void
    private let onDeny: (_ unanswered: Bool) -> Void

    init(title: String, message: String, reviewTitle: String = "Review…", denyTitle: String = "Deny",
         timeout: TimeInterval = 60,
         onReview: @escaping () -> Void, onDeny: @escaping (_ unanswered: Bool) -> Void) {
        self.timeout = timeout
        self.onReview = onReview
        self.onDeny = onDeny
        panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 380, height: 120),
                        styleMask: [.titled, .nonactivatingPanel, .utilityWindow, .closable],
                        backing: .buffered, defer: false)
        super.init()
        panel.title = title
        panel.level = .floating
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.becomesKeyOnlyIfNeeded = true
        panel.isReleasedWhenClosed = false
        panel.delegate = self
        let review = ClosureButton(reviewTitle) { [weak self] in self?.finish(review: true) }
        let deny = ClosureButton(denyTitle) { [weak self] in self?.finish(review: false) }
        review.keyEquivalent = "\r"
        let buttons = UI.hstack([deny, review])
        let stack = UI.vstack([UI.label(message), buttons])
        stack.alignment = .trailing
        (stack.views.first as? NSTextField)?.alignment = .left
        UI.install(stack, in: panel, margin: 14)
    }

    func show() {
        PromptPanel.open.append(self)
        panel.layoutIfNeeded()
        if let screen = NSScreen.main {
            let f = screen.visibleFrame
            let size = panel.frame.size
            let offset = CGFloat(PromptPanel.open.count - 1) * (size.height + 10)
            panel.setFrameOrigin(NSPoint(x: f.maxX - size.width - 16, y: f.maxY - size.height - 16 - offset))
        }
        panel.orderFrontRegardless()
        // Unanswered: counts as "no" for a minute.
        timer = Timer.scheduledTimer(withTimeInterval: timeout, repeats: false) { [weak self] _ in
            self?.finish(review: false, unanswered: true)
        }
    }

    private func finish(review: Bool, unanswered: Bool = false) {
        guard !answered else { return }
        answered = true
        timer?.invalidate()
        panel.orderOut(nil)
        PromptPanel.open.removeAll { $0 === self }
        if review { onReview() } else { onDeny(unanswered) }
    }

    func windowWillClose(_ notification: Notification) {
        finish(review: false, unanswered: true)
    }
}

/// Allow a local server or device: the destination, how long, Allow.
final class GrantWindow: NSObject, NSWindowDelegate {
    private static var current: GrantWindow?
    private let window: NSWindow
    private let field: NSTextField
    private let duration: NSPopUpButton
    private let onAllow: (String, Int) -> Void

    static let durations = ["15 minutes", "1 hour", "8 hours", "Until Claude quits", "Always"]

    static func show(target: String, explanation: String, onAllow: @escaping (String, Int) -> Void) {
        current?.window.close()
        let w = GrantWindow(target: target, explanation: explanation, onAllow: onAllow)
        current = w
        UI.activate()
        w.window.center()
        w.window.makeKeyAndOrderFront(nil)
    }

    private init(target: String, explanation: String, onAllow: @escaping (String, Int) -> Void) {
        self.onAllow = onAllow
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 460, height: 200),
                          styleMask: [.titled, .closable], backing: .buffered, defer: false)
        field = NSTextField(string: target)
        field.placeholderString = "nas.lan:8080, 192.168.1.40, 10.20.0.0/16:3128"
        duration = NSPopUpButton(frame: .zero, pullsDown: false)
        duration.addItems(withTitles: GrantWindow.durations)
        duration.selectItem(at: 1)
        super.init()
        window.title = "Allow a local server"
        window.isReleasedWhenClosed = false
        window.delegate = self
        let cancel = ClosureButton("Cancel") { [weak self] in self?.window.close() }
        let allow = ClosureButton("Allow") { [weak self] in self?.allow() }
        allow.keyEquivalent = "\r"
        cancel.keyEquivalent = "\u{1b}"
        field.widthAnchor.constraint(greaterThanOrEqualToConstant: 380).isActive = true
        let note = UI.label("A name is resolved on this Mac. The grant covers this address and port only. \"Always\" is written to your configuration, where you can remove it.", small: true)
        let stack = UI.vstack([
            UI.label(explanation),
            UI.hstack([NSTextField(labelWithString: "Destination:"), field]),
            UI.hstack([NSTextField(labelWithString: "Allow for:"), duration]),
            note,
            UI.hstack([cancel, allow]),
        ])
        UI.install(stack, in: window)
    }

    private func allow() {
        let t = field.stringValue.trimmingCharacters(in: .whitespaces)
        do {
            _ = try NetTarget.parse(t)
        } catch {
            UI.alert("Not a destination", "\(error)\n\nUse an address, a network or a host name, each with an optional port.")
            return
        }
        let d = duration.indexOfSelectedItem
        window.close()
        onAllow(t, d)
    }

    func windowWillClose(_ notification: Notification) {
        if GrantWindow.current === self { GrantWindow.current = nil }
    }
}

/// Everything Claude may access now, with the main actions.
final class StatusWindow: NSObject, NSWindowDelegate {
    private static var current: StatusWindow?
    private let window: NSWindow
    private let textView: NSTextView
    private var timer: Timer?
    private let provider: () -> String

    static func show(provider: @escaping () -> String, allowServer: @escaping () -> Void,
                     restart: @escaping () -> Void, openHome: @escaping () -> Void) {
        if let c = current {
            c.refresh()
            UI.activate()
            c.window.makeKeyAndOrderFront(nil)
            return
        }
        let w = StatusWindow(provider: provider, allowServer: allowServer, restart: restart, openHome: openHome)
        current = w
        UI.activate()
        w.window.center()
        w.window.makeKeyAndOrderFront(nil)
    }

    static func refreshIfOpen() { current?.refresh() }

    private init(provider: @escaping () -> String, allowServer: @escaping () -> Void,
                 restart: @escaping () -> Void, openHome: @escaping () -> Void) {
        self.provider = provider
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 640, height: 520),
                          styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        let scroll = NSTextView.scrollableTextView()
        textView = scroll.documentView as! NSTextView
        textView.isEditable = false
        textView.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        super.init()
        window.title = "Claude Hardened - sandbox permissions"
        window.isReleasedWhenClosed = false
        window.delegate = self
        scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 380).isActive = true
        scroll.widthAnchor.constraint(greaterThanOrEqualToConstant: 600).isActive = true
        let buttons = UI.hstack([
            ClosureButton("Allow a Local Server…", allowServer),
            ClosureButton("Open Claude's Home Folder", openHome),
            ClosureButton("Restart Claude", restart),
            ClosureButton("Refresh") { [weak self] in self?.refresh() },
        ])
        UI.install(UI.vstack([scroll, buttons]), in: window)
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in self?.refresh() }
    }

    func refresh() { textView.string = provider() }

    func windowWillClose(_ notification: Notification) {
        timer?.invalidate()
        if StatusWindow.current === self { StatusWindow.current = nil }
    }
}
