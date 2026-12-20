import AppKit
import SwiftUI

/// Plain AppKit windows hosting SwiftUI views. A menu bar app has no main window, so
/// prompts and settings are opened (and brought to the front) from here.
@MainActor
final class WindowManager: NSObject, NSWindowDelegate {
    private var windows: [String: NSWindow] = [:]
    private var userCloseHandlers: [String: () -> Void] = [:]
    /// Called before a window opens and after one closes (the Dock icon follows them).
    var willShow: (() -> Void)?
    var didClose: ((NSWindow) -> Void)?

    /// Shows a window. With activate false it comes to the front without taking the
    /// keyboard: a prompt nobody asked for must not catch what's being typed elsewhere.
    func show<V: View>(id: String, title: String, content: V, resizable: Bool = false, size: CGSize? = nil, activate: Bool = true, onUserClose: (() -> Void)? = nil) {
        willShow?()
        if let existing = windows[id] {
            existing.makeKeyAndOrderFront(nil)
            if activate { NSApp.activate() }
            return
        }
        let hosting = NSHostingController(rootView: content)
        var style: NSWindow.StyleMask = [.titled, .closable]
        if resizable { style.insert(.resizable); style.insert(.miniaturizable) }
        let window = NSWindow(contentViewController: hosting)
        window.styleMask = style
        window.title = title
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.identifier = NSUserInterfaceItemIdentifier(id)
        if let size {
            window.setContentSize(size)
            window.contentMinSize = CGSize(width: min(size.width, 560), height: min(size.height, 420))
        }
        if !resizable { window.level = .floating }
        window.center()
        windows[id] = window
        if let onUserClose { userCloseHandlers[id] = onUserClose }
        if activate {
            window.makeKeyAndOrderFront(nil)
            NSApp.activate()
        } else {
            window.orderFrontRegardless()
        }
    }

    /// Closes a window without running its user-close handler.
    func close(_ id: String) {
        userCloseHandlers.removeValue(forKey: id)
        windows.removeValue(forKey: id)?.close()
    }

    func windowWillClose(_ notification: Notification) {
        guard let window = notification.object as? NSWindow, let id = window.identifier?.rawValue else { return }
        defer { didClose?(window) }
        windows.removeValue(forKey: id)
        userCloseHandlers.removeValue(forKey: id)?()
    }
}
