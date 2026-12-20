import AppKit

/// The Dock icon's menu: what the menu bar's menu offers (on/off, the traffic switch, each
/// VPN), so the app is fully usable with its menu bar icon turned off.
@MainActor
enum DockMenu {
    static func make(_ model: AppModel) -> NSMenu {
        let menu = NSMenu()
        menu.autoenablesItems = false
        guard let state = model.state else {
            menu.addItem(Item("Open VPN Switchboard") { model.showMain() })
            return menu
        }

        let on = state.config.enabled
        menu.addItem(Item(on ? "Switch Off" : "Switch On") { model.setEnabled(!on) })
        menu.addItem(.separator())

        let current = TrafficMode(state.routing.mode)
        for mode in TrafficMode.all {
            menu.addItem(Item(mode == .rules ? "Follow Rules" : "Everything Through \(mode.title)", checked: on && mode == current, enabled: on) {
                model.setMode(mode)
            })
        }
        menu.addItem(.separator())

        for via in [Via.cisco] + state.config.connections.map(\.id) {
            let isApp = state.config.connections.first { $0.id == via }?.kind == .app
            switch state.tunnel(via).phase {
            case .connected:
                menu.addItem(Item("\(isApp ? "Stop" : "Disconnect") \(via.title)") { model.disconnect(via) })
            case .connecting, .authenticating, .disconnecting:
                menu.addItem(Item("\(via.title): \(state.tunnel(via).phase.label)…", enabled: false) {})
            case .disconnected, .error:
                let ready = via != .cisco || !state.config.cisco.server.isEmpty
                menu.addItem(Item("\(isApp ? "Start" : "Connect") \(via.title)", enabled: ready) { model.connect(via) })
            }
        }
        menu.addItem(.separator())
        menu.addItem(Item("Open VPN Switchboard") { model.showMain() })
        return menu
    }

    /// A menu item that runs a closure.
    final class Item: NSMenuItem {
        private let handler: () -> Void

        init(_ title: String, checked: Bool = false, enabled: Bool = true, _ handler: @escaping () -> Void) {
            self.handler = handler
            super.init(title: title, action: #selector(run), keyEquivalent: "")
            target = self
            state = checked ? .on : .off
            isEnabled = enabled
        }

        required init(coder: NSCoder) { fatalError("not used") }

        @objc private func run() { handler() }
    }
}
