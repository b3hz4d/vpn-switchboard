import AppKit
import SwiftUI

@main
struct VPNSwitchboardApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    private let model = AppModel.shared

    var body: some Scene {
        MenuBarExtra(isInserted: Binding(get: { model.showInMenuBar }, set: { model.showInMenuBar = $0 })) {
            MenuView()
                .environment(model)
        } label: {
            MenuBarLabel()
        }
        .menuBarExtraStyle(.window)
        .commands {
            CommandGroup(after: .appInfo) {
                Button(Updater.shared.actionTitle) { Task { await Updater.shared.check(userInitiated: true) } }
                    .disabled(Updater.shared.busy || Updater.shared.installing)
            }
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") { model.showSettings() }
                    .keyboardShortcut(",")
            }
            CommandGroup(replacing: .newItem) {
                Button("VPN Switchboard Window") { model.showMain() }
                    .keyboardShortcut("0")
            }
            CommandGroup(replacing: .help) {
                Button("Report a Bug…") { model.showBugReport() }
                Button("Open Issues on GitHub") { NSWorkspace.shared.open(BugReport.issuesURL) }
            }
            CommandMenu("Traffic") {
                ForEach(TrafficMode.all) { mode in
                    Button(mode == .rules ? "Follow Rules" : "Everything Through \(mode.title)") { model.setMode(mode) }
                }
            }
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        #if DEBUG
        if DevTools.run() { return }
        #endif
        AppModel.shared.start()
        AppModel.shared.showMain()
        AppModel.shared.applyPresence()
    }

    /// Clicking the Dock icon brings the window back.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { AppModel.shared.showMain() }
        return true
    }

    /// Right-clicking the Dock icon: the menu bar's controls, for when the menu bar icon is off.
    func applicationDockMenu(_ sender: NSApplication) -> NSMenu? {
        DockMenu.make(AppModel.shared)
    }

    /// Closing the window keeps the app (and the menu bar item) running.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}
