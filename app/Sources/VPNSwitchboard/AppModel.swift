import AppKit
import Foundation
import Observation
import SwiftUI

@MainActor
@Observable
final class AppModel {
    static let shared = AppModel()

    let client: DaemonClient
    @ObservationIgnored let windows = WindowManager()

    /// Shown briefly in the menu (errors from connect/disconnect, SSO hints).
    var notice: String?
    var installing = false

    /// The saved password is only filled in once per Connect click, and never after the
    /// gateway reported an error, so a wrong saved password can't lock the account.
    /// The saved Cisco password is only filled in after you click Connect (and once).
    @ObservationIgnored private var autofillUsed = true
    /// Connections you just clicked Connect on: their saved password may be filled in once.
    @ObservationIgnored private var autofillArmed: Set<String> = []
    /// When you last clicked Connect: sign-in windows only take the keyboard right after it.
    @ObservationIgnored private var lastConnectClick = Date.distantPast

    /// This app's version (build-app.sh puts it in Info.plist).
    nonisolated static let appVersion = "1.4.5"
    /// The helper this app installs: the bundled vpn-switchboard-helper's version (build-app.sh checks
    /// they match). An installed helper of another version is offered an update.
    nonisolated static let helperVersion = "1.4.1"
    /// The build stamp (CFBundleVersion), or "dev" when run outside the app bundle.
    nonisolated static var build: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "dev"
    }
    nonisolated static let defaultSocket = "/var/run/vpn-switchboard.sock"
    nonisolated static let shadowrocketBundleID = "com.liguangming.Shadowrocket"

    /// The main window's selected page, and the tab shown on its Settings page.
    var section: MainSection = .overview

    private init() {
        #if DEBUG
        // Development only: a release build always talks to the installed helper.
        let path = ProcessInfo.processInfo.environment["VPN_SWITCHBOARD_SOCKET"] ?? Self.defaultSocket
        #else
        let path = Self.defaultSocket
        #endif
        client = DaemonClient(socketPath: path)
        client.onEvent = { [weak self] name, data in self?.handleEvent(name, data) }
    }

    func start() {
        client.start()
        watchLaunches()
        NetSpeed.shared.reference = { [weak self] in self?.ownTunnelCounts ?? [:] }
        Updater.shared.start()
        updateSpeedSampling()
        watchWindowsForPresence()
    }

    /// The Dock icon follows the windows (in the menu bar only, it shows while one is open).
    func watchWindowsForPresence() {
        windows.willShow = { [weak self] in self?.applyPresence(showing: true) }
        windows.didClose = { [weak self] window in self?.applyPresence(closing: window) }
    }

    /// Where VPN Switchboard shows: the menu bar, the Dock, or both. Never neither, so you can
    /// always see it's running. Dock only: right-clicking its Dock icon gives the menu's
    /// controls. Menu bar only: the Dock icon shows while a window is open, and goes when the
    /// last one closes.
    var presence: AppPresence = Prefs.presence {
        didSet {
            Prefs.presence = presence
            applyPresence()
            updateSpeedSampling()
        }
    }

    /// The menu bar icon (it's there unless the app is in the Dock only).
    var showInMenuBar: Bool {
        get { presence != .dock }
        set {
            let next = presence.showingMenuBar(newValue)
            if next != presence { presence = next }
        }
    }

    /// Shows or hides the Dock icon, as `presence` says for the windows open now (`showing`: one
    /// is about to open; `closing`: this one is closing). Hidden, the app is an "accessory": no
    /// Dock icon, menus or ⌘-Tab, and it lives in the menu bar.
    func applyPresence(showing: Bool = false, closing: NSWindow? = nil) {
        // The app's own windows (the main window, prompts, the bug report), not the menu's panel.
        let windowOpen = showing || NSApp.windows.contains {
            $0 !== closing && $0.isVisible && $0.styleMask.contains(.titled) && !($0 is NSPanel)
        }
        let policy: NSApplication.ActivationPolicy = presence.showsDockIcon(windowOpen: windowOpen) ? .regular : .accessory
        guard NSApp.activationPolicy() != policy else { return }
        NSApp.setActivationPolicy(policy)
    }

    /// The speed is only sampled while the menu bar shows it.
    private func updateSpeedSampling() {
        NetSpeed.shared.setRunning(showInMenuBar && menuSpeed != "off")
    }

    // MARK: Menu bar speed

    /// The menu bar speed in bits per second (Mbps, like speed tests) rather than bytes.
    var speedInBits: Bool = Prefs.speedInBits {
        didSet { Prefs.speedInBits = speedInBits }
    }

    /// The helper's own byte counts of the tunnels it runs (Cisco, WireGuard, OpenVPN), by
    /// interface: what the menu bar speed checks macOS's counts against.
    var ownTunnelCounts: [String: UInt64] {
        guard let state, !state.simulate else { return [:] }
        var out: [String: UInt64] = [:]
        let helperRun = [Via.cisco] + state.config.connections.filter { $0.kind != .app }.map(\.id)
        for via in helperRun {
            let t = state.tunnel(via)
            if t.phase == .connected, !t.ifname.isEmpty { out[t.ifname] = t.rxBytes + t.txBytes }
        }
        return out
    }

    /// What the menu bar's speed shows: "off", "vpns" (every connected VPN), "all" (Wi-Fi
    /// and Ethernet) or one VPN's id.
    var menuSpeed: String = Prefs.menuSpeed {
        didSet {
            Prefs.menuSpeed = menuSpeed
            updateSpeedSampling()
        }
    }

    /// The VPNs whose speed the menu bar can show (Direct has no tunnel of its own).
    var speedPaths: [Via] { paths.filter { $0 != .direct } }

    /// The tunnels of the VPNs that are connected now.
    var connectedTunnels: [String] {
        (state?.tunnels.values ?? [:].values).filter { $0.phase == .connected && !$0.ifname.isEmpty }.map(\.ifname)
    }

    /// The menu bar's choice as it can be shown: a VPN that's gone, or all traffic on a Mac
    /// that doesn't count what Wi-Fi receives, shows every VPN instead.
    var effectiveMenuSpeed: String {
        switch menuSpeed {
        case "off", "vpns": return menuSpeed
        case "all": return NetSpeed.shared.physicalReceiveCounted ? "all" : "vpns"
        default: return speedPaths.contains(Via(menuSpeed)) ? menuSpeed : "vpns"
        }
    }

    /// The speed the menu bar shows (nil: none).
    var menuSpeedRate: NetSpeed.Rate? {
        switch effectiveMenuSpeed {
        case "off": return nil
        case "vpns": return NetSpeed.shared.sum(connectedTunnels)
        case "all": return NetSpeed.shared.physical
        case let id:
            guard let t = state?.tunnel(Via(id)), t.phase == .connected, !t.ifname.isEmpty else { return NetSpeed.Rate() }
            return NetSpeed.shared.rate(t.ifname)
        }
    }

    var state: DaemonState? { client.state }

    /// The logo glyph for the menu bar (filled while Cisco is connected), or nil when an
    /// error should show a warning symbol.
    var menuGlyph: NSImage? {
        guard let state else { return MenuBarGlyph.image(.outline) }
        if !state.config.enabled { return MenuBarGlyph.image(.off) }
        let cisco = state.tunnel(.cisco).phase
        if cisco == .error { return nil }
        if cisco.busy { return MenuBarGlyph.image(.dimmed) }
        if cisco == .connected { return MenuBarGlyph.image(.filled) }
        return MenuBarGlyph.image(.outline)
    }

    var shadowrocketInstalled: Bool {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier: Self.shadowrocketBundleID) != nil
    }

    func openShadowrocket() { openVPNApp(bundleId: Self.shadowrocketBundleID, name: "Shadowrocket") }

    /// Opens the app that runs a VPN-app connection.
    func openVPNApp(bundleId: String, name: String) {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleId) else {
            notice = "\(name)'s app isn't installed."
            return
        }
        NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
    }

    // MARK: Connections

    /// Every path, in display order: Direct, Cisco, then the connections.
    var paths: [Via] { PathCatalog.paths }

    /// The connections (besides Cisco).
    var connections: [Connection] { state?.config.connections ?? [] }

    /// Saves the connections, on top of whatever the helper has now. Rules, pinned apps and
    /// the default or forced path that pointed at a removed connection move to Direct.
    func saveConnections(_ list: [Connection], completion: @escaping (Error?) -> Void) {
        guard var config = state?.config else { return completion(DaemonError.notConnected) }
        let previous = config
        config.connections = list
        Self.moveOffRemoved(&config, previous: previous)
        save(config, completion: completion)
    }

    /// Rules, pinned apps and the default or forced path that used a removed connection go
    /// Direct (the helper refuses paths that don't exist); its saved password is deleted.
    static func moveOffRemoved(_ config: inout VPNConfig, previous: VPNConfig) {
        let removed = Set(previous.connections.map(\.id)).subtracting(config.connections.map(\.id))
        guard !removed.isEmpty else { return }
        for i in config.routing.rules.indices where removed.contains(config.routing.rules[i].via) {
            config.routing.rules[i].via = .direct
        }
        for i in config.apps.indices where removed.contains(config.apps[i].via) {
            config.apps[i].via = .direct
        }
        if removed.contains(config.routing.defaultVia) { config.routing.defaultVia = .direct }
        if let forced = TrafficMode(config.routing.mode).via, removed.contains(forced) { config.routing.mode = "rules" }
        for via in removed { _ = Keychain.set(nil, for: Keychain.password(for: via)) }
    }

    /// How many rules and pinned apps use a path (shown before removing a connection).
    func uses(of via: Via) -> (rules: Int, apps: Int) {
        let config = state?.config ?? VPNConfig()
        return (config.routing.rules.filter { $0.via == via }.count, config.apps.filter { $0.via == via }.count)
    }

    /// The VPNs other apps set up in macOS (to add one as a connection).
    func vpnServices() async -> [VPNService] {
        (try? await client.vpnServices()) ?? []
    }

    // MARK: Master switch

    var enabled: Bool { state?.config.enabled ?? true }

    func setEnabled(_ on: Bool) {
        guard state?.config.enabled != on else { return }
        Task {
            do {
                try await client.setEnabled(on)
            } catch {
                notice = error.localizedDescription
            }
        }
    }

    // MARK: Pinned apps

    /// Bumped to refresh app statuses (whether each pinned app is running through its path).
    var appsTick = 0
    /// Connections pinned apps make without their proxy, by bundle id (the Apps page).
    var directConnections: [String: [DirectConnection]] = [:]
    /// Snapshots: show sample data instead of scanning this Mac.
    @ObservationIgnored var previewing = false

    func refreshDirectConnections() async {
        guard !previewing, let state else { return }
        let roots = DirectConnections.roots(for: state.config.apps)
        var interfaces: [String: Via] = [:]
        for (key, t) in state.tunnels where !t.ifname.isEmpty && t.phase == .connected {
            interfaces[t.ifname] = Via(key)
        }
        if !state.physical.interface.isEmpty { interfaces[state.physical.interface] = .direct }
        let found = await Task.detached { DirectConnections.scan(roots: roots, interfaces: interfaces) }.value
        if found != directConnections { directConnections = found }
    }

    /// The rule for exactly this address, if there is one.
    func rule(for address: String) -> Rule? {
        state?.config.routing.rules.first { $0.match == address && !$0.disabled }
    }

    /// Sends one address through a path with a locked rule: for a pinned app's direct
    /// connections, which its proxy can't carry. Locked, so it's blocked rather than sent
    /// another way while that path is down.
    func routeAddress(_ address: String, via: Via, note: String) {
        guard let config = state?.config else { return }
        var rules = config.routing.rules
        if let i = rules.firstIndex(where: { $0.match == address }) {
            rules[i].via = via
            rules[i].lock = true
            rules[i].disabled = false
        } else {
            rules.append(Rule(match: address, via: via, note: note, lock: true))
        }
        saveRules(rules) { [weak self] error in
            if let error { self?.notice = error.localizedDescription }
            Task { await self?.refreshDirectConnections() }
        }
    }
    @ObservationIgnored private var lastAutoRelaunch: [String: Date] = [:]
    @ObservationIgnored private var launchObserver: NSObjectProtocol?

    func proxyPort(_ via: Via) -> Int { state?.config.proxyPort(via) ?? 0 }

    func saveApps(_ apps: [AppRoute]) {
        guard var config = state?.config else { return }
        config.apps = apps
        save(config)
    }

    func openApp(_ app: AppRoute) {
        notice = nil
        Task {
            do {
                if AppLauncher.running(app).isEmpty {
                    try await AppLauncher.open(app, port: proxyPort(app.via))
                } else {
                    try await AppLauncher.restart(app, port: proxyPort(app.via))
                }
            } catch {
                notice = error.localizedDescription
            }
            try? await Task.sleep(for: .seconds(2))
            appsTick += 1
        }
    }

    /// Watches app launches to restart "always" apps opened some other way.
    private func watchLaunches() {
        guard launchObserver == nil else { return }
        launchObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didLaunchApplicationNotification, object: nil, queue: .main
        ) { [weak self] note in
            guard let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                  let id = app.bundleIdentifier else { return }
            Task { @MainActor in self?.appLaunched(bundleId: id) }
        }
    }

    private func appLaunched(bundleId: String) {
        appsTick += 1
        guard enabled, state?.config.appProxy.enabled == true,
              let route = state?.config.apps.first(where: { $0.bundleId == bundleId }), route.autoRelaunch
        else { return }
        if let last = lastAutoRelaunch[bundleId], Date().timeIntervalSince(last) < 30 { return }
        Task {
            try? await Task.sleep(for: .milliseconds(1500)) // let it finish starting
            guard AppLauncher.status(route, port: proxyPort(route.via)) == .unpinned else { return }
            lastAutoRelaunch[bundleId] = Date()
            notice = "\(route.name) was opened directly; restarting it through \(route.via.title)."
            do {
                try await AppLauncher.restart(route, port: proxyPort(route.via))
            } catch {
                notice = error.localizedDescription
            }
            appsTick += 1
        }
    }

    // MARK: Traffic switch

    func setMode(_ mode: TrafficMode) {
        guard state?.routing.selectedMode != mode else { return }
        Task {
            do {
                try await client.setMode(mode)
            } catch {
                notice = error.localizedDescription
            }
        }
    }

    var helperOutdated: Bool {
        guard let version = state?.version, !version.isEmpty, state?.simulate == false else { return false }
        return version != Self.helperVersion
    }

    // MARK: Tunnels

    func connect(_ via: Via) {
        notice = nil
        lastConnectClick = Date()
        if via == .cisco { autofillUsed = false } else { autofillArmed.insert(via.rawValue) }
        let totp = via == .cisco && Prefs.useTOTP ? Keychain.get(Keychain.ciscoTOTP) : nil
        Task {
            do {
                try await client.connect(via, totpSecret: totp)
            } catch {
                notice = error.localizedDescription
            }
        }
    }

    func disconnect(_ via: Via) {
        Task {
            do {
                try await client.disconnect(via)
            } catch {
                notice = error.localizedDescription
            }
        }
    }

    /// Saves only the rules, on top of whatever the helper has now (so the Settings window
    /// and the Rules page never overwrite each other).
    func saveRules(_ rules: [Rule], completion: @escaping (Error?) -> Void) {
        guard var config = state?.config else { return completion(DaemonError.notConnected) }
        config.routing.rules = rules.filter { !$0.match.trimmingCharacters(in: .whitespaces).isEmpty }
        save(config, completion: completion)
    }

    /// Saves everything Settings edits, keeping the rules and the traffic switch as they are.
    /// Saves what the Settings page edits (routing and app proxy ports) on top of what the
    /// helper has now, so the VPNs page's unsaved edits aren't touched.
    func saveSettings(_ draft: VPNConfig, completion: @escaping (Error?) -> Void) {
        guard var config = state?.config else { return completion(DaemonError.notConnected) }
        let rules = config.routing.rules
        let mode = config.routing.mode
        config.appProxy = draft.appProxy
        config.routing = draft.routing
        config.routing.rules = rules
        config.routing.mode = mode
        for i in config.connections.indices {
            if let port = draft.connections.first(where: { $0.id == config.connections[i].id })?.proxyPort, port != 0 {
                config.connections[i].proxyPort = port
            }
        }
        if !config.hasPath(config.routing.defaultVia) { config.routing.defaultVia = .direct }
        save(config, completion: completion)
    }

    /// Saves what the VPNs page edits (Cisco and the other VPNs). Proxy ports stay as they
    /// are (the Settings page sets them; new VPNs get a free one).
    func saveVPNs(_ draft: VPNConfig, completion: @escaping (Error?) -> Void) {
        guard var config = state?.config else { return completion(DaemonError.notConnected) }
        let previous = config
        config.cisco = draft.cisco
        config.connections = draft.connections.map { c in
            var c = c
            c.proxyPort = previous.connections.first { $0.id == c.id }?.proxyPort ?? 0
            return c
        }
        Self.moveOffRemoved(&config, previous: previous)
        save(config, completion: completion)
    }

    func save(_ config: VPNConfig, completion: ((Error?) -> Void)? = nil) {
        Task {
            do {
                try await client.setConfig(config)
                completion?(nil)
            } catch {
                if let completion { completion(error) } else { notice = error.localizedDescription }
            }
        }
    }

    // MARK: Events from the helper

    private func handleEvent(_ name: String, _ data: Data) {
        let decoder = JSONDecoder()
        switch name {
        case "authForm":
            if let form = try? decoder.decode(AuthForm.self, from: data) { handleAuth(form) }
        case "certPrompt":
            if let prompt = try? decoder.decode(CertPrompt.self, from: data) { showCertPrompt(prompt) }
        case "promptClosed":
            if let body = try? decoder.decode([String: String].self, from: data), let id = body["requestId"] {
                windows.close(id)
            }
        case "openURL":
            if let body = try? decoder.decode([String: String].self, from: data),
               let text = body["url"], let url = URL(string: text) {
                openSignInPage(url, tunnel: Via(body["tunnel"] ?? "cisco"))
            }
        default:
            break
        }
    }

    /// A gateway's single sign-on page. Only https pages are opened, only while that VPN is
    /// signing in, and a page outside the gateway's own domain is confirmed first: a
    /// gateway could otherwise make the Mac open files, shares or other apps' links.
    private func openSignInPage(_ url: URL, tunnel: Via) {
        guard url.scheme?.lowercased() == "https", let host = url.host?.lowercased(), !host.isEmpty else {
            notice = "Ignored a sign-in link that isn't an https page."
            return
        }
        let phase = state?.tunnel(tunnel).phase ?? .disconnected
        guard phase == .connecting || phase == .authenticating else { return }
        let gateway = URL(string: (state?.config.cisco.server ?? "").contains("://") ? state?.config.cisco.server ?? "" : "https://" + (state?.config.cisco.server ?? ""))?.host?.lowercased() ?? ""
        if !Self.sameSite(host, gateway) {
            let alert = NSAlert()
            alert.messageText = "Continue signing in at \(host)?"
            alert.informativeText = "Your VPN gateway (\(gateway.isEmpty ? "unknown" : gateway)) sends you to this page to sign in. Open it only if you expect it, for example your company's sign-in service."
            alert.addButton(withTitle: "Open in Browser")
            alert.addButton(withTitle: "Cancel")
            NSApp.activate()
            guard alert.runModal() == .alertFirstButtonReturn else { return }
        }
        notice = "Continue signing in in your browser."
        NSWorkspace.shared.open(url)
    }

    /// Whether host belongs to the same site as gateway (its domain, roughly: the last two
    /// labels, or three for names like company.co.uk).
    nonisolated static func sameSite(_ host: String, _ gateway: String) -> Bool {
        guard !gateway.isEmpty else { return false }
        if host == gateway { return true }
        let labels = gateway.split(separator: ".")
        guard labels.count >= 2 else { return false }
        var keep = 2
        if labels.count >= 3, labels[labels.count - 1].count == 2, labels[labels.count - 2].count <= 3 { keep = 3 }
        let site = labels.suffix(keep).joined(separator: ".")
        return host == site || host.hasSuffix("." + site)
    }

    private func handleAuth(_ form: AuthForm) {
        if form.tunnel != Via.cisco.rawValue {
            return handleConnectionAuth(form)
        }
        let profile = state?.config.cisco ?? CiscoProfile()
        // The saved password belongs to one server: never send it to another.
        let server = Prefs.normalizedServer(profile.server)
        if Prefs.passwordServer == nil, Keychain.get(Keychain.ciscoPassword) != nil { Prefs.passwordServer = server }
        let savedPassword = Prefs.savePassword && Prefs.passwordServer == server ? Keychain.get(Keychain.ciscoPassword) : nil
        let plan = AuthAutofill.plan(form, username: profile.username, authGroup: profile.authGroup,
                                     savedPassword: savedPassword, passwordUsed: autofillUsed)
        if let field = form.accountPasswordField, plan.values[field.name] != nil {
            autofillUsed = true
        }
        if !plan.needsUser {
            Task { try? await client.answerAuth(requestId: form.requestId, values: plan.values, cancelled: false) }
            return
        }
        if form.accountPasswordField != nil {
            autofillUsed = true // the user is typing the password now; don't reuse the saved one
        }
        showAuthPrompt(form, prefill: plan.values)
    }

    /// An OpenVPN sign-in: the connection's user name, and its saved password if there is one
    /// (tried once; a one-time code is always asked for).
    private func handleConnectionAuth(_ form: AuthForm) {
        let via = Via(form.tunnel)
        // Only the VPN's own sign-in gets its saved password: never a proxy's or another form.
        let isLogin = form.authId == "openvpn"
        let saved = isLogin ? Keychain.get(Keychain.password(for: via)) : nil
        let plan = AuthAutofill.plan(form, username: isLogin ? via.connection?.username ?? "" : "", authGroup: "",
                                     savedPassword: saved, passwordUsed: !autofillArmed.contains(via.rawValue))
        if isLogin, form.accountPasswordField != nil { autofillArmed.remove(via.rawValue) }
        if isLogin, !plan.needsUser {
            Task { try? await client.answerAuth(requestId: form.requestId, values: plan.values, cancelled: false) }
            return
        }
        showAuthPrompt(form, prefill: isLogin ? plan.values : [:], remember: isLogin ? saved != nil : false)
    }

    private func showAuthPrompt(_ form: AuthForm, prefill: [String: String], remember: Bool? = nil) {
        let id = form.requestId
        let view = AuthPromptView(form: form, initialValues: prefill, rememberPassword: remember ?? Prefs.savePassword) { [weak self] values, remember in
            self?.submitAuth(form, values: values, remember: remember)
        } onCancel: { [weak self] in
            self?.cancelAuth(id)
        }
        windows.show(id: id, title: "Sign in", content: view, activate: Date().timeIntervalSince(lastConnectClick) < 120,
                     onUserClose: { [weak self] in self?.cancelAuth(id) })
    }

    private func submitAuth(_ form: AuthForm, values: [String: String], remember: Bool) {
        windows.close(form.requestId)
        if form.tunnel != Via.cisco.rawValue {
            let via = Via(form.tunnel)
            guard form.authId == "openvpn" else { // a proxy's credentials are never saved
                Task { try? await client.answerAuth(requestId: form.requestId, values: values, cancelled: false) }
                return
            }
            if let field = form.accountPasswordField, let password = values[field.name], !password.isEmpty {
                _ = Keychain.set(remember ? password : nil, for: Keychain.password(for: via))
            }
            if let field = form.fields.first(where: \.isUsername), let username = values[field.name],
               var config = state?.config, let i = config.connections.firstIndex(where: { $0.id == via }),
               config.connections[i].username != username {
                config.connections[i].username = username
                save(config)
            }
            Task { try? await client.answerAuth(requestId: form.requestId, values: values, cancelled: false) }
            return
        }
        // Only the account password is ever saved; never a one-time code or challenge answer.
        if let field = form.accountPasswordField, let password = values[field.name], !password.isEmpty {
            Prefs.savePassword = remember
            Keychain.set(remember ? password : nil, for: Keychain.ciscoPassword)
            Prefs.passwordServer = remember ? Prefs.normalizedServer(state?.config.cisco.server ?? "") : nil
        }
        if let field = form.fields.first(where: \.isUsername), let username = values[field.name],
           var config = state?.config, config.cisco.username != username {
            config.cisco.username = username
            save(config)
        }
        Task { try? await client.answerAuth(requestId: form.requestId, values: values, cancelled: false) }
    }

    private func cancelAuth(_ id: String) {
        windows.close(id)
        Task { try? await client.answerAuth(requestId: id, values: [:], cancelled: true) }
    }

    private func showCertPrompt(_ prompt: CertPrompt) {
        let id = prompt.requestId
        let view = CertPromptView(prompt: prompt) { [weak self] accept, remember in
            self?.windows.close(id)
            Task { try? await self?.client.answerCert(requestId: id, accept: accept, remember: remember) }
        }
        windows.show(id: id, title: "Untrusted certificate", content: view, onUserClose: { [weak self] in
            Task { try? await self?.client.answerCert(requestId: id, accept: false, remember: false) }
        })
    }

    // MARK: Windows

    /// The main application window (Overview, Rules, Activity).
    func showMain(_ section: MainSection? = nil) {
        if let section { self.section = section }
        windows.show(
            id: "main",
            title: "VPN Switchboard",
            content: MainView().environment(self),
            resizable: true,
            size: CGSize(width: 940, height: 660)
        )
    }

    /// Settings is a page of the main window, not a separate window.
    /// The Report a Bug window: a GitHub issue, filled in, that the person posts themselves.
    func showBugReport() {
        windows.show(id: "bugreport", title: "Report a Bug", content: BugReportView().environment(self),
                     resizable: true, size: CGSize(width: 600, height: 640))
    }

    func showSettings() {
        showMain(.settings)
    }

    /// The VPN whose own page is open on the VPNs page (nil: the grid of VPNs).
    var vpnDetail: Via?

    /// The VPNs page: Cisco and the other VPNs.
    func showVPNs() {
        vpnDetail = nil
        showMain(.vpns)
    }

    /// One VPN's own page.
    func showVPN(_ via: Via) {
        vpnDetail = via
        showMain(.vpns)
    }

    // MARK: Helper installation

    func installHelper() {
        guard let daemon = Bundle.main.url(forResource: "vpn-switchboard-helper", withExtension: nil),
              let script = Bundle.main.url(forResource: "install-helper", withExtension: "sh")
        else {
            notice = "This build doesn't include the helper. Build the app with scripts/build-app.sh."
            return
        }
        guard !installing else { return }
        installing = true
        notice = nil
        let command = "\(shellQuote(script.path)) \(shellQuote(daemon.path)) \(getuid())"
        let prompt = helperOutdated ? "VPN Switchboard wants to update its helper to \(Self.helperVersion)." : "VPN Switchboard wants to install its helper."
        // The old helper can take a few seconds to stop, so this runs off the main thread
        // (the window stays responsive and shows "Installing…").
        Task {
            let result = await Self.runAsAdministrator(command, prompt: prompt)
            installing = false
            switch result {
            case .success:
                notice = nil
                client.retryNow()
            case .cancelled:
                break
            case .failure(let message):
                notice = message.isEmpty ? "Installing the helper failed." : message
                client.retryNow()
            }
        }
    }

    enum AdminResult: Sendable { case success, cancelled, failure(String) }

    /// Runs a shell command as root after the macOS administrator prompt.
    nonisolated static func runAsAdministrator(_ command: String, prompt: String) async -> AdminResult {
        await runShellScript(appleScript(command, prompt: prompt, admin: true))
    }

    /// The AppleScript that runs command, as root after the password prompt if admin is set.
    nonisolated static func appleScript(_ command: String, prompt: String, admin: Bool) -> String {
        func quoted(_ s: String) -> String {
            "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
        }
        return "do shell script \(quoted(command))" + (admin ? " with prompt \(quoted(prompt)) with administrator privileges" : "")
    }

    nonisolated static func runShellScript(_ source: String) async -> AdminResult {
        await withCheckedContinuation { (done: CheckedContinuation<AdminResult, Never>) in
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            process.arguments = ["-e", source]
            let errors = Pipe()
            process.standardError = errors
            process.standardOutput = FileHandle.nullDevice
            process.terminationHandler = { finished in
                let raw = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                if finished.terminationStatus == 0 {
                    done.resume(returning: .success)
                } else if raw.contains("(-128)") { // the user cancelled the password prompt
                    done.resume(returning: .cancelled)
                } else {
                    done.resume(returning: .failure(cleanOsascriptError(raw)))
                }
            }
            do {
                try process.run()
            } catch {
                done.resume(returning: .failure(error.localizedDescription))
            }
        }
    }

    /// "0:120: execution error: launchd wouldn't start… (1)" → "launchd wouldn't start…"
    nonisolated static func cleanOsascriptError(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let r = s.range(of: "execution error: ") { s = String(s[r.upperBound...]) }
        if let r = s.range(of: #" \(-?\d+\)$"#, options: .regularExpression) { s.removeSubrange(r) }
        return s.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func shellQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
