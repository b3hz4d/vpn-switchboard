import AppKit
import SwiftUI

/// Which page a SettingsView is: the VPNs page (Cisco and the other VPNs) or the Routing page
/// (the default, DNS, app proxy ports). Each saves only its own part.
enum SettingsScope {
    case vpns, routing
}

extension VPNConfig {
    /// The part a page edits (rules, pinned apps and the traffic switch live elsewhere).
    func part(_ scope: SettingsScope) -> VPNConfig {
        var c = VPNConfig()
        switch scope {
        case .vpns:
            c.cisco = cisco
            c.connections = connections.map { var x = $0; x.proxyPort = 0; return x }
        case .routing:
            c.routing = routing
            c.routing.rules = []
            c.routing.mode = "rules"
            c.appProxy = appProxy
            c.connections = connections.map { var x = Connection(id: $0.id, name: "", kind: .app); x.proxyPort = $0.proxyPort; return x }
        }
        return c
    }
}

/// The VPNs page (Cisco and the other VPNs) or the Routing page of the main window: a draft
/// of their part of the config, saved with the page's Save button.
struct SettingsView: View {
    @Environment(AppModel.self) private var model
    var scope: SettingsScope = .routing
    @ViewState private var draft = VPNConfig()
    @ViewState private var loaded = false
    @ViewState private var saving = false
    @ViewState private var saveError: String?
    // Read from the Keychain the first time the page is opened, not at launch (macOS may
    // ask for permission, which shouldn't pop up just because the app started).
    @ViewState private var secrets = Secrets()
    @ViewState private var savedSecrets = Secrets()
    @ViewState private var secretsLoaded = false

    private var configDirty: Bool {
        guard loaded, let current = model.state?.config else { return false }
        return draft.part(scope) != current.part(scope)
    }

    private var dirty: Bool { configDirty || (scope == .vpns && secrets != savedSecrets) }

    private var mySection: MainSection { scope == .vpns ? .vpns : .routing }

    var body: some View {
        VStack(spacing: 0) {
            switch scope {
            case .vpns:
                VPNsPage(draft: $draft, secrets: $secrets)
            case .routing:
                PageHeader(title: "Routing", subtitle: "Where traffic no rule matches goes, how names are resolved, and the ports of the app proxies.")
                RoutingTab(draft: $draft)
            }
            Divider()
            saveBar
        }
        .onAppear {
            load()
            loadSecretsIfVisible()
        }
        .onChange(of: model.section) { _, _ in loadSecretsIfVisible() }
        .onChange(of: model.state?.config) { _, _ in
            if !configDirty { load() }
        }
        .disabled(model.state == nil)
    }

    private var saveBar: some View {
        HStack(spacing: 10) {
            if let saveError {
                Label(saveError, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .font(.callout)
                    .lineLimit(4)
                    .textSelection(.enabled)
            } else if model.state == nil {
                Text("The helper isn't running; settings can't be changed.")
                    .foregroundStyle(.secondary)
            } else if dirty {
                Text("Unsaved changes").foregroundStyle(.secondary)
            }
            Spacer()
            Button("Revert") {
                load()
                secrets = savedSecrets
            }
            .disabled(!dirty)
            Button(saving ? "Saving…" : "Save") { save() }
                .keyboardShortcut("s")
                .buttonStyle(.borderedProminent)
                .disabled(!dirty || saving)
        }
        .padding(12)
    }

    private func loadSecretsIfVisible() {
        guard scope == .vpns, model.section == mySection, !secretsLoaded else { return }
        secrets = Secrets.load()
        savedSecrets = secrets
        secretsLoaded = true
    }

    private func load() {
        guard let config = model.state?.config else { return }
        draft = config
        loaded = true
        saveError = nil
    }

    private func save() {
        saveError = nil
        if scope == .vpns, secrets != savedSecrets {
            secrets.store(server: draft.cisco.server)
            savedSecrets = secrets
        }
        guard configDirty else { return }
        saving = true
        let save = scope == .vpns ? model.saveVPNs : model.saveSettings
        save(draft) { error in
            saving = false
            saveError = error?.localizedDescription
        }
    }
}

/// Keychain-backed fields, edited together with the config but saved locally.
struct Secrets: Equatable {
    var password = ""
    var savePassword = true
    var useTOTP = false
    var totpSecret = ""

    static func load() -> Secrets {
        Secrets(
            password: Keychain.get(Keychain.ciscoPassword) ?? "",
            savePassword: Prefs.savePassword,
            useTOTP: Prefs.useTOTP,
            totpSecret: Keychain.get(Keychain.ciscoTOTP) ?? ""
        )
    }

    func store(server: String) {
        Prefs.savePassword = savePassword
        Keychain.set(savePassword ? password : nil, for: Keychain.ciscoPassword)
        Prefs.passwordServer = savePassword && !password.isEmpty ? Prefs.normalizedServer(server) : nil
        Prefs.useTOTP = useTOTP
        Keychain.set(useTOTP ? totpSecret.replacingOccurrences(of: " ", with: "") : nil, for: Keychain.ciscoTOTP)
    }
}

private struct Footnote: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(.secondary)
            .multilineTextAlignment(.leading)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

// MARK: - Connections

/// Cisco's settings, on its page under VPNs.
struct CiscoForm: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: VPNConfig
    @Binding var secrets: Secrets

    private let osChoices: [(String, String)] = [
        ("mac-intel", "macOS"), ("win", "Windows"), ("linux-64", "Linux"), ("apple-ios", "iOS"), ("android", "Android"),
    ]

    var body: some View {
        Form {
            Section {
                TextField("Server", text: $draft.cisco.server, prompt: Text("vpn.company.com"))
                TextField("Group", text: $draft.cisco.authGroup, prompt: Text("Optional, chosen for you at sign-in"))
                TextField("Username", text: $draft.cisco.username)
                Toggle("Remember password", isOn: $secrets.savePassword)
                if secrets.savePassword {
                    SecureField("Password", text: $secrets.password, prompt: Text("Stored in your Keychain"))
                }
                Toggle("Fill one-time codes automatically", isOn: $secrets.useTOTP)
                if secrets.useTOTP {
                    SecureField("TOTP secret", text: $secrets.totpSecret, prompt: Text("Base32 key from your authenticator setup"))
                    Text("Only possible if you have the secret key behind your authenticator code. Keeping it on this Mac means one device holds both factors.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Toggle(isOn: $draft.cisco.connectDirect) {
                    Text("Connect to the gateway directly")
                    Text("The Cisco tunnel itself uses your normal connection, never another VPN, so it keeps working whatever the others do.")
                }
            } header: {
                Text("Gateway and sign-in")
            } footer: {
                Footnote("Second-factor prompts (authenticator codes, privacyIDEA or Duo, challenge questions) appear when you connect. Gateways that use single sign-on open your browser.")
            }

            Section("Advanced") {
                Picker("Report this Mac as", selection: $draft.cisco.reportedOS) {
                    ForEach(osChoices, id: \.0) { Text($0.1).tag($0.0) }
                }
                TextField("Client version", text: $draft.cisco.clientVersion, prompt: Text("Default"))
                TextField("User agent", text: $draft.cisco.userAgent, prompt: Text("Default (AnyConnect-compatible OpenConnect)"))
                Toggle("Use TLS only (turn off DTLS)", isOn: $draft.cisco.disableDTLS)
                if !draft.cisco.serverCertPins.isEmpty {
                    ForEach(draft.cisco.serverCertPins, id: \.self) { pin in
                        HStack {
                            Text(pin).font(.caption.monospaced()).lineLimit(1).truncationMode(.middle)
                            Spacer()
                            Button("Forget") { draft.cisco.serverCertPins.removeAll { $0 == pin } }
                                .controlSize(.small)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

}

// MARK: - Routing

struct RoutingTab: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: VPNConfig

    var body: some View {
        Form {
            Section {
                if draftPaths.count <= 4 {
                    Picker("Everything else goes", selection: $draft.routing.defaultVia) {
                        ForEach(draftPaths) { PathLabel(via: $0, title: title($0)).tag($0) }
                    }
                    .pickerStyle(.segmented)
                } else {
                    Picker("Everything else goes", selection: $draft.routing.defaultVia) {
                        ForEach(draftPaths) { PathLabel(via: $0, title: title($0)).tag($0) }
                    }
                }
                Text(defaultExplanation)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack {
                    Text("Your rules decide the rest.")
                        .foregroundStyle(.secondary)
                    Button("Edit rules…") { model.showMain(.rules) }
                        .buttonStyle(.link)
                }
            } header: {
                Text("Default route")
            } footer: {
                Footnote("This is where traffic goes in Rules mode when no rule matches. The switch in the menu bar can force everything through one path for a while, without disconnecting anything.")
            }

            Section {
                Toggle(isOn: $draft.routing.manageDNS) {
                    Text("Resolve names through the matching path")
                    Text("Needed for domain rules, and for forcing a path while a VPN app (like Shadowrocket) answers DNS for every name. A local resolver asks the DNS of the path each name goes to.")
                }
                Toggle(isOn: $draft.routing.useCiscoDomains) {
                    Text("Send the domains a VPN announces through it")
                    Text(ciscoDomainsCaption)
                }
                Toggle(isOn: $draft.routing.blockIPv6Leaks) {
                    Text("Prevent IPv6 leaks")
                    Text("For names sent somewhere IPv6 can't follow, hide IPv6 answers so apps use IPv4 on the chosen path.")
                }
                TextField("Network DNS servers", text: directDNS, prompt: Text("Automatic (your Wi-Fi or Ethernet's)"))
            } header: {
                Text("DNS")
            }

            Section {
                Toggle(isOn: $draft.appProxy.enabled) {
                    Text("Run the app proxies")
                    Text("Apps pinned on the Apps page use these. Each proxy accepts HTTP and SOCKS5 on 127.0.0.1 only.")
                }
                TextField("Cisco port", value: $draft.appProxy.ciscoPort, format: .number.grouping(.never))
                ForEach($draft.connections) { $c in
                    TextField("\(c.name) port", value: $c.proxyPort, format: .number.grouping(.never))
                }
                TextField("Direct port", value: $draft.appProxy.directPort, format: .number.grouping(.never))
            } header: {
                Text("App proxies")
            } footer: {
                Footnote("After changing a port, restart pinned apps from the Apps page so they pick it up.")
            }
        }
        .formStyle(.grouped)
    }

    private var draftPaths: [Via] { [.direct, .cisco] + draft.connections.map(\.id) }

    /// Names from the draft, so a connection that isn't saved yet shows its name.
    private func title(_ via: Via) -> String {
        draft.connections.first { $0.id == via }?.name ?? via.title
    }

    private var defaultExplanation: String {
        let via = draft.routing.defaultVia
        switch via {
        case .direct:
            return "Anything without a rule uses your normal internet connection, even while a VPN app is on."
        case .cisco:
            return "Anything without a rule goes through Cisco (what the official client does)."
        default:
            if draft.connections.first(where: { $0.id == via })?.kind == .app {
                return "Anything without a rule goes to \(title(via)), which handles it with its own config."
            }
            return "Anything without a rule goes through \(title(via))."
        }
    }

    private var ciscoDomainsCaption: String {
        let domains = model.state?.tunnel(.cisco).domains ?? []
        if domains.isEmpty { return "The gateway can announce its internal DNS domains when you connect." }
        return "Announced now: " + domains.joined(separator: ", ")
    }

    private var directDNS: Binding<String> {
        Binding(
            get: { draft.routing.directDNS.joined(separator: ", ") },
            set: { text in
                draft.routing.directDNS = text
                    .split(whereSeparator: { $0 == "," || $0 == " " })
                    .map(String.init)
                    .filter { !$0.isEmpty }
            }
        )
    }
}

struct RuleRow: View {
    @Binding var rule: Rule
    /// The match column's width, the same in every row (fits the longest match).
    var matchWidth: CGFloat = 220
    let onDelete: () -> Void

    /// A match column that fits the longest of these matches, within limits.
    static func matchWidth(for rules: [Rule]) -> CGFloat {
        let font = NSFont.monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
        let longest = rules.map { ($0.match as NSString).size(withAttributes: [.font: font]).width }.max() ?? 0
        return min(max(ceil(longest) + 14, 110), 300)
    }

    var body: some View {
        HStack(spacing: 10) {
            Toggle("Enabled", isOn: Binding(get: { !rule.disabled }, set: { rule.disabled = !$0 }))
                .labelsHidden()
                .toggleStyle(.checkbox)
            TextField("Match", text: $rule.match)
                .labelsHidden()
                .textFieldStyle(.plain)
                .font(.body.monospaced())
                .frame(width: matchWidth, alignment: .leading)
                .help(rule.match)
            TextField("Note", text: $rule.note, prompt: Text("Add a note"))
                .labelsHidden()
                .textFieldStyle(.plain)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .help(rule.note)
            Picker("Via", selection: $rule.via) {
                ForEach(PathCatalog.paths) { PathLabel(via: $0).tag($0) }
            }
            .labelsHidden()
            .frame(width: 140)
            Button {
                rule.lock.toggle()
            } label: {
                Image(systemName: rule.lock ? "lock.fill" : "lock.open")
                    .foregroundStyle(rule.lock ? Color.orange : Color.secondary)
                    .frame(width: 18)
            }
            .buttonStyle(.borderless)
            .help(rule.lock
                  ? "Locked to \(rule.via.title): if it isn't connected this traffic is blocked, and the traffic switch doesn't move it. Click to unlock."
                  : "Lock to \(rule.via.title): never send this traffic anywhere else, even if \(rule.via.title) is down or the traffic switch forces another path.")
            Button(role: .destructive, action: onDelete) {
                Image(systemName: "minus.circle.fill")
            }
            .buttonStyle(.borderless)
            .foregroundStyle(.red)
            .help("Remove rule")
        }
        .opacity(rule.disabled ? 0.5 : 1)
    }
}

// MARK: - Activity

struct ActivityTab: View {
    @Environment(AppModel.self) private var model
    @ViewState private var showRoutes = false
    @ViewState private var errorsOnly = false
    @ViewState private var routes: [RouteEntry] = []
    @ViewState private var routesError: String?

    private static let timeFormat: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Picker("Show", selection: $showRoutes) {
                    Text("Log").tag(false)
                    Text("Routes").tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 200)
                Spacer()
                if showRoutes {
                    Button("Refresh", action: loadRoutes)
                } else {
                    Toggle("Errors only", isOn: $errorsOnly)
                    Button("Copy") { copyLogs() }
                    Button("Clear") { model.client.clearLogs() }
                    Button("Report a Bug…") { model.showBugReport() }
                }
            }
            if showRoutes { routesTable } else { logList }
        }
        .padding(16)
        .onChange(of: showRoutes) { _, on in if on { loadRoutes() } }
    }

    private var entries: [LogEntry] {
        errorsOnly ? model.client.logs.filter { $0.level == "error" } : model.client.logs
    }

    private var logList: some View {
        ScrollViewReader { proxy in
            List(entries) { entry in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(Self.timeFormat.string(from: entry.date))
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    Text(entry.source)
                        .font(.caption.weight(.semibold))
                        .frame(width: 70, alignment: .leading)
                        .foregroundStyle(entry.level == "error" ? .red : .secondary)
                    Text(entry.message)
                        .font(.callout)
                        .foregroundStyle(entry.level == "error" ? .red : .primary)
                        .textSelection(.enabled)
                }
                .id(entry.id)
            }
            .onChange(of: entries.count) { _, _ in
                if let last = entries.last { proxy.scrollTo(last.id, anchor: .bottom) }
            }
            .onAppear {
                if let last = entries.last { proxy.scrollTo(last.id, anchor: .bottom) }
            }
        }
    }

    private var routesTable: some View {
        VStack(alignment: .leading) {
            if let routesError {
                Text(routesError).foregroundStyle(.red)
            }
            Table(routes) {
                TableColumn("Destination") { Text($0.prefix).font(.body.monospaced()) }
                TableColumn("Goes to") { Text($0.target) }
                TableColumn("Why") { Text($0.reason).foregroundStyle(.secondary) }
            }
            Text("Routes added by VPN Switchboard. Your normal default route stays in place underneath, so if the helper stops, traffic falls back to your regular connection.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func loadRoutes() {
        Task {
            do {
                routes = try await model.client.routes()
                routesError = nil
            } catch {
                routesError = error.localizedDescription
            }
        }
    }

    private func copyLogs() {
        let text = entries.map { "\(Self.timeFormat.string(from: $0.date)) [\($0.level)] \($0.source): \($0.message)" }.joined(separator: "\n")
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

// MARK: - Helper

/// A page's title and what it's for, above its form.
struct PageHeader: View {
    let title: String
    let subtitle: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.largeTitle.weight(.semibold))
            Text(subtitle)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 22)
        .padding(.top, 18)
    }
}

/// The Settings page: the app (version, updates, menu bar, feedback) and its helper. Changes
/// apply at once, so it has no Save button.
struct GeneralPage: View {
    var body: some View {
        VStack(spacing: 0) {
            PageHeader(title: "Settings", subtitle: "Updates, the menu bar, reporting a bug, and the helper.")
            HelperTab()
        }
    }
}

struct HelperTab: View {
    @Environment(AppModel.self) private var model

    private var presenceNote: String {
        switch model.presence {
        case .both: "An icon in the menu bar for the traffic switch and your VPNs, and one in the Dock."
        case .menuBar: "The Dock icon shows while this window is open; close it and VPN Switchboard stays in the menu bar, which has the controls and opens the window again."
        case .dock: "No menu bar icon (nor its speed): right-click the Dock icon for the traffic switch and your VPNs."
        }
    }

    var body: some View {
        Form {
            Section {
                HStack(spacing: 14) {
                    AppIconArt().frame(width: 64, height: 64)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("VPN Switchboard").font(.title2.weight(.semibold))
                        Text("Version \(AppModel.appVersion) (build \(AppModel.build))")
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        Text("Cisco and your other VPNs side by side, routed by your rules.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 4)
            }
            Section {
                Picker("Show VPN Switchboard in", selection: Binding(get: { model.presence }, set: { model.presence = $0 })) {
                    ForEach(AppPresence.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
            } header: {
                Text("Where it shows")
            } footer: {
                Text(presenceNote + " It always shows in one of them, so you can see it's running.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            Section {
                Picker("Speed in the menu bar", selection: Binding(
                    get: { model.effectiveMenuSpeed },
                    set: { model.menuSpeed = $0 }
                )) {
                    Text("Off").tag("off")
                    Text("All VPNs").tag("vpns")
                    if NetSpeed.shared.physicalReceiveCounted {
                        Text("All traffic (Wi‑Fi and Ethernet)").tag("all")
                    }
                    Divider()
                    ForEach(model.speedPaths) { via in
                        PathLabel(via: via).tag(via.rawValue)
                    }
                }
                .disabled(!model.showInMenuBar)
                Picker("Show it in", selection: Binding(get: { model.speedInBits }, set: { model.speedInBits = $0 })) {
                    Text("Bytes: MB/s, like Shadowrocket").tag(false)
                    Text("Bits: Mbps, like speed tests").tag(true)
                }
                .disabled(model.menuSpeed == "off" || !model.showInMenuBar)
            } header: {
                Text("Menu bar")
            } footer: {
                Text("Upload ↑ and download ↓ per second, next to the menu bar icon. All VPNs adds up every connected VPN's tunnel (what goes Direct isn't in it); one VPN shows only its own tunnel. Speed tests count bits: 1 MB/s is 8 Mbps." + (NetSpeed.shared.physicalReceiveCounted ? " All traffic is everything this Mac sends and receives over Wi‑Fi and Ethernet." : " All traffic isn't offered: this version of macOS doesn't tell apps how much Wi‑Fi receives.") + (NetSpeed.shared.tunnelFactor != 1 ? " This macOS counts VPN tunnel traffic twice; VPN Switchboard corrects for it." : ""))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            Section {
                Toggle("Install updates automatically", isOn: Binding(get: { Updater.shared.autoUpdate }, set: { Updater.shared.autoUpdate = $0 }))
                LabeledContent(Updater.shared.status.isEmpty ? "Version \(AppModel.appVersion)" : Updater.shared.status) {
                    Button(Updater.shared.actionTitle) { Task { await Updater.shared.check(userInitiated: true) } }
                        .disabled(Updater.shared.busy || Updater.shared.installing)
                }
            } header: {
                Text("Updates")
            } footer: {
                Text("Once a day VPN Switchboard asks GitHub for a newer release. Updates are checked against the release's SHA-256 checksum and the app's signature before they're installed. A newer helper inside an update asks for your password once.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            Section {
                LabeledContent("Something not working?") {
                    HStack {
                        Button("See Open Issues") { NSWorkspace.shared.open(BugReport.issuesURL) }
                        Button("Report a Bug…") { model.showBugReport() }
                    }
                }
            } header: {
                Text("Feedback")
            } footer: {
                Text("Reports become public issues on GitHub (\(BugReport.repository)). You see everything before it's posted, from your own GitHub account; server names, addresses, user names and keys are left out of what's attached.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            Section("Helper") {
                LabeledContent("Status", value: status)
                if let state = model.state {
                    LabeledContent("Version") {
                        if model.helperOutdated {
                            Label("\(state.version), update to \(AppModel.helperVersion) available", systemImage: "arrow.down.circle.fill")
                                .foregroundStyle(.orange)
                        } else {
                            Text(state.version + (state.simulate ? " (simulation)" : ""))
                        }
                    }
                    LabeledContent("Physical network", value: state.physical.gateway.isEmpty ? "Offline" : "\(state.physical.interface) via \(state.physical.gateway)")
                    LabeledContent("Local resolver", value: state.dns.active ? "Active on \(state.dns.listen)" : "Off (no tunnel connected)")
                    if !state.dns.directServers.isEmpty {
                        LabeledContent("Direct DNS", value: state.dns.directServers.joined(separator: ", "))
                    }
                    if !state.dns.error.isEmpty {
                        Text(state.dns.error).foregroundStyle(.red)
                    }
                }
                LabeledContent("Socket", value: model.client.socketPath)
                HStack {
                    if model.helperOutdated {
                        Button(model.installing ? "Updating…" : "Update Helper to \(AppModel.helperVersion)…") {
                            model.installHelper()
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.installing)
                    } else {
                        Button(model.installing ? "Installing…" : (model.client.link == .missing ? "Install Helper…" : "Reinstall Helper…")) {
                            model.installHelper()
                        }
                        .disabled(model.installing)
                    }
                    if model.installing {
                        ProgressView().controlSize(.small)
                    }
                    if let notice = model.notice {
                        Text(notice).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Section("Uninstalling") {
                Text("Run this in Terminal. Stopping the helper disconnects the VPNs it runs and puts your DNS settings and routes back.")
                    .foregroundStyle(.secondary)
                Text("sudo \"/Applications/VPN Switchboard.app/Contents/Resources/uninstall-helper.sh\"")
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
                Text("Helper log: /Library/Logs/VPNSwitchboard/helper.log")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
        }
        .formStyle(.grouped)
    }

    private var status: String {
        switch model.client.link {
        case .connecting: "Connecting…"
        case .connected: "Running"
        case .missing: "Not installed"
        case .unavailable(let reason): "Not reachable: \(reason)"
        }
    }
}
