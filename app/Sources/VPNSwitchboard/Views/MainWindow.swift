import AppKit
import SwiftUI

enum MainSection: String, CaseIterable, Identifiable {
    case overview, vpns, rules, routing, apps, activity, settings

    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: "Overview"
        case .vpns: "VPNs"
        case .rules: "Rules"
        case .routing: "Routing"
        case .apps: "Apps"
        case .activity: "Activity"
        case .settings: "Settings"
        }
    }

    var symbol: String {
        switch self {
        case .overview: "gauge.with.dots.needle.33percent"
        case .vpns: "network.badge.shield.half.filled"
        case .rules: "arrow.triangle.branch"
        case .routing: "signpost.right.and.left"
        case .apps: "square.grid.2x2"
        case .activity: "waveform.path.ecg"
        case .settings: "gearshape"
        }
    }
}

/// The application window.
struct MainView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationSplitView {
            List(MainSection.allCases, selection: Binding(get: { model.section }, set: { if let s = $0 { model.section = s } })) { section in
                Label(section.title, systemImage: section.symbol).tag(section)
            }
            .navigationSplitViewColumnWidth(min: 180, ideal: 200, max: 240)
            .safeAreaInset(edge: .bottom) { SidebarFooter() }
        } detail: {
            let connected = model.client.link == .connected && model.state != nil
            ZStack {
                // Kept alive while hidden, so unsaved edits survive switching pages.
                SettingsView(scope: .routing)
                    .opacity(model.section == .routing && connected ? 1 : 0)
                    .allowsHitTesting(model.section == .routing && connected)
                    .accessibilityHidden(model.section != .routing || !connected)
                SettingsView(scope: .vpns)
                    .opacity(model.section == .vpns && connected ? 1 : 0)
                    .allowsHitTesting(model.section == .vpns && connected)
                    .accessibilityHidden(model.section != .vpns || !connected)
                if model.section == .settings {
                    // Reachable without the helper too: it's where the helper is installed.
                    GeneralPage()
                } else if (model.section == .routing || model.section == .vpns) && connected {
                    EmptyView()
                } else if model.client.link != .connected || model.state == nil {
                    VStack {
                        Spacer()
                        HelperStatusView().frame(maxWidth: 420)
                        Spacer()
                    }
                    .frame(maxWidth: .infinity)
                    .padding(30)
                } else {
                    switch model.section {
                    case .overview: OverviewView()
                    case .rules: RulesView()
                    case .apps: AppsView()
                    case .activity: ActivityTab()
                    case .vpns, .routing, .settings: EmptyView()
                    }
                }
            }
            .frame(minWidth: 560, minHeight: 460)
        }
    }
}

private struct SidebarFooter: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Divider()
            HStack(spacing: 8) {
                LogoEmblem(compact: true).frame(width: 16)
                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 4) {
                        Text("VPN Switchboard").font(.caption.weight(.semibold))
                        Text(AppModel.appVersion).font(.caption).foregroundStyle(.secondary)
                    }
                    .help("VPN Switchboard \(AppModel.appVersion) (build \(AppModel.build))")
                    if model.helperOutdated {
                        Button {
                            model.installHelper()
                        } label: {
                            Text(model.installing ? "Updating the helper…" : "Helper \(model.state?.version ?? "") · Update")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.orange)
                        }
                        .buttonStyle(.plain)
                        .disabled(model.installing)
                        .help("Update the helper to \(AppModel.helperVersion)")
                    } else {
                        Text(model.installing ? "Installing the helper…" : helperText).font(.caption2).foregroundStyle(.secondary)
                    }
                }
                Spacer()
            }
            .padding(.horizontal, 12)
            .padding(.bottom, 10)
        }
    }

    private var helperText: String {
        switch model.client.link {
        case .connected: model.state?.simulate == true ? "Simulation" : "Helper \(model.state?.version ?? "")"
        case .missing: "Helper not installed"
        default: "Helper not reachable"
        }
    }
}

// MARK: - Overview

struct OverviewView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let state = model.state {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HelperUpdateBanner()
                    TrafficHero(state: state)
                    LazyVGrid(columns: [GridItem(.flexible(), spacing: 14, alignment: .top), GridItem(.flexible(), spacing: 14, alignment: .top)], spacing: 14) {
                        CiscoCard(status: state.tunnel(.cisco), profile: state.config.cisco)
                        ForEach(state.config.connections) { c in
                            ConnectionCard(connection: c, status: state.tunnel(c.id), openvpnAvailable: state.openvpn || state.simulate)
                        }
                    }
                    Card {
                        VStack(alignment: .leading, spacing: 8) {
                            Label("Where does it go?", systemImage: "magnifyingglass").font(.headline)
                            ExplainField(placeholder: "A site or address, e.g. wiki.corp.example.com or 10.1.2.3")
                        }
                    }
                    NetworkFacts(state: state)
                    if let notice = model.notice {
                        Label(notice, systemImage: "info.circle").foregroundStyle(.secondary)
                    }
                }
                .padding(22)
            }
        }
    }
}

struct Card<Content: View>: View {
    @ViewBuilder var content: Content

    var body: some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 14))
            .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(.separator.opacity(0.6)))
    }
}

/// The traffic switch with a plain-language summary of what's happening.
struct TrafficHero: View {
    @Environment(AppModel.self) private var model
    let state: DaemonState

    var body: some View {
        let active = state.routing.activeMode
        let target = state.routing.target
        let on = state.config.enabled
        Card {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 14) {
                    if on, active != .rules, PathIcons.image(for: target) != nil {
                        PathIcon(via: target, size: 50)
                    } else {
                        ZStack {
                            Circle().fill(on ? AnyShapeStyle(target.tint.gradient) : AnyShapeStyle(Color.secondary.opacity(0.35)))
                            Image(systemName: on ? active.symbol : "power").font(.system(size: 22, weight: .semibold)).foregroundStyle(.white)
                        }
                        .frame(width: 50, height: 50)
                    }
                    VStack(alignment: .leading, spacing: 3) {
                        Text(on ? headline(active, target) : "VPN Switchboard is off").font(.title2.weight(.semibold))
                        Text(on ? subline(state) : "Your Mac routes normally. Cisco stays signed in, and nothing is blocked.").foregroundStyle(.secondary)
                    }
                    Spacer()
                    MasterSwitch()
                }
                TrafficModePicker(selection: state.routing.selectedMode) { model.setMode($0) }
                    .disabled(!on)
                Text(state.routing.selectedMode.summary(defaultVia: state.config.routing.defaultVia))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                if !state.routing.note.isEmpty {
                    Label(state.routing.note, systemImage: "exclamationmark.triangle.fill")
                        .font(.callout)
                        .foregroundStyle(.orange)
                }
            }
        }
    }

    private func headline(_ mode: TrafficMode, _ target: Via) -> String {
        mode == .rules ? "Following your rules" : "Everything through \(target.title)"
    }

    private func subline(_ state: DaemonState) -> String {
        let rules = state.config.routing.rules.filter { !$0.disabled }.count
        if state.routing.activeMode == .rules {
            return "\(rules) rule\(rules == 1 ? "" : "s") · everything else → \(state.routing.target.title)"
        }
        return "\(rules) rule\(rules == 1 ? "" : "s") paused · switch back to Rules any time"
    }
}

struct TrafficModePicker: View {
    let selection: TrafficMode
    let onChange: (TrafficMode) -> Void

    @ViewBuilder
    private func modeLabel(_ mode: TrafficMode, title: String) -> some View {
        if let via = mode.via {
            PathLabel(via: via, title: title)
        } else {
            Label(title, systemImage: mode.symbol)
        }
    }

    var body: some View {
        let modes = TrafficMode.all
        let picker = Picker("Traffic", selection: Binding(get: { selection }, set: onChange)) {
            ForEach(modes) { mode in
                modeLabel(mode, title: mode == .rules ? "Follow the rules" : "Force everything through \(mode.title)").tag(mode)
            }
        }
        if modes.count <= 5 {
            Picker("Traffic", selection: Binding(get: { selection }, set: onChange)) {
                ForEach(modes) { mode in modeLabel(mode, title: mode.title).tag(mode) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
        } else {
            // Too many paths for a segmented control.
            picker.pickerStyle(.menu).labelsHidden().frame(maxWidth: 380, alignment: .leading)
        }
    }
}

struct CiscoCard: View {
    @Environment(AppModel.self) private var model
    let status: TunnelStatus
    let profile: CiscoProfile

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                CardHeader(via: .cisco, phase: status.phase, subtitle: profile.server.isEmpty ? "Not set up" : profile.server)
                VStack(alignment: .leading, spacing: 4) {
                    switch status.phase {
                    case .connected:
                        Fact("Address", status.addresses.first.map(Format.address) ?? "—")
                        Fact("Connected for", Format.duration(since: status.since))
                        Fact("Traffic", "↓ \(Format.bytes(status.rxBytes))  ↑ \(Format.bytes(status.txBytes))")
                        if !status.domains.isEmpty { Fact("Domains", status.domains.joined(separator: ", ")) }
                    case .error:
                        Text(status.message).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                    default:
                        Text(status.phase == .disconnected ? "Sign in to reach your company network." : status.phase.label)
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
                HStack {
                    switch status.phase {
                    case .connected:
                        Button("Disconnect") { model.disconnect(.cisco) }
                    case .connecting, .authenticating:
                        Button("Cancel") { model.disconnect(.cisco) }
                        ProgressView().controlSize(.small)
                    case .disconnecting:
                        ProgressView().controlSize(.small)
                    case .disconnected, .error:
                        Button("Connect") {
                            profile.server.isEmpty ? model.showVPN(.cisco) : model.connect(.cisco)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Via.cisco.tint)
                    }
                    Spacer()
                }
            }
        }
    }
}

/// One connection: another app's VPN, or a WireGuard or OpenVPN tunnel the helper runs.
struct ConnectionCard: View {
    @Environment(AppModel.self) private var model
    let connection: Connection
    let status: TunnelStatus
    var openvpnAvailable = true

    private var via: Via { connection.id }
    private var isApp: Bool { connection.kind == .app }

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 12) {
                CardHeader(via: via, phase: status.phase, status: statusLine)
                VStack(alignment: .leading, spacing: 4) {
                    switch status.phase {
                    case .connected:
                        if let a = status.addresses.first, !isApp || connection.fakeRange.isEmpty { Fact("Address", Format.address(a)) }
                        if !status.dns.isEmpty { Fact("DNS", status.dns.joined(separator: ", ")) }
                        Fact(isApp ? "Running for" : "Connected for", Format.duration(since: status.since))
                        if !isApp { Fact("Traffic", "↓ \(Format.bytes(status.rxBytes))  ↑ \(Format.bytes(status.txBytes))") }
                        if !status.message.isEmpty, !isApp {
                            Label(status.message, systemImage: "exclamationmark.triangle.fill")
                                .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                        } else if isApp, !connection.fakeRange.isEmpty {
                            Text("Gets everything you send it, and handles it with its own config.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    case .error:
                        Text(status.message).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                    default:
                        Text(idleText).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                HStack {
                    switch status.phase {
                    case .connected:
                        Button(isApp ? "Stop" : "Disconnect") { model.disconnect(via) }
                    case .connecting, .authenticating:
                        Button("Cancel") { model.disconnect(via) }
                        ProgressView().controlSize(.small)
                    case .disconnecting:
                        ProgressView().controlSize(.small)
                    case .disconnected, .error:
                        Button(isApp ? "Start" : "Connect") { model.connect(via) }
                            .buttonStyle(.borderedProminent)
                            .tint(via.tint)
                            .disabled(connection.kind == .openvpn && !openvpnAvailable)
                    }
                    if isApp, !connection.bundleId.isEmpty {
                        Button("Open app") { model.openVPNApp(bundleId: connection.bundleId, name: connection.name) }
                            .buttonStyle(.link)
                    }
                    Spacer()
                    Button {
                        model.showVPN(connection.id)
                    } label: {
                        Image(systemName: "slider.horizontal.3")
                    }
                    .buttonStyle(.borderless)
                    .help("Edit \(connection.name) on the VPNs page")
                }
            }
        }
    }

    /// "Running on utun9", "Connected on utun12 · WireGuard", "Not running · VPN app"…
    private var statusLine: String {
        let on = status.ifname.isEmpty ? "" : " on \(status.ifname)"
        switch (connection.kind, status.phase) {
        case (.app, .connected): return "Running\(on)"
        case (.app, .disconnected): return "Not running · \(connection.service.isEmpty || connection.service == connection.name ? "VPN app" : connection.service)"
        case (.app, _): return status.phase.label
        case (_, .connected): return "Connected\(on)"
        default: return "\(status.phase.label) · \(connection.kind.title)"
        }
    }

    private var idleText: String {
        switch connection.kind {
        case .app: status.phase == .connecting ? status.message : "Start it to route traffic to it."
        case .openvpn where !openvpnAvailable: "OpenVPN isn't in the installed helper. Install it (brew install openvpn), rebuild the app, then update the helper."
        default: status.phase == .connecting ? "Connecting…" : "Connect to route traffic to it."
        }
    }
}

/// A card's top: the icon, the name with its Forced / Default badges, and one status line
/// ("● Connected · vpn.example.com"). Badges shrink to icons when the card is narrow.
struct CardHeader: View {
    let via: Via
    let phase: TunnelPhase
    /// The status line; by default the phase, then the subtitle.
    let status: String

    init(via: Via, phase: TunnelPhase, subtitle: String) {
        self.via = via
        self.phase = phase
        status = subtitle.isEmpty ? phase.label : "\(phase.label) · \(subtitle)"
    }

    init(via: Via, phase: TunnelPhase, status: String) {
        self.via = via
        self.phase = phase
        self.status = status
    }

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            PathIcon(via: via, size: 38, active: phase == .connected)
            // The badges beside the name when there's room, else on a line of their own.
            ViewThatFits(in: .horizontal) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(alignment: .center, spacing: 8) {
                        title
                        Spacer(minLength: 0)
                        PathRoleBadges(via: via)
                    }
                    statusLine
                }
                VStack(alignment: .leading, spacing: 3) {
                    title
                    statusLine
                    PathRoleBadges(via: via)
                        .padding(.top, 2)
                }
            }
        }
    }

    private var title: some View {
        Text(via.title)
            .font(.headline)
            .lineLimit(1)
            .truncationMode(.tail)
    }

    private var statusLine: some View {
        HStack(spacing: 5) {
            StatusDot(color: phase.color)
            Text(status)
                .lineLimit(1)
                .truncationMode(.tail)
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .help(status)
    }
}

struct Fact: View {
    let label: String
    let value: String

    init(_ label: String, _ value: String) {
        self.label = label
        self.value = value
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label).foregroundStyle(.secondary).frame(width: 100, alignment: .leading)
            Text(value).textSelection(.enabled).lineLimit(2)
        }
        .font(.callout)
    }
}

struct NetworkFacts: View {
    let state: DaemonState

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 6) {
                Label("Network", systemImage: "point.3.connected.trianglepath.dotted").font(.headline)
                Fact("Physical", state.physical.gateway.isEmpty ? "Offline" : "\(state.physical.interface) via \(state.physical.gateway)")
                Fact("System default", systemDefault)
                Fact("Network DNS", state.dns.directServers.joined(separator: ", "))
                Fact("Local resolver", resolver)
                Fact("Routes added", "\(state.routeCount)")
            }
        }
    }

    private var systemDefault: String {
        switch state.routing.systemDefault {
        case "direct", "": "Your normal connection"
        case "other": "Another VPN app"
        default: "\(Via(state.routing.systemDefault).title) (VPN Switchboard carves your rules out of it)"
        }
    }

    private var resolver: String {
        guard state.dns.active else { return state.dns.error.isEmpty ? "Off (nothing connected)" : state.dns.error }
        if state.dns.allNames { return "Answering every name (\(state.routing.target.title) has to resolve them)" }
        return "Answering \(state.dns.resolverDomains) rule domain\(state.dns.resolverDomains == 1 ? "" : "s"); the rest stays with \(state.routing.target.isApp ? state.routing.target.title : "the network")"
    }
}

// MARK: - Rules

/// The rules that send traffic to one place, shown together.
private struct RuleGroup: Identifiable {
    let via: Via
    let ids: [UUID]
    var id: String { via.rawValue }
}

struct RulesView: View {
    @Environment(AppModel.self) private var model
    @FocusState private var addFocused: Bool
    @ViewState private var draft: [Rule] = []
    @ViewState private var loaded = false
    @ViewState private var newMatch = ""
    @ViewState private var newVia: Via = .cisco
    @ViewState private var filter = ""
    @ViewState private var saving = false
    @ViewState private var saveError: String?

    private var saved: [Rule] { model.state?.config.routing.rules ?? [] }
    private var dirty: Bool { loaded && draft != saved }

    /// The rules by where they send traffic, in the app's usual order of paths; rules for a
    /// path that's gone come last.
    private var groups: [RuleGroup] {
        var order = PathCatalog.paths
        for r in draft where !order.contains(r.via) { order.append(r.via) }
        return order.compactMap { via in
            let ids = draft.filter { $0.via == via && shown($0) }.map(\.id)
            return ids.isEmpty ? nil : RuleGroup(via: via, ids: ids)
        }
    }

    private func shown(_ r: Rule) -> Bool {
        filter.isEmpty || r.match.localizedCaseInsensitiveContains(filter) || r.note.localizedCaseInsensitiveContains(filter)
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollViewReader { scroll in
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    header
                    addRow.id("addRow")
                    if draft.isEmpty {
                        Text("No rules yet. Add your company's domains and networks for Cisco, and sites that should skip Shadowrocket as Direct.")
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 20)
                    } else {
                        TextField("Filter", text: $filter, prompt: Text("Filter rules"))
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 260)
                        let matchWidth = RuleRow.matchWidth(for: draft)
                        if groups.isEmpty {
                            Text("No rules match “\(filter)”.").foregroundStyle(.secondary)
                        }
                        ForEach(groups) { group in
                            VStack(alignment: .leading, spacing: 8) {
                                RuleGroupHeader(via: group.via, count: group.ids.count) {
                                    newVia = group.via
                                    addFocused = true
                                    withAnimation { scroll.scrollTo("addRow", anchor: .top) }
                                }
                                VStack(spacing: 0) {
                                    ForEach(Array(group.ids.enumerated()), id: \.element) { n, id in
                                        if let i = draft.firstIndex(where: { $0.id == id }) {
                                            RuleRow(rule: $draft[i], matchWidth: matchWidth) { draft.removeAll { $0.id == id } }
                                                .padding(.vertical, 6)
                                                .padding(.horizontal, 12)
                                            if n < group.ids.count - 1 { Divider() }
                                        }
                                    }
                                }
                                .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
                                .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.separator.opacity(0.6)))
                            }
                        }
                    }
                    if let errors = model.state?.ruleErrors, !errors.isEmpty {
                        ForEach(errors, id: \.self) { Label($0, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red) }
                    }
                    Text("A domain includes all its subdomains; * and ? are wildcards; ranges use CIDR (10.0.0.0/8). The most specific rule wins. A rule for a path that isn't connected is skipped, unless it's locked (🔒): then that traffic is blocked instead, and the traffic switch doesn't move it either.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(22)
            }
            }
            Divider()
            HStack(spacing: 10) {
                if let saveError {
                    Label(saveError, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red).lineLimit(3)
                } else if dirty {
                    Text("Unsaved changes").foregroundStyle(.secondary)
                }
                Spacer()
                Button("Revert") { load() }.disabled(!dirty)
                Button(saving ? "Saving…" : "Save") { save() }
                    .keyboardShortcut("s")
                    .buttonStyle(.borderedProminent)
                    .disabled(!dirty || saving)
            }
            .padding(12)
        }
        .onAppear(perform: load)
        .onChange(of: model.state?.config.routing.rules) { _, _ in if !dirty { load() } }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Rules").font(.largeTitle.weight(.semibold))
            HStack(spacing: 6) {
                Text("Matching traffic goes where the rule says. Everything else goes to")
                ViaBadge(via: model.state?.config.routing.defaultVia ?? .shadowrocket)
                Button("Change default…") { model.showMain(.routing) }
                    .buttonStyle(.link)
            }
            .foregroundStyle(.secondary)
            if let mode = model.state?.routing.activeMode, mode != .rules {
                Label("Rules are paused: everything is going through \(mode.title), except locked rules. Switch to Rules on the Overview page or in the menu bar.", systemImage: "pause.circle.fill")
                    .foregroundStyle(.orange)
            }
        }
    }

    private var addRow: some View {
        HStack {
            TextField("New rule", text: $newMatch, prompt: Text("corp.example.com, 10.0.0.0/8, *.internal.example.net"))
                .textFieldStyle(.roundedBorder)
                .focused($addFocused)
                .onSubmit(add)
            Picker("Via", selection: $newVia) {
                ForEach(PathCatalog.paths) { PathLabel(via: $0).tag($0) }
            }
            .labelsHidden()
            .frame(width: 140)
            Button("Add", action: add)
                .disabled(newMatch.trimmingCharacters(in: .whitespaces).isEmpty)
        }
    }

    private func load() {
        draft = saved
        loaded = true
        saveError = nil
    }

    private func add() {
        let parts = newMatch
            .split(whereSeparator: { $0 == "," || $0 == " " || $0 == "\n" })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        for part in parts where !draft.contains(where: { $0.match.lowercased() == part.lowercased() }) {
            draft.append(Rule(match: part, via: newVia))
        }
        newMatch = ""
    }

    private func save() {
        saving = true
        saveError = nil
        model.saveRules(draft) { error in
            saving = false
            saveError = error?.localizedDescription
        }
    }
}

/// A section of the Rules page: where its rules send traffic, how many there are, whether that
/// path is up, and a quick way to add another rule for it.
private struct RuleGroupHeader: View {
    @Environment(AppModel.self) private var model
    let via: Via
    let count: Int
    let onAdd: () -> Void

    private var known: Bool { PathCatalog.paths.contains(via) }

    var body: some View {
        HStack(spacing: 8) {
            PathIcon(via: via, size: 20)
            Text(known ? via.title : "\(via.rawValue): not one of your VPNs")
                .font(.headline)
                .lineLimit(1)
            Text("\(count) rule\(count == 1 ? "" : "s")")
                .font(.caption)
                .foregroundStyle(.secondary)
            if known, via != .direct, let phase = model.state?.tunnel(via).phase {
                HStack(spacing: 4) {
                    StatusDot(color: phase.color)
                    Text(phase.label)
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }
            PathRoleBadges(via: via)
            Spacer(minLength: 8)
            if known {
                Button(action: onAdd) {
                    Label("Add", systemImage: "plus")
                }
                .buttonStyle(.borderless)
                .controlSize(.small)
                .help("Add a rule that sends traffic to \(via.title)")
            }
        }
        .padding(.horizontal, 4)
    }
}
