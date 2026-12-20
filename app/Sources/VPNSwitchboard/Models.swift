import Foundation

// Mirrors the helper's JSON (daemon/internal/...). Decoding is lenient: a missing key
// falls back to its default, so the app and helper can drift by a version.

extension KeyedDecodingContainer {
    func value<T: Decodable>(_ key: Key, _ fallback: T) -> T {
        (try? decodeIfPresent(T.self, forKey: key)) ?? fallback
    }
}

/// A path traffic can take: "direct", "cisco", or the ID of one of the connections
/// (WireGuard, OpenVPN, or another app's VPN such as Shadowrocket).
struct Via: RawRepresentable, Hashable, Codable, Identifiable, Sendable, ExpressibleByStringLiteral {
    var rawValue: String

    init(rawValue: String) { self.rawValue = rawValue == "wireguard" ? "shadowrocket" : rawValue }
    init(_ raw: String) { self.init(rawValue: raw) }
    init(stringLiteral value: String) { self.init(rawValue: value) }

    init(from decoder: Decoder) throws {
        self.init(rawValue: (try? decoder.singleValueContainer().decode(String.self)) ?? "direct")
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(rawValue)
    }

    static let direct: Via = "direct"
    static let cisco: Via = "cisco"
    static let shadowrocket: Via = "shadowrocket"

    var id: String { rawValue }

    /// The connection behind this path (nil for Direct and Cisco).
    var connection: Connection? { PathCatalog.connection(self) }

    var title: String {
        switch self {
        case .direct: "Direct"
        case .cisco: "Cisco"
        default: connection?.name ?? rawValue
        }
    }

    var symbol: String {
        switch self {
        case .direct: return "network"
        case .cisco: return "building.2.fill"
        default:
            guard let c = connection else { return "questionmark.circle" }
            if c.bundleId == Connection.shadowrocketBundleID { return "paperplane.fill" }
            return c.kind.symbol
        }
    }

    /// Another app runs it (VPN Switchboard starts and stops it through macOS).
    var isApp: Bool { connection?.kind == .app }
}

/// The connections the views know about, kept in step with the helper's state.
enum PathCatalog {
    nonisolated(unsafe) static var connections: [Connection] = []

    static func connection(_ v: Via) -> Connection? { connections.first { $0.id == v } }

    /// Every path: Direct, Cisco, then the connections.
    static var paths: [Via] { [.direct, .cisco] + connections.map(\.id) }

    /// Cisco and the connections.
    static var tunnels: [Via] { [.cisco] + connections.map(\.id) }
}

/// The traffic switch: follow the rules, or force everything through one path (nothing is
/// disconnected).
struct TrafficMode: Hashable, Identifiable, Sendable {
    var rawValue: String

    init(_ raw: String) { rawValue = raw == "wireguard" ? "shadowrocket" : (raw.isEmpty ? "rules" : raw) }

    static let rules = TrafficMode("rules")
    static func forced(_ via: Via) -> TrafficMode { TrafficMode(via.rawValue) }

    /// Rules, then forcing each path.
    static var all: [TrafficMode] { [.rules] + PathCatalog.paths.map(TrafficMode.forced) }

    var id: String { rawValue }
    var via: Via? { self == .rules ? nil : Via(rawValue) }
    var title: String { via?.title ?? "Rules" }
    var symbol: String { via?.symbol ?? "arrow.triangle.branch" }

    func summary(defaultVia: Via) -> String {
        guard let via else { return "Your rules first; everything else goes to \(defaultVia.title)." }
        switch via {
        case .direct: return "Everything uses your normal connection. Rules are paused, except locked ones."
        default:
            if via.isApp { return "Everything goes through \(via.title) and its own config. Rules are paused, except locked ones." }
            return "Everything goes through \(via.title). Rules are paused, except locked ones."
        }
    }
}

enum ConnectionKind: String, Codable, CaseIterable, Sendable {
    case app, wireguard, openvpn

    var title: String {
        switch self {
        case .app: "VPN app"
        case .wireguard: "WireGuard"
        case .openvpn: "OpenVPN"
        }
    }

    var symbol: String {
        switch self {
        case .app: "app.connected.to.app.below.fill"
        case .wireguard: "lock.shield.fill"
        case .openvpn: "key.fill"
        }
    }
}

/// A VPN besides Cisco: another app's VPN, or a WireGuard or OpenVPN tunnel the helper runs.
struct Connection: Codable, Equatable, Identifiable {
    static let shadowrocketBundleID = "com.liguangming.Shadowrocket"

    var id: Via = ""
    var name = ""
    var kind: ConnectionKind = .app
    var proxyPort = 0
    // A VPN another app runs, as macOS lists it (System Settings → VPN).
    var service = ""
    var serviceId = ""
    var bundleId = ""
    var interface = ""
    var dns = ""
    var fakeRange = ""
    // WireGuard config text; OpenVPN .ovpn text and the user name to suggest. The helper
    // shows private keys as "(saved)" and keeps them when that comes back unchanged.
    var wireguard = ""
    var openvpn = ""
    var username = ""
    var connectDirect = true

    init(id: Via, name: String, kind: ConnectionKind) {
        self.id = id
        self.name = name
        self.kind = kind
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = c.value(.id, "")
        name = c.value(.name, "")
        kind = c.value(.kind, .app)
        proxyPort = c.value(.proxyPort, 0)
        service = c.value(.service, "")
        serviceId = c.value(.serviceId, "")
        bundleId = c.value(.bundleId, "")
        interface = c.value(.interface, "")
        dns = c.value(.dns, "")
        fakeRange = c.value(.fakeRange, "")
        wireguard = c.value(.wireguard, "")
        openvpn = c.value(.openvpn, "")
        username = c.value(.username, "")
        connectDirect = c.value(.connectDirect, true)
    }

    /// A new ID like "wg-home", unique among the existing ones.
    static func newID(prefix: String, name: String, existing: [Via]) -> Via {
        let slug = name.lowercased().map { $0.isLetter || $0.isNumber ? String($0) : "-" }.joined()
            .split(separator: "-").joined(separator: "-").prefix(24)
        var base = slug.isEmpty ? prefix : "\(prefix)-\(slug)"
        if base.allSatisfy({ !$0.isASCII }) { base = prefix }
        var id = Via(base)
        var n = 2
        while existing.contains(id) || [Via.direct, .cisco, "rules"].contains(id) {
            id = Via("\(base)-\(n)")
            n += 1
        }
        return id
    }
}

/// A VPN configuration macOS knows about (for adding another app's VPN).
struct VPNService: Codable, Identifiable, Equatable {
    var id = ""
    var name = ""
    var bundleId = ""
    var type = ""
    var connected = false
    var status = ""

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = c.value(.id, "")
        name = c.value(.name, "")
        bundleId = c.value(.bundleId, "")
        type = c.value(.type, "")
        connected = c.value(.connected, false)
        status = c.value(.status, "")
    }
}

// MARK: - Config

struct CiscoProfile: Codable, Equatable {
    var server = ""
    var username = ""
    var authGroup = ""
    var userAgent = ""
    var reportedOS = "mac-intel"
    var clientVersion = ""
    var disableDTLS = false
    var connectDirect = true
    var serverCertPins: [String] = []

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        server = c.value(.server, "")
        username = c.value(.username, "")
        authGroup = c.value(.authGroup, "")
        userAgent = c.value(.userAgent, "")
        reportedOS = c.value(.reportedOS, "mac-intel")
        clientVersion = c.value(.clientVersion, "")
        disableDTLS = c.value(.disableDTLS, false)
        connectDirect = c.value(.connectDirect, true)
        serverCertPins = c.value(.serverCertPins, [])
    }
}

struct Rule: Codable, Identifiable, Equatable {
    var id = UUID()
    var match = ""
    var via: Via = .cisco
    var note = ""
    var disabled = false
    /// Locked: if `via` isn't connected the traffic is blocked instead of going elsewhere,
    /// and forced modes don't move it.
    var lock = false

    enum CodingKeys: String, CodingKey { case match, via, note, disabled, lock }

    init(match: String, via: Via, note: String = "", disabled: Bool = false, lock: Bool = false) {
        self.match = match
        self.via = via
        self.note = note
        self.disabled = disabled
        self.lock = lock
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        match = c.value(.match, "")
        via = c.value(.via, .cisco)
        note = c.value(.note, "")
        disabled = c.value(.disabled, false)
        lock = c.value(.lock, false)
    }

    static func == (a: Rule, b: Rule) -> Bool {
        a.match == b.match && a.via == b.via && a.note == b.note && a.disabled == b.disabled && a.lock == b.lock
    }
}

/// One local proxy per path; pinned apps are started with theirs.
struct AppProxySettings: Codable, Equatable {
    var enabled = true
    var ciscoPort = 7801
    var directPort = 7803
    // Each connection has its own port (Connection.proxyPort).

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = c.value(.enabled, true)
        ciscoPort = c.value(.ciscoPort, 7801)
        directPort = c.value(.directPort, 7803)
    }
}

/// An application pinned to one path.
struct AppRoute: Codable, Identifiable, Equatable {
    var bundleId = ""
    var name = ""
    var path = ""
    var via: Via = .cisco
    var autoRelaunch = false

    var id: String { bundleId }

    init(bundleId: String, name: String, path: String, via: Via, autoRelaunch: Bool = false) {
        self.bundleId = bundleId
        self.name = name
        self.path = path
        self.via = via
        self.autoRelaunch = autoRelaunch
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        bundleId = c.value(.bundleId, "")
        name = c.value(.name, "")
        path = c.value(.path, "")
        via = c.value(.via, .cisco)
        autoRelaunch = c.value(.autoRelaunch, false)
    }
}

struct Routing: Codable, Equatable {
    var defaultVia: Via = .shadowrocket
    var mode = "rules"
    var rules: [Rule] = []
    var useCiscoDomains = true
    var blockIPv6Leaks = true
    var manageDNS = true
    var directDNS: [String] = []

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        defaultVia = c.value(.defaultVia, .shadowrocket)
        mode = c.value(.mode, "rules")
        rules = c.value(.rules, [])
        useCiscoDomains = c.value(.useCiscoDomains, true)
        blockIPv6Leaks = c.value(.blockIPv6Leaks, true)
        manageDNS = c.value(.manageDNS, true)
        directDNS = c.value(.directDNS, [])
    }

    var trafficMode: TrafficMode { TrafficMode(mode) }
}

struct VPNConfig: Codable, Equatable {
    var enabled = true
    var cisco = CiscoProfile()
    var connections: [Connection] = []
    var routing = Routing()
    var appProxy = AppProxySettings()
    var apps: [AppRoute] = []

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = c.value(.enabled, true)
        cisco = c.value(.cisco, CiscoProfile())
        connections = c.value(.connections, [])
        routing = c.value(.routing, Routing())
        appProxy = c.value(.appProxy, AppProxySettings())
        apps = c.value(.apps, [])
    }

    /// The app proxy port of a path.
    func proxyPort(_ via: Via) -> Int {
        switch via {
        case .cisco: appProxy.ciscoPort
        case .direct: appProxy.directPort
        default: connections.first { $0.id == via }?.proxyPort ?? 0
        }
    }

    func hasPath(_ via: Via) -> Bool { via == .direct || via == .cisco || connections.contains { $0.id == via } }
}

// MARK: - Status

enum TunnelPhase: String {
    case disconnected, connecting, authenticating, connected, disconnecting, error

    var busy: Bool { self == .connecting || self == .authenticating || self == .disconnecting }
}

struct TunnelStatus: Codable, Equatable {
    var state = "disconnected"
    var message = ""
    var ifname = ""
    var addresses: [String] = []
    var dns: [String] = []
    var domains: [String] = []
    var server = ""
    var since: Int64 = 0
    var rxBytes: UInt64 = 0
    var txBytes: UInt64 = 0

    var phase: TunnelPhase { TunnelPhase(rawValue: state) ?? .disconnected }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        state = c.value(.state, "disconnected")
        message = c.value(.message, "")
        ifname = c.value(.ifname, "")
        addresses = c.value(.addresses, [])
        dns = c.value(.dns, [])
        domains = c.value(.domains, [])
        server = c.value(.server, "")
        since = c.value(.since, 0)
        rxBytes = c.value(.rxBytes, 0)
        txBytes = c.value(.txBytes, 0)
    }
}

struct DNSStatus: Codable, Equatable {
    var active = false
    var listen = ""
    var directServers: [String] = []
    var resolverDomains = 0
    var allNames = false
    var error = ""

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        active = c.value(.active, false)
        listen = c.value(.listen, "")
        directServers = c.value(.directServers, [])
        resolverDomains = c.value(.resolverDomains, 0)
        allNames = c.value(.allNames, false)
        error = c.value(.error, "")
    }
}

/// What the routing engine is doing right now.
struct RoutingStatus: Codable, Equatable {
    var enabled = true
    var mode = "rules"
    var effectiveMode = "rules"
    var effectiveDefault: Via = .direct
    var target: Via = .direct
    var systemDefault = "direct"
    var note = ""

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = c.value(.enabled, true)
        mode = c.value(.mode, "rules")
        effectiveMode = c.value(.effectiveMode, "rules")
        effectiveDefault = c.value(.effectiveDefault, .direct)
        target = c.value(.target, .direct)
        systemDefault = c.value(.systemDefault, "direct")
        note = c.value(.note, "")
    }

    var selectedMode: TrafficMode { TrafficMode(mode) }
    var activeMode: TrafficMode { TrafficMode(effectiveMode) }
}

struct PhysicalNetwork: Codable, Equatable {
    var gateway = ""
    var interface = ""

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        gateway = c.value(.gateway, "")
        interface = c.value(.interface, "")
    }
}

struct DaemonState: Codable, Equatable {
    var version = ""
    var simulate = false
    var config = VPNConfig()
    var tunnels: [String: TunnelStatus] = [:]
    var dns = DNSStatus()
    var physical = PhysicalNetwork()
    var routing = RoutingStatus()
    var routeCount = 0
    var ruleErrors: [String] = []
    var appProxies: [ProxyStatus] = []
    /// The helper has the openvpn program (OpenVPN connections can run).
    var openvpn = false

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        appProxies = c.value(.appProxies, [])
        version = c.value(.version, "")
        simulate = c.value(.simulate, false)
        config = c.value(.config, VPNConfig())
        tunnels = c.value(.tunnels, [:])
        dns = c.value(.dns, DNSStatus())
        physical = c.value(.physical, PhysicalNetwork())
        routing = c.value(.routing, RoutingStatus())
        routeCount = c.value(.routeCount, 0)
        ruleErrors = c.value(.ruleErrors, [])
        openvpn = c.value(.openvpn, false)
    }

    func tunnel(_ via: Via) -> TunnelStatus { tunnels[via.rawValue] ?? TunnelStatus() }
}

struct ProxyStatus: Codable, Equatable, Identifiable {
    var via: Via = .direct
    var listen = ""
    var running = false
    var active = 0
    var total = 0
    var error = ""
    /// Connections blocked because another network filter (antivirus web protection) took
    /// them over and sent them out another way; when that last happened (unix seconds).
    var rerouted = 0
    var reroutedAt: Double = 0
    var filter = ""
    var helper = ""
    /// When connections left through the path again after being re-routed (0 = not since).
    var recoveredAt: Double = 0
    /// A filter (ESET) checks this path's web connections; their servers are routed through
    /// the path so they keep it (routedServers right now).
    var filterRouting = false
    var routedServers = 0

    var id: String { via.rawValue }

    /// A filter is defeating this path: it re-routed a connection in the last few minutes,
    /// and none has got through properly since.
    var reroutedRecently: Bool {
        rerouted > 0 && reroutedAt > recoveredAt && Date().timeIntervalSince1970 - reroutedAt < 300
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        via = c.value(.via, .direct)
        listen = c.value(.listen, "")
        running = c.value(.running, false)
        active = c.value(.active, 0)
        total = c.value(.total, 0)
        error = c.value(.error, "")
        rerouted = c.value(.rerouted, 0)
        reroutedAt = c.value(.reroutedAt, 0)
        filter = c.value(.filter, "")
        helper = c.value(.helper, "")
        recoveredAt = c.value(.recoveredAt, 0)
        filterRouting = c.value(.filterRouting, false)
        routedServers = c.value(.routedServers, 0)
    }
}

// MARK: - Prompts and other messages

struct AuthChoice: Codable, Hashable {
    var name: String
    var label: String
}

struct AuthField: Codable, Identifiable {
    var name = ""
    var label = ""
    var type = "text"
    var value = ""
    var secondary = false
    var options: [AuthChoice] = []

    var id: String { name }

    init(name: String, label: String, type: String, value: String = "", secondary: Bool = false, options: [AuthChoice] = []) {
        self.name = name
        self.label = label
        self.type = type
        self.value = value
        self.secondary = secondary
        self.options = options
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = c.value(.name, "")
        label = c.value(.label, "")
        type = c.value(.type, "text")
        value = c.value(.value, "")
        secondary = c.value(.secondary, false)
        options = c.value(.options, [])
    }

    var isUsername: Bool {
        type == "text" && (["username", "user", "login", "email"].contains(name.lowercased()) || label.lowercased().contains("user"))
    }

    /// A password field that could be the account password. Whether it really is depends on
    /// the form; use `AuthForm.accountPasswordField`.
    var couldBeAccountPassword: Bool {
        type == "password" && !secondary && (name.lowercased() == "password" || label.lowercased() == "password")
    }
}

struct AuthForm: Codable, Identifiable {
    var requestId = ""
    var tunnel = "cisco"
    var server = ""
    var banner = ""
    var message = ""
    var error = ""
    var authId = ""
    var attempt = 1
    var fields: [AuthField] = []

    var id: String { requestId }

    /// The account password field: only in a form that also asks for the username. A
    /// follow-up form with just a password field is a second-factor challenge (an
    /// authenticator code, privacyIDEA, RSA…), even when the gateway names it "password".
    var accountPasswordField: AuthField? {
        guard fields.contains(where: \.isUsername), !authId.lowercased().contains("challenge") else { return nil }
        return fields.first(where: \.couldBeAccountPassword)
    }

    var secondFactorField: AuthField? {
        let account = accountPasswordField?.name
        return fields.first { $0.type == "password" && $0.name != account }
    }

    /// Duo-style push is offered only when the gateway mentions it.
    var offersPush: Bool {
        let text = ([message, banner] + fields.map(\.label)).joined(separator: " ").lowercased()
        return text.contains("push") || text.contains("duo")
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        requestId = c.value(.requestId, "")
        tunnel = c.value(.tunnel, "cisco")
        server = c.value(.server, "")
        banner = c.value(.banner, "")
        message = c.value(.message, "")
        error = c.value(.error, "")
        authId = c.value(.authId, "")
        attempt = c.value(.attempt, 1)
        fields = c.value(.fields, [])
    }
}

/// Decides which login fields the app can fill in by itself.
enum AuthAutofill {
    struct Plan: Equatable {
        var values: [String: String]
        var needsUser: Bool
    }

    /// The saved password is used once per Connect click, only in the account-password field,
    /// and never after the gateway reported an error (so a wrong one can't lock the account).
    static func plan(_ form: AuthForm, username: String, authGroup: String, savedPassword: String?, passwordUsed: Bool) -> Plan {
        var values: [String: String] = [:]
        var needsUser = !form.error.isEmpty
        let accountField = form.accountPasswordField?.name

        for field in form.fields {
            switch field.type {
            case "select":
                let wanted = authGroup.lowercased()
                if !wanted.isEmpty, let match = field.options.first(where: { $0.name.lowercased() == wanted || $0.label.lowercased() == wanted }) {
                    values[field.name] = match.name
                } else if !field.value.isEmpty {
                    values[field.name] = field.value
                } else {
                    needsUser = true
                }
            case "password":
                if field.name == accountField, let savedPassword, !savedPassword.isEmpty, !passwordUsed, form.error.isEmpty {
                    values[field.name] = savedPassword
                } else {
                    needsUser = true
                }
            default:
                if field.isUsername, !username.isEmpty {
                    values[field.name] = username
                } else if !field.value.isEmpty {
                    values[field.name] = field.value
                } else {
                    needsUser = true
                }
            }
        }
        return Plan(values: values, needsUser: needsUser)
    }
}

struct CertPrompt: Codable, Identifiable {
    var requestId = ""
    var tunnel = ""
    var server = ""
    var reason = ""
    var fingerprint = ""

    var id: String { requestId }
}

struct LogEntry: Codable, Identifiable {
    var time: Double = 0
    var level = "info"
    var source = ""
    var message = ""

    var id: String { "\(time)-\(source)-\(message.hashValue)" }
    var date: Date { Date(timeIntervalSince1970: time) }

    init(time: Double, level: String, source: String, message: String) {
        self.time = time
        self.level = level
        self.source = source
        self.message = message
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        time = c.value(.time, 0)
        level = c.value(.level, "info")
        source = c.value(.source, "")
        message = c.value(.message, "")
    }
}

struct Explanation: Codable {
    var target = ""
    var via: Via = .direct
    var reason = ""
    var wanted = ""
    var blocked = false

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        target = c.value(.target, "")
        via = c.value(.via, .direct)
        reason = c.value(.reason, "")
        wanted = c.value(.wanted, "")
        blocked = c.value(.blocked, false)
    }
}

struct RouteEntry: Codable, Identifiable {
    var prefix = ""
    var interface = ""
    var gateway = ""
    var reason = ""

    var id: String { prefix }
    var target: String { interface.isEmpty ? "via \(gateway)" : interface }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        prefix = c.value(.prefix, "")
        interface = c.value(.interface, "")
        gateway = c.value(.gateway, "")
        reason = c.value(.reason, "")
    }
}

/// Where the app shows itself. Never neither, so you can always see it's running.
enum AppPresence: String, CaseIterable, Identifiable, Sendable {
    case both, menuBar, dock

    var id: String { rawValue }

    /// Whether the Dock icon shows: always, except in the menu bar only while no window is open.
    func showsDockIcon(windowOpen: Bool) -> Bool {
        self != .menuBar || windowOpen
    }

    /// After the menu bar icon is put in or taken out (also by dragging it out of the menu
    /// bar). Taking it out keeps the Dock icon, so the app never shows nowhere.
    func showingMenuBar(_ show: Bool) -> AppPresence {
        switch (show, self) {
        case (true, .dock): .both
        case (false, .both), (false, .menuBar): .dock
        default: self
        }
    }

    var title: String {
        switch self {
        case .both: "Menu bar and Dock"
        case .menuBar: "Menu bar only"
        case .dock: "Dock only"
        }
    }
}
