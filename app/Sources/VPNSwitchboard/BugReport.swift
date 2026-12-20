import AppKit
import SwiftUI

/// Reporting a bug as a GitHub issue. Nothing is sent from the app: it opens GitHub's
/// new-issue page filled in, and the person posts it from their own GitHub account. (A token
/// inside a public app would let anyone post or change issues as the repository.)
enum BugReport {
    /// Where issues go (owner/name). Issues there are public.
    static let repository = "b3hz4d/vpn-switchboard"
    /// The issue form in the repository (.github/ISSUE_TEMPLATE/bug_report.yml).
    static let template = "bug_report.yml"
    /// GitHub refuses very long addresses: the filled-in page stays well under that.
    static let maxURLLength = 7000

    static var issuesURL: URL { URL(string: "https://github.com/\(repository)/issues")! }

    // MARK: Diagnostics

    /// What's attached: versions, this Mac, how VPN Switchboard is set up and what the helper said
    /// recently, without server names, addresses, user names, VPN names or keys.
    @MainActor
    static func diagnostics(model: AppModel) -> String {
        let state = model.state
        var lines: [String] = []
        lines.append("VPN Switchboard \(AppModel.appVersion) (build \(AppModel.build)), helper \(state?.version.nonEmpty ?? "–")\(state?.simulate == true ? " (simulation)" : "")")
        lines.append("macOS \(osVersion), \(machineArch), \(macModel)")
        lines.append("Helper: \(helperLink(model))")
        guard let state else { return lines.joined(separator: "\n") }

        let names = anonymousNames(state.config)
        let config = state.config
        // What the app writes here is safe; free text (errors, notes, the log) is cleaned.
        let words = privateWords(config), labels = labels(config)
        let clean = { (text: String) in redact(text, words: words, labels: labels) }
        lines.append("Switch: \(config.enabled ? "on" : "off"), traffic: \(modeText(state.routing.mode, names)), default: \(names[config.routing.defaultVia] ?? config.routing.defaultVia.rawValue)")
        if state.routing.effectiveMode != state.routing.mode {
            lines.append("Traffic in effect: \(modeText(state.routing.effectiveMode, names))\(state.routing.note.isEmpty ? "" : " (\(clean(state.routing.note)))")")
        }
        let locked = config.routing.rules.filter(\.lock).count
        lines.append("Rules: \(config.routing.rules.count) (\(locked) locked), rule errors: \(state.ruleErrors.count), pinned apps: \(config.apps.count), routes: \(state.routeCount)")
        lines.append("OpenVPN available: \(state.openvpn ? "yes" : "no"), physical network: \(state.physical.gateway.isEmpty ? "offline" : state.physical.interface)")
        if let filter = state.appProxies.first(where: { !$0.filter.isEmpty }) {
            lines.append("Web filter: \(clean(filter.filter)), filter routing: \(filter.filterRouting ? "on" : "off"), pinned servers: \(filter.routedServers)")
        }

        lines.append("")
        lines.append("VPNs:")
        let cisco = state.tunnel(.cisco)
        lines.append("- Cisco\(config.cisco.server.isEmpty ? " (not set up)" : ""): \(tunnelText(cisco, clean))\(config.cisco.disableDTLS ? ", TLS only" : "")\(config.cisco.connectDirect ? ", direct" : "")")
        for c in config.connections {
            var line = "- \(names[c.id] ?? c.id.rawValue)"
            if c.kind == .app, !c.bundleId.isEmpty { line += " (\(publicApps.contains(c.bundleId) ? c.bundleId : "another app"))" }
            line += ": \(tunnelText(state.tunnel(c.id), clean))"
            if c.connectDirect { line += ", direct" }
            if !c.fakeRange.isEmpty { line += ", fake range set" }
            lines.append(line)
        }
        if !state.appProxies.isEmpty {
            lines.append("")
            lines.append("App proxies:")
            for p in state.appProxies {
                var line = "- \(names[p.via] ?? p.via.rawValue): \(p.running ? "running" : "stopped"), \(p.active) open, \(p.total) total"
                if p.rerouted > 0 { line += ", re-routed \(p.rerouted)" }
                if !p.error.isEmpty { line += ", error: \(clean(p.error))" }
                lines.append(line)
            }
        }
        let problems = model.client.logs.filter { $0.level != "info" && $0.level != "debug" }.suffix(25)
        if !problems.isEmpty {
            lines.append("")
            lines.append("Recent helper warnings and errors:")
            let time = DateFormatter()
            time.dateFormat = "MM-dd HH:mm:ss"
            for e in problems {
                lines.append("\(time.string(from: e.date)) \(e.level) \(clean(e.source)): \(clean(e.message))")
            }
        }
        return lines.joined(separator: "\n")
    }

    /// Cisco, then each VPN as its kind and number ("WireGuard 1"): names are often personal.
    static func anonymousNames(_ config: VPNConfig) -> [Via: String] {
        var out: [Via: String] = [.direct: "Direct", .cisco: "Cisco"]
        var counts: [ConnectionKind: Int] = [:]
        for c in config.connections {
            counts[c.kind, default: 0] += 1
            let kind = c.kind == .app ? "VPN app" : c.kind.title
            out[c.id] = "\(kind) \(counts[c.kind]!)"
        }
        return out
    }

    /// Each VPN's ID, name and macOS service name, to its anonymous label.
    static func labels(_ config: VPNConfig) -> [String: String] {
        let names = anonymousNames(config)
        var out: [String: String] = [:]
        for c in config.connections {
            guard let label = names[c.id] else { continue }
            for text in [c.id.rawValue, c.name, c.service] where text.trimmingCharacters(in: .whitespaces).count >= 3 {
                out[text.trimmingCharacters(in: .whitespaces)] = label
            }
        }
        return out
    }

    /// What must not be in a public issue, besides the labels and what the patterns catch:
    /// the gateway, user names and groups, rules, and this Mac's and its owner's names, plus
    /// the company-like part of every domain in the setup ("acme" of vpn.acme.co.uk), so a
    /// company name in free text ("Acme CA", "Acme-2FA") goes too.
    @MainActor
    static func privateWords(_ config: VPNConfig) -> [String] {
        var words = [config.cisco.server, config.cisco.username, config.cisco.authGroup] + config.cisco.serverCertPins
        var hosts = [config.cisco.server]
        for c in config.connections {
            words += [c.username, c.dns, c.service]
            hosts += configHosts(c.wireguard, key: "endpoint") + configHosts(c.openvpn, key: "remote")
        }
        for rule in config.routing.rules {
            words.append(rule.match)
            hosts.append(rule.match)
        }
        words += hosts.flatMap(companyWords)
        words += [NSUserName(), NSFullUserName(), Host.current().localizedName ?? "", ProcessInfo.processInfo.hostName]
        words += NSFullUserName().split(whereSeparator: { $0 == " " || $0 == "-" }).map(String.init)
        return words.map { $0.trimmingCharacters(in: .whitespaces) }.filter { $0.count >= 3 && !commonWords.contains($0.lowercased()) }
    }

    /// The hosts a WireGuard (Endpoint = host:port) or OpenVPN (remote host port) config names.
    static func configHosts(_ text: String, key: String) -> [String] {
        text.split(whereSeparator: \.isNewline).compactMap { line in
            let parts = line.replacingOccurrences(of: "=", with: " ").split(separator: " ").map(String.init)
            guard parts.count >= 2, parts[0].lowercased() == key else { return nil }
            var host = parts[1]
            if host.hasPrefix("["), let end = host.firstIndex(of: "]") { host = String(host[host.index(after: host.startIndex)..<end]) }
            else if key == "endpoint", let colon = host.lastIndex(of: ":") { host = String(host[..<colon]) }
            return host
        }
    }

    /// The part of a domain that names its owner: "acme" for vpn.acme.com, *.acme.co.uk.
    static func companyLabel(_ host: String) -> String? {
        var labels = host.lowercased().split(separator: ".").map(String.init).filter { $0 != "*" && !$0.isEmpty }
        guard labels.count >= 2, labels.allSatisfy({ !$0.allSatisfy(\.isNumber) }) else { return nil }
        labels.removeLast() // the top-level domain
        if labels.count >= 2, secondLevels.contains(labels.last!) { labels.removeLast() }
        guard let label = labels.last, label.count >= 3, !commonWords.contains(label) else { return nil }
        return label
    }

    /// The company-like labels of a domain, and the parts of a hyphenated one ("acme" and
    /// "acme-corp" for vpn.acme-corp.com), so "Acme Corp CA" is caught too.
    static func companyWords(_ host: String) -> [String] {
        guard let label = companyLabel(host) else { return [] }
        let parts = label.split(separator: "-").map(String.init).filter { $0.count >= 4 && !commonWords.contains($0) }
        return [label] + (label.contains("-") ? parts : [])
    }

    private static let secondLevels: Set<String> = ["co", "com", "net", "org", "ac", "gov", "edu", "ltd", "plc", "or", "ne", "go", "id"]
    /// Words too common to hide (they'd blank out useful text) or that name nobody.
    private static let commonWords: Set<String> = ["vpn", "www", "mail", "secure", "sso", "login", "api", "gateway", "remote", "access", "portal", "corp", "home", "local", "intranet", "internal", "office", "cisco", "wireguard", "openvpn", "shadowrocket", "direct", "localhost", "admin", "user", "test", "example", "google", "apple", "microsoft", "github", "cloudflare", "amazonaws", "azure"]

    /// VPN apps whose IDs say nothing about the person (a company's own app ID would).
    static let publicApps: Set<String> = [
        "com.cisco.secureclient.gui", "com.cisco.anyconnect.gui", "com.wireguard.macos", "org.openvpn.client.app",
        "net.tunnelblick.tunnelblick", "com.liguangming.Shadowrocket", "com.torguard.TorGuard", "com.v2box.app", "com.nordvpn.macos", "com.expressvpn.ExpressVPN",
        "com.surfshark.vpnclient.macos", "com.protonvpn.mac", "com.mullvad.vpn", "com.privateinternetaccess.vpn", "com.tailscale.ipn.macos",
    ]

    // MARK: Redaction

    /// Removes what could identify a person, company, network or this Mac: VPN names and IDs
    /// become their labels ("WireGuard 1"); the given words, links, e-mail addresses,
    /// certificate names, hardware addresses, UUIDs, IP addresses, host names, folders under
    /// /Users and anything that looks like a key or token go. `found` gets what was taken out.
    static func redact(_ text: String, words: [String], labels: [String: String] = [:], found: ((String) -> Void)? = nil) -> String {
        var s = text.replacingOccurrences(of: NSHomeDirectory(), with: "~")
        s = replace(s, pattern: "/Users/(?!Shared/)[^/\\s\"']+", with: "/Users/<user>", found: found)
        // Longest first, so "Work OpenVPN" goes before "Work", "vpn.company.com" before "company".
        for (text, label) in labels.sorted(by: { $0.key.count > $1.key.count }) {
            s = replace(s, pattern: "(?<![\\w.-])\(NSRegularExpression.escapedPattern(for: text))(?![\\w-])", with: label)
        }
        // Whole links, addresses and names first, so a private word inside one can't split it.
        s = replace(s, pattern: "[a-z][a-z0-9+.-]*://[^\\s\"'<>)]+", with: "<link>", found: found)
        s = replace(s, pattern: "[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}", with: "<email>", found: found)
        // Certificate names (CN=Acme VPN, O=Acme Ltd): up to the next field.
        s = replace(s, pattern: "\\b(CN|O|OU|L|ST|C|DC|UID|SN|GN|emailAddress|serialNumber|street|postalCode|businessCategory)\\s*=\\s*[^,/\\]\\n;]+", with: "$1=<private>", found: found)
        // OpenVPN names its peer in brackets: [acme-server] Peer Connection Initiated.
        s = replace(s, pattern: "\\[[^\\]\\n]{1,64}\\](?=\\s+Peer Connection)", with: "[<private>]", found: found)
        s = replace(s, pattern: "\\b[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\\b", with: "<id>", found: found)
        s = replace(s, pattern: "\\b[0-9A-F]{1,2}([:-])[0-9A-F]{1,2}(?:\\1[0-9A-F]{1,2}){4}\\b", with: "<mac>", found: found)
        s = replace(s, pattern: "\\b[0-9A-F]{4}\\.[0-9A-F]{4}\\.[0-9A-F]{4}\\b", with: "<mac>", found: found)
        s = replace(s, pattern: "(?<![\\w:])(?:[0-9A-F]{0,4}:){2,7}[0-9A-F]{0,4}(?:%\\w+)?(?![\\w:])", with: "<ip>", when: { match in
            match.contains("::") || match.filter { $0 == ":" }.count >= 5
        }, found: found)
        s = replace(s, pattern: "\\b\\d{1,3}(?:\\.\\d{1,3}){3}(?:/\\d{1,2})?\\b", with: "<ip>", when: { match in
            !match.hasPrefix("127.") && !match.hasPrefix("0.0.0.0")
        }, found: found)
        s = replace(s, pattern: "\\b(?:\\*\\.)?(?:[A-Z0-9](?:[A-Z0-9_-]{0,61}[A-Z0-9])?\\.)+[A-Z][A-Z0-9-]*[A-Z0-9]\\b", with: "<host>", when: { match in
            // Keep file names and the IDs of Apple's, this app's and well-known VPN apps.
            let lower = match.lowercased()
            let last = lower.split(separator: ".").last.map(String.init) ?? ""
            return !keptSuffixes.contains(last) && !lower.hasPrefix("com.apple.") && !lower.hasPrefix("io.github.b3hz4d.")
                && !publicApps.contains(where: { $0.lowercased() == lower })
        }, found: found)
        for w in Set(words).sorted(by: { $0.count > $1.count }) {
            s = replace(s, pattern: "(?<![A-Za-z0-9])\(NSRegularExpression.escapedPattern(for: w))(?![A-Za-z0-9])", with: "<private>", found: found)
        }
        // Keys, tokens, cookies, hashes: long runs of letters and digits (with both in them).
        s = replace(s, pattern: "[A-Za-z0-9+/_=-]{24,}", with: "<secret>", when: { match in
            match.contains(where: \.isNumber) && match.contains(where: \.isLetter) && !match.hasPrefix("/")
        }, found: found)
        s = replace(s, pattern: "\\b[0-9A-F]{16,}\\b", with: "<secret>", found: found)
        return s
    }

    /// What in someone's own text would be public and shouldn't be (for a warning).
    static func privateParts(in text: String, words: [String]) -> [String] {
        var parts: [String] = []
        _ = redact(text, words: words) { parts.append($0) }
        var seen = Set<String>()
        return parts.filter { seen.insert($0.lowercased()).inserted }
    }

    private static let keptSuffixes: Set<String> = ["log", "pem", "conf", "ovpn", "plist", "sock", "json", "txt", "app", "dylib", "sh", "go", "swift", "lib", "framework", "appex", "systemextension", "kext"]

    private static func replace(_ s: String, pattern: String, with replacement: String, when keep: ((String) -> Bool)? = nil, found: ((String) -> Void)? = nil) -> String {
        guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { return s }
        let ns = s as NSString
        var out = ""
        var last = 0
        for m in re.matches(in: s, range: NSRange(location: 0, length: ns.length)) {
            let match = ns.substring(with: m.range)
            guard keep?(match) ?? true else { continue }
            found?(match)
            let replaced = re.replacementString(for: m, in: s, offset: 0, template: replacement)
            out += ns.substring(with: NSRange(location: last, length: m.range.location - last)) + replaced
            last = m.range.location + m.range.length
        }
        return out + ns.substring(from: last)
    }

    // MARK: The issue page

    /// GitHub's new-issue page with the form filled in. Long diagnostics are shortened to fit
    /// (oldest log lines first); then `shortened` is true and the caller copies them in full.
    static func issueURL(title: String, details: String, diagnostics: String?) -> (url: URL, shortened: Bool) {
        let version = "\(AppModel.appVersion) (build \(AppModel.build)), macOS \(osVersion)"
        func make(_ diag: String?) -> URL {
            var c = URLComponents(string: "https://github.com/\(repository)/issues/new")!
            var items = [
                URLQueryItem(name: "template", value: template),
                URLQueryItem(name: "labels", value: "bug"),
                URLQueryItem(name: "title", value: title),
                URLQueryItem(name: "what", value: details),
                URLQueryItem(name: "version", value: version),
            ]
            if let diag { items.append(URLQueryItem(name: "diagnostics", value: diag)) }
            c.queryItems = items
            // A + in a query reads as a space.
            c.percentEncodedQuery = c.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
            return c.url!
        }
        guard let diagnostics else { return (make(nil), false) }
        let full = make(diagnostics)
        if full.absoluteString.count <= maxURLLength { return (full, false) }
        let note = "\n… (shortened to fit: the full diagnostics were copied, paste them below)"
        var lines = diagnostics.components(separatedBy: "\n")
        // Drop the oldest log lines, then whatever's left at the end.
        let logStart = (lines.firstIndex(of: "Recent helper warnings and errors:") ?? lines.count) + 1
        while lines.count > 1 {
            if logStart < lines.count - 1 { lines.remove(at: logStart) } else { lines.removeLast() }
            let url = make(lines.joined(separator: "\n") + note)
            if url.absoluteString.count <= maxURLLength { return (url, true) }
        }
        return (make(note), true)
    }

    // MARK: Pieces

    private static func tunnelText(_ t: TunnelStatus, _ clean: (String) -> String) -> String {
        var s = t.phase.label.lowercased()
        if t.phase == .connected, !t.ifname.isEmpty { s += " on \(t.ifname)" }
        if !t.message.isEmpty, t.phase != .connected { s += " (\(clean(t.message)))" }
        return s
    }

    private static var osVersion: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
    }

    private static func modeText(_ raw: String, _ names: [Via: String]) -> String {
        let mode = TrafficMode(raw)
        guard let via = mode.via else { return "follow the rules" }
        return "everything through \(names[via] ?? via.rawValue)"
    }

    @MainActor
    private static func helperLink(_ model: AppModel) -> String {
        switch model.client.link {
        case .connected: return model.helperOutdated ? "running, update available" : "running"
        case .missing: return "not installed"
        case .connecting: return "connecting"
        default: return "not reachable"
        }
    }

    private static var machineArch: String {
        #if arch(arm64)
        "Apple silicon"
        #else
        "Intel"
        #endif
    }

    private static var macModel: String {
        var size = 0
        sysctlbyname("hw.model", nil, &size, nil, 0)
        var buf = [CChar](repeating: 0, count: max(size, 1))
        sysctlbyname("hw.model", &buf, &size, nil, 0)
        return String(cString: buf)
    }
}

private extension String {
    var nonEmpty: String? { isEmpty ? nil : self }
}

/// The Report a Bug window.
struct BugReportView: View {
    @Environment(AppModel.self) private var model
    @ViewState private var title: String
    @ViewState private var details: String

    init(title: String = "", details: String = "") {
        _title = ViewState(wrappedValue: title)
        _details = ViewState(wrappedValue: details)
    }
    @ViewState private var attach = true
    @ViewState private var diagnostics = ""
    @ViewState private var copied = false
    @ViewState private var notice: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "ladybug.fill").font(.system(size: 28)).foregroundStyle(.red)
                VStack(alignment: .leading, spacing: 4) {
                    Text("Report a Bug").font(.title2.weight(.semibold))
                    Text("This opens a new issue on GitHub, filled in with what you write here. You post it from your GitHub account: nothing is sent until you click Create there. Issues are public.")
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Title").font(.callout.weight(.semibold))
                TextField("Title", text: $title, prompt: Text("What went wrong, in a few words"))
                    .textFieldStyle(.roundedBorder)
                    .labelsHidden()
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("What happened").font(.callout.weight(.semibold))
                ZStack(alignment: .topLeading) {
                    if details.isEmpty {
                        Text("What did you do, what happened, and what did you expect? Steps to make it happen again help most.")
                            .foregroundStyle(.tertiary)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 8)
                            .allowsHitTesting(false)
                    }
                    TextEditor(text: $details)
                        .scrollContentBackground(.hidden)
                        .frame(minHeight: 110)
                }
                .padding(4)
                .background(.background, in: RoundedRectangle(cornerRadius: 6))
                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(.separator))
            }

            let typed = typedPrivate
            if !typed.isEmpty {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "eye.trianglebadge.exclamationmark.fill").foregroundStyle(.orange)
                    VStack(alignment: .leading, spacing: 6) {
                        Text("What you wrote mentions \(typed.prefix(4).map { "“\($0)”" }.joined(separator: ", "))\(typed.count > 4 ? " and \(typed.count - 4) more" : ""). The issue is public, so anyone could read \(typed.count == 1 ? "it" : "them").")
                            .fixedSize(horizontal: false, vertical: true)
                        Button("Hide Them") { hideTyped() }
                            .controlSize(.small)
                    }
                }
                .font(.callout)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            }

            VStack(alignment: .leading, spacing: 6) {
                Toggle("Attach diagnostics", isOn: $attach)
                Text("Versions, this Mac's model and macOS, each VPN's kind and state, and the helper's recent warnings. Taken out: server and host names, company names, IP and MAC addresses, user and computer names, VPN names, links, e-mail addresses, certificate names, IDs, keys and tokens. Read it first: anyone can see the issue.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if attach {
                    ScrollView {
                        Text(diagnostics.isEmpty ? "Collecting…" : diagnostics)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                    }
                    .frame(minHeight: 120, maxHeight: 220)
                    .background(.background.secondary, in: RoundedRectangle(cornerRadius: 6))
                    .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(.separator.opacity(0.6)))
                }
            }

            if let notice {
                Label(notice, systemImage: "doc.on.clipboard").font(.callout).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                if attach {
                    Button(copied ? "Copied" : "Copy Diagnostics") {
                        copy(diagnostics)
                        copied = true
                    }
                    .disabled(diagnostics.isEmpty)
                }
                Button("See Open Issues") { NSWorkspace.shared.open(BugReport.issuesURL) }
                    .buttonStyle(.link)
                Spacer()
                Button("Cancel") { model.windows.close("bugreport") }
                    .keyboardShortcut(.cancelAction)
                Button("Continue on GitHub…") { submit() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(title.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .padding(20)
        .frame(width: 600)
        .task {
            diagnostics = BugReport.diagnostics(model: model)
            await model.client.reloadLogs()
            diagnostics = BugReport.diagnostics(model: model)
        }
    }

    /// Addresses, host names, the gateway, user names and the like in the title or description.
    private var typedPrivate: [String] {
        guard let config = model.state?.config else { return BugReport.privateParts(in: title + "\n" + details, words: []) }
        return BugReport.privateParts(in: title + "\n" + details, words: BugReport.privateWords(config))
    }

    private func hideTyped() {
        let words = model.state.map { BugReport.privateWords($0.config) } ?? []
        title = BugReport.redact(title, words: words)
        details = BugReport.redact(details, words: words)
    }

    private func submit() {
        let (url, shortened) = BugReport.issueURL(title: title.trimmingCharacters(in: .whitespacesAndNewlines),
                                                  details: details, diagnostics: attach ? diagnostics : nil)
        if shortened {
            copy(diagnostics)
            notice = "The diagnostics were too long for the link, so GitHub has a shortened copy and the full text is on your clipboard: paste it into the issue's Diagnostics box."
        }
        NSWorkspace.shared.open(url)
        if !shortened { model.windows.close("bugreport") }
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}
