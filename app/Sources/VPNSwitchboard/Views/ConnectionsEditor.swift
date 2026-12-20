import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// Adding and removing VPNs in the VPNs page's draft (saved with the page's Save button).
@MainActor
enum VPNActions {
    /// Adds a WireGuard or OpenVPN connection; returns its id.
    @discardableResult
    static func add(_ kind: ConnectionKind, name: String, text: String, to draft: inout VPNConfig) -> Via {
        let prefix = kind == .wireguard ? "wg" : (kind == .openvpn ? "ovpn" : "app")
        var c = Connection(id: Connection.newID(prefix: prefix, name: name, existing: draft.connections.map(\.id)), name: name, kind: kind)
        switch kind {
        case .wireguard: c.wireguard = text
        case .openvpn: c.openvpn = text
        case .app: break
        }
        draft.connections.append(c)
        return c.id
    }

    /// Adds another app's VPN as macOS lists it; returns its id.
    @discardableResult
    static func addApp(_ svc: VPNService, to draft: inout VPNConfig) -> Via {
        var c = Connection(id: Connection.newID(prefix: "app", name: svc.name, existing: draft.connections.map(\.id)), name: svc.name, kind: .app)
        c.service = svc.name
        c.serviceId = svc.id
        c.bundleId = svc.bundleId
        if svc.bundleId == Connection.shadowrocketBundleID { c.fakeRange = "198.18.0.0/15" }
        draft.connections.append(c)
        return c.id
    }

    /// Picks a config file and adds it; returns the new id (nil if cancelled).
    static func addFile(_ kind: ConnectionKind, to draft: inout VPNConfig) throws -> Via? {
        guard let (url, text) = ConfigImport.pick(kind) else { return nil }
        let body = kind == .openvpn ? try ConfigImport.inlineOpenVPN(text, base: url.deletingLastPathComponent()) : text
        return add(kind, name: url.deletingPathExtension().lastPathComponent, text: body, to: &draft)
    }

    /// Asks, then removes a VPN from the draft (and keeps the draft valid until it's saved).
    static func confirmRemove(_ c: Connection, model: AppModel, from draft: inout VPNConfig) -> Bool {
        let uses = model.uses(of: c.id)
        let parts = [uses.rules > 0 ? "\(uses.rules) rule\(uses.rules == 1 ? "" : "s")" : nil,
                     uses.apps > 0 ? "\(uses.apps) pinned app\(uses.apps == 1 ? "" : "s")" : nil].compactMap { $0 }
        var message = "It's removed from VPN Switchboard when you save."
        if c.kind == .app { message += " \(c.name) itself stays in its app." }
        if !parts.isEmpty || model.state?.config.routing.defaultVia == c.id {
            let what = parts.isEmpty ? "The default route" : parts.joined(separator: " and ")
            message += " \(what) using it will go Direct."
        }
        let alert = NSAlert()
        alert.messageText = "Remove \(c.name)?"
        alert.informativeText = message
        alert.addButton(withTitle: "Remove")
        alert.addButton(withTitle: "Cancel")
        alert.buttons.first?.hasDestructiveAction = true
        guard alert.runModal() == .alertFirstButtonReturn else { return false }
        draft.connections.removeAll { $0.id == c.id }
        for i in draft.apps.indices where draft.apps[i].via == c.id { draft.apps[i].via = .direct }
        if draft.routing.defaultVia == c.id { draft.routing.defaultVia = .direct }
        return true
    }

    static func appName(_ bundleId: String) -> String {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleId) else {
            return bundleId.isEmpty ? "built in" : bundleId
        }
        return FileManager.default.displayName(atPath: url.path).replacingOccurrences(of: ".app", with: "")
    }
}

/// One VPN's settings (WireGuard, OpenVPN or another app's VPN), on its own page.
struct ConnectionForm: View {
    @Environment(AppModel.self) private var model
    @Binding var connection: Connection
    let services: [VPNService]
    let onRemove: () -> Void
    @ViewState private var importError: String?

    var body: some View {
        Form {
            Section("General") {
                TextField("Name", text: $connection.name, prompt: Text("Shown everywhere in VPN Switchboard"))
            }
            switch connection.kind {
            case .app: appSections
            case .wireguard: wireguardSections
            case .openvpn: openvpnSections
            }
            Section {
                HStack {
                    Text("ID: \(connection.id.rawValue)").font(.caption.monospaced()).foregroundStyle(.tertiary)
                    Spacer()
                    Button("Remove \(connection.name.isEmpty ? "this VPN" : connection.name)…", role: .destructive, action: onRemove)
                }
            }
        }
        .formStyle(.grouped)
    }

    // MARK: Another app's VPN

    @ViewBuilder private var appSections: some View {
        Section {
            Picker("VPN", selection: Binding(
                get: { connection.serviceId.isEmpty ? connection.service : connection.serviceId },
                set: { id in
                    if let svc = services.first(where: { $0.id == id }) {
                        connection.serviceId = svc.id
                        connection.service = svc.name
                        connection.bundleId = svc.bundleId
                    }
                }
            )) {
                if !services.contains(where: { $0.id == connection.serviceId || $0.name == connection.service }) {
                    Text(connection.service.isEmpty ? "Choose…" : connection.service).tag(connection.serviceId.isEmpty ? connection.service : connection.serviceId)
                }
                ForEach(services) { svc in
                    Text("\(svc.name)  (\(VPNActions.appName(svc.bundleId)))").tag(connection.serviceId.isEmpty && svc.name == connection.service ? connection.service : svc.id)
                }
            }
        } header: {
            Text("VPN")
        } footer: {
            Text("Its app starts and runs it; VPN Switchboard starts and stops it through macOS, and sends it whatever your rules give it.")
                .font(.caption).foregroundStyle(.secondary)
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        Section {
            TextField("Tunnel interface", text: $connection.interface, prompt: Text("Automatic"))
            TextField("DNS server", text: $connection.dns, prompt: Text("Automatic (what the VPN reports)"))
            TextField("Fake IP range", text: $connection.fakeRange, prompt: Text("None (Shadowrocket uses 198.18.0.0/15)"))
        } header: {
            Text("Advanced")
        } footer: {
            Text("A proxy app in TUN mode (Shadowrocket) answers DNS with fake addresses from a range like 198.18.0.0/15; VPN Switchboard never routes those elsewhere.")
                .font(.caption).foregroundStyle(.secondary)
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: WireGuard

    @ViewBuilder private var wireguardSections: some View {
        Section {
            configEditor(text: $connection.wireguard, placeholder: "[Interface]\nPrivateKey = …\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n[Peer]\nPublicKey = …\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.com:51820")
            HStack {
                Button("Import from a file…") { importFile(.wireguard) }
                Spacer()
            }
            if let importError {
                Label(importError, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red).font(.caption)
            }
        } header: {
            Text("WireGuard config")
        } footer: {
            Text("Export a tunnel from the WireGuard app (Export Tunnels to Zip), or use your provider's .conf. The private key stays in the helper and shows as (saved).")
                .font(.caption).foregroundStyle(.secondary)
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        Section {
            Toggle(isOn: $connection.connectDirect) {
                Text("Connect to the server directly")
                Text("The tunnel's own traffic uses your normal connection, never another VPN.")
            }
        } header: {
            Text("Options")
        } footer: {
            Text("AllowedIPs other than 0.0.0.0/0 are routed into it, like Cisco's network. Everything else follows your rules.")
                .font(.caption).foregroundStyle(.secondary)
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: OpenVPN

    @ViewBuilder private var openvpnSections: some View {
        if model.state.map({ !$0.openvpn && !$0.simulate }) ?? false {
            Section {
                Label("The installed helper can't run OpenVPN yet: install it (brew install openvpn), rebuild the app, then update the helper.", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            }
        }
        Section {
            configEditor(text: $connection.openvpn, placeholder: "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nauth-user-pass\n<ca>\n…\n</ca>")
            HStack {
                Button("Import from a file…") { importFile(.openvpn) }
                Spacer()
            }
            if let importError {
                Label(importError, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red).font(.caption)
            }
        } header: {
            Text("OpenVPN config")
        } footer: {
            Text("Files it refers to (ca, cert, key, tls-auth) are copied into it. Scripts and plugins never run; inline keys stay in the helper.")
                .font(.caption).foregroundStyle(.secondary)
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        Section {
            TextField("User name", text: $connection.username, prompt: Text("Suggested when it asks you to sign in"))
        } header: {
            Text("Sign-in")
        } footer: {
            Text("Passwords and one-time codes are asked for when you connect; you can save the password in your Keychain.")
                .font(.caption).foregroundStyle(.secondary)
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        Section("Options") {
            Toggle(isOn: $connection.connectDirect) {
                Text("Connect to the server directly")
                Text("The tunnel's own traffic uses your normal connection, never another VPN.")
            }
        }
    }

    private func configEditor(text: Binding<String>, placeholder: String) -> some View {
        ZStack(alignment: .topLeading) {
            if text.wrappedValue.isEmpty {
                Text(placeholder)
                    .font(.callout.monospaced())
                    .foregroundStyle(.tertiary)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 8)
                    .allowsHitTesting(false)
            }
            TextEditor(text: text)
                .font(.callout.monospaced())
                .scrollContentBackground(.hidden)
                .frame(minHeight: 220, maxHeight: 380)
        }
        .padding(4)
        .background(.background, in: RoundedRectangle(cornerRadius: 6))
        .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(.separator))
    }

    private func importFile(_ kind: ConnectionKind) {
        importError = nil
        guard let (url, text) = ConfigImport.pick(kind) else { return }
        do {
            if kind == .openvpn {
                connection.openvpn = try ConfigImport.inlineOpenVPN(text, base: url.deletingLastPathComponent())
            } else {
                connection.wireguard = text
            }
            if connection.name.isEmpty || connection.name == "WireGuard" || connection.name == "OpenVPN" {
                connection.name = url.deletingPathExtension().lastPathComponent
            }
        } catch {
            importError = error.localizedDescription
        }
    }
}

/// Reading config files.
enum ConfigImport {
    @MainActor
    static func pick(_ kind: ConnectionKind) -> (URL, String)? {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        let exts = kind == .openvpn ? ["ovpn", "conf"] : ["conf"]
        panel.allowedContentTypes = exts.compactMap { UTType(filenameExtension: $0) } + [.plainText]
        panel.message = kind == .openvpn ? "Choose an OpenVPN config (.ovpn)" : "Choose a WireGuard config (.conf)"
        guard panel.runModal() == .OK, let url = panel.url,
              let text = try? String(contentsOf: url, encoding: .utf8) else { return nil }
        return (url, text)
    }

    struct ImportError: LocalizedError {
        let errorDescription: String?
    }

    /// The helper can't read your files, so files an .ovpn refers to are copied into it as
    /// inline blocks (<ca>…</ca> and so on).
    static func inlineOpenVPN(_ text: String, base: URL) throws -> String {
        let fileDirectives: Set<String> = ["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12", "secret", "crl-verify", "extra-certs", "dh"]
        var out: [String] = []
        var inBlock = false
        for line in text.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("<") && trimmed.hasSuffix(">") { inBlock = !trimmed.hasPrefix("</") }
            let parts = trimmed.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard !inBlock, parts.count >= 2, fileDirectives.contains(parts[0]), parts[1] != "[inline]", parts[1] != "none" else {
                out.append(line)
                continue
            }
            let path = parts[1].trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            // Only files beside the .ovpn (or in folders below it) are copied in.
            let url = base.appendingPathComponent(path).standardizedFileURL.resolvingSymlinksInPath()
            let root = base.standardizedFileURL.resolvingSymlinksInPath().path
            guard !path.hasPrefix("/"), !path.hasPrefix("~"), url.path.hasPrefix(root + "/") else {
                throw ImportError(errorDescription: "The config refers to \(path), outside its own folder. Copy that file next to the .ovpn and refer to it by name.")
            }
            if parts[0] == "pkcs12" {
                guard let data = try? Data(contentsOf: url) else {
                    throw ImportError(errorDescription: "The config refers to \(path), which couldn't be read. Put it next to the .ovpn file.")
                }
                out.append("<pkcs12>\n\(data.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]))\n</pkcs12>")
                continue
            }
            guard let body = try? String(contentsOf: url, encoding: .utf8) else {
                throw ImportError(errorDescription: "The config refers to \(path), which couldn't be read. Put it next to the .ovpn file.")
            }
            if parts[0] == "tls-auth", parts.count >= 3 { out.append("key-direction \(parts[2])") }
            out.append("<\(parts[0])>\n\(body.trimmingCharacters(in: .newlines))\n</\(parts[0])>")
        }
        return out.joined(separator: "\n")
    }
}
