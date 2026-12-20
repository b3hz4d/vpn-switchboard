import Foundation
import Security

/// Secrets live in the login Keychain, never in the helper's config file.
enum Keychain {
    private static let service = "io.github.b3hz4d.vpnswitchboard"

    static let ciscoPassword = "cisco.password"

    /// The saved password of an OpenVPN (or other) connection.
    static func password(for via: Via) -> String { "\(via.rawValue).password" }
    static let ciscoTOTP = "cisco.totp"

    /// Debug previews never touch the real Keychain (a differently signed build would make
    /// macOS ask for access).
    nonisolated(unsafe) static var disabled = false

    static func get(_ account: String) -> String? {
        if disabled { return nil }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    /// Stores value, or deletes the item when value is nil or empty.
    @discardableResult
    static func set(_ value: String?, for account: String) -> Bool {
        if disabled { return false }
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        guard let value, !value.isEmpty else {
            let status = SecItemDelete(base as CFDictionary)
            return status == errSecSuccess || status == errSecItemNotFound
        }
        let data = Data(value.utf8)
        let update = SecItemUpdate(base as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if update == errSecSuccess { return true }
        var add = base
        add[kSecValueData as String] = data
        add[kSecAttrLabel as String] = "VPN Switchboard (\(account))"
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }
}

/// Small non-secret preferences.
enum Prefs {
    private static let defaults = UserDefaults.standard

    static var savePassword: Bool {
        get { defaults.object(forKey: "cisco.savePassword") as? Bool ?? true }
        set { defaults.set(newValue, forKey: "cisco.savePassword") }
    }

    /// The Cisco server the saved password belongs to: it's only filled in for that server.
    static var passwordServer: String? {
        get { defaults.string(forKey: "cisco.passwordServer") }
        set { defaults.set(newValue, forKey: "cisco.passwordServer") }
    }

    static func normalizedServer(_ s: String) -> String { s.trimmingCharacters(in: .whitespaces).lowercased() }

    /// Where the app shows: the menu bar, the Dock, or both (never neither). A Mac that turned
    /// the menu bar icon off in 1.4.3 starts with the Dock only.
    static var presence: AppPresence {
        get {
            if let raw = defaults.string(forKey: "app.presence"), let p = AppPresence(rawValue: raw) { return p }
            return defaults.object(forKey: "menuBar.show") as? Bool == false ? .dock : .both
        }
        set { defaults.set(newValue.rawValue, forKey: "app.presence") }
    }

    /// What the menu bar's speed shows: "off", "vpns" (every connected VPN), "all" (Wi-Fi
    /// and Ethernet) or one VPN's id.
    static var menuSpeed: String {
        get { defaults.string(forKey: "menuBar.speed") ?? "vpns" }
        set { defaults.set(newValue, forKey: "menuBar.speed") }
    }

    /// The menu bar speed in bits per second (like speed tests) rather than bytes.
    static var speedInBits: Bool {
        get { defaults.bool(forKey: "menuBar.speedInBits") }
        set { defaults.set(newValue, forKey: "menuBar.speedInBits") }
    }

    static var useTOTP: Bool {
        get { defaults.bool(forKey: "cisco.useTOTP") }
        set { defaults.set(newValue, forKey: "cisco.useTOTP") }
    }
}
