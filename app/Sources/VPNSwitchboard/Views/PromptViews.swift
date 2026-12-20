import SwiftUI

/// The gateway's login form: username/password, second factor (OTP / Duo push / RADIUS
/// challenge), group choice. Whatever fields the server sends are shown.
struct AuthPromptView: View {
    let form: AuthForm
    let onSubmit: ([String: String], Bool) -> Void
    let onCancel: () -> Void

    @ViewState private var values: [String: String]
    @ViewState private var remember: Bool
    @FocusState private var focused: String?

    init(form: AuthForm, initialValues: [String: String], rememberPassword: Bool,
         onSubmit: @escaping ([String: String], Bool) -> Void, onCancel: @escaping () -> Void) {
        self.form = form
        self.onSubmit = onSubmit
        self.onCancel = onCancel
        var start = initialValues
        // After an error, make the user type passwords again.
        if !form.error.isEmpty {
            for f in form.fields where f.type == "password" { start[f.name] = nil }
        }
        _values = ViewState(wrappedValue: start)
        _remember = ViewState(wrappedValue: rememberPassword)
    }

    private var secondFactor: AuthField? { form.secondFactorField }
    private var hasPrimaryPassword: Bool { form.accountPasswordField != nil }
    private var isChallenge: Bool { form.accountPasswordField == nil && secondFactor != nil }

    /// Which VPN (or proxy) is asking, so a prompt can't pass for another one.
    private var title: String {
        if form.authId == "openvpn-proxy" { return "Sign in to the proxy for \(Via(form.tunnel).title)" }
        if form.tunnel.isEmpty || form.tunnel == Via.cisco.rawValue { return "Sign in to Cisco VPN" }
        return "Sign in to \(Via(form.tunnel).title)"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: "building.2.crop.circle.fill")
                    .font(.system(size: 36))
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text(isChallenge ? "Second step of sign-in" : title).font(.title3.weight(.semibold))
                    Text(form.server).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                }
            }

            if !form.banner.isEmpty {
                ScrollView {
                    Text(form.banner)
                        .font(.callout)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 110)
                .padding(10)
                .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
            }
            if !form.message.isEmpty {
                Text(form.message).fixedSize(horizontal: false, vertical: true)
            }
            if !form.error.isEmpty {
                Label(form.error, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                ForEach(form.fields) { field in
                    GridRow {
                        Text(field.label)
                            .gridColumnAlignment(.trailing)
                            .foregroundStyle(.secondary)
                        control(for: field)
                    }
                }
            }

            if let secondFactor {
                HStack(alignment: .firstTextBaseline) {
                    Text(form.offersPush
                         ? "Enter your one-time code, or type **push** to approve on your phone."
                         : "Enter the one-time code from your authenticator. It isn't saved.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    if form.offersPush {
                        Button("Send Push") {
                            values[secondFactor.name] = "push"
                            submit()
                        }
                        .controlSize(.small)
                    }
                }
            }
            if hasPrimaryPassword {
                Toggle("Remember password in Keychain", isOn: $remember)
            }

            HStack {
                Spacer()
                Button("Cancel", role: .cancel, action: onCancel)
                    .keyboardShortcut(.cancelAction)
                Button("Sign In", action: submit)
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 440)
        .onAppear {
            focused = form.fields.first(where: { $0.type != "select" && (values[$0.name] ?? "").isEmpty })?.name
        }
    }

    private func binding(_ name: String) -> Binding<String> {
        Binding(get: { values[name] ?? "" }, set: { values[name] = $0 })
    }

    @ViewBuilder
    private func control(for field: AuthField) -> some View {
        switch field.type {
        case "select":
            Picker(field.label, selection: binding(field.name)) {
                ForEach(field.options, id: \.self) { Text($0.label).tag($0.name) }
            }
            .labelsHidden()
        case "password":
            SecureField(field.secondary ? (form.offersPush ? "Code or push" : "One-time code") : "", text: binding(field.name))
                .textFieldStyle(.roundedBorder)
                .focused($focused, equals: field.name)
                .onSubmit(submit)
        default:
            TextField("", text: binding(field.name))
                .textFieldStyle(.roundedBorder)
                .focused($focused, equals: field.name)
                .onSubmit(submit)
        }
    }

    private func submit() {
        var out: [String: String] = [:]
        for field in form.fields {
            out[field.name] = values[field.name] ?? field.value
        }
        onSubmit(out, remember)
    }
}

struct CertPromptView: View {
    let prompt: CertPrompt
    let onAnswer: (_ accept: Bool, _ remember: Bool) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.system(size: 34))
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Untrusted server certificate").font(.title3.weight(.semibold))
                    Text(prompt.server).foregroundStyle(.secondary)
                }
            }
            Text("macOS doesn't trust the certificate this gateway presented. Only continue if you were told it uses a private certificate, and the fingerprint below matches what your IT team gave you.")
                .fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 4) {
                Text("Reason").font(.caption).foregroundStyle(.secondary)
                Text(prompt.reason).textSelection(.enabled)
                Text("Fingerprint").font(.caption).foregroundStyle(.secondary).padding(.top, 4)
                Text(prompt.fingerprint)
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 8))
            HStack {
                Button("Cancel", role: .cancel) { onAnswer(false, false) }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Trust Once") { onAnswer(true, false) }
                Button("Always Trust") { onAnswer(true, true) }
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 460)
    }
}
