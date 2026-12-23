import SwiftUI
import UserNotifications

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var pairing: PairingSheet?
    @State private var showPinSetup = false
    @State private var unpairing: PairedAccount?
    @State private var removing: PendingPairing?
    @State private var confirmErase = false
    @State private var notificationStatus: UNAuthorizationStatus?

    var body: some View {
        @Bindable var model = model
        NavigationStack {
            ThemedForm {
                if model.isDemo {
                    Section {
                        Button("Exit demo") { model.lock() }
                    } header: {
                        Text("Demo mode").sectionHeaderStyle()
                    } footer: {
                        Text("Codes and sign-in requests here are simulated and kept in memory: none are saved or sent anywhere. Exit the demo to pair with \(Brand.identityName).").sectionFooterStyle()
                    }
                } else {
                    pairingSections
                }
                if model.isPaired {
                    Section {
                        LabeledContent("Notifications") { notificationStatusView }
                        if notificationStatus == .denied {
                            Button {
                                UIApplication.shared.open(URL(string: UIApplication.openSettingsURLString)!)
                            } label: {
                                SettingsRowLabel("Open Settings", trailing: .external)
                            }
                        }
                        if model.needsPushRefresh {
                            Button { Task { await model.reconnectPush() } } label: { SettingsRowLabel("Reconnect sign-in requests") }
                        }
                    } header: {
                        Text("Sign-in requests").sectionHeaderStyle()
                    } footer: {
                        Text("Your sign-in server sends sign-in requests to this device through Apple Push.").sectionFooterStyle()
                    }
                }
                if !model.isDemo {
                    Section {
                        Picker("Auto-lock", selection: $model.idleMinutes) {
                            ForEach(IdleLock.minuteChoices, id: \.self) { minutes in
                                Text(minutes == 60 ? "1 hour" : "\(minutes) minute\(minutes == 1 ? "" : "s")")
                            }
                        }
                        if model.pinEnabled {
                            Button { showPinSetup = true } label: { SettingsRowLabel("Change PIN", trailing: .chevron) }
                            Button("Turn off PIN", role: .destructive) { model.removePin() }
                        } else {
                            Button { showPinSetup = true } label: { SettingsRowLabel("Set a PIN", trailing: .chevron) }
                        }
                    } header: {
                        Text("Security").sectionHeaderStyle()
                    } footer: {
                        Text("\(Brand.name) locks when you leave it, and after the auto-lock time in the app. A PIN is asked after \(UserPresence.biometryName). Five wrong PINs erase \(Brand.name)'s data on this device.").sectionFooterStyle()
                    }
                }
                Section {
                    Picker("Light or dark", selection: $model.appearance) {
                        ForEach(Appearance.allCases) { Text($0.title).tag($0) }
                    }
                    // Not a `.navigationLink` picker: its pushed list keeps the system background.
                    NavigationLink {
                        ThemePickerView(selection: $model.themePair)
                    } label: {
                        LabeledContent("Theme") {
                            HStack(spacing: 8) {
                                ThemeSwatch(pair: model.themePair)
                                Text(model.themePair.title)
                            }
                        }
                    }
                } header: {
                    Text("Appearance").sectionHeaderStyle()
                } footer: {
                    Text("Each theme has a light and a dark version. System switches between them with this device's setting.").sectionFooterStyle()
                }
                Section {
                    LabeledContent("Version", value: Bundle.main.versionString)
                    Link(destination: URL(string: "https://github.com/Busnes-app/KyAuth-iOS")!) {
                        SettingsRowLabel("Source code", trailing: .external)
                    }
                    NavigationLink("License") { LicenseView() }
                    Link(destination: URL(string: "https://krotri.com/privacy.html")!) {
                        SettingsRowLabel("Privacy policy", trailing: .external)
                    }
                } header: {
                    Text("About").sectionHeaderStyle()
                } footer: {
                    Text("Codes are stored only on this device, encrypted, with no backup or sync. If you lose the device, use each service's own recovery codes.").sectionFooterStyle()
                }
                if !model.isDemo {
                    Section {
                        Button("Erase all data", role: .destructive) { confirmErase = true }
                    }
                }
            }
            .navigationTitle("Settings")
            .sheet(item: $pairing) { PairingView(replacing: $0.replacing).privacyCovered() }
            .sheet(isPresented: $showPinSetup) { PinSetupView().privacyCovered() }
            .confirmationDialog(
                "Unpair from \(unpairing?.host ?? "")?",
                isPresented: Binding(get: { unpairing != nil }, set: { if !$0 { unpairing = nil } }),
                titleVisibility: .visible, presenting: unpairing
            ) { account in
                Button("Unpair", role: .destructive) { model.unpair(account) }
            } message: { _ in
                Text("This device will stop receiving that server's sign-in requests, and its device key is deleted. Other servers stay paired. Remove the device on the \(Brand.identityName) devices page too.")
            }
            .confirmationDialog(
                "Remove the unconfirmed pairing with \(removing?.host ?? "")?",
                isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                titleVisibility: .visible, presenting: removing
            ) { pending in
                Button("Remove", role: .destructive) { model.removePending(pending) }
            } message: { _ in
                Text("Its keys are deleted from this device. If the server did pair this device, it keeps asking it to approve sign-ins, and you need another way to sign in until you remove the device on the \(Brand.identityName) devices page.")
            }
            .confirmationDialog("Erase all \(Brand.name) data?", isPresented: $confirmErase, titleVisibility: .visible) {
                Button("Erase All Data", role: .destructive) { model.eraseAllData() }
            } message: {
                Text("Every code, every pairing and the PIN are deleted from this device. This cannot be undone.")
            }
            .task { notificationStatus = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus }
        }
    }

    /// One section per paired server, then the way to add another.
    @ViewBuilder
    private var pairingSections: some View {
        if let error = model.pairingsError {
            Section { StatusLabel(error, .danger) } header: { Text("Pairings").sectionHeaderStyle() }
        }
        ForEach(model.pendingPairings) { pending in
            Section {
                StatusLabel("Not confirmed yet", .warning)
                LabeledContent("Server", value: pending.host)
                LabeledContent("Account", value: pending.username ?? pending.userId)
                if model.canCheckPairing(on: pending.serverUrl) {
                    Button { Task { await model.checkPairing(on: pending.serverUrl) } } label: { SettingsRowLabel("Check again") }
                }
                Button("Remove", role: .destructive) { removing = pending }
            } header: {
                Text("New pairing").sectionHeaderStyle()
            } footer: {
                Text(model.pairingStatus(on: pending.serverUrl) ?? AppModel.unconfirmedText(pending)).sectionFooterStyle()
            }
        }
        ForEach(model.accounts) { account in
            Section {
                LabeledContent("Server", value: account.host)
                LabeledContent("Account", value: account.username ?? account.userId ?? "Unknown")
                LabeledContent("Device", value: account.deviceName)
                LabeledContent("Verification") {
                    Text(AttestationReason.summary(level: account.attestedLevel, reason: account.attestationReason))
                        .multilineTextAlignment(.trailing)
                }
                LabeledContent("Sign in to apps", value: account.canSignOn ? "On" : "Off")
                Button { pairing = PairingSheet(replacing: account) } label: { SettingsRowLabel("Pair again", trailing: .chevron) }
                Button("Unpair", role: .destructive) { unpairing = account }
            } header: {
                Text(account.isOn(KrotriService.identityServer) ? Brand.identityName : "Your own server").sectionHeaderStyle()
            } footer: {
                Group {
                    if !account.canSignOn {
                        Text("To let suite apps such as \(Brand.mailName) sign in through this device, turn on sign-in for this device on the \(Brand.identityName) devices page, then sign in from the app again.")
                    }
                }
                .sectionFooterStyle()
            }
        }
        Section {
            Button { pairing = PairingSheet(replacing: nil) } label: {
                SettingsRowLabel(model.isPaired ? "Add server" : "Pair with \(Brand.identityName)", trailing: .chevron)
            }
        }
    }

    @ViewBuilder
    private var notificationStatusView: some View {
        switch notificationStatus {
        case .authorized, .provisional, .ephemeral: StatusLabel("On", .success)
        case .denied: StatusLabel("Off", .warning)
        default: Text("Not set")
        }
    }
}

/// The pairing form, for a new server or to replace one pairing.
private struct PairingSheet: Identifiable {
    let replacing: PairedAccount?
    var id: String { replacing?.id ?? "new" }
}

/// A Settings row title in ink, so the accent marks only Exit demo. A chevron means it opens a
/// sheet or screen, an arrow that it leaves KyAuth.
struct SettingsRowLabel: View {
    enum Trailing { case none, chevron, external }

    let title: LocalizedStringKey
    let trailing: Trailing

    init(_ title: LocalizedStringKey, trailing: Trailing = .none) {
        self.title = title
        self.trailing = trailing
    }

    var body: some View {
        HStack {
            // Concrete colors: `.primary` here would resolve against the button's accent tint.
            Text(title).foregroundStyle(Color.primary)
            Spacer()
            if let symbol {
                Image(systemName: symbol)
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(Color(uiColor: .tertiaryLabel))
                    .accessibilityHidden(true)
            }
        }
    }

    private var symbol: String? {
        switch trailing {
        case .none: nil
        case .chevron: "chevron.right"
        case .external: "arrow.up.right"
        }
    }
}

/// The six pairs on the theme background, each row previewing both halves.
struct ThemePickerView: View {
    @Binding var selection: ThemePair

    var body: some View {
        ThemedForm {
            ForEach(ThemePair.allCases) { pair in
                Button { selection = pair } label: {
                    HStack(spacing: 12) {
                        ThemeSwatch(pair: pair)
                        Text(pair.title)
                        Spacer()
                        if pair == selection {
                            Image(systemName: "checkmark").fontWeight(.semibold).foregroundStyle(.themeAccent)
                        }
                    }
                }
                // A Form button tints its whole label; only the checkmark takes the accent.
                .tint(.primary)
                .accessibilityAddTraits(pair == selection ? .isSelected : [])
            }
        }
        .navigationTitle("Theme")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct LicenseView: View {
    var body: some View {
        ScrollView {
            Text(Self.text)
                .font(.footnote.monospaced())
                .padding()
        }
        .background(.themeBackground)
        .navigationTitle("License")
    }

    static var text: String {
        guard let url = Bundle.main.url(forResource: "LICENSE", withExtension: "txt"),
              let text = try? String(contentsOf: url, encoding: .utf8)
        else { return "MIT License" }
        return text
    }
}

extension Bundle {
    var versionString: String {
        // The App Store version field allows only digits and dots, so the "v" is added here.
        let version = object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        return "v\(version)"
    }
}

struct PinSetupView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var pin = ""
    @State private var confirmation = ""
    @State private var error: String?

    var body: some View {
        NavigationStack {
            ThemedForm {
                Section {
                    SecureField("New PIN", text: $pin, prompt: Text("New PIN").placeholderStyle())
                        .keyboardType(.numberPad)
                    SecureField("Confirm PIN", text: $confirmation, prompt: Text("Confirm PIN").placeholderStyle())
                        .keyboardType(.numberPad)
                } footer: {
                    Group {
                        if let error {
                            StatusLabel(error, .danger)
                        } else {
                            Text("\(PinPolicy.minLength) to \(PinPolicy.maxLength) digits. Avoid common or sequential numbers.")
                        }
                    }
                    .sectionFooterStyle()
                }
            }
            .navigationTitle("\(Brand.name) PIN")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save", action: save).disabled(pin.isEmpty)
                }
            }
        }
    }

    private func save() {
        if let problem = PinPolicy.validate(pin) {
            error = problem
        } else if pin != confirmation {
            error = "The PINs do not match."
        } else {
            do {
                try model.setPin(pin)
                dismiss()
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}
