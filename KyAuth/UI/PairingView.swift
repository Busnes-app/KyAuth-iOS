import SwiftUI
import UIKit

/// Pairs this phone with a KyIdentity server from its 90-second QR code, a pasted pairing link, or the
/// user ID and code shown beside the QR code. A typed code is for Krotri's own service unless the user
/// turns on "Use my own server"; a QR code or link names its server itself. A code scanned in the Codes tab arrives as
/// `scanned` and waits for a tap. What the form holds lives in
/// `AppModel.pairingDraft`, so a lock (leaving KyAuth to copy a link) brings the form back after unlock.
struct PairingView: View {
    var scanned: QrPairing?
    /// The pairing being replaced, from Settings.
    var replacing: PairedAccount?
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    @State private var scanning = false
    private var working: Bool { model.isPairing }
    private var error: String? { draft.wrappedValue.error }

    private var draft: Binding<PairingDraft> {
        Binding(get: { model.pairingDraft ?? newDraft }, set: { model.pairingDraft = $0 })
    }

    private var newDraft: PairingDraft {
        let own = replacing.map { !$0.isOn(KrotriService.identityServer) } ?? false
        return PairingDraft(scanned: scanned, usesOwnServer: own, serverUrl: own ? replacing?.serverUrl ?? "" : "")
    }

    private var title: String {
        if replacing != nil { return "Pair Again" }
        return model.isPaired ? "Add Server" : "Pair with \(Brand.identityName)"
    }

    var body: some View {
        NavigationStack {
            ThemedForm {
                if let question = model.replacementQuestion {
                    Section {
                        StatusLabel("Another person uses this device", .warning)
                        Text(question.text)
                        Button("Cancel") { model.answerReplacement(false) }
                            .themedProminentButton()
                            .keyboardShortcut(.defaultAction)
                        Button("Replace Their Pairing", role: .destructive) { model.answerReplacement(true) }
                    }
                } else if let scanned = draft.wrappedValue.scanned {
                    Section {
                        Button("Pair with \(MfaMessage.host(scanned.serverUrl))") { run(scanned) }
                    } footer: {
                        Text("A \(Brand.identityName) pairing code was scanned. It is valid for 90 seconds.").sectionFooterStyle()
                    }
                } else {
                    entryOptions
                }
                if model.replacementQuestion == nil {
                    deviceName
                }
                if let error {
                    Section { StatusLabel(error, .danger) }
                }
            }
            .disabled(working && model.replacementQuestion == nil)
            .overlay { if working, model.replacementQuestion == nil { ProgressView("Pairing…").padding().background(.regularMaterial, in: .rect(cornerRadius: 12)) } }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
            .sheet(isPresented: $scanning) {
                NavigationStack {
                    QRScannerView { value in
                        scanning = false
                        pair(raw: value)
                    }
                    .ignoresSafeArea(edges: .bottom)
                    .navigationTitle("Scan Pairing Code")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { scanning = false }
                        }
                    }
                }
                .privacyCovered()
            }
        }
        .interactiveDismissDisabled(working)
        .onAppear {
            if model.pairingDraft == nil { model.pairingDraft = newDraft }
        }
        .onDisappear { model.pairingFormClosed() }
    }

    private var deviceName: some View {
        Section {
            TextField("Device name", text: draft.deviceName, prompt: Text("Device name").placeholderStyle())
        } footer: {
            Text("Shown on the \(Brand.identityName) devices page.").sectionFooterStyle()
        }
    }

    @ViewBuilder
    private var entryOptions: some View {
        Section {
            Button("Scan Pairing QR Code", systemImage: "qrcode.viewfinder") { scanning = true }
            Button("Paste Pairing Link", systemImage: "doc.on.clipboard") { pasteLink() }
        } footer: {
            Text("Open the \(Brand.identityName) devices page and add a device. The code is valid for 90 seconds.").sectionFooterStyle()
        }
        Section {
            TextField("User ID", text: draft.userId, prompt: Text("User ID").placeholderStyle())
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            SecureField("Pairing PIN or code", text: draft.code, prompt: Text("Pairing PIN or code").placeholderStyle())
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            Toggle("Use my own server", isOn: draft.usesOwnServer.animation())
            if draft.wrappedValue.usesOwnServer {
                TextField("Server (https://…)", text: draft.serverUrl, prompt: Text("Server (https://…)").placeholderStyle())
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            Button("Pair") { pairManually() }.disabled(!canPairManually)
        } header: {
            Text("Or enter the details").sectionHeaderStyle()
        } footer: {
            if ReviewCode.hasPrefix(draft.wrappedValue.code), !draft.wrappedValue.usesOwnServer {
                Text("This code pairs with the \(Brand.identityName) demo server, \(MfaMessage.host(KrotriService.reviewOrigin)), not with your own account.").sectionFooterStyle()
            } else {
                Text("Turn on Use my own server only if your organization runs its own sign-in server.").sectionFooterStyle()
            }
        }
    }

    /// A review code stands alone; any other code needs its user ID, and a server when it is the user's own.
    private var canPairManually: Bool {
        let typed = draft.wrappedValue
        if ReviewCode.hasPrefix(typed.code) { return true }
        return !typed.code.isBlank && !typed.userId.isBlank && !(typed.usesOwnServer && typed.serverUrl.isBlank)
    }

    private func pasteLink() {
        guard let value = UIPasteboard.general.string else {
            draft.wrappedValue.error = "The clipboard has no pairing link."
            return
        }
        pair(raw: value)
    }

    private func pairManually() {
        let typed = draft.wrappedValue
        do {
            let manual = try ManualPairing.route(
                code: typed.code, userId: typed.userId, serverUrl: typed.usesOwnServer ? typed.serverUrl : nil
            )
            run { try await model.pair(manual, deviceName: $0) }
        } catch {
            draft.wrappedValue.error = error.localizedDescription
        }
    }

    private func pair(raw: String) {
        do {
            run(try QrPairingParser.parse(raw))
        } catch {
            draft.wrappedValue.error = error.localizedDescription
        }
    }

    /// The model keeps the spinner and the error, so a lock mid-pairing brings the form back as it is.
    private func run(_ pairing: QrPairing) {
        run { try await model.pair(pairing, deviceName: $0) }
    }

    private func run(_ pair: @escaping (_ deviceName: String) async throws -> Void) {
        draft.wrappedValue.error = nil
        let deviceName = draft.wrappedValue.deviceName.trimmedNonBlank ?? UIDevice.current.model
        Task {
            guard (try? await pair(deviceName)) != nil else { return }
            model.notice = "Paired with \(Brand.identityName)"
            dismiss()
        }
    }
}

/// A suite app asks to sign in through KyIdentity. Works while the vault is locked: only the device
/// key signs, with one Face ID / passcode prompt.
struct SignOnSheet: View {
    @Environment(AppModel.self) private var model
    let request: SignOnRequest
    @State private var working = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 24) {
                Image(systemName: "person.badge.key")
                    .font(.system(size: 52))
                    .foregroundStyle(.tint)
                    .padding(.top, 32)
                Text(message)
                    .font(AppFont.ui(.title3))
                    .multilineTextAlignment(.center)
                if working, model.isPairing {
                    Text("Waiting for pairing to finish. Finish it in \(Brand.name), or cancel this sign-in.")
                        .multilineTextAlignment(.center)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                VStack(spacing: 12) {
                    Button {
                        working = true
                        Task { await model.approveSignOn() }
                    } label: {
                        Text("Sign In").frame(maxWidth: .infinity)
                    }
                    .themedProminentButton()
                    .disabled(working)
                    // The pairing may wait for an answer behind the lock, so waiting for it can be cancelled.
                    Button("Cancel", role: .cancel) { model.cancelSignOn() }
                        .disabled(working && !model.isPairing)
                }
                .controlSize(.large)
            }
            .padding(24)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(.themeBackground)
            .navigationTitle("Sign in with \(Brand.identityName)")
            .navigationBarTitleDisplayMode(.inline)
        }
        .interactiveDismissDisabled()
        .presentationDetents([.medium, .large])
    }

    private var message: String {
        let relay = request.origin.replacingOccurrences(of: "https://", with: "")
        let account = model.signOnAccount(request)
        let user = account?.username ?? account?.userId ?? "your account"
        let identity = account?.host ?? Brand.identityName
        return "\(request.consumer.name) at \(relay) wants to sign in as \(user) at \(identity)."
    }
}
