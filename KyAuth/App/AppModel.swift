import CryptoKit
import Foundation
import LocalAuthentication
import Observation
import UIKit
import UniformTypeIdentifiers
import UserNotifications

/// App state and workflows. Views read it and call its actions; everything security-relevant
/// (locking, prompts, signatures, network calls) happens here.
@MainActor
@Observable
final class AppModel {
    enum LockState: Equatable {
        case locked
        /// Face ID passed; the optional PIN is still required.
        case needsPin
        case unlocked
    }

    /// False from a start until `loadStored`, once the phone's storage is open. Until then nothing saved is
    /// read, written or acted on.
    private(set) var isReady: Bool
    /// The push and the sign-on link that came before that, for `loadStored`.
    private var earlyPush: (userInfo: [AnyHashable: Any], opened: Bool)?
    private var earlyURL: URL?
    private(set) var lockState: LockState = .locked
    private(set) var entries: [TotpEntry] = []
    private(set) var vaultError: String?
    /// The paired servers, at most one pairing per server.
    private(set) var accounts: [PairedAccount]
    /// Registrations whose outcome is not known yet, newest first.
    private(set) var pendingPairings: [PendingPairing] = []
    /// What the last check of a server's unconfirmed pairing found, by server origin, until the next one.
    private(set) var pairingStatus: [String: String] = [:]
    private var toldOfPendingPairings = false
    /// Why the saved pairings could not be read. `accounts` is then empty, which does not mean unpaired.
    private(set) var pairingsError: String?
    private(set) var pendingChallenge: MfaChallenge?
    private(set) var pushState: PushState
    private(set) var pinEnabled: Bool
    private(set) var signOnRequest: SignOnRequest?
    /// A sign-on that could not be read or answered, shown once.
    var signOnNotice: String?
    /// Transient user-facing message (a toast).
    var notice: String?
    /// Set when five wrong PINs erased KyAuth, so the lock screen says why the codes are gone.
    var erasedAfterPins = false
    /// Bumped on every lock: views close sheets and forms that belong to the unlocked session.
    private(set) var lockGeneration = 0
    var screenCaptured = false
    /// The App Store review demo: codes and requests in memory only. Never stored; locking ends it.
    private(set) var isDemo = false
    private var nextDemoPush: TimeInterval = 0
    /// The number the demo's imaginary sign-in screen shows for the pending request.
    private(set) var demoBrowserDigits: String?
    /// Why Apple Push last refused to register KyAuth, until it next tries again.
    private(set) var pushRegistrationError: String?
    /// The open pairing form. It outlives a lock, in memory only: pairing is not vault data, and
    /// pairing by link or by hand usually means leaving KyAuth, which locks it.
    var pairingDraft: PairingDraft?
    /// Set by `lock` when a pairing form was open, so the unlocked app shows it again.
    var resumePairing = false
    /// A pairing is talking to Apple Push or KyIdentity. Held here, not in the form, because a lock
    /// rebuilds the form while the pairing goes on.
    private(set) var isPairing = false
    /// Tells a check that a pairing began, and may have ended, while it ran.
    private var pairingsStarted = 0
    /// Whose pairing the one being made would replace, while it waits for the person's answer.
    private(set) var replacementQuestion: ReplacementQuestion?
    private var replacementAnswer: CheckedContinuation<Bool, Never>?
    /// Sends the registration; tests record it.
    var pairingClient = PairingClient()
    /// Moves pushes to a new address and asks which key the server holds; tests answer it.
    var refreshClient = PushRefreshClient()
    /// Redeems a sign-on; tests answer it.
    var tokenClient = TokenClient()
    /// Face ID or the passcode, before a check or a signature; tests stand in for it.
    var evaluatePresence: (String) async throws -> LAContext = { try await UserPresence.evaluate(reason: $0) }
    /// Bumped by unpair and erase, so a pairing still in flight cannot save itself afterwards.
    private var pairingGeneration = 0
    /// The lock screen prompts on its own only at launch and after leaving KyAuth, never after Lock,
    /// the idle lock or the PIN screen's Cancel, which would unlock again at once.
    private var autoUnlockArmed = true

    var idleMinutes: Int {
        didSet { if isReady { UserDefaults.standard.set(idleMinutes, forKey: "idle-minutes") } }
    }

    var appearance: Appearance {
        didSet { if isReady { UserDefaults.standard.set(appearance.rawValue, forKey: Appearance.defaultsKey) } }
    }

    var themePair: ThemePair {
        didSet { if isReady { UserDefaults.standard.set(themePair.rawValue, forKey: ThemePair.defaultsKey) } }
    }

    var theme: ThemeChoice { ThemeChoice(pair: themePair, appearance: appearance) }

    private var vaultKey: SymmetricKey?
    private var pinContext: LAContext?
    private var idleLock = IdleLock()
    private var copiedChangeCount: Int?

    var isPaired: Bool { !accounts.isEmpty }
    /// Nothing is paired, and nothing is waiting to be confirmed.
    var isUnpaired: Bool { accounts.isEmpty && pendingPairings.isEmpty }
    func account(_ pairingId: String) -> PairedAccount? { accounts.first { $0.id == pairingId } }
    /// A fresh, unpaired install has nothing to unlock, so the lock screen waits for a tap; this also
    /// leaves Try Demo reachable without a passcode prompt in the way.
    var promptsUnlockOnLaunch: Bool { !isUnpaired || TotpVault.standard.exists }
    var needsPushRefresh: Bool { accounts.contains { pushState.needsRefresh($0.id) } }

    /// The App Group exchange; tests point it at a temporary directory.
    private let makeHandoff: () -> SignOnHandoff?

    init(
        accounts: [PairedAccount]? = nil,
        pushState: @autoclosure () -> PushState = PushStore.load(),
        makeHandoff: @escaping () -> SignOnHandoff? = { SignOnHandoff() },
        isReady: Bool = true
    ) {
        self.isReady = isReady
        self.accounts = isReady ? accounts ?? [] : []
        self.pushState = isReady ? pushState() : PushState()
        pinEnabled = isReady && PinStore.isEnabled
        self.makeHandoff = makeHandoff
        idleMinutes = isReady ? Self.savedIdleMinutes : IdleLock.defaultMinutes
        let theme = isReady ? ThemeChoice(defaults: .standard) : ThemeChoice(pair: .heather, appearance: .system)
        appearance = theme.appearance
        themePair = theme.pair
        guard isReady else { return }
        if accounts == nil { loadPairings() }
        reloadPendingChallenge()
    }

    /// Reads the saved pairings, keeping why when that fails. Tried again when KyAuth becomes active: a
    /// push can start it before the phone's first unlock, when the Keychain is still closed.
    private func loadPairings() {
        do {
            accounts = try PairingStore.accounts()
            // One that was confirmed just before KyAuth ended is a pairing already.
            pendingPairings = try PendingPairingStore.all().filter { account($0.id) == nil }
            pairingsError = nil
        } catch {
            pairingsError = error.localizedDescription
        }
    }

    func retryLoadingPairings() {
        if pairingsError != nil, !isPairing { loadPairings() }
    }

    private static var savedIdleMinutes: Int {
        IdleLock.validatedMinutes(UserDefaults.standard.integer(forKey: "idle-minutes"))
    }

    /// Reads everything saved, once the phone's storage is open, then takes the push or link that came
    /// earlier. `isReady` is set after the settings, so reading them does not save them.
    func loadStored() {
        guard !isReady else { return }
        loadPairings()
        pushState = PushStore.load()
        reloadPendingChallenge()
        pinEnabled = PinStore.isEnabled
        idleMinutes = Self.savedIdleMinutes
        let theme = ThemeChoice(defaults: .standard)
        appearance = theme.appearance
        themePair = theme.pair
        isReady = true
        if let earlyPush { handlePush(earlyPush.userInfo, opened: earlyPush.opened) }
        if let earlyURL { handleOpenURL(earlyURL) }
        (earlyPush, earlyURL) = (nil, nil)
    }

    // MARK: - Lock

    /// One Face ID / passcode prompt releases the vault key; then the PIN, when one is set.
    func unlock() async {
        guard isReady, lockState == .locked else { return }
        let generation = lockGeneration
        do {
            let context = try await UserPresence.evaluate(reason: "Unlock your \(Brand.name) codes")
            guard generation == lockGeneration else { return context.invalidate() }
            // A missing vault key still unlocks, with saving disabled and the error shown, so Settings
            // and Erase all data stay reachable.
            let key: SymmetricKey?
            do {
                try TotpVault.standard.ensureKey()
                key = try TotpVault.standard.key(context: context)
            } catch VaultError.keyMissing {
                key = nil
            }
            if pinEnabled && !PinStore.hasVerifier {
                // Gone with the passcode, like the vault and device keys: no PIN could match it, and
                // counting each try as a failure would erase the phone for a correct PIN.
                removePin()
            }
            if pinEnabled {
                pinContext = context
                vaultKey = key
                lockState = .needsPin
            } else {
                context.invalidate()
                finishUnlock(key: key)
            }
        } catch UserPresenceError.cancelled, KeychainError.cancelled {
            return
        } catch {
            notice = error.localizedDescription
        }
    }

    func submitPin(_ pin: String) -> String? {
        guard lockState == .needsPin, let context = pinContext else { return nil }
        let now = ProcessInfo.processInfo.systemUptime
        let stored = PinStore.failures
        // The fifth failure was saved but the erase did not finish (the app was ended): finish it.
        if PinFailurePolicy.mustWipe(stored) {
            eraseAllData()
            erasedAfterPins = true
            return nil
        }
        let state = PinFailurePolicy.normalized(stored, now: now)
        if state != stored { PinStore.saveFailures(state) }
        guard PinFailurePolicy.mayTry(state, now: now) else {
            return "Try again in \(PinFailurePolicy.secondsUntilRetry(state, now: now)) seconds."
        }
        let matches: Bool
        do {
            matches = try PinStore.verify(pin, context: context)
        } catch {
            // A Keychain error says nothing about the PIN, so it is never counted towards the erase.
            return "\(Brand.name) could not check the PIN: \(error.localizedDescription) Try again."
        }
        if matches {
            PinStore.resetFailures()
            context.invalidate()
            pinContext = nil
            finishUnlock(key: vaultKey)
            return nil
        }
        let failed = PinFailurePolicy.registerFailure(state, now: now)
        PinStore.saveFailures(failed)
        if PinFailurePolicy.mustWipe(failed) {
            eraseAllData()
            erasedAfterPins = true
            return nil
        }
        let remaining = PinFailurePolicy.attemptsRemaining(failed)
        let wait = PinFailurePolicy.secondsUntilRetry(failed, now: now)
        var message = "Wrong PIN. \(remaining) \(remaining == 1 ? "attempt" : "attempts") left before \(Brand.name) erases its data."
        if wait > 0 { message += " Try again in \(wait) seconds." }
        return message
    }

    /// A nil key means the vault key is gone: no codes, saving disabled, the reason shown.
    private func finishUnlock(key: SymmetricKey?) {
        do {
            guard let key else { throw VaultError.keyMissing }
            entries = try TotpVault.standard.load(key: key)
            vaultError = nil
        } catch {
            entries = []
            vaultError = error.localizedDescription
        }
        vaultKey = key
        lockState = .unlocked
        idleLock.reset()
        recordActivity()
        remindOfPendingPairings()
    }

    /// Clears codes, the vault key and anything copied, ends the demo, and closes every open form.
    /// Leaving KyAuth (`leavingApp`) keeps a copied code, which is how it gets pasted elsewhere; it is
    /// local-only and expires at the end of its period anyway. It also arms the lock screen's prompt.
    func lock(leavingApp: Bool = false) {
        if isDemo {
            isDemo = false
            demoBrowserDigits = nil
            pendingChallenge = nil
            reloadPendingChallenge()
        }
        lockGeneration += 1
        resumePairing = pairingDraft != nil
        pinContext?.invalidate()
        pinContext = nil
        vaultKey = nil
        entries = []
        vaultError = nil
        lockState = .locked
        idleLock.reset()
        autoUnlockArmed = leavingApp
        if !leavingApp { clearCopiedCode() }
    }

    /// True once per arming: the lock screen calls it before prompting on its own.
    func takeAutoUnlock() -> Bool {
        defer { autoUnlockArmed = false }
        return autoUnlockArmed
    }

    /// The lock screen's own prompt, at launch and on returning to KyAuth. Only while active: a
    /// lock screen built in the background must not use up the prompt meant for the return. A
    /// pending request uses it up without prompting, so a later activation does not prompt either.
    func autoUnlock() async {
        guard isReady, lockState == .locked, UIApplication.shared.applicationState == .active,
              promptsUnlockOnLaunch, takeAutoUnlock(),
              pendingChallenge == nil, signOnRequest == nil else { return }
        await unlock()
    }

    func recordActivity() {
        guard lockState != .locked else { return }
        if !idleLock.activity(now: ProcessInfo.processInfo.systemUptime, timeout: TimeInterval(idleMinutes * 60)) {
            lock()
        }
    }

    func checkIdle() {
        guard lockState != .locked else { return }
        if idleLock.expired(now: ProcessInfo.processInfo.systemUptime, timeout: TimeInterval(idleMinutes * 60)) {
            lock()
        }
    }

    // MARK: - TOTP

    func addEntry(_ entry: TotpEntry) throws {
        _ = try TotpGenerator.validatedSecret(entry.secretBase32)
        try saveEntries(entries + [entry])
    }

    func updateEntry(_ entry: TotpEntry) throws {
        // Metadata edits may retain an exact legacy secret; replacements must be strong.
        if entries.first(where: { $0.id == entry.id })?.secretBase32 != entry.secretBase32 {
            _ = try TotpGenerator.validatedSecret(entry.secretBase32)
        }
        try saveEntries(entries.map { $0.id == entry.id ? entry : $0 })
    }

    func deleteEntry(_ entry: TotpEntry) throws {
        try saveEntries(entries.filter { $0.id != entry.id })
    }

    private func saveEntries(_ updated: [TotpEntry]) throws {
        if isDemo {
            entries = updated
            return
        }
        guard let vaultKey, lockState == .unlocked, vaultError == nil else {
            throw VaultError.corrupt
        }
        try TotpVault.standard.save(updated, key: vaultKey)
        entries = updated
    }

    /// Copies a code for this device only; it expires when its period ends or when KyAuth locks.
    /// The code and its expiry come from one clock reading, so a tap just after a period ends never
    /// copies the previous code with a fresh period's lifetime.
    func copy(_ entry: TotpEntry, now: Date = Date()) {
        let epoch = Int64(now.timeIntervalSince1970)
        guard let code = try? TotpGenerator.code(entry, at: epoch) else {
            notice = TotpError.shortSecret.localizedDescription
            return
        }
        let remaining = TotpGenerator.secondsRemaining(entry, at: epoch)
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: code]],
            options: [.localOnly: true, .expirationDate: now.addingTimeInterval(TimeInterval(remaining))]
        )
        copiedChangeCount = UIPasteboard.general.changeCount
        notice = "Code copied"
    }

    private func clearCopiedCode() {
        if let copiedChangeCount, UIPasteboard.general.changeCount == copiedChangeCount {
            UIPasteboard.general.items = []
        }
        copiedChangeCount = nil
    }

    // MARK: - Pairing

    /// Pairs with one KyIdentity server, leaving pairings with other servers alone. A pairing it replaces
    /// stays until the new one is saved.
    func pair(_ pairing: QrPairing, deviceName: String) async throws {
        try await pair(deviceName: deviceName) { pairing }
    }

    /// Pairs with a typed code; a review code is first exchanged at the review server.
    func pair(_ manual: ManualPairing, deviceName: String) async throws {
        try await pair(deviceName: deviceName) {
            switch manual {
            case .normal(let pairing): pairing
            case .review(let code): try await ReviewPairingClient().exchange(code: code)
            }
        }
    }

    private func pair(deviceName: String, credential: () async throws -> QrPairing) async throws {
        // A second pairing would replace the first one's keys, and its failure would delete them.
        guard !isPairing else { throw PairingError.invalid("\(Brand.name) is already pairing. Wait for it to finish.") }
        isPairing = true
        pairingsStarted += 1
        defer { isPairing = false }
        do {
            let generation = pairingGeneration
            try await register(try await credential(), deviceName: deviceName, generation: generation)
        } catch let declined as PairingDeclined {
            throw declined // the person's own choice: nothing to report
        } catch {
            // A form closed while pairing went on has nowhere to show it, and the server may be unpaired.
            if pairingDraft == nil { notice = error.localizedDescription }
            pairingDraft?.error = error.localizedDescription
            throw error
        }
    }

    private func register(_ pairing: QrPairing, deviceName: String, generation: Int) async throws {
        if isDemo { lock() }
        func stillWanted() throws {
            guard generation == pairingGeneration else {
                throw PairingError.invalid("Pairing stopped: \(Brand.name) was unpaired or erased meanwhile.")
            }
        }
        let pushToken = try await pushTokenForPairing()
        try stillWanted()
        // The code may have expired while the form waited for a tap, an answer or Apple Push.
        func refuseExpired() throws {
            if let expires = pairing.expiresAtEpochSeconds, expires <= Int64(Date().timeIntervalSince1970) {
                throw PairingError.invalid("Pairing credential has expired")
            }
        }
        try refuseExpired()
        // Read again: a list that could not be read must not be replaced by this one pairing.
        accounts = try PairingStore.accounts()
        pendingPairings = try PendingPairingStore.all().filter { account($0.id) == nil }
        try await confirmReplacing(for: pairing)
        try stillWanted()
        try refuseExpired()
        guard UserPresence.deviceHasPasscode else { throw UserPresenceError.noPasscode }
        let id = PairingStore.newId(in: accounts, pending: pendingPairings)
        let deviceIdentifier = try PairingStore.deviceIdentifier(for: pairing.serverUrl)
        do {
            let publicKey = try DeviceSigningKey.regenerate(id).base64EncodedString()
            // Stored before KyIdentity learns them: it seals every push to this pairing from then on.
            let pushKeys = PushKeys.generate()
            try PushKeyStore.save(pushKeys, id)
            let attestation = await AppAttestor.attest(credential: pairing.credential, publicKey: publicKey)
            try stillWanted()
            let userId = pairing.userId?.trimmedNonBlank ?? ""
            // The server keeps a device's ID when the same person pairs it again.
            let known = accounts.first { $0.isOn(pairing.serverUrl) && $0.userId == userId }?.deviceId
                ?? pending(on: pairing.serverUrl).first { $0.userId == userId && $0.deviceId != nil }?.deviceId
            let pending = PendingPairing(
                id: id, serverUrl: pairing.serverUrl.trimmingTrailingSlashes(), userId: userId,
                username: pairing.username?.trimmedNonBlank, deviceName: deviceName, deviceId: known
            )
            try await replacePairing(pending, pushToken: pushToken, stillWanted: stillWanted) {
                try await pairingClient.register(
                    pairing: pairing,
                    deviceName: deviceName,
                    deviceIdentifier: deviceIdentifier,
                    pushToken: pushToken,
                    pushKeys: pushKeys,
                    publicKey: publicKey,
                    appAttest: attestation,
                    pairingId: id,
                    stillWanted: stillWanted
                )
            }
            pairingDraft = nil
            resumePairing = false
            _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
        } catch {
            // An unconfirmed pairing keeps its keys: the server may hold them.
            if !pendingPairings.contains(where: { $0.id == id }) { deleteItems(id) }
            throw error
        }
    }

    /// One pairing per server: a new one deletes the key of whoever was paired there. For another person that
    /// may be the only way to approve sign-ins, so it is asked before anything is sent. A pairing that names
    /// no account counts as another person's. Throws `PairingDeclined` when the answer is no.
    private func confirmReplacing(for pairing: QrPairing) async throws {
        let userId = pairing.userId?.trimmedNonBlank
        let others = accounts.filter { $0.isOn(pairing.serverUrl) && ($0.userId == nil || $0.userId != userId) }
            .map { $0.username ?? $0.userId ?? "an account saved without a name" }
            + pending(on: pairing.serverUrl).filter { $0.userId != userId }.map { $0.username ?? $0.userId }
        guard !others.isEmpty else { return }
        replacementQuestion = ReplacementQuestion(
            host: MfaMessage.host(pairing.serverUrl),
            people: others.enumerated().filter { others.firstIndex(of: $1) == $0 }.map(\.element)
        )
        let replace = await withCheckedContinuation { replacementAnswer = $0 }
        guard replace else { throw PairingDeclined() }
    }

    func answerReplacement(_ replace: Bool) {
        replacementQuestion = nil
        replacementAnswer?.resume(returning: replace)
        replacementAnswer = nil
    }

    /// Registers and saves the new pairing in place of everything this server had. `pending` is saved before
    /// the request goes out, so its keys outlive an unclear answer and an ended app; only a clear refusal
    /// drops it. The old pairing is never touched by a failure.
    func replacePairing(
        _ pending: PendingPairing, pushToken: String,
        stillWanted: () throws -> Void = {}, register: () async throws -> PairedAccount
    ) async throws {
        try savePending([pending] + pendingPairings)
        do {
            let paired = try await register()
            do {
                try stillWanted()
                try adopt(paired, pushToken: pushToken)
            } catch {
                learnDeviceId(paired.deviceId, for: pending.id)
                throw PairingError.unconfirmed(error.localizedDescription)
            }
        } catch PairingError.unconfirmed(let message) {
            // Erased meanwhile: nothing is left to confirm.
            guard let kept = pendingPairings.first(where: { $0.id == pending.id }) else { throw PairingError.unconfirmed(message) }
            throw PairingError.unconfirmed("\(message) \(Self.unconfirmedText(kept))")
        } catch {
            try? savePending(pendingPairings.filter { $0.id != pending.id })
            throw error
        }
    }

    private static let howToFinish = "To finish, sign in to \(Brand.identityName) again, or pair with a new code."

    static func unconfirmedText(_ pending: PendingPairing) -> String {
        pending.deviceId == nil
            ? "This pairing is not confirmed yet. \(howToFinish)"
            : "This pairing is not confirmed yet. \(Brand.name) keeps the old one too and checks with the server which one works."
    }

    // MARK: - Unconfirmed pairings

    func pending(on serverUrl: String) -> [PendingPairing] {
        pendingPairings.filter { $0.account(deviceId: "").isOn(serverUrl) }
    }

    private func savePending(_ pending: [PendingPairing]) throws {
        try PendingPairingStore.save(pending)
        pendingPairings = pending
    }

    /// Saves `paired` over whatever this server had, then drops the other keys. `replaced` limits which
    /// unconfirmed pairings go with it. Without `pushToken` the server may push to an old address: that is
    /// noted first, so KyAuth still offers to reconnect if it ends in between.
    private func adopt(_ paired: PairedAccount, pushToken: String?, replaced: (PendingPairing) -> Bool = { _ in true }) throws {
        let old = accounts.first { $0.isOn(paired.serverUrl) }
        if pushToken == nil { try PushStore.requireReconnect(paired.id) }
        try PairingStore.save(paired)
        accounts = PairingStore.replacing(paired, in: accounts)
        if let pushToken { PushStore.update { $0.registeredTokens[paired.id] = pushToken } }
        let done = pending(on: paired.serverUrl).filter { $0.id == paired.id || replaced($0) }
        dropPending(done, keeping: paired.id)
        if let old, old.id != paired.id { deleteItems(old.id) }
        pushState = PushStore.load()
        pairingStatus[Self.originKey(paired.serverUrl)] = nil
        reloadPendingChallenge()
    }

    /// The list first, then the keys: if KyAuth ends in between, the next launch removes them.
    private func dropPending(_ gone: [PendingPairing], keeping keptId: String? = nil) {
        guard !gone.isEmpty else { return }
        let left = pendingPairings.filter { one in !gone.contains { $0.id == one.id } }
        guard (try? savePending(left)) != nil else { return }
        for one in gone where one.id != keptId { deleteItems(one.id) }
    }

    /// The person gives up an unconfirmed pairing.
    func removePending(_ pending: PendingPairing) {
        pairingGeneration += 1
        dropPending([pending])
        if self.pending(on: pending.serverUrl).isEmpty { pairingStatus[Self.originKey(pending.serverUrl)] = nil }
        if pendingPairings.contains(pending) { notice = "The pairing could not be removed. Try again." }
        reloadPendingChallenge()
    }

    private func learnDeviceId(_ deviceId: String, for id: String) {
        guard let index = pendingPairings.firstIndex(where: { $0.id == id }) else { return }
        var updated = pendingPairings
        updated[index].deviceId = deviceId
        updated[index].serverNamedDevice = true
        guard updated != pendingPairings else { return }
        pendingPairings = updated
        try? PendingPairingStore.save(updated)
    }

    private static func originKey(_ serverUrl: String) -> String { (try? MfaMessage.origin(serverUrl)) ?? serverUrl }

    func pairingStatus(on serverUrl: String) -> String? { pairingStatus[Self.originKey(serverUrl)] }

    func canCheckPairing(on serverUrl: String) -> Bool { pending(on: serverUrl).contains { $0.deviceId != nil } }

    /// Once per launch, after the first unlock. Only a notice: asking takes a Face ID prompt, and nobody
    /// tapped anything yet.
    func remindOfPendingPairings() {
        guard !toldOfPendingPairings, let server = pendingPairings.first?.host else { return }
        toldOfPendingPairings = true
        notice = "The new pairing with \(server) is not confirmed yet. Open Settings to finish it."
    }

    /// Everything an answer about keys is judged against. Taken before the person is asked for Face ID, so
    /// nothing that starts during that wait goes unnoticed.
    struct PairingSnapshot: Equatable {
        fileprivate let accounts: [PairedAccount]
        fileprivate let pending: [PendingPairing]
        fileprivate let generation: Int
    }

    func pairingSnapshot() -> PairingSnapshot {
        PairingSnapshot(accounts: accounts, pending: pendingPairings, generation: pairingGeneration)
    }

    enum PairingCheck {
        case finished, cancelled
        /// The server took neither the old key nor a new one: nothing here can answer it.
        case refused
    }

    /// Asks the server which key it holds, with one Face ID / passcode check for all of this server's keys.
    @discardableResult
    func checkPairing(on serverUrl: String) async -> PairingCheck {
        guard !isPairing, canCheckPairing(on: serverUrl) else { return .finished }
        guard let token = pushState.latestToken else {
            pairingStatus[Self.originKey(serverUrl)] = "Apple Push has not answered yet. Try again in a moment."
            return .finished
        }
        let before = pairingSnapshot()
        do {
            let context = try await evaluatePresence("Check the pairing with \(MfaMessage.host(serverUrl))")
            defer { context.invalidate() }
            let refused = await settlePairing(on: serverUrl, pushToken: token, since: before) { candidate in
                let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
                do {
                    // nil is an old pairing made without push keys, which can still be the one the server
                    // holds. `try?` would make a failed read look the same.
                    let keys = try PushKeyStore.load(candidate.id)
                    let message = try PushRefreshClient.message(
                        serverUrl: candidate.serverUrl, deviceId: candidate.deviceId, issuedAtMs: issuedAt, pushToken: token, keys: keys
                    )
                    let signature = try DeviceSigningKey.sign(message, pairing: candidate.id, context: context)
                    return await refreshClient.ask(
                        serverUrl: candidate.serverUrl, deviceId: candidate.deviceId,
                        pushToken: token, keys: keys, issuedAtMs: issuedAt, signature: signature.derRepresentation
                    )
                } catch DeviceKeyError.missing {
                    return .noKey
                } catch {
                    return .unknown
                }
            }
            return refused ? .refused : .finished
        } catch UserPresenceError.cancelled {
            return .cancelled
        } catch {
            pairingStatus[Self.originKey(serverUrl)] = error.localizedDescription
            return .finished
        }
    }

    /// `checkPairing`, once any pairing being made has ended: until then nobody knows which key the server will
    /// hold. Checks again if one began meanwhile, because that check changed nothing. Does not wait where there
    /// is nothing to check, and asks nothing once `givenUp`.
    private func checkPairingWhenFree(on serverUrl: String, givenUp: () -> Bool) async -> PairingCheck {
        while true {
            while isPairing, canCheckPairing(on: serverUrl), !givenUp() {
                do { try await Task.sleep(for: .milliseconds(200)) } catch { return .cancelled }
            }
            guard !givenUp() else { return .finished }
            let generation = pairingsStarted
            let check = await checkPairing(on: serverUrl)
            guard check == .finished, generation != pairingsStarted, canCheckPairing(on: serverUrl) else { return check }
        }
    }

    /// The newest key first. A key is deleted only once the server accepted another one, or refused a first
    /// pairing under the device ID the server itself named.
    /// Stops, changing nothing, once a pairing is being made or anything differs from `before`: the server may
    /// already hold a key this check does not know. The next check asks again.
    /// True when the old pairing was refused with every new one.
    @discardableResult
    func settlePairing(
        on serverUrl: String, pushToken: String, since before: PairingSnapshot, ask: (PairedAccount) async -> KeyAnswer
    ) async -> Bool {
        func unchanged() -> Bool { !isPairing && pairingSnapshot() == before }
        let origin = Self.originKey(serverUrl)
        let asked = pending(on: serverUrl).filter { $0.deviceId != nil }
        guard !asked.isEmpty else { return false }
        pairingStatus[origin] = nil // An earlier check's.
        let host = MfaMessage.host(serverUrl)
        var refused: Set<String> = []
        // The old pairing is the same device at the server only under the same ID: another person's is not.
        let old = accounts.first { one in one.isOn(serverUrl) && asked.contains { $0.deviceId == one.deviceId } }
        for candidate in asked.map({ $0.account(deviceId: $0.deviceId ?? "") }) + (old.map { [$0] } ?? []) {
            guard unchanged() else { return false }
            let answer = await ask(candidate)
            guard unchanged() else { return false }
            switch answer {
            case .held, .replayed:
                do {
                    // The server holds one key per device, so the others for this one are not it. A pairing from an
                    // old version may name no account.
                    try adopt(candidate, pushToken: answer == .held ? pushToken : nil) { $0.deviceId == candidate.deviceId || $0.userId == candidate.userId }
                    let isOld = candidate.id == old?.id
                    let which = isOld ? "The old pairing with \(host) is still valid. The new one was not accepted." : "Paired with \(Brand.identityName)"
                    notice = answer == .held ? which : (isOld ? which : "The server knows the new pairing with \(host).")
                        + " Sign-in requests have to be reconnected: open Settings and tap Reconnect sign-in requests."
                } catch {
                    pairingStatus[origin] = error.localizedDescription
                }
                return false
            case .notHeld:
                refused.insert(candidate.id)
            case .noKey:
                continue // Nothing to ask with. The person removes it or pairs again.
            case .clockOff:
                pairingStatus[origin] = "This device's clock is off by more than five minutes. Set it in the Settings app, then check again."
                return false
            case .unknown:
                pairingStatus[origin] = "The server gave no clear answer. Nothing was changed. Try again later."
                return false
            }
        }
        // Under an ID taken over from an older pairing a refusal settles nothing: a server that had removed
        // this device gave the new key another ID, which only a sealed message names.
        let ended = old == nil ? asked.filter { $0.serverNamedDevice == true && refused.contains($0.id) } : []
        dropPending(ended)
        let left = asked.filter { !ended.contains($0) }
        if left.isEmpty {
            notice = accounts.contains { $0.isOn(serverUrl) }
                ? "The new pairing with \(host) is no longer valid. The old one was not changed."
                : "This device is not paired with \(host). Pair again."
            return false
        }
        let keyless = !left.contains { refused.contains($0.id) }
        pairingStatus[origin] = (old == nil ? "" : "The old pairing with \(host) no longer works. ")
            + (keyless ? "The key of the new pairing is no longer on this device. Pair again." : "The new pairing is not confirmed yet. \(Self.howToFinish)")
        return old != nil
    }

    nonisolated static let pushTokenTimeout: Duration = .seconds(15)

    /// The APNs token KyIdentity will push to. Without one yet, asks Apple Push again and waits up to
    /// `timeout`; a refusal from Apple Push ends the wait with its reason.
    func pushTokenForPairing(timeout: Duration = pushTokenTimeout) async throws -> String {
        if let token = pushState.latestToken { return token }
        pushRegistrationError = nil
        UIApplication.shared.registerForRemoteNotifications()
        let deadline = ContinuousClock.now + timeout
        while ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(200))
            if let token = pushState.latestToken { return token }
            if let reason = pushRegistrationError {
                throw PairingError.invalid("Apple Push is unavailable: \(reason)")
            }
        }
        throw PairingError.invalid("Apple Push did not answer. Check the connection, then try again.")
    }

    /// The pairing form closed. A lock is not a close: the form comes back after unlocking.
    func pairingFormClosed() {
        guard lockState != .locked else { return }
        answerReplacement(false)
        pairingDraft = nil
        resumePairing = false
    }

    /// Forgets one pairing on this phone. KyIdentity keeps the device until it is removed there.
    func unpair(_ account: PairedAccount) {
        pairingGeneration += 1
        do {
            try forget(account.id)
        } catch {
            notice = error.localizedDescription
        }
    }

    /// The record goes first, so a failed save leaves the pairing whole. If KyAuth ends before the keys are
    /// deleted, the next launch removes them.
    private func forget(_ id: String) throws {
        try PairingStore.remove(id)
        accounts.removeAll { $0.id == id }
        deleteItems(id)
        pushState = PushStore.load()
        reloadPendingChallenge()
        Task { await takeDeliveredPushes() }
    }

    private func deleteItems(_ id: String) {
        DeviceSigningKey.delete(id)
        PushKeyStore.delete(id)
        MfaChallengeStore.clear(id)
        PushStore.update { $0.registeredTokens[id] = nil }
    }

    // MARK: - Push

    func didReceiveDeviceToken(_ token: Data) {
        guard isReady else { return } // `AppDelegate.prepare` asks for it again
        let hex = PushStore.hex(token)
        PushStore.update { $0.latestToken = hex }
        pushState = PushStore.load()
        pushRegistrationError = nil
    }

    func didFailToRegisterForPush(_ error: Error) {
        pushRegistrationError = error.localizedDescription
        notice = "Apple Push is unavailable: \(error.localizedDescription)"
    }

    /// Re-points every server holding an old APNs token at the current one: one signature by that
    /// pairing's device key, so one prompt, each. A cancelled prompt ends it.
    func reconnectPush() async {
        for account in accounts where pushState.needsRefresh(account.id) {
            if canCheckPairing(on: account.serverUrl) {
                guard await checkPairing(on: account.serverUrl) != .cancelled else { return }
                if let status = pairingStatus(on: account.serverUrl) {
                    notice = status
                    return
                }
            } else {
                guard await reconnectPush(account) else { return }
            }
        }
        if !needsPushRefresh { notice = "Sign-in requests reconnected" }
    }

    private func reconnectPush(_ account: PairedAccount) async -> Bool {
        guard let token = pushState.latestToken else { return false }
        do {
            let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
            let keys = try PushKeyStore.load(account.id)
            let message = try PushRefreshClient.message(
                serverUrl: account.serverUrl, deviceId: account.deviceId, issuedAtMs: issuedAt, pushToken: token, keys: keys
            )
            let signature = try await signWithDeviceKey(message, for: account, reason: "Reconnect sign-in requests from \(account.host)")
            try await refreshClient.refresh(
                serverUrl: account.serverUrl, deviceId: account.deviceId,
                pushToken: token, keys: keys, issuedAtMs: issuedAt, signature: signature.derRepresentation
            )
            // Unpaired while the request was out: nothing to record.
            if self.account(account.id)?.deviceId == account.deviceId {
                PushStore.update { $0.registeredTokens[account.id] = token }
                pushState = PushStore.load()
            }
            return true
        } catch UserPresenceError.cancelled {
            return false
        } catch {
            notice = error.localizedDescription
            return false
        }
    }

    /// The one receive path for a KyIdentity push: open it with each pairing's own keys and parse it
    /// against that same pairing, save, show. Another server's request never takes over the card on
    /// screen, unless the user tapped its notification (`opened`).
    func handlePush(_ userInfo: [AnyHashable: Any], opened: Bool = false) {
        guard isReady else {
            // One the user tapped stays: its notification is gone. The others are still delivered.
            if opened || earlyPush?.opened != true { earlyPush = (userInfo, opened) }
            return
        }
        learnDeviceIds(from: userInfo)
        let matches = holders.compactMap { account -> MfaChallenge? in
            guard let fields = try? PushPayload.fields(userInfo, keys: PushKeyStore.load(account.id)),
                  fields["type"] as? String == "mfa_challenge"
            else { return nil }
            return try? MfaPushParser.parse(fields, paired: account)
        }
        // Only an unsealed push can fit two pairings; which server sent it is then unknown.
        guard let challenge = matches.first, matches.count == 1 else { return }
        MfaChallengeStore.save(challenge)
        reloadPendingChallenge(preferring: opened ? challenge.pairingId : nil)
    }

    /// A first pairing never heard its device ID: a message sealed to its own push keys names it, because
    /// only the server was sent them. An unsealed message, or one for another person, teaches nothing.
    private func learnDeviceIds(from userInfo: [AnyHashable: Any]) {
        for one in pendingPairings {
            guard let stored = try? PushKeyStore.load(one.id),
                  let fields = try? PushPayload.fields(userInfo, keys: stored),
                  fields["type"] as? String == "mfa_challenge",
                  (fields["deviceUserId"] as? String)?.trimmedNonBlank == one.userId,
                  let deviceId = (fields["deviceId"] as? String)?.trimmedNonBlank
            else { continue }
            learnDeviceId(deviceId, for: one.id)
        }
    }

    /// Every pairing a sign-in request can come to, the unconfirmed ones that know their device ID included.
    private var holders: [PairedAccount] { accounts + pendingPairings.compactMap { one in one.deviceId.map(one.account) } }

    private func reloadPendingChallenge(preferring pairingId: String? = nil) {
        guard !isDemo else { return }
        pendingChallenge = MfaChallengeStore.next(for: holders, preferring: pairingId ?? pendingChallenge?.pairingId)
    }

    /// Saves every delivered request, oldest first so each pairing keeps its newest, then takes the
    /// notifications down. An answered request's must go too, or it would come back.
    private func takeDeliveredPushes() async {
        let center = UNUserNotificationCenter.current()
        let delivered = await center.deliveredNotifications().sorted { $0.date < $1.date }
        for notification in delivered { handlePush(notification.request.content.userInfo) }
        center.removeDeliveredNotifications(withIdentifiers: delivered.map(\.request.identifier))
    }

    /// Picks up a request whose notification the user did not tap.
    func refreshPendingChallenge() async {
        guard isReady, !isDemo else { return }
        for notification in await UNUserNotificationCenter.current().deliveredNotifications()
            .sorted(by: { $0.date < $1.date }) {
            handlePush(notification.request.content.userInfo)
        }
        reloadPendingChallenge()
    }

    /// Approve needs the two digits the browser shows; a wrong number is a denial at the server.
    func answer(_ challenge: MfaChallenge, approve: Bool, digits: String) async {
        guard isReady else { return }
        if isDemo { return answerDemo(challenge, approve: approve, digits: digits) }
        if approve && !MfaMessage.isTwoDigits(digits) {
            notice = "Enter the two-digit number shown on the sign-in screen."
            return
        }
        // Which key the server holds is settled first: only that one can answer.
        if canCheckPairing(on: challenge.serverUrl) {
            let generation = pairingsStarted
            let check = await checkPairing(on: challenge.serverUrl)
            // During a pairing the check did nothing. Unlike a sign-on this does not wait: a Face ID prompt
            // minutes after the tap would be one nobody expects.
            guard !isPairing else { return notice = "Finish pairing first, then answer the request." }
            // One that began and ended during the prompt left the check just as empty.
            guard generation == pairingsStarted else {
                return notice = "\(Brand.name) was pairing meanwhile. Answer the request again."
            }
            guard check != .cancelled else { return }
            if check == .refused || account(challenge.pairingId) == nil, let status = pairingStatus(on: challenge.serverUrl) { notice = status }
            guard check != .refused else { return }
        }
        guard let account = account(challenge.pairingId),
              MfaChallengeStore.load(account) == challenge
        else { return reloadPendingChallenge() }
        guard let userId = account.userId else {
            notice = "This pairing has no account; pair \(Brand.name) again."
            return
        }
        do {
            let payload = try MfaMessage.payload(
                origin: try MfaMessage.origin(account.serverUrl), userId: userId, deviceId: account.deviceId,
                challengeId: challenge.challengeId, purpose: challenge.purpose,
                expiresAtMs: challenge.expiresAtEpochMs, approve: approve, selectedDigits: approve ? digits : ""
            )
            let signature = try await signWithDeviceKey(
                payload, for: account, reason: approve ? "Approve the sign-in request" : "Deny the sign-in request"
            ) { MfaChallengeStore.load(account) == challenge }
            let result = await MfaResponseClient().respond(
                serverUrl: account.serverUrl, challengeId: challenge.challengeId, deviceId: account.deviceId,
                selectedDigits: approve ? digits : "", approve: approve, signature: signature.derRepresentation
            )
            switch result {
            case .success(let approved):
                await takeDeliveredPushes()
                MfaChallengeStore.clear(challenge)
                reloadPendingChallenge()
                notice = approved ? "Sign-in approved" : (approve ? "Sign-in denied: the number did not match" : "Sign-in denied")
            case .error(let message):
                notice = message
            }
        } catch UserPresenceError.cancelled {
            return
        } catch {
            notice = error.localizedDescription
            reloadPendingChallenge()
        }
    }

    func dismissExpiredChallenge() {
        if isDemo { return answerDemo(pendingChallenge, approve: false, digits: "") }
        reloadPendingChallenge()
    }

    // MARK: - Demo

    /// Opens the codes screen without Face ID, the vault or a pairing. A paired phone never runs it.
    func startDemo() {
        guard isReady, isUnpaired, signOnRequest == nil else { return }
        lock()
        pairingDraft = nil
        resumePairing = false
        isDemo = true
        entries = DemoMode.entries()
        pendingChallenge = nil
        nextDemoPush = ProcessInfo.processInfo.systemUptime + DemoMode.firstPushDelay
        lockState = .unlocked
        idleLock.reset()
        recordActivity()
    }

    /// Raises a simulated sign-in request every `DemoMode.pushInterval` while none is showing.
    func tickDemo() {
        guard isDemo, pendingChallenge == nil, ProcessInfo.processInfo.systemUptime >= nextDemoPush else { return }
        var generator = SystemRandomNumberGenerator()
        demoBrowserDigits = DemoMode.browserDigits(using: &generator)
        pendingChallenge = DemoMode.challenge(nowMs: Int64(Date().timeIntervalSince1970 * 1000))
        notice = "Demo sign-in request received"
    }

    private func answerDemo(_ challenge: MfaChallenge?, approve: Bool, digits: String) {
        if let challenge, challenge.id == pendingChallenge?.id {
            notice = DemoMode.result(challenge, approve: approve, digits: digits, browserDigits: demoBrowserDigits ?? "")
        }
        pendingChallenge = nil
        demoBrowserDigits = nil
        nextDemoPush = ProcessInfo.processInfo.systemUptime + DemoMode.pushInterval
    }

    // MARK: - Sign-on handoff

    func handleOpenURL(_ url: URL, now: Date = Date()) {
        guard url.scheme?.lowercased() == "kyauth", url.host?.lowercased() == "signon" else { return }
        // Taking the request uses it up, so it waits until the pairing it is for can be read.
        guard isReady else { return earlyURL = url }
        let nonce = URLComponents(url: url, resolvingAgainstBaseURL: false)?
            .queryItems?.first(where: { $0.name == "nonce" })?.value ?? ""
        guard let handoff = makeHandoff() else {
            signOnNotice = "Sign-in request expired"
            return
        }
        handoff.sweepStaleRequests()
        // After the new request is on screen, so a retried answer does not switch away from it.
        defer { retryUnsentResponses() }
        do {
            let request = try handoff.take(nonce: nonce, paired: accounts, now: now)
            if let current = signOnRequest,
               current.consumer == request.consumer || now.timeIntervalSince(current.createdAt) > Self.consumerWait {
                // Its consumer stopped waiting, or asked again and so waits only for the new nonce:
                // answer it without leaving KyAuth, and take the new one.
                signOnRequest = nil
                deliver(.error(SignOnRefusal.expired.errorDescription ?? ""), nonce: current.nonce, consumer: current.consumer)
            }
            if signOnRequest == nil {
                signOnRequest = request
            } else {
                // One sign-in at a time. The newer request is answered, not dropped, and KyAuth stays
                // put so the one in progress keeps its prompt; the consumer reads the answer when
                // it is next active.
                deliver(.error("\(Brand.name) is finishing another sign-in. Try again."), nonce: request.nonce, consumer: request.consumer)
            }
        } catch SignOnRefusal.refused(let message, let consumer) {
            finishSignOn(.error(message), nonce: nonce, consumer: consumer)
        } catch {
            signOnNotice = SignOnRefusal.expired.errorDescription
        }
    }

    /// Whoever was asked, on that server. Not by pairing id: a check can confirm a newer pairing of the same
    /// person, and pairing again can put another person in its place.
    func signOnAccount(_ request: SignOnRequest) -> PairedAccount? {
        accounts.first { $0.isOn(request.issuer) && $0.userId == request.userId }
    }

    func approveSignOn(now: () -> Date = { Date() }) async {
        guard isReady, let request = signOnRequest else { return }
        // Approving this request approves no other one that took its place.
        func current() -> Bool { signOnRequest?.nonce == request.nonce }
        // Its consumer stopped waiting: an ID token for it would be thrown away.
        func tooLate() -> Bool { now().timeIntervalSince(request.createdAt) > Self.consumerWait }
        if canCheckPairing(on: request.issuer) {
            let check = await checkPairingWhenFree(on: request.issuer) { !current() || tooLate() }
            guard current() else { return }
            guard check != .cancelled else { return cancelSignOn() }
            if check == .refused {
                return finishSignOn(.error(pairingStatus(on: request.issuer) ?? Self.pairingChanged), nonce: request.nonce, consumer: request.consumer)
            }
        }
        guard let account = signOnAccount(request), let userId = account.userId else {
            return finishSignOn(
                .error(Self.pairingChanged),
                nonce: request.nonce, consumer: request.consumer
            )
        }
        if tooLate() {
            let expired = SignOnRefusal.expired.errorDescription ?? ""
            signOnRequest = nil
            deliver(.error(expired), nonce: request.nonce, consumer: request.consumer)
            signOnNotice = expired
            return
        }
        // A request replaced while this one was signing was already answered "expired".
        func finish(_ response: SignOnResponse) {
            guard current() else { return }
            finishSignOn(response, nonce: request.nonce, consumer: request.consumer)
        }
        do {
            let now = Int64(Date().timeIntervalSince1970)
            let input = DeviceAssertion.signingInput(
                deviceId: account.deviceId, userId: userId, serverUrl: account.serverUrl,
                clientId: request.clientId, origin: request.origin, now: now, jti: UUID().uuidString.lowercased(),
                cnf: request.cnf
            )
            let signature = try await signWithDeviceKey(
                Data(input.utf8), for: account, reason: "Sign in to \(request.consumer.name)", stillWanted: current
            )
            let assertion = DeviceAssertion.compact(input, rawSignature: signature.rawRepresentation)
            switch await tokenClient.redeem(serverUrl: account.serverUrl, clientId: request.clientId, assertion: assertion) {
            case .success(let idToken):
                guard isStillPaired(account) else { return finish(.error(Self.pairingChanged)) }
                // KyIdentity decides sign-on; the flag from pairing is only what Settings shows.
                if !account.canSignOn, var updated = self.account(account.id) {
                    updated.canSignOn = true
                    try? PairingStore.save(updated)
                    accounts = PairingStore.replacing(updated, in: accounts)
                }
                finish(.ok(idToken: idToken))
            case .failure(let message):
                finish(.error(message))
            }
        } catch UserPresenceError.cancelled {
            finish(.cancelled)
        } catch {
            finish(.error(error.localizedDescription))
        }
    }

    func cancelSignOn() {
        guard let request = signOnRequest else { return }
        finishSignOn(.cancelled, nonce: request.nonce, consumer: request.consumer)
    }

    private func finishSignOn(_ response: SignOnResponse, nonce: String, consumer: TrustedConsumers.Consumer) {
        if signOnRequest?.nonce == nonce { signOnRequest = nil }
        guard deliver(response, nonce: nonce, consumer: consumer) else { return }
        if case .error(let message) = response, signOnRequest == nil { signOnNotice = message }
        // Never leave KyAuth while another sign-in is on screen; that consumer reads its answer later.
        if signOnRequest == nil, let url = SignOnHandoff.returnURL(consumer, nonce: nonce) {
            UIApplication.shared.open(url)
        }
    }

    /// Answers that could not be written yet. The request file is already consumed, so the answer is
    /// the consumer's only way out; it is retried until the consumer stops waiting (180 s).
    private var unsentResponses: [String: (response: SignOnResponse, consumer: TrustedConsumers.Consumer, since: Date)] = [:]
    private static let consumerWait: TimeInterval = 180

    var unsentResponseNonces: Set<String> { Set(unsentResponses.keys) }

    /// Writes the answer, or keeps it for `retryUnsentResponses` and says so.
    @discardableResult
    private func deliver(_ response: SignOnResponse, nonce: String, consumer: TrustedConsumers.Consumer) -> Bool {
        do {
            guard let handoff = makeHandoff() else { throw CocoaError(.fileNoSuchFile) }
            try handoff.write(response, nonce: nonce)
            unsentResponses[nonce] = nil
            return true
        } catch {
            if unsentResponses[nonce] == nil {
                unsentResponses[nonce] = (response, consumer, Date())
            }
            notice = "Could not hand the sign-in back to \(consumer.name). \(Brand.name) will try again."
            return false
        }
    }

    func retryUnsentResponses(now: Date = Date()) {
        for (nonce, pending) in unsentResponses {
            if now.timeIntervalSince(pending.since) > Self.consumerWait {
                unsentResponses[nonce] = nil
            } else if deliver(pending.response, nonce: nonce, consumer: pending.consumer), signOnRequest == nil,
                      let url = SignOnHandoff.returnURL(pending.consumer, nonce: nonce) {
                UIApplication.shared.open(url)
            }
        }
    }

    // MARK: - Settings

    func setPin(_ pin: String) throws {
        try PinStore.set(pin)
        pinEnabled = true
    }

    func removePin() {
        PinStore.remove()
        pinEnabled = false
    }

    func eraseAllData() {
        pairingGeneration += 1
        lock()
        answerReplacement(false)
        LocalWipe.eraseAll()
        pairingDraft = nil
        resumePairing = false
        accounts = []
        pendingPairings = []
        pairingStatus = [:]
        pairingsError = nil
        pendingChallenge = nil
        pushState = PushState()
        pinEnabled = false
        idleMinutes = IdleLock.defaultMinutes
        appearance = .system
        themePair = .heather
        UIApplication.shared.registerForRemoteNotifications()
    }

    // MARK: - Device key

    /// Exactly one Face ID / passcode prompt per signature. Works while the vault is locked.
    /// Signs only if `account` is still the same pairing after the Face ID wait, and what is signed is
    /// `stillWanted`.
    private func signWithDeviceKey(
        _ message: Data, for account: PairedAccount, reason: String, stillWanted: () -> Bool = { true }
    ) async throws -> P256.Signing.ECDSASignature {
        let context = try await evaluatePresence(reason)
        defer { context.invalidate() }
        guard isStillPaired(account) else { throw PairingError.invalid(Self.pairingChanged) }
        guard stillWanted() else { throw PairingError.invalid("This request is no longer open. Start the sign-in again.") }
        return try DeviceSigningKey.sign(message, pairing: account.id, context: context)
    }

    private static let pairingChanged = "The pairing changed while this request was waiting. Start the sign-in again."

    /// The same key (every pairing's ID names its own), server, person and device.
    private func isStillPaired(_ one: PairedAccount) -> Bool {
        guard let now = account(one.id) else { return false }
        return now.serverUrl == one.serverUrl && now.userId == one.userId && now.deviceId == one.deviceId
    }
}

/// What the pairing form holds: a code scanned in the Codes tab, or what was typed. Never saved.
struct PairingDraft: Equatable {
    var scanned: QrPairing?
    /// Off: the typed code is for Krotri's own service, and no address is asked for.
    var usesOwnServer = false
    var serverUrl = ""
    var userId = ""
    /// A PIN, a pairing token or a store-review code.
    var code = ""
    var deviceName = UIDevice.current.name
    /// Why the last pairing failed; kept here so the form shows it again after a lock.
    var error: String?
}
