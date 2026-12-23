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

    private(set) var lockState: LockState = .locked
    private(set) var entries: [TotpEntry] = []
    private(set) var vaultError: String?
    /// The paired servers, at most one pairing per server.
    private(set) var accounts: [PairedAccount]
    /// Why the saved pairings could not be read. `accounts` is then empty, which does not mean unpaired.
    private(set) var pairingsError: String?
    private(set) var pendingChallenge: MfaChallenge?
    private(set) var pushState: PushState
    private(set) var pinEnabled = PinStore.isEnabled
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
    /// Bumped by unpair and erase, so a pairing still in flight cannot save itself afterwards.
    private var pairingGeneration = 0
    /// The lock screen prompts on its own only at launch and after leaving KyAuth, never after Lock,
    /// the idle lock or the PIN screen's Cancel, which would unlock again at once.
    private var autoUnlockArmed = true

    var idleMinutes: Int {
        didSet { UserDefaults.standard.set(idleMinutes, forKey: "idle-minutes") }
    }

    var appearance: Appearance {
        didSet { UserDefaults.standard.set(appearance.rawValue, forKey: Appearance.defaultsKey) }
    }

    var themePair: ThemePair {
        didSet { UserDefaults.standard.set(themePair.rawValue, forKey: ThemePair.defaultsKey) }
    }

    var theme: ThemeChoice { ThemeChoice(pair: themePair, appearance: appearance) }

    private var vaultKey: SymmetricKey?
    private var pinContext: LAContext?
    private var idleLock = IdleLock()
    private var copiedChangeCount: Int?

    var isPaired: Bool { !accounts.isEmpty }
    func account(_ pairingId: String) -> PairedAccount? { accounts.first { $0.id == pairingId } }
    /// A fresh, unpaired install has nothing to unlock, so the lock screen waits for a tap; this also
    /// leaves Try Demo reachable without a passcode prompt in the way.
    var promptsUnlockOnLaunch: Bool { isPaired || TotpVault.standard.exists }
    var needsPushRefresh: Bool { accounts.contains { pushState.needsRefresh($0.id) } }

    /// The App Group exchange; tests point it at a temporary directory.
    private let makeHandoff: () -> SignOnHandoff?

    init(
        accounts: [PairedAccount]? = nil,
        pushState: PushState = PushStore.load(),
        makeHandoff: @escaping () -> SignOnHandoff? = { SignOnHandoff() }
    ) {
        self.accounts = accounts ?? []
        self.pushState = pushState
        self.makeHandoff = makeHandoff
        idleMinutes = IdleLock.validatedMinutes(UserDefaults.standard.integer(forKey: "idle-minutes"))
        let theme = ThemeChoice(defaults: .standard)
        appearance = theme.appearance
        themePair = theme.pair
        if accounts == nil { loadPairings() }
        reloadPendingChallenge()
    }

    /// Reads the saved pairings, keeping why when that fails. Tried again when KyAuth becomes active: a
    /// push can start it before the phone's first unlock, when the Keychain is still closed.
    private func loadPairings() {
        do {
            accounts = try PairingStore.accounts()
            pairingsError = nil
        } catch {
            pairingsError = error.localizedDescription
        }
    }

    func retryLoadingPairings() {
        if pairingsError != nil, !isPairing { loadPairings() }
    }

    // MARK: - Lock

    /// One Face ID / passcode prompt releases the vault key; then the PIN, when one is set.
    func unlock() async {
        guard lockState == .locked else { return }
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
        guard lockState == .locked, UIApplication.shared.applicationState == .active,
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
        defer { isPairing = false }
        do {
            let generation = pairingGeneration
            try await register(try await credential(), deviceName: deviceName, generation: generation)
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
        // The code may have expired while the form waited for a tap or for Apple Push: refuse it
        // before the working pairing is cleared.
        if let expires = pairing.expiresAtEpochSeconds, expires <= Int64(Date().timeIntervalSince1970) {
            throw PairingError.invalid("Pairing credential has expired")
        }
        guard UserPresence.deviceHasPasscode else { throw UserPresenceError.noPasscode }
        // Read again: a list that could not be read must not be replaced by this one pairing.
        accounts = try PairingStore.accounts()
        let id = PairingStore.newId(in: accounts)
        let deviceIdentifier = try PairingStore.deviceIdentifier(for: pairing.serverUrl)
        do {
            let publicKey = try DeviceSigningKey.regenerate(id).base64EncodedString()
            // Stored before KyIdentity learns them: it seals every push to this pairing from then on.
            let pushKeys = PushKeys.generate()
            try PushKeyStore.save(pushKeys, id)
            let attestation = await AppAttestor.attest(credential: pairing.credential, publicKey: publicKey)
            try stillWanted()
            try await replacePairing(on: pairing.serverUrl, pushToken: pushToken, stillWanted: stillWanted) {
                try await PairingClient().register(
                    pairing: pairing,
                    deviceName: deviceName,
                    deviceIdentifier: deviceIdentifier,
                    pushToken: pushToken,
                    pushKeys: pushKeys,
                    publicKey: publicKey,
                    appAttest: attestation,
                    pairingId: id
                )
            }
            pairingDraft = nil
            resumePairing = false
            _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
        } catch {
            DeviceSigningKey.delete(id)
            PushKeyStore.delete(id)
            throw error
        }
    }

    static let mayHaveStopped = "The existing pairing was kept, but it may no longer work. If sign-in requests stop arriving, pair again."

    /// Registers, saves the new pairing in place of this server's old one, then deletes the old one's keys.
    /// A failure never removes the old pairing. Unless the server refused outright it may know only the new
    /// key by then, so the old pairing is marked and the error says so.
    func replacePairing(
        on serverUrl: String, pushToken: String,
        stillWanted: () throws -> Void = {}, register: () async throws -> PairedAccount
    ) async throws {
        let old = accounts.first { $0.isOn(serverUrl) }
        let paired: PairedAccount
        do {
            paired = try await register()
            do {
                try stillWanted()
                try PairingStore.save(paired)
            } catch {
                throw PairingError.unconfirmed(error.localizedDescription)
            }
        } catch PairingError.unconfirmed(let message) {
            guard let old, account(old.id) != nil else { throw PairingError.unconfirmed(message) }
            setMayHaveStopped(true, old.id)
            throw PairingError.unconfirmed("\(message) \(Self.mayHaveStopped)")
        }
        accounts = PairingStore.replacing(paired, in: accounts)
        PushStore.update { $0.registeredTokens[paired.id] = pushToken }
        if let old { deleteItems(old.id) }
        pushState = PushStore.load()
        reloadPendingChallenge()
    }

    /// Off once the server accepted this pairing's signature. A failed save leaves the mark for next time.
    private func setMayHaveStopped(_ value: Bool, _ id: String) {
        guard var updated = account(id), updated.mayHaveStopped != value else { return }
        updated.mayHaveStopped = value
        accounts = PairingStore.replacing(updated, in: accounts)
        try? PairingStore.save(updated)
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
            guard await reconnectPush(account) else { return }
        }
        notice = "Sign-in requests reconnected"
    }

    private func reconnectPush(_ account: PairedAccount) async -> Bool {
        guard let token = pushState.latestToken else { return false }
        do {
            let issuedAt = Int64(Date().timeIntervalSince1970 * 1000)
            let keys = try PushKeyStore.load(account.id)
            let message = try PushRefreshClient.message(
                serverUrl: account.serverUrl, deviceId: account.deviceId, issuedAtMs: issuedAt, pushToken: token, keys: keys
            )
            let signature = try await signWithDeviceKey(message, pairing: account.id, reason: "Reconnect sign-in requests from \(account.host)")
            try await PushRefreshClient().refresh(
                serverUrl: account.serverUrl, deviceId: account.deviceId,
                pushToken: token, keys: keys, issuedAtMs: issuedAt, signature: signature.derRepresentation
            )
            // Unpaired while the request was out: nothing to record.
            if self.account(account.id)?.deviceId == account.deviceId {
                PushStore.update { $0.registeredTokens[account.id] = token }
                pushState = PushStore.load()
                setMayHaveStopped(false, account.id)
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
        let matches = accounts.compactMap { account -> MfaChallenge? in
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

    private func reloadPendingChallenge(preferring pairingId: String? = nil) {
        guard !isDemo else { return }
        pendingChallenge = MfaChallengeStore.next(for: accounts, preferring: pairingId ?? pendingChallenge?.pairingId)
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
        guard !isDemo else { return }
        for notification in await UNUserNotificationCenter.current().deliveredNotifications()
            .sorted(by: { $0.date < $1.date }) {
            handlePush(notification.request.content.userInfo)
        }
        reloadPendingChallenge()
    }

    /// Approve needs the two digits the browser shows; a wrong number is a denial at the server.
    func answer(_ challenge: MfaChallenge, approve: Bool, digits: String) async {
        if isDemo { return answerDemo(challenge, approve: approve, digits: digits) }
        guard let account = account(challenge.pairingId),
              MfaChallengeStore.load(account.id)?.challengeId == challenge.challengeId
        else { return reloadPendingChallenge() }
        if approve && !MfaMessage.isTwoDigits(digits) {
            notice = "Enter the two-digit number shown on the sign-in screen."
            return
        }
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
                payload, pairing: account.id, reason: approve ? "Approve the sign-in request" : "Deny the sign-in request"
            )
            let result = await MfaResponseClient().respond(
                serverUrl: account.serverUrl, challengeId: challenge.challengeId, deviceId: account.deviceId,
                selectedDigits: approve ? digits : "", approve: approve, signature: signature.derRepresentation
            )
            switch result {
            case .success(let approved):
                if self.account(account.id)?.deviceId == account.deviceId { setMayHaveStopped(false, account.id) }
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
        }
    }

    func dismissExpiredChallenge() {
        if isDemo { return answerDemo(pendingChallenge, approve: false, digits: "") }
        reloadPendingChallenge()
    }

    // MARK: - Demo

    /// Opens the codes screen without Face ID, the vault or a pairing. A paired phone never runs it.
    func startDemo() {
        guard !isPaired, signOnRequest == nil else { return }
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

    func approveSignOn(now: Date = Date()) async {
        guard let request = signOnRequest, let account = account(request.pairingId), let userId = account.userId else { return }
        // Its consumer stopped waiting: an ID token for it would be thrown away.
        if now.timeIntervalSince(request.createdAt) > Self.consumerWait {
            let expired = SignOnRefusal.expired.errorDescription ?? ""
            signOnRequest = nil
            deliver(.error(expired), nonce: request.nonce, consumer: request.consumer)
            signOnNotice = expired
            return
        }
        // A request replaced while this one was signing was already answered "expired".
        func finish(_ response: SignOnResponse) {
            guard signOnRequest?.nonce == request.nonce else { return }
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
                Data(input.utf8), pairing: account.id, reason: "Sign in to \(request.consumer.name)"
            )
            let assertion = DeviceAssertion.compact(input, rawSignature: signature.rawRepresentation)
            switch await TokenClient().redeem(serverUrl: account.serverUrl, clientId: request.clientId, assertion: assertion) {
            case .success(let idToken):
                // KyIdentity decides sign-on; the flag from pairing is only what Settings shows.
                if self.account(account.id)?.deviceId == account.deviceId { setMayHaveStopped(false, account.id) }
                if !account.canSignOn, var updated = self.account(account.id), updated.deviceId == account.deviceId {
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
        LocalWipe.eraseAll()
        pairingDraft = nil
        resumePairing = false
        accounts = []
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
    private func signWithDeviceKey(_ message: Data, pairing pairingId: String, reason: String) async throws -> P256.Signing.ECDSASignature {
        let context = try await UserPresence.evaluate(reason: reason)
        defer { context.invalidate() }
        return try DeviceSigningKey.sign(message, pairing: pairingId, context: context)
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
