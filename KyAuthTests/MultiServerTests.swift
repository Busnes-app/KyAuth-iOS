import CryptoKit
import Foundation
import Security
import Testing
import os
@testable import KyAuth

private func account(_ server: String, id: String = PairingItem.legacyId, device: String = "d", user: String = "u") -> PairedAccount {
    PairedAccount(serverUrl: server, deviceId: device, deviceName: "iPhone", userId: user, id: id)
}

@MainActor
struct PairingListTests {
    let krotri = account("https://id.krotri.app")
    let own = account("https://id.example.com", id: "second")

    @Test func onePairingPerServerAndTheFirstKeepsTheOriginalNames() {
        #expect(PairingStore.newId(in: []) == PairingItem.legacyId)
        let new = PairingStore.newId(in: [krotri, own])
        #expect(new != PairingItem.legacyId && new != "second")
        // The original names are reused once free.
        #expect(PairingStore.newId(in: [own]) == PairingItem.legacyId)
        // The same server, however it is written, is a re-pair of its own pairing.
        let again = account("https://ID.example.com:443/", id: new)
        #expect(PairingStore.replacing(again, in: [krotri, own]) == [krotri, again])
    }

    @Test func savingReplacesOnlyItsOwnServer() {
        var again = own
        again.deviceId = "new"
        #expect(PairingStore.replacing(again, in: [krotri, own]) == [krotri, again])
        #expect(PairingStore.replacing(own, in: [krotri]) == [krotri, own])
    }

    @Test func aSecondPairingHasItsOwnKeychainItems() {
        #expect(PairingItem.name("push-keys", PairingItem.legacyId) == "push-keys")
        #expect(PairingItem.name("push-keys", "second") == "push-keys/second")
    }

    @Test func readsWhatEarlierVersionsSaved() throws {
        let decoder = JSONDecoder()
        let saved = try decoder.decode(PairedAccount.self, from: Data("""
        {"serverUrl":"https://id.krotri.app","deviceId":"d","deviceName":"iPhone","userId":"u",
         "canSignOn":false,"attestedLevel":"none","attestationReason":""}
        """.utf8))
        #expect(saved == krotri)
        let push = try decoder.decode(PushState.self, from: Data(#"{"latestToken":"b","registeredToken":"a"}"#.utf8))
        #expect(push == PushState(latestToken: "b", registeredTokens: [PairingItem.legacyId: "a"]))
        #expect(try decoder.decode(PushState.self, from: JSONEncoder().encode(push)) == push)
        let challenge = try decoder.decode(MfaChallenge.self, from: Data(
            #"{"challengeId":"c","serverUrl":"s","purpose":"login","expiresAtEpochMs":1}"#.utf8
        ))
        #expect(challenge.pairingId == PairingItem.legacyId)
        #expect(try decoder.decode(PairedAccount.self, from: JSONEncoder().encode(own)) == own)
    }
}

@MainActor
struct KeychainWriteTests {
    private func write(update: OSStatus, add: OSStatus) -> (error: OSStatus?, calls: [String]) {
        let calls = OSAllocatedUnfairLock(initialState: [String]())
        let writes = Keychain.Writes(update: { _, _ in calls.withLock { $0.append("update") }; return update },
                                     add: { _ in calls.withLock { $0.append("add") }; return add })
        do {
            try Keychain.$writes.withValue(writes) { try Keychain.set(Data(), for: "never-written") }
            return (nil, calls.withLock { $0 })
        } catch KeychainError.status(let status) {
            return (status, calls.withLock { $0 })
        } catch {
            return (errSecInternalError, calls.withLock { $0 })
        }
    }

    /// Nothing is ever deleted: an existing item is changed in place, and only a missing one is added.
    @Test func changesInPlaceAndReportsEveryFailure() {
        #expect(write(update: errSecSuccess, add: errSecSuccess) == (nil, ["update"]))
        #expect(write(update: errSecItemNotFound, add: errSecSuccess) == (nil, ["update", "add"]))
        #expect(write(update: errSecItemNotFound, add: errSecDiskFull) == (errSecDiskFull, ["update", "add"]))
        #expect(write(update: errSecInteractionNotAllowed, add: errSecSuccess) == (errSecInteractionNotAllowed, ["update"]))
    }

    @Test func onlyKeysOfUnknownPairingsAreOrphans() {
        let names = ["pairings", "installation-ids", "push", "pin-verifier", "push-keys", "push-keys/a", "push-keys/b",
                     "device-signing-key-v1/b", "mfa-challenge/b", "device-signing-key-v1/a"]
        #expect(PairingItem.orphans(in: names, keeping: ["default", "a"])
            == ["push-keys/b", "device-signing-key-v1/b", "mfa-challenge/b"])
        #expect(PairingItem.orphans(in: names, keeping: ["a", "b"]) == ["push-keys"])
    }
}

/// An unsigned simulator build has no Keychain; an ad hoc signed one, as `scripts/test-ios.sh` builds, runs these.
private let keychainWorks: Bool = {
    defer { Keychain.delete("probe") }
    return (try? Keychain.set(Data([1]), for: "probe")) != nil
}()

/// Without this, a build with no Keychain would skip every test below and still pass.
@Test(.enabled(if: ProcessInfo.processInfo.environment["REQUIRE_KEYCHAIN"] == "1"))
func theKeychainTestsReallyRun() { #expect(keychainWorks) }

@MainActor
@Suite(.serialized, .enabled(if: keychainWorks))
struct MultiServerKeychainTests {
    init() { Self.clean() }

    /// Only what these tests write: other suites run beside them.
    private static func clean() {
        for item in ["pairing", "pairings", "installation-id", "installation-ids"] { Keychain.delete(item) }
        for item in ["device-signing-key-v1", "mfa-challenge", "push-keys"] {
            for id in [PairingItem.legacyId, "second", "third"] { Keychain.delete(PairingItem.name(item, id)) }
        }
    }

    @Test func movesTheOnePairingIntoTheList() throws {
        defer { Self.clean() }
        let old = account("https://id.example.com")
        try KeychainCodable.save(old, "pairing")
        try Keychain.set(Data("install-1".utf8), for: "installation-id")
        #expect(try PairingStore.accounts() == [old])
        #expect(!Keychain.exists("pairing"))
        // The server that knew the old identifier still sees it; a new server does not.
        #expect(try PairingStore.deviceIdentifier(for: "https://id.example.com/") == "install-1")
        let other = try PairingStore.deviceIdentifier(for: "https://id.krotri.app")
        #expect(other != "install-1")
        #expect(try PairingStore.deviceIdentifier(for: "https://id.krotri.app") == other)
    }

    @Test func anIdentifierLeftByAnOldUnpairGoesToTheFirstServerOnly() throws {
        defer { Self.clean() }
        try Keychain.set(Data("install-1".utf8), for: "installation-id")
        #expect(try PairingStore.accounts().isEmpty)
        #expect(try PairingStore.deviceIdentifier(for: "https://id.example.com") == "install-1")
        #expect(!Keychain.exists("installation-id"))
        #expect(try PairingStore.deviceIdentifier(for: "https://id.krotri.app") != "install-1")
        #expect(try PairingStore.deviceIdentifier(for: "https://id.example.com") == "install-1")
    }

    /// The identifier is asked for before anything has read the list.
    @Test func anUnmigratedPairingKeepsItsIdentifierFromAnotherServer() throws {
        defer { Self.clean() }
        try KeychainCodable.save(account("https://id.example.com"), "pairing")
        try Keychain.set(Data("install-1".utf8), for: "installation-id")
        #expect(try PairingStore.deviceIdentifier(for: "https://id.krotri.app") != "install-1")
        #expect(try PairingStore.deviceIdentifier(for: "https://id.example.com") == "install-1")
    }

    @Test func aSecondWriteReplacesTheFirst() throws {
        defer { Self.clean() }
        try Keychain.set(Data([1]), for: "pairings")
        try Keychain.set(Data([2]), for: "pairings")
        #expect(try Keychain.get("pairings") == Data([2]))
        #expect(Keychain.accounts().filter { $0 == "pairings" }.count == 1)
    }

    /// A list, identifiers or old pairing that cannot be read is never taken for "none" and replaced.
    @Test(arguments: ["pairings", "installation-ids", "pairing"])
    func unreadableDataIsKeptUntilErased(item: String) throws {
        defer { Self.clean() }
        let broken = Data("not json".utf8)
        try Keychain.set(broken, for: item)
        try Keychain.set(Data([1]), for: PairingItem.name(PairingItem.deviceKey, "second"))
        #expect(throws: PairingStoreError.unreadable) { try PairingStore.deviceIdentifier(for: "https://id.example.com") }
        if item != "installation-ids" {
            #expect(throws: PairingStoreError.unreadable) { try PairingStore.save(account("https://id.example.com")) }
            #expect(throws: PairingStoreError.unreadable) { try PairingStore.remove("second") }
            let model = AppModel(pushState: PushState())
            #expect(model.accounts.isEmpty && model.pairingsError != nil)
            PairingStore.removeOrphans()
            #expect(DeviceSigningKey.exists("second"))
        }
        #expect(try Keychain.get(item) == broken)
    }

    /// 0.6.1's identifier, with its pairing and after an unpair.
    @Test(arguments: [true, false])
    func anUnreadableOldIdentifierIsKept(paired: Bool) throws {
        defer { Self.clean() }
        let broken = Data([0xff, 0xfe, 0xfd])
        try Keychain.set(broken, for: "installation-id")
        if paired { try KeychainCodable.save(account("https://id.example.com"), "pairing") }
        #expect(throws: PairingStoreError.unreadable) { try PairingStore.deviceIdentifier(for: "https://id.example.com") }
        #expect(try Keychain.get("installation-id") == broken)
        #expect(Keychain.exists("pairing") == paired)
        #expect(!Keychain.exists("pairings") && !Keychain.exists("installation-ids"))
    }

    /// Written as 0.6.1 wrote it: one item in the group shared with the extension.
    @Test func rewritesAnOldPushKeyInTheSharedGroup() throws {
        defer { Self.clean() }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: Keychain.service,
            kSecAttrAccount as String: "push-keys", kSecAttrSynchronizable as String: false,
        ]
        let old = PushKeys.generate(), new = PushKeys.generate()
        #expect(SecItemAdd(query.merging([
            kSecAttrAccessGroup as String: PushKeyStore.accessGroup, kSecValueData as String: old.stored,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]) { $1 } as CFDictionary, nil) == errSecSuccess)
        #expect(try PushKeyStore.load(PairingItem.legacyId)?.stored == old.stored)
        // A failed write must leave the old key: deleting it first would lose it here.
        #expect(throws: KeychainError.self) {
            try Keychain.$writes.withValue(Self.failing) { try PushKeyStore.save(new, PairingItem.legacyId) }
        }
        #expect(try PushKeyStore.load(PairingItem.legacyId)?.stored == old.stored)
        try PushKeyStore.save(new, PairingItem.legacyId)
        #expect(try PushKeyStore.load(PairingItem.legacyId)?.stored == new.stored)
        var found: AnyObject?
        #expect(SecItemCopyMatching(query.merging([
            kSecReturnAttributes as String: true, kSecMatchLimit as String: kSecMatchLimitAll,
        ]) { $1 } as CFDictionary, &found) == errSecSuccess)
        let groups = (found as? [[String: Any]])?.map { $0[kSecAttrAccessGroup as String] as? String }
        #expect(groups == [PushKeyStore.accessGroup])
    }

    /// Every write fails, as when the disk is full.
    private static let failing = Keychain.Writes(update: { _, _ in errSecDiskFull }, add: { _ in errSecDiskFull })

    @Test func anUnpairThatCannotBeSavedLeavesThePairingWhole() throws {
        defer { Self.clean() }
        let first = account("https://id.krotri.app"), second = account("https://id.example.com", id: "second")
        for one in [first, second] {
            try PairingStore.save(one)
            try saveKeys(one.id)
        }
        let model = AppModel(pushState: PushState())
        Keychain.$writes.withValue(Self.failing) { model.unpair(first) }
        #expect(model.notice != nil)
        #expect(model.accounts == [first, second])
        #expect(try PairingStore.accounts() == [first, second])
        for one in [first, second] {
            #expect(DeviceSigningKey.exists(one.id))
            #expect(try PushKeyStore.load(one.id) != nil)
        }
        model.unpair(first)
        #expect(model.accounts == [second])
        #expect(!DeviceSigningKey.exists(first.id))
    }

    private func saveKeys(_ id: String) throws {
        try Keychain.set(Data([1]), for: PairingItem.name(PairingItem.deviceKey, id))
        try PushKeyStore.save(.generate(), id)
    }

    /// What the phone holds when KyAuth ends just before or just after a pairing is saved.
    @Test(arguments: [false, true])
    func aPairingCutOffAroundItsSave(saved: Bool) throws {
        defer { Self.clean() }
        let first = account("https://id.krotri.app"), second = account("https://id.example.com", id: "second")
        try PairingStore.save(first)
        try saveKeys(first.id)
        try saveKeys(second.id)
        if saved { try PairingStore.save(second) }
        PairingStore.removeOrphans()
        let model = AppModel(pushState: PushState(latestToken: "t", registeredTokens: [first.id: "t"]))
        #expect(model.accounts == (saved ? [first, second] : [first]))
        #expect(DeviceSigningKey.exists(first.id))
        #expect(try PushKeyStore.load(first.id) != nil)
        #expect(DeviceSigningKey.exists(second.id) == saved)
        #expect(try (PushKeyStore.load(second.id) != nil) == saved)
        // Its push token was not recorded yet, so KyAuth offers to reconnect.
        #expect(model.needsPushRefresh == saved)
    }

    private func pairAgain(
        _ result: Result<PairedAccount, any Error>, writes: Keychain.Writes = Keychain.Writes()
    ) async throws -> (model: AppModel, error: (any Error)?) {
        let first = account("https://id.krotri.app"), second = account("https://id.example.com", id: "second")
        for one in [first, second] {
            try PairingStore.save(one)
            try saveKeys(one.id)
        }
        try saveKeys("third")
        let model = AppModel(pushState: PushState())
        do {
            try await Keychain.$writes.withValue(writes) {
                try await model.replacePairing(on: "https://id.example.com/", pushToken: "t") { try result.get() }
            }
            return (model, nil)
        } catch {
            return (model, error)
        }
    }

    @Test func aRefusedReplyKeepsTheOldPairing() async throws {
        defer { Self.clean() }
        let (model, error) = try await pairAgain(.failure(PairingError.invalid("Invalid token")))
        #expect(error as? PairingError == .invalid("Invalid token"))
        #expect(model.accounts.map(\.id) == [PairingItem.legacyId, "second"])
        #expect(model.accounts.map(\.mayHaveStopped) == [false, false])
        #expect(try PairingStore.accounts() == model.accounts)
        #expect(DeviceSigningKey.exists("second"))
        #expect(try PushKeyStore.load("second") != nil)
    }

    /// The server may know only the new key by then: the old pairing stays, marked, and the error says so.
    @Test func anUnclearFailureKeepsAndMarksTheOldPairing() async throws {
        defer { Self.clean() }
        let (model, error) = try await pairAgain(.failure(PairingError.unconfirmed(PairingClient.wrongAccount)))
        #expect(error as? PairingError == .unconfirmed("\(PairingClient.wrongAccount) \(AppModel.mayHaveStopped)"))
        #expect(model.accounts.map(\.mayHaveStopped) == [false, true])
        #expect(try PairingStore.accounts() == model.accounts)
        #expect(DeviceSigningKey.exists("second"))
        #expect(try PushKeyStore.load("second") != nil)
        // Still marked after a restart, until it is paired again.
        let restarted = AppModel(pushState: PushState())
        #expect(restarted.accounts.map(\.mayHaveStopped) == [false, true])
        try await restarted.replacePairing(on: "https://id.example.com", pushToken: "t") { account("https://id.example.com", id: "third") }
        #expect(restarted.accounts.map(\.mayHaveStopped) == [false, false])
    }

    @Test func aNewPairingThatCannotBeSavedKeepsTheOldOne() async throws {
        defer { Self.clean() }
        let new = account("https://id.example.com", id: "third", device: "new")
        let (model, error) = try await pairAgain(.success(new), writes: Self.failing)
        #expect(error?.localizedDescription.hasSuffix(AppModel.mayHaveStopped) == true)
        #expect(model.accounts.map(\.id) == [PairingItem.legacyId, "second"])
        #expect(try PairingStore.accounts().map(\.id) == [PairingItem.legacyId, "second"])
        #expect(DeviceSigningKey.exists("second"))
        #expect(try PushKeyStore.load("second") != nil)
    }

    /// Without an old pairing there is nothing to warn about.
    @Test func aFirstPairingThatFailsSaysOnlyWhy() async {
        let model = AppModel(accounts: [], pushState: PushState())
        await #expect(throws: PairingError.unconfirmed("offline")) {
            try await model.replacePairing(on: "https://id.example.com", pushToken: "t") { throw PairingError.unconfirmed("offline") }
        }
    }

    @Test func aNewPairingReplacesTheOldOneAndItsKeys() async throws {
        defer { Self.clean() }
        let (model, error) = try await pairAgain(.success(account("https://id.example.com", id: "third", device: "new")))
        #expect(error == nil)
        #expect(model.accounts.map(\.id) == [PairingItem.legacyId, "third"])
        #expect(try PairingStore.accounts() == model.accounts)
        #expect(!DeviceSigningKey.exists("second"))
        #expect(try PushKeyStore.load("second") == nil)
        #expect(DeviceSigningKey.exists("third"))
        #expect(try PushKeyStore.load("third") != nil)
    }

    /// Unpairing removes the record first, then the keys.
    @Test(arguments: [false, true])
    func anUnpairCutOffAroundItsSave(saved: Bool) throws {
        defer { Self.clean() }
        let first = account("https://id.krotri.app"), second = account("https://id.example.com", id: "second")
        for one in [first, second] {
            try PairingStore.save(one)
            try saveKeys(one.id)
        }
        if saved { try PairingStore.remove(first.id) }
        PairingStore.removeOrphans()
        let model = AppModel(pushState: PushState())
        #expect(model.accounts == (saved ? [second] : [first, second]))
        #expect(DeviceSigningKey.exists(second.id))
        // Cut off before the save it is untouched; after it, the launch clean-up removed its keys.
        #expect(DeviceSigningKey.exists(first.id) == !saved)
        model.unpair(first)
        #expect(try PairingStore.accounts() == [second])
        #expect(try PushKeyStore.load(second.id) != nil)
    }

    @Test func launchRemovesOnlyKeysWithoutAPairing() throws {
        defer { Self.clean() }
        try PairingStore.save(account("https://id.krotri.app"))
        for id in [PairingItem.legacyId, "second"] {
            try Keychain.set(Data([1]), for: PairingItem.name(PairingItem.deviceKey, id))
        }
        PairingStore.removeOrphans()
        #expect(DeviceSigningKey.exists(PairingItem.legacyId))
        #expect(!DeviceSigningKey.exists("second"))
    }

    /// A pairing made before push keys existed reads plaintext, so a copied server could fit both.
    @Test func aPlaintextPushThatFitsTwoPairingsIsIgnored() throws {
        defer { Self.clean() }
        let first = account("https://id.krotri.app"), second = account("https://id.example.com", id: "second")
        let both = AppModel(accounts: [first, second], pushState: PushState())
        both.handlePush(push("a", device: "d", user: "u"), opened: true)
        #expect(both.pendingChallenge == nil)
        let one = AppModel(accounts: [second], pushState: PushState())
        one.handlePush(push("a", device: "d", user: "u"))
        #expect(one.pendingChallenge?.pairingId == "second")
    }

    @Test func unpairingDeletesOnlyItsOwnKey() throws {
        defer { Self.clean() }
        let first = account("https://id.krotri.app"), second = account("https://id.example.com", id: "second")
        for one in [first, second] {
            try PairingStore.save(one)
            // The simulator cannot make the Secure Enclave key; its Keychain item stands in.
            try Keychain.set(Data([1]), for: PairingItem.name("device-signing-key-v1", one.id))
        }
        let model = AppModel(pushState: PushState(latestToken: "t", registeredTokens: [first.id: "t", second.id: "t"]))
        #expect(model.accounts == [first, second])
        model.unpair(first)
        #expect(model.accounts == [second])
        #expect(try PairingStore.accounts() == [second])
        #expect(!DeviceSigningKey.exists(first.id))
        #expect(DeviceSigningKey.exists(second.id))
    }

    private func push(_ challenge: String, device: String, user: String) -> [String: String] {
        [
            "type": "mfa_challenge", "challengeId": challenge, "deviceId": device, "deviceUserId": user, "purpose": "login",
            "expiresAtEpochMs": String(Int64(Date().timeIntervalSince1970 * 1000) + 60_000),
        ]
    }

    @Test func anotherServersRequestWaitsUntilOpenedOrTheFirstIsGone() throws {
        defer { Self.clean() }
        let first = account("https://id.krotri.app", device: "d1", user: "u1")
        let second = account("https://id.example.com", id: "second", device: "d2", user: "u2")
        let model = AppModel(accounts: [first, second], pushState: PushState())
        model.handlePush(push("a", device: "d1", user: "u1"))
        model.handlePush(push("b", device: "d2", user: "u2"))
        #expect(model.pendingChallenge?.challengeId == "a")
        #expect(model.pendingChallenge?.serverUrl == first.serverUrl)
        // The same server's newer request does replace its own.
        model.handlePush(push("a2", device: "d1", user: "u1"))
        #expect(model.pendingChallenge?.challengeId == "a2")
        model.handlePush(push("b", device: "d2", user: "u2"), opened: true)
        #expect(model.pendingChallenge?.challengeId == "b")
        #expect(model.pendingChallenge?.pairingId == "second")
        model.unpair(second)
        #expect(model.pendingChallenge?.challengeId == "a2")
    }

    /// One server's push names only its own device; with its keys known, a plaintext one is refused.
    @Test func aPushIsReadOnlyWithItsOwnPairingsKeys() throws {
        defer { Self.clean() }
        let first = account("https://id.krotri.app", device: "d1", user: "u1")
        let second = account("https://id.example.com", id: "second", device: "d2", user: "u2")
        try PushKeyStore.save(.generate(), second.id)
        #expect(PushKeyStore.all().count == 1)
        let model = AppModel(accounts: [first, second], pushState: PushState())
        model.handlePush(push("b", device: "d2", user: "u2"))
        #expect(model.pendingChallenge == nil)
    }
}

@MainActor
struct MultiServerSignOnTests {
    private let nonce = String(repeating: "A", count: 43)

    private func request(issuer: String) throws -> Data {
        try JSONSerialization.data(withJSONObject: [
            "v": 1, "nonce": nonce, "consumer": "org.kysecurity.mail", "clientId": "kypost",
            "origin": "https://mail.example.com", "issuer": issuer,
            "createdAtMs": Int64(Date().timeIntervalSince1970 * 1000),
        ] as [String: Any])
    }

    @Test func theIssuerPicksThePairing() throws {
        let paired = [account("https://id.krotri.app"), account("https://id.example.com", id: "second")]
        func pairing(_ issuer: String) throws -> String {
            try SignOnHandoff.validate(request(issuer: issuer), nonce: nonce, paired: paired, now: Date()).pairingId
        }
        #expect(try pairing("https://id.krotri.app") == PairingItem.legacyId)
        #expect(try pairing("https://id.example.com/") == "second")
        #expect(throws: SignOnRefusal.self) { try pairing("https://other.example.com") }
    }
}

struct PushPurposeTests {
    @Test func plaintextIsReadOnlyWithoutKeys() {
        #expect(PushPayload.purpose(["purpose": "step_up"], keys: []) == "step_up")
        #expect(PushPayload.purpose(["purpose": "step_up"], keys: [.generate(), .generate()]) == nil)
    }

    /// The extension sees only the keys of the second pairing, so it cannot tell that a plaintext push is
    /// for the first, which has none.
    @Test func aStepUpToAPairingWithoutKeysIsNotCalledASignIn() {
        let purpose = PushPayload.purpose(["type": "mfa_challenge", "purpose": "step_up"], keys: [.generate()])
        #expect(PushPayload.alertTitle(purpose: purpose) == "New request")
    }
}

@MainActor
struct ManualPairingTests {
    private let code = "KR-23456-789AB-CDEFG-HJKMN"

    @Test func normalizesReviewCodes() {
        #expect(ReviewCode.normalize(code) == code)
        #expect(ReviewCode.normalize("  kr-ilO1l 00000-23456 789ab  ") == "KR-11011-00000-23456-789AB")
        #expect(ReviewCode.normalize("KR-23456789ABCDEFGHJKMNPQRST") == "KR-23456-789AB-CDEFG-HJKMN-PQRST")
        for bad in ["KR-23456-789AB-CDEFG-HJKM", "KR-23456-789AB-CDEFG-HJKMU", "23456-789AB-CDEFG-HJKMN", "123456", "",
                    "KR-" + String(repeating: "2", count: 65)] {
            #expect(ReviewCode.normalize(bad) == nil, "\(bad)")
        }
    }

    @Test func aReviewCodeNeverReachesAnotherServer() throws {
        #expect(try ManualPairing.route(code: "kr-23456 789ab cdefg hjkmn", userId: "", serverUrl: nil) == .review(code: code))
        // With the user's own server named, it goes nowhere rather than to the demo server.
        for server in ["https://id.example.com", ""] {
            #expect(throws: PairingError.self) { try ManualPairing.route(code: code, userId: "u", serverUrl: server) }
        }
        #expect(throws: PairingError.invalid("Invalid pairing code")) {
            try ManualPairing.route(code: "KR-SHORT", userId: "u-1", serverUrl: nil)
        }
        #expect(KrotriService.reviewPairUrl.absoluteString == "https://id.demo.krotri.app/review/pair")
    }

    @Test func aTypedCodeGoesToKrotriUnlessAnotherServerIsNamed() throws {
        func normal(_ code: String, _ server: String?) throws -> QrPairing? {
            guard case .normal(let pairing) = try ManualPairing.route(code: code, userId: " u-1 ", serverUrl: server) else { return nil }
            return pairing
        }
        let pin = try normal("123456", nil)
        #expect(pin?.serverUrl == "https://id.krotri.app")
        #expect(pin?.pinCode == "123456" && pin?.pairingToken == nil && pin?.userId == "u-1")
        let token = try normal("plain-token", "https://id.example.com/")
        #expect(token?.serverUrl == "https://id.example.com")
        #expect(token?.pairingToken == "plain-token" && token?.pinCode == nil)
        #expect(throws: PairingError.self) { try ManualPairing.route(code: "123456", userId: "", serverUrl: nil) }
        #expect(throws: PairingError.self) { try ManualPairing.route(code: "123456", userId: "u", serverUrl: "") }
        #expect(throws: PairingError.self) { try ManualPairing.route(code: "123456", userId: "u", serverUrl: "http://id.example.com") }
        #expect(throws: PairingError.invalid("A review code is required for this server")) {
            try ManualPairing.route(code: "123456", userId: "u", serverUrl: "https://id.demo.krotri.app:443")
        }
    }

    @Test func theReviewReplyMustNameTheReviewServer() throws {
        func reply(origin: String = KrotriService.reviewOrigin, server: String = KrotriService.reviewOrigin,
                   credential: String = #""pairingToken":"t""#, expires: Int = 90) -> [String: Any] {
            let expiresAt = Int(Date().timeIntervalSince1970) + expires
            return ["origin": origin, "payload": """
            {"type":"kyidentity_device_pairing","serverUrl":"\(server)",\(credential),"userId":"u","expiresAt":\(expiresAt)}
            """]
        }
        #expect(try ReviewPairingClient.parse(reply()).serverUrl == KrotriService.reviewOrigin)
        for bad in [reply(origin: "https://evil.example"), reply(server: "https://id.krotri.app"),
                    reply(credential: #""pinCode":"123456""#), reply(expires: -1), [:], ["origin": KrotriService.reviewOrigin]] {
            #expect(throws: PairingError.self) { try ReviewPairingClient.parse(bad) }
        }
    }
}
