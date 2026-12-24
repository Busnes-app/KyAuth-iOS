import CryptoKit
import Foundation
import Testing
@testable import KyAuth

@MainActor
struct TotpVaultTests {
    @Test func roundTripsAndRefusesTheWrongKey() throws {
        let key = SymmetricKey(size: .bits256)
        let entries = [try TotpEntry(title: "A", secretBase32: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", url: "https://a.example", notes: "n")]
        let sealed = try TotpVault.seal(entries, key: key)
        #expect(try TotpVault.open(sealed, key: key) == entries)
        #expect(throws: VaultError.self) { try TotpVault.open(sealed, key: SymmetricKey(size: .bits256)) }
        var tampered = sealed
        tampered[tampered.count - 20] ^= 1
        #expect(throws: VaultError.self) { try TotpVault.open(tampered, key: key) }
    }

    @Test func mixedLegacyVaultKeepsEveryRecordAndSecret() throws {
        let key = SymmetricKey(size: .bits256)
        let strong = try TotpEntry(title: "Strong", secretBase32: String(repeating: "A", count: 26))
        var old = strong
        old.id = "legacy"
        old.title = "Old Account"
        old.secretBase32 = "MY"
        old.issuer = "Service"
        old.notes = "Keep recovery codes"
        let sealed = try TotpVault.seal([old, strong], key: key)
        var opened = try TotpVault.open(sealed, key: key)
        #expect(opened == [old, strong])
        #expect(throws: TotpError.shortSecret) { try TotpGenerator.code(opened[0], at: 59) }
        #expect(try TotpGenerator.code(opened[1], at: 59).count == 6)
        opened[0].title = "Renamed"
        let saved = try TotpVault.open(TotpVault.seal(opened, key: key), key: key)
        #expect(saved == opened)
        #expect(saved[0].secretBase32 == "MY")
        #expect(saved[0].issuer == old.issuer && saved[0].notes == old.notes)
    }

    @Test func onlyAnAbsentVaultLoadsEmpty() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let key = SymmetricKey(size: .bits256)
        #expect(try TotpVault(file: directory.appendingPathComponent("absent.bin")).load(key: key).isEmpty)

        let empty = directory.appendingPathComponent("empty.bin")
        try Data().write(to: empty)
        #expect(throws: VaultError.self) { try TotpVault(file: empty).load(key: key) }

        // A directory where the file should be cannot be read.
        let unreadable = directory.appendingPathComponent("unreadable.bin")
        try FileManager.default.createDirectory(at: unreadable, withIntermediateDirectories: true)
        #expect(throws: VaultError.self) { try TotpVault(file: unreadable).load(key: key) }
        try? FileManager.default.removeItem(at: directory)
    }

    @Test func fileIsExcludedFromBackupAndEmptyWhenAbsent() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).appendingPathComponent("v.bin")
        let vault = TotpVault(file: file)
        let key = SymmetricKey(size: .bits256)
        #expect(try vault.load(key: key).isEmpty)
        try vault.save([try TotpEntry(title: "A", secretBase32: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")], key: key)
        #expect(try vault.load(key: key).count == 1)
        #expect(try file.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true)
        vault.delete()
    }

    @Test func aVaultWithoutItsKeyIsNeverGivenANewOne() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        var vault = TotpVault(file: directory.appendingPathComponent("v.bin"))
        vault.keyAccount = "test-\(UUID().uuidString)"
        try Data([1, 2, 3]).write(to: vault.file)

        #expect(throws: VaultError.keyMissing) { try vault.ensureKey() }
        #expect(!Keychain.exists(vault.keyAccount))
    }
}

@MainActor
struct PinTests {
    @Test func policy() {
        #expect(PinPolicy.validate("482915") == nil)
        #expect(PinPolicy.validate("123") != nil)
        #expect(PinPolicy.validate("1234567890123") != nil)
        #expect(PinPolicy.validate("12a4") != nil)
        #expect(PinPolicy.validate("2580") != nil)
        #expect(PinPolicy.validate("3456") != nil)
        #expect(PinPolicy.validate("9876") != nil)
        #expect(PinPolicy.validate("7777777") != nil)
    }

    @Test func failureLadderWipesOnTheFifth() {
        var state = PinFailureState()
        let delays: [Int64] = [0, 5, 30, 300]
        var now: TimeInterval = 1000
        for (index, delay) in delays.enumerated() {
            #expect(PinFailurePolicy.mayTry(state, now: now))
            state = PinFailurePolicy.registerFailure(state, now: now)
            #expect(PinFailurePolicy.secondsUntilRetry(state, now: now) == delay)
            #expect(PinFailurePolicy.attemptsRemaining(state) == 4 - index)
            #expect(!PinFailurePolicy.mustWipe(state))
            now += TimeInterval(delay)
        }
        state = PinFailurePolicy.registerFailure(state, now: now)
        #expect(PinFailurePolicy.mustWipe(state))
        #expect(!PinFailurePolicy.mayTry(state, now: now + 10_000))
    }

    /// A record saved before the uptime change keeps its count, and its delay starts again in full.
    @Test func anOlderFailureRecordKeepsItsCount() throws {
        let legacy = Data(#"{"failedAttempts":4,"retryAfterEpochSeconds":1760000000}"#.utf8)
        let state = PinFailurePolicy.normalized(try JSONDecoder().decode(PinFailureState.self, from: legacy), now: 100)
        #expect(state.failedAttempts == 4)
        #expect(!PinFailurePolicy.mayTry(state, now: 100))
        #expect(PinFailurePolicy.secondsUntilRetry(state, now: 100) == 300)
        #expect(PinFailurePolicy.mustWipe(PinFailurePolicy.registerFailure(state, now: 400)))

        // The migrated state is saved again, so it must encode and read back unchanged.
        #expect(try JSONDecoder().decode(PinFailureState.self, from: JSONEncoder().encode(state)) == state)
    }

    @Test func aRestartNeverShortensTheDelay() {
        // Fourth failure at uptime 50,000 s: 300 s to wait.
        var state = PinFailureState()
        for _ in 0..<4 { state = PinFailurePolicy.registerFailure(state, now: 50_000) }
        #expect(PinFailurePolicy.normalized(state, now: 50_100) == state)

        // After a restart uptime is near zero: the whole delay starts again, not 50,000 s.
        let restarted = PinFailurePolicy.normalized(state, now: 20)
        #expect(restarted.failedAttempts == 4)
        #expect(PinFailurePolicy.secondsUntilRetry(restarted, now: 20) == 300)
        #expect(!PinFailurePolicy.mayTry(restarted, now: 319))
        #expect(PinFailurePolicy.mayTry(restarted, now: 320))
    }

    @Test func derivationIsSaltedAndStable() {
        let salt = Data(repeating: 7, count: 16)
        let a = PinStore.derive("482915", salt: salt, iterations: 1000)
        #expect(a == PinStore.derive("482915", salt: salt, iterations: 1000))
        #expect(a != PinStore.derive("482916", salt: salt, iterations: 1000))
        #expect(a != PinStore.derive("482915", salt: Data(repeating: 8, count: 16), iterations: 1000))
        #expect(a.count == 32)
    }
}

@MainActor
struct IdleLockTests {
    @Test func expiresAfterTimeoutAndOnClockGoingBack() {
        var lock = IdleLock()
        let first = lock.expired(now: 100, timeout: 60)
        let recorded = lock.activity(now: 150, timeout: 60)
        let before = lock.expired(now: 209, timeout: 60)
        let after = lock.expired(now: 210, timeout: 60)
        let late = lock.activity(now: 300, timeout: 60)
        #expect(!first && recorded && !before && after && !late)
        var back = IdleLock()
        _ = back.activity(now: 100, timeout: 60)
        let wentBack = back.expired(now: 50, timeout: 60)
        #expect(wentBack)
    }

    @Test func minutes() {
        #expect(IdleLock.validatedMinutes(15) == 15)
        #expect(IdleLock.validatedMinutes(7) == 5)
        #expect(IdleLock.validatedMinutes(0) == 5)
    }
}

struct AppearanceTests {
    @Test func storedValueFallsBackToSystem() {
        #expect(Appearance(stored: nil) == .system)
        #expect(Appearance(stored: "Ocean") == .system)
        #expect(Appearance(stored: "light") == .light)
        #expect(Appearance(stored: "dark") == .dark)
    }
}

/// iOS can start KyAuth after a restart, before the phone's first unlock, while its files are closed.
@MainActor
struct EarlyStartTests {
    /// One installation's files, with a marker for what was done to its Keychain items.
    private final class Phone {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let suite = "early-start-\(UUID().uuidString)"
        var keychainCleared = false
        var defaults: UserDefaults { UserDefaults(suiteName: suite)! }
        var preferences: URL { directory.appendingPathComponent("p.plist") }
        var vault: TotpVault { TotpVault(file: directory.appendingPathComponent("vault.bin"), keyAccount: suite) }

        init() throws { try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true) }

        func savePreferences(_ values: [String: Any]) throws {
            try PropertyListSerialization.data(fromPropertyList: values, format: .binary, options: 0).write(to: preferences)
        }

        func start(open: Bool) {
            LocalWipe.clearLeftoversFromPreviousInstall(
                protectedDataAvailable: open, defaults: defaults, preferences: preferences, vault: vault
            ) { keychainCleared = true }
        }

        func remove() {
            defaults.removePersistentDomain(forName: suite)
            try? FileManager.default.removeItem(at: directory)
        }
    }

    @Test func aNewInstallationClearsLeftoversOnce() throws {
        for preferences in [nil, ["AppleLanguages": ["en"]]] as [[String: Any]?] {
            let phone = try Phone()
            defer { phone.remove() }
            if let preferences { try phone.savePreferences(preferences) }
            phone.start(open: true)
            #expect(phone.keychainCleared)
            phone.keychainCleared = false
            phone.start(open: true)
            #expect(!phone.keychainCleared)
        }
    }

    @Test func anUpdateClearsNothing() throws {
        let phone = try Phone()
        defer { phone.remove() }
        phone.defaults.set(true, forKey: "installed") // what 0.6.0 and 0.6.1 left
        phone.start(open: true)
        phone.start(open: false)
        #expect(!phone.keychainCleared)
    }

    /// `UserDefaults` says "not set" for a file it can't read; every case here has no marker in it.
    @Test func whatCannotBeReadIsKept() throws {
        let closed = try Phone()
        defer { closed.remove() }
        closed.start(open: false)
        #expect(!closed.keychainCleared)

        let staleAnswer = try Phone()
        defer { staleAnswer.remove() }
        try staleAnswer.savePreferences(["installed": true])
        staleAnswer.start(open: true)
        #expect(!staleAnswer.keychainCleared)

        let unreadable = try Phone()
        defer { unreadable.remove() }
        try unreadable.savePreferences(["AppleLanguages": ["en"]])
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: unreadable.preferences.path)
        unreadable.start(open: true)
        #expect(!unreadable.keychainCleared)

        let damaged = try Phone()
        defer { damaged.remove() }
        try Data("not a property list".utf8).write(to: damaged.preferences)
        damaged.start(open: true)
        #expect(!damaged.keychainCleared)
    }

    /// The first write after a locked start must not replace the settings file with little more than itself.
    /// Without a vault file, as after a wipe or in a new installation, an older file gives nothing back.
    @Test func settingsComeBackOnlyBesideAVault() throws {
        for marked in [true, false] {
            for hasVault in [true, false] {
                let phone = try Phone()
                defer { phone.remove() }
                try phone.savePreferences((marked ? ["installed": true] : [:]).merging(["idle-minutes": 15, "theme": "x"]) { $1 })
                if hasVault { try phone.vault.save([], key: SymmetricKey(size: .bits256)) }
                phone.defaults.set("y", forKey: "theme")
                phone.start(open: true)
                #expect(phone.defaults.integer(forKey: "idle-minutes") == (hasVault ? 15 : 0))
                #expect(phone.defaults.string(forKey: "theme") == "y") // what `UserDefaults` does know wins
                #expect(phone.keychainCleared == (!marked && !hasVault))
            }
        }
    }

    /// An uninstall removes the file, so one that is there belongs to this installation.
    @Test func aVaultFileMeansTheInstallationIsInUse() throws {
        let phone = try Phone()
        defer { phone.remove() }
        let key = SymmetricKey(size: .bits256)
        let entries = [try TotpEntry(title: "A", secretBase32: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")]
        try phone.vault.save(entries, key: key)
        phone.start(open: true)
        #expect(!phone.keychainCleared)
        #expect(try phone.vault.load(key: key) == entries)
    }

    /// CI builds this version unsigned, and an unsigned simulator app has no Keychain. A signed build runs this.
    private nonisolated static let keychainWorks: Bool = {
        defer { Keychain.delete("probe") }
        return (try? Keychain.set(Data([1]), for: "probe")) != nil
    }()

    @Test(.enabled(if: keychainWorks)) func theAppReadsEverythingOnceTheStorageOpens() async throws {
        let saved = PairedAccount(serverUrl: "https://early.example", deviceId: "d-early", deviceName: "Phone", userId: "u")
        let before = PairingStore.account()
        defer {
            PairingStore.clear()
            if let before { try? PairingStore.save(before) }
        }
        let model = AppModel(account: nil, pushState: PushState(), isReady: false) // as read from closed storage
        let stored = PushStore.load()
        try PairingStore.save(saved)

        await model.unlock()
        model.didReceiveDeviceToken(Data([0xea, 0x51]))
        #expect(model.lockState == .locked)
        #expect(PushStore.load() == stored) // nothing is written over what could not be read

        model.loadStored()
        #expect(model.isReady && model.account == saved && model.pushState == stored)
        try PairingStore.save(PairedAccount(serverUrl: "https://other.example", deviceId: "d", deviceName: "Phone"))
        model.loadStored() // once only
        #expect(model.account == saved)
    }
}
