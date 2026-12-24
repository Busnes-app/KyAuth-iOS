import Foundation
import UserNotifications

/// Erases everything KyAuth holds on this phone: the vault and its key, the device key, the pairing,
/// the pending sign-in request, the PIN and settings. KyIdentity still lists the device until it is
/// removed there; with its key gone, the device can no longer answer anything.
enum LocalWipe {
    private static let installedKey = "installed"

    static func eraseAll() {
        TotpVault.standard.delete()
        Keychain.deleteAll()
        if let domain = Bundle.main.bundleIdentifier {
            UserDefaults.standard.removePersistentDomain(forName: domain)
        }
        UserDefaults.standard.set(true, forKey: installedKey)
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
    }

    enum Installation {
        case new
        case inUse
        /// Nothing says which: iOS can start KyAuth before the phone's first unlock, when its files are closed.
        case unknown
    }

    /// Keychain items survive an uninstall; a fresh install must not inherit a pairing or vault key.
    /// Only an installation known to be new is cleared. Called once, before anything is read or saved.
    static func clearLeftoversFromPreviousInstall(
        protectedDataAvailable: Bool,
        defaults: UserDefaults = .standard,
        preferences: URL = preferencesFile,
        vault: TotpVault = .standard,
        clearKeychain: () -> Void = Keychain.deleteAll
    ) {
        if installation(
            protectedDataAvailable: protectedDataAvailable, marked: defaults.bool(forKey: installedKey),
            vaultExists: vault.exists, preferences: preferences
        ) == .new {
            clearKeychain()
        }
        guard !defaults.bool(forKey: installedKey) else { return }
        // `UserDefaults` may still hold the empty answers of a start before the first unlock. The settings
        // it lacks are put back before the first write, which could otherwise replace the file with little more
        // than that write. Only beside a vault file: a wipe and an uninstall delete it, so nothing from before
        // either comes back.
        if vault.exists, let saved = try? saved(in: preferences) {
            for (key, value) in saved where defaults.object(forKey: key) == nil { defaults.set(value, forKey: key) }
        }
        // Also after `unknown`: what is saved from now on belongs to this installation.
        defaults.set(true, forKey: installedKey)
    }

    /// `UserDefaults` answers "not set" for a file it cannot read, so an absent marker proves nothing by
    /// itself. A new installation also has no vault file, which an uninstall removes, and its preferences
    /// file is absent, or readable and without the marker. Leftover Keychain items look the same in both.
    static func installation(protectedDataAvailable: Bool, marked: Bool, vaultExists: Bool, preferences: URL) -> Installation {
        if marked || vaultExists { return .inUse }
        guard protectedDataAvailable else { return .unknown }
        guard let saved = try? saved(in: preferences) else { return .unknown }
        return saved[installedKey] as? Bool == true ? .inUse : .new
    }

    /// The settings file itself, past `UserDefaults`: empty when there is none; throws when it cannot be read.
    private static func saved(in preferences: URL) throws -> [String: Any] {
        let data: Data
        do {
            data = try Data(contentsOf: preferences)
        } catch CocoaError.fileReadNoSuchFile {
            return [:]
        }
        guard let saved = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw CocoaError(.fileReadCorruptFile)
        }
        return saved
    }

    static var preferencesFile: URL {
        URL.libraryDirectory.appendingPathComponent("Preferences/\(Bundle.main.bundleIdentifier ?? "").plist")
    }
}
