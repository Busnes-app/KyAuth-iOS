import Foundation
import LocalAuthentication
import Security

enum KeychainError: LocalizedError {
    case status(OSStatus)
    case cancelled

    var errorDescription: String? {
        switch self {
        case .cancelled: "Authentication was cancelled."
        case .status(let status): (SecCopyErrorMessageString(status, nil) as String?) ?? "Keychain error \(status)"
        }
    }
}

/// Generic-password items under one service, never synced and never restored to another device.
/// Keychain items outlive an uninstall, so `LocalWipe` clears them on the first launch of a new install.
enum Keychain {
    static let service = "org.kysecurity.authenticator"

    struct Writes: Sendable {
        var update: @Sendable (CFDictionary, CFDictionary) -> OSStatus = { SecItemUpdate($0, $1) }
        var add: @Sendable (CFDictionary) -> OSStatus = { SecItemAdd($0, nil) }
    }

    /// The Keychain's own calls; a test makes them fail for its own task only.
    @TaskLocal static var writes = Writes()

    /// Readable after first unlock: push handling may need the pairing before the app is opened.
    static func set(_ data: Data, for account: String, accessGroup: String? = nil) throws {
        var query = baseQuery(account)
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        try upsert(query, [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ])
    }

    /// Changes an existing item in place and adds only a missing one: an item is never deleted first,
    /// so a crash or a failed write leaves the old value.
    private static func upsert(_ query: [String: Any], _ values: [String: Any]) throws {
        var status = writes.update(query as CFDictionary, values as CFDictionary)
        if status == errSecItemNotFound {
            status = writes.add(query.merging(values) { $1 } as CFDictionary)
        }
        guard status == errSecSuccess else { throw KeychainError.status(status) }
    }

    /// Readable only with a user-presence check (Face ID, Touch ID or the device passcode) and only
    /// while a passcode is set: removing the passcode destroys the item.
    static func setProtected(_ data: Data, for account: String) throws {
        delete(account)
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .userPresence, &error
        ) else {
            throw error!.takeRetainedValue() as Error
        }
        var query = baseQuery(account)
        query[kSecValueData as String] = data
        query[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.status(status) }
    }

    /// Reads an item. A protected item needs `context` already evaluated, so no second prompt appears.
    static func get(_ account: String, context: LAContext? = nil) throws -> Data? {
        var query = baseQuery(account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context ?? noInteraction()
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: return result as? Data
        case errSecItemNotFound: return nil
        case errSecUserCanceled: throw KeychainError.cancelled
        default: throw KeychainError.status(status)
        }
    }

    static func exists(_ account: String) -> Bool {
        var query = baseQuery(account)
        query[kSecUseAuthenticationContext as String] = noInteraction()
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    /// The names of every item this process may see. Reads attributes only, so nothing prompts.
    static func accounts() -> [String] {
        var result: AnyObject?
        let status = SecItemCopyMatching([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: false,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecUseAuthenticationContext as String: noInteraction(),
        ] as CFDictionary, &result)
        guard status == errSecSuccess, let items = result as? [[String: Any]] else { return [] }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }
    }

    static func delete(_ account: String) {
        SecItemDelete(baseQuery(account) as CFDictionary)
    }

    /// Every item KyAuth wrote, whatever its account.
    static func deleteAll() {
        SecItemDelete([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ] as CFDictionary)
    }

    /// A context that fails instead of prompting.
    private static func noInteraction() -> LAContext {
        let context = LAContext()
        context.interactionNotAllowed = true
        return context
    }

    private static func baseQuery(_ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
        ]
    }
}

/// Codable values stored as unprotected Keychain items.
enum KeychainCodable {
    static func load<T: Decodable>(_ type: T.Type, _ account: String) -> T? {
        guard let data = try? Keychain.get(account) else { return nil }
        return try? JSONDecoder().decode(type, from: data)
    }

    static func save<T: Encodable>(_ value: T, _ account: String) throws {
        try Keychain.set(try JSONEncoder().encode(value), for: account)
    }
}

/// Keychain names of the items each pairing owns. The first pairing keeps the names used before KyAuth
/// held several, so an update moves no keys.
enum PairingItem {
    static let legacyId = "default"

    static let deviceKey = "device-signing-key-v1"
    static let pushKeys = "push-keys"
    static let challenge = "mfa-challenge"

    static func name(_ item: String, _ pairingId: String) -> String {
        pairingId == legacyId ? item : "\(item)/\(pairingId)"
    }

    /// The pairing items among `names` that belong to none of `pairingIds`.
    static func orphans(in names: [String], keeping pairingIds: [String]) -> [String] {
        let items = [deviceKey, pushKeys, challenge]
        let kept = Set(pairingIds.flatMap { id in items.map { name($0, id) } })
        return names.filter { name in
            items.contains { name == $0 || name.hasPrefix($0 + "/") } && !kept.contains(name)
        }
    }
}

/// Each pairing's push keys, in the one access group KyAuth shares with its notification service
/// extension. Every other item stays in KyAuth's own group.
enum PushKeyStore {
    static let accessGroup = "group.org.kysecurity.authenticator.push"
    private static let item = PairingItem.pushKeys

    /// nil only for a pairing made without keys; a Keychain failure throws instead.
    static func load(_ pairingId: String) throws -> PushKeys? {
        try Keychain.get(PairingItem.name(item, pairingId)).map(PushKeys.init(stored:))
    }

    /// Every pairing's keys, for the extension: it cannot read which pairings exist.
    static func all() -> [PushKeys] {
        Keychain.accounts().filter { $0 == item || $0.hasPrefix(item + "/") }
            .compactMap { try? Keychain.get($0).map(PushKeys.init(stored:)) }
    }

    static func save(_ keys: PushKeys, _ pairingId: String) throws {
        try Keychain.set(keys.stored, for: PairingItem.name(item, pairingId), accessGroup: accessGroup)
    }

    static func delete(_ pairingId: String) {
        Keychain.delete(PairingItem.name(item, pairingId))
    }
}
