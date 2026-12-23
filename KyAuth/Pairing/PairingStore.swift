import Foundation

struct PairedAccount: Codable, Equatable, Identifiable {
    var serverUrl: String
    var deviceId: String
    var deviceName: String
    var username: String?
    var userId: String?
    var canSignOn: Bool = false
    /// `none` or `appattest`, as KyIdentity graded the pairing.
    var attestedLevel: String = "none"
    /// An `AttestationReason` value; empty when attested.
    var attestationReason: String = ""
    /// Pairing again ended without a clear answer, so the server may know only a key this phone no
    /// longer has. Shown until the pairing is replaced or the server accepts its signature.
    var mayHaveStopped: Bool = false
    /// Names this pairing's Keychain items on this phone. Never sent to a server.
    var id: String = PairingItem.legacyId

    func isOn(_ serverUrl: String) -> Bool {
        guard let mine = try? MfaMessage.origin(self.serverUrl) else { return false }
        return mine == (try? MfaMessage.origin(serverUrl))
    }

    var host: String { MfaMessage.host(serverUrl) }
}

extension PairedAccount {
    /// A pairing saved before KyAuth held several has no `id`: it keeps the original Keychain names.
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            serverUrl: try values.decode(String.self, forKey: .serverUrl),
            deviceId: try values.decode(String.self, forKey: .deviceId),
            deviceName: try values.decode(String.self, forKey: .deviceName),
            username: try values.decodeIfPresent(String.self, forKey: .username),
            userId: try values.decodeIfPresent(String.self, forKey: .userId),
            canSignOn: try values.decode(Bool.self, forKey: .canSignOn),
            attestedLevel: try values.decode(String.self, forKey: .attestedLevel),
            attestationReason: try values.decode(String.self, forKey: .attestationReason),
            mayHaveStopped: try values.decodeIfPresent(Bool.self, forKey: .mayHaveStopped) ?? false,
            id: try values.decodeIfPresent(String.self, forKey: .id) ?? PairingItem.legacyId
        )
    }
}

enum PairingStoreError: LocalizedError {
    case unreadable

    var errorDescription: String? {
        "\(Brand.name) could not read the pairings saved on this device, so it changed nothing. To start again, use Erase all data in Settings, then pair again."
    }
}

/// The pairings, at most one per server origin, and this phone's identifier at each server. A Keychain
/// read error or a value that does not decode throws rather than reading as "no pairings", so a write
/// never drops one. Only `LocalWipe` clears a value that cannot be read.
enum PairingStore {
    private static let pairingsKey = "pairings"
    private static let identifiersKey = "installation-ids"
    /// The single-pairing layout of 0.6.1 and earlier.
    private static let legacyPairingKey = "pairing"
    private static let legacyIdentifierKey = "installation-id"

    static func accounts() throws -> [PairedAccount] {
        if let data = try Keychain.get(pairingsKey) {
            return try decode([PairedAccount].self, data)
        }
        guard let data = try Keychain.get(legacyPairingKey) else { return [] }
        let legacy = try decode(PairedAccount.self, data)
        // The list is written last: an interrupted migration runs again from the untouched original.
        if let identifier = try legacyIdentifier() {
            var identifiers = try identifiers()
            identifiers[try MfaMessage.origin(legacy.serverUrl)] = identifier
            try KeychainCodable.save(identifiers, identifiersKey)
        }
        try KeychainCodable.save([legacy], pairingsKey)
        Keychain.delete(legacyPairingKey)
        Keychain.delete(legacyIdentifierKey)
        return [legacy]
    }

    /// The id a new pairing uses, also when it replaces one: its keys stay beside the old ones until it
    /// is saved. The original names while they are free, else a new one.
    static func newId(in accounts: [PairedAccount]) -> String {
        accounts.contains { $0.id == PairingItem.legacyId } ? UUID().uuidString.lowercased() : PairingItem.legacyId
    }

    /// This phone's identifier at `serverUrl`. KyIdentity upserts a re-pairing on (user,
    /// deviceIdentifier), so it survives re-pairing and unpairing; it differs per server, so servers
    /// cannot link the phone by it. A phone unpaired in the single-pairing layout has an identifier but
    /// no record of its server: the first server paired takes it, once, so re-pairing there updates the
    /// old device instead of adding a second.
    static func deviceIdentifier(for serverUrl: String) throws -> String {
        let origin = try MfaMessage.origin(serverUrl)
        _ = try accounts() // A legacy pairing keeps its identifier for its own server.
        var identifiers = try identifiers()
        if let identifier = identifiers[origin] { return identifier }
        let unclaimed = identifiers.isEmpty ? try legacyIdentifier() : nil
        let identifier = unclaimed ?? UUID().uuidString.lowercased()
        identifiers[origin] = identifier
        try KeychainCodable.save(identifiers, identifiersKey)
        Keychain.delete(legacyIdentifierKey)
        return identifier
    }

    private static func identifiers() throws -> [String: String] {
        try Keychain.get(identifiersKey).map { try decode([String: String].self, $0) } ?? [:]
    }

    private static func legacyIdentifier() throws -> String? {
        guard let data = try Keychain.get(legacyIdentifierKey) else { return nil }
        guard let identifier = String(data: data, encoding: .utf8) else { throw PairingStoreError.unreadable }
        return identifier
    }

    private static func decode<T: Decodable>(_ type: T.Type, _ data: Data) throws -> T {
        do { return try JSONDecoder().decode(type, from: data) } catch { throw PairingStoreError.unreadable }
    }

    /// Deletes keys and requests whose pairing is not in the list, left when KyAuth was ended while
    /// pairing or unpairing. A list that cannot be read deletes nothing. Launch only: a pairing in
    /// progress has keys before it is in the list.
    static func removeOrphans() {
        guard let ids = try? accounts().map(\.id) else { return }
        PairingItem.orphans(in: Keychain.accounts(), keeping: ids).forEach(Keychain.delete)
    }

    static func save(_ account: PairedAccount) throws {
        try KeychainCodable.save(replacing(account, in: accounts()), pairingsKey)
    }

    static func remove(_ id: String) throws {
        try KeychainCodable.save(accounts().filter { $0.id != id }, pairingsKey)
    }

    /// `account` takes the place of any pairing with its id or server; a new one goes last.
    static func replacing(_ account: PairedAccount, in accounts: [PairedAccount]) -> [PairedAccount] {
        var updated = accounts
        if let index = accounts.firstIndex(where: { $0.id == account.id || $0.isOn(account.serverUrl) }) {
            updated[index] = account
            return updated
        }
        return updated + [account]
    }
}
