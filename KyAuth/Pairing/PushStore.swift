import Foundation

/// The APNs device token Apple last gave KyAuth, and the one each paired server last acknowledged.
/// They differ after a token rotation; Vault then offers "Reconnect sign-in requests".
struct PushState: Codable, Equatable {
    var latestToken: String?
    /// By pairing id.
    var registeredTokens: [String: String] = [:]

    func needsRefresh(_ pairingId: String) -> Bool {
        latestToken != nil && latestToken != registeredTokens[pairingId]
    }
}

extension PushState {
    private enum CodingKeys: String, CodingKey {
        case latestToken, registeredTokens
        /// The one pairing's token, before KyAuth held several.
        case registeredToken
    }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        latestToken = try values.decodeIfPresent(String.self, forKey: .latestToken)
        registeredTokens = try values.decodeIfPresent([String: String].self, forKey: .registeredTokens)
            ?? values.decodeIfPresent(String.self, forKey: .registeredToken).map { [PairingItem.legacyId: $0] } ?? [:]
    }

    func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        try values.encodeIfPresent(latestToken, forKey: .latestToken)
        try values.encode(registeredTokens, forKey: .registeredTokens)
    }
}

enum PushStore {
    private static let key = "push"

    static func load() -> PushState {
        KeychainCodable.load(PushState.self, key) ?? PushState()
    }

    static func update(_ change: (inout PushState) -> Void) {
        var state = load()
        change(&state)
        try? KeychainCodable.save(state, key)
    }

    /// Forgets what the server acknowledged. Unlike `update` it fails if that cannot be read or written.
    static func requireReconnect(_ pairingId: String) throws {
        guard let data = try Keychain.get(key) else { return }
        var state = try JSONDecoder().decode(PushState.self, from: data)
        guard state.registeredTokens.removeValue(forKey: pairingId) != nil else { return }
        try KeychainCodable.save(state, key)
    }

    static func clear() {
        Keychain.delete(key)
    }

    /// APNs hands over raw bytes; KyIdentity and the relay expect lowercase hex.
    static func hex(_ deviceToken: Data) -> String {
        deviceToken.map { String(format: "%02x", $0) }.joined()
    }
}
