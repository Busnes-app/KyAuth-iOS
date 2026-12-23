import Foundation

/// A registration whose outcome is not known. The server may hold this new key, or still an older one, so
/// nothing is deleted until the server has accepted one. Contract: ky-launch
/// `docs/kyauth/2026-12-22-device-registration-retry.md`.
struct PendingPairing: Codable, Equatable, Identifiable {
    /// Names its Keychain items, as a pairing's id does; it stays the same once confirmed.
    let id: String
    let serverUrl: String
    let userId: String
    let username: String?
    let deviceName: String
    /// Known from the pairing it replaces; else learned from a message sealed to its own push keys.
    var deviceId: String?
    /// The server itself named `deviceId` for this pairing. Only then does its refusal end the pairing.
    var serverNamedDevice: Bool?

    /// What only the lost answer said stays off: signing in to apps, and the attestation grade.
    func account(deviceId: String) -> PairedAccount {
        PairedAccount(serverUrl: serverUrl, deviceId: deviceId, deviceName: deviceName, username: username, userId: userId, id: id)
    }

    var host: String { MfaMessage.host(serverUrl) }
}

/// The person kept the pairing they have.
struct PairingDeclined: Error {}

/// Another person is paired with the server a new pairing is for, and would lose this phone.
struct ReplacementQuestion: Equatable {
    let host: String
    /// By the names saved on this phone.
    let people: [String]

    var text: String {
        let names = people.formatted(.list(type: .and).locale(Locale(identifier: "en")))
        return "This device is paired with \(host) for \(names). If you continue, it will no longer approve their sign-ins. They will then need another way to sign in, or a recovery code."
    }
}

/// The unconfirmed pairings, newest first. Like the pairings, a list that cannot be read throws.
enum PendingPairingStore {
    private static let key = "pending-pairings"

    static func all() throws -> [PendingPairing] {
        guard let data = try Keychain.get(key) else { return [] }
        do { return try JSONDecoder().decode([PendingPairing].self, from: data) } catch { throw PairingStoreError.unreadable }
    }

    static func save(_ pending: [PendingPairing]) throws {
        try KeychainCodable.save(pending, key)
    }
}

/// What the server's answer to a push-address request signed with one key says about that key.
enum KeyAnswer: Equatable {
    case held
    /// Holds it, but took this push address from an earlier request or not at all.
    case replayed
    case notHeld
    /// The phone's clock is off by more than the server allows.
    case clockOff
    case unknown
    /// Not an answer: this phone lost that key, so nothing was asked.
    case noKey

    init(_ response: HTTPResponse) {
        switch (response.status, response.json["error"] as? String) {
        case (204, _): self = .held
        case (409, "replayed_request"): self = .replayed
        case (401, "device_authentication_failed"): self = .notHeld
        case (400, "stale_request"): self = .clockOff
        default: self = .unknown
        }
    }
}
