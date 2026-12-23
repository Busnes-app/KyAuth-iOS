import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum DeviceKeyError: LocalizedError {
    case unavailable
    case missing

    var errorDescription: String? {
        switch self {
        case .unavailable: "This device has no Secure Enclave, so \(Brand.name) cannot pair it."
        case .missing: "This phone's device key is missing. Pair \(Brand.name) again."
        }
    }
}

/// The P-256 key one KyIdentity server knows this device by; every pairing has its own. It lives in the Secure Enclave, cannot be
/// exported, and every signature needs a user-presence check (`.privateKeyUsage` + `.userPresence`).
/// The Keychain holds only the enclave's wrapped handle, which is useless on any other device.
enum DeviceSigningKey {
    private static let item = PairingItem.deviceKey

    private struct Stored: Codable {
        /// `enclave` in production; `software` only in the simulator, which has no Secure Enclave.
        let kind: String
        let data: Data
    }

    /// Deletes the pairing's old key and creates a fresh one. Returns the SPKI DER.
    static func regenerate(_ pairingId: String) throws -> Data {
        delete(pairingId)
        let account = PairingItem.name(item, pairingId)
        if SecureEnclave.isAvailable {
            var error: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .userPresence], &error
            ) else {
                throw error!.takeRetainedValue() as Error
            }
            let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
            try KeychainCodable.save(Stored(kind: "enclave", data: key.dataRepresentation), account)
            return key.publicKey.derRepresentation
        }
        #if targetEnvironment(simulator)
        let key = P256.Signing.PrivateKey()
        try KeychainCodable.save(Stored(kind: "software", data: key.rawRepresentation), account)
        return key.publicKey.derRepresentation
        #else
        throw DeviceKeyError.unavailable
        #endif
    }

    static func exists(_ pairingId: String) -> Bool { Keychain.exists(PairingItem.name(item, pairingId)) }

    /// Signs [message] (SHA-256 inside). [context] must already be evaluated by `UserPresence`.
    static func sign(_ message: Data, pairing pairingId: String, context: LAContext) throws -> P256.Signing.ECDSASignature {
        // A failed read throws as itself: that key is not known to be gone.
        guard let data = try Keychain.get(PairingItem.name(item, pairingId)),
              let stored = try? JSONDecoder().decode(Stored.self, from: data)
        else { throw DeviceKeyError.missing }
        switch stored.kind {
        case "enclave":
            // Removing the device passcode destroys the enclave key but not this handle to it.
            guard let key = try? SecureEnclave.P256.Signing.PrivateKey(
                dataRepresentation: stored.data, authenticationContext: context
            ) else { throw DeviceKeyError.missing }
            return try key.signature(for: message)
        default:
            #if targetEnvironment(simulator)
            return try P256.Signing.PrivateKey(rawRepresentation: stored.data).signature(for: message)
            #else
            throw DeviceKeyError.missing
            #endif
        }
    }

    static func delete(_ pairingId: String) {
        Keychain.delete(PairingItem.name(item, pairingId))
    }
}
