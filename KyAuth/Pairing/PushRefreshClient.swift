import CryptoKit
import Foundation

/// Tells KyIdentity where to push this device now, signed by the device key.
struct PushRefreshClient {
    // Wire contract: must equal what KyIdentity verifies for a push-token refresh.
    private static let prefix = "kyidentity-push-token-v2"
    /// KyIdentity's relay transport. It covers APNs: the relay routes by the device's platform.
    static let transport = "fcm"

    /// Tests answer in its place.
    var http: (URL, Data) async throws -> HTTPResponse = { try await HTTPClient.shared.send("PUT", $0, body: $1) }

    func refresh(
        serverUrl: String, deviceId: String, pushToken: String, keys: PushKeys?, issuedAtMs: Int64, signature: Data
    ) async throws {
        let response = try await send(
            serverUrl: serverUrl, deviceId: deviceId, pushToken: pushToken, keys: keys, issuedAtMs: issuedAtMs, signature: signature
        )
        guard response.isSuccess else {
            throw PairingError.invalid(response.errorText ?? "Reconnecting sign-in requests failed (\(response.status))")
        }
    }

    /// Whether the server holds the key that signed this same request.
    func ask(
        serverUrl: String, deviceId: String, pushToken: String, keys: PushKeys?, issuedAtMs: Int64, signature: Data
    ) async -> KeyAnswer {
        (try? await send(
            serverUrl: serverUrl, deviceId: deviceId, pushToken: pushToken, keys: keys, issuedAtMs: issuedAtMs, signature: signature
        )).map(KeyAnswer.init) ?? .unknown
    }

    private func send(
        serverUrl: String, deviceId: String, pushToken: String, keys: PushKeys?, issuedAtMs: Int64, signature: Data
    ) async throws -> HTTPResponse {
        let url = try PairingEndpoint.pushTokenUrl(serverUrl, deviceId: deviceId)
        let body = try JSONSerialization.data(withJSONObject: Self.requestBody(
            pushToken: pushToken, keys: keys, issuedAtMs: issuedAtMs, signature: signature
        ), options: [.sortedKeys])
        return try await http(url, body)
    }

    /// The exact bytes the device key signs to move this device's pushes. The push keys are re-sent
    /// so the refresh keeps pushes sealed; a pairing without keys leaves the last two fields empty.
    static func message(serverUrl: String, deviceId: String, issuedAtMs: Int64, pushToken: String, keys: PushKeys?) throws -> Data {
        let fields = [
            prefix, try MfaMessage.origin(serverUrl), deviceId, String(issuedAtMs), transport,
            sha256Hex(pushToken), keys?.p256dh ?? "", keys?.authSecret ?? "",
        ]
        guard !deviceId.isEmpty, !fields.contains(where: { $0.contains("|") }) else {
            throw PairingError.invalid("Invalid push refresh field")
        }
        return Data(fields.joined(separator: "|").utf8)
    }

    static func requestBody(pushToken: String, keys: PushKeys?, issuedAtMs: Int64, signature: Data) -> [String: Any] {
        var body: [String: Any] = [
            "pushToken": pushToken,
            "pushTransport": transport,
            "issuedAt": issuedAtMs,
            "signature": signature.base64EncodedString(),
        ]
        if let keys {
            body["pushP256dh"] = keys.p256dh
            body["pushAuth"] = keys.authSecret
        }
        return body
    }

    static func sha256Hex(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}
