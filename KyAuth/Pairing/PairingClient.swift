import Foundation

private let levels: Set<String> = ["none", "appattest"]

/// Registers this phone with KyIdentity. The request always names `platform: "ios"`: an omitted
/// platform is stored as Android, and its pushes would go to FCM with an APNs token. It always sends
/// the push keys, so KyIdentity seals every push to this phone. QR pairing sends pairing proof v1
/// (`PairingProof`) instead of the token and needs a KyIdentity that supports it.
struct PairingClient {
    static let unverifiedReply = "The server's pairing reply could not be verified."
    static let wrongAccount = "The server's reply does not name the account the pairing code is for, so the new pairing was not saved."

    /// A lost answer is asked for again once, no later than this after the first request.
    static let retryWindow: Duration = .seconds(90)

    var send: (URL, Data, [String: String]) async throws -> HTTPResponse = { url, body, headers in
        try await HTTPClient.shared.send("POST", url, body: body, headers: headers)
    }
    var pause: () async throws -> Void = { try await Task.sleep(for: .seconds(2)) }
    /// Only runs forward, also while the phone sleeps, whatever its date is set to.
    var now: () -> ContinuousClock.Instant = { .now }

    /// `stillWanted` throws once the pairing was given up; nothing more is sent then.
    func register(
        pairing: QrPairing,
        deviceName: String,
        deviceIdentifier: String,
        pushToken: String,
        pushKeys: PushKeys,
        publicKey: String,
        appAttest: AppAttestation?,
        pairingId: String,
        stillWanted: @MainActor () throws -> Void = {}
    ) async throws -> PairedAccount {
        let endpoint = try PairingEndpoint.validatedRegistrationUrl(pairing.serverUrl, pairing.registrationUrl)
        let proof = try PairingProof(pairing)
        // Encoded once: the proof covers exactly these bytes.
        let body = try HTTPClient.encodeJSON(Self.requestBody(
            pairing: pairing, deviceName: deviceName, deviceIdentifier: deviceIdentifier,
            pushToken: pushToken, pushKeys: pushKeys, publicKey: publicKey, appAttest: appAttest
        ))
        let headers = proof.map { [PairingProof.header: $0.request(body)] } ?? [:]
        let started = now()
        var response = await answer(endpoint, body, headers)
        var isRetry = false
        if case .failure = response {
            do {
                try await pause()
                try await stillWanted()
            } catch {
                throw PairingError.unconfirmed(error.localizedDescription)
            }
            if now() - started <= Self.retryWindow {
                // The same bytes: the same key, identifier and code, so the server can answer as it did.
                response = await answer(endpoint, body, headers)
                isRetry = true
            }
        }
        let json: [String: Any]
        do {
            json = try Self.acceptedReply(try response.get(), proof: proof, request: body)
        } catch PairingError.invalid(let message) where isRetry {
            // The first request may still have paired this phone, if the code ended before the second.
            throw PairingError.unconfirmed(message)
        }
        var account = try Self.parseRegistration(json, pairing: pairing, deviceName: deviceName, attested: appAttest != nil)
        account.id = pairingId
        return account
    }

    /// No connection, a timeout, or a gateway speaking for a server that did not: no answer.
    private func answer(_ url: URL, _ body: Data, _ headers: [String: String]) async -> Result<HTTPResponse, PairingError> {
        do {
            let response = try await send(url, body, headers)
            guard [502, 503, 504].contains(response.status) else { return .success(response) }
            return .failure(.unconfirmed(response.errorText ?? "Pairing failed (\(response.status))"))
        } catch {
            return .failure(.unconfirmed(error.localizedDescription))
        }
    }

    /// KyIdentity's own refusals of a registration. Everything else says nothing about what it stored.
    private static let refusals: Set<String> = ["registration_failed", "invalid_request"]

    /// The reply's JSON, read only after a proof pairing's reply proof checks out. Only a refusal in
    /// KyIdentity's own form says that nothing was stored: a proxy can answer 4xx after KyIdentity did,
    /// and KyIdentity stores the key before it writes its reply. 408 and 429 refuse a request, not a pairing.
    static func acceptedReply(_ response: HTTPResponse, proof: PairingProof?, request: Data) throws -> [String: Any] {
        guard response.isSuccess else {
            let message = response.errorText ?? "Pairing failed (\(response.status))"
            let refused = (400..<500).contains(response.status) && ![408, 429].contains(response.status)
                && Self.refusals.contains(response.json["error"] as? String ?? "")
            throw refused ? PairingError.invalid(message) : .unconfirmed(message)
        }
        if let proof, !proof.acceptsReply(response.headers[PairingProof.header.lowercased()], request: request, response: response.body) {
            throw PairingError.unconfirmed(unverifiedReply)
        }
        guard response.json["success"] as? Bool == true else {
            throw PairingError.unconfirmed(response.errorText ?? "Pairing failed (\(response.status))")
        }
        return response.json
    }

    static func requestBody(
        pairing: QrPairing,
        deviceName: String,
        deviceIdentifier: String,
        pushToken: String,
        pushKeys: PushKeys,
        publicKey: String,
        appAttest: AppAttestation?
    ) -> [String: Any] {
        var body: [String: Any] = [
            "deviceName": deviceName.trimmingCharacters(in: .whitespacesAndNewlines),
            "deviceIdentifier": deviceIdentifier,
            "platform": "ios",
            "publicKey": publicKey,
            "pushToken": pushToken,
            "pushP256dh": pushKeys.p256dh,
            "pushAuth": pushKeys.authSecret,
        ]
        // The token never crosses the wire; a proof pairing sends no PIN either.
        if pairing.proofKey == nil, let pin = pairing.pinCode, !pin.isBlank { body["pinCode"] = pin }
        if let userId = pairing.userId, !userId.isBlank { body["userId"] = userId }
        if let appAttest {
            body["appAttest"] = ["keyId": appAttest.keyId, "attestation": appAttest.attestation]
        }
        return body
    }

    static func parseRegistration(
        _ response: [String: Any],
        pairing: QrPairing,
        deviceName: String,
        attested: Bool
    ) throws -> PairedAccount {
        let device = response["device"] as? [String: Any]
        // KyIdentity answers with the account the code is for. Any other, or none, is never stored.
        guard let userId = (device?["userId"] as? String)?.trimmedNonBlank, userId == pairing.userId?.trimmedNonBlank else {
            throw PairingError.unconfirmed(wrongAccount)
        }
        guard let deviceId = (response["deviceId"] as? String)?.trimmedNonBlank else {
            throw PairingError.unconfirmed("\(Brand.identityName) did not return a device ID")
        }
        let reported = device?["attestedLevel"] as? String
        let level = reported.flatMap { levels.contains($0) ? $0 : nil } ?? "none"
        return PairedAccount(
            serverUrl: pairing.serverUrl.trimmingTrailingSlashes(),
            deviceId: deviceId,
            deviceName: deviceName.trimmingCharacters(in: .whitespacesAndNewlines),
            username: pairing.username,
            userId: userId,
            canSignOn: device?["canSignOn"] as? Bool ?? false,
            attestedLevel: level,
            attestationReason: AttestationReason.classify(
                level: level, serverReportedLevel: reported != nil, attested: attested
            )
        )
    }
}
