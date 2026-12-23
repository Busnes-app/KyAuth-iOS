import Foundation

/// The hosted service this app pairs with unless the user names their own server.
enum KrotriService {
    static let identityServer = "https://id.krotri.app"
    /// The isolated store-review server: its codes go only here, and no other code ever does.
    static let reviewOrigin = "https://id.demo.krotri.app"
    static let reviewPairUrl = URL(string: reviewOrigin + "/review/pair")!
}

/// A store-review pairing code: `KR-` and at least 20 Crockford base32 symbols (100 bits).
enum ReviewCode {
    private static let prefix = "KR-"
    private static let symbols = 20...64
    private static let alphabet = Set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    private static let lookalikes: [Character: Character] = ["I": "1", "L": "1", "O": "0"]

    static func hasPrefix(_ raw: String) -> Bool {
        raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased().hasPrefix(prefix)
    }

    /// `KR-XXXXX-...`, or nil when it is not a review code.
    static func normalize(_ raw: String) -> String? {
        guard hasPrefix(raw) else { return nil }
        let rest = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased().dropFirst(prefix.count)
            .filter { $0 != "-" && !$0.isWhitespace }
            .map { lookalikes[$0] ?? $0 }
        guard symbols.contains(rest.count), rest.allSatisfy(alphabet.contains) else { return nil }
        return prefix + stride(from: 0, to: rest.count, by: 5)
            .map { String(rest[$0..<min($0 + 5, rest.count)]) }
            .joined(separator: "-")
    }
}

/// Where a typed code goes. A review code goes only to the review server and is refused when the user
/// named their own; a malformed one goes nowhere; a normal code never goes to the review server.
enum ManualPairing: Equatable {
    case review(code: String)
    case normal(QrPairing)

    /// `serverUrl` nil means Krotri's own service.
    static func route(code rawCode: String, userId: String, serverUrl: String?) throws -> ManualPairing {
        if ReviewCode.hasPrefix(rawCode) {
            guard serverUrl == nil else {
                throw PairingError.invalid("A KR- code works only with the \(Brand.identityName) demo server. Turn off Use my own server to use it.")
            }
            guard let code = ReviewCode.normalize(rawCode) else { throw PairingError.invalid("Invalid pairing code") }
            return .review(code: code)
        }
        let server = try PairingEndpoint.validateServerUrl(serverUrl ?? KrotriService.identityServer)
        guard try MfaMessage.origin(server) != KrotriService.reviewOrigin else {
            throw PairingError.invalid("A review code is required for this server")
        }
        let code = rawCode.trimmedNonBlank
        let isPin = code?.count == 6 && code?.allSatisfy { $0.isASCII && $0.isNumber } == true
        return .normal(try QrPairing(
            serverUrl: server, pairingToken: isPin ? nil : code, pinCode: isPin ? code : nil, userId: userId.trimmedNonBlank
        ))
    }
}

/// Exchanges a review code for an ordinary pairing credential, accepted only for the review server.
struct ReviewPairingClient {
    var http = HTTPClient.shared

    func exchange(code: String) async throws -> QrPairing {
        let response = try await http.postJSON(KrotriService.reviewPairUrl, ["code": code, "app": "kyauth"])
        guard response.isSuccess else { throw PairingError.invalid("Pairing code was not recognized or has expired.") }
        return try Self.parse(response.json)
    }

    static func parse(_ json: [String: Any], now: Date = Date()) throws -> QrPairing {
        let invalid = PairingError.invalid("The server returned an invalid pairing response.")
        guard let origin = json["origin"] as? String, let payload = json["payload"] as? String,
              origin.trimmingTrailingSlashes() == KrotriService.reviewOrigin
        else { throw invalid }
        // The same parser as a QR code: type, expiry and the registration URL's origin.
        let pairing = try QrPairingParser.parse(payload, now: now)
        guard pairing.serverUrl.trimmingTrailingSlashes() == KrotriService.reviewOrigin, pairing.proofKey != nil
        else { throw invalid }
        return pairing
    }
}
