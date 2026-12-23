import CryptoKit
import Foundation
import LocalAuthentication
import Testing
@testable import KyAuth

private let server = "https://id.example.com"

// MARK: - The request

@MainActor
struct RegistrationRetryTests {
    /// Answers in order; records every request as it was sent.
    private final class Server: @unchecked Sendable {
        var answers: [Result<HTTPResponse, HTTPError>]
        var requests: [(body: Data, headers: [String: String])] = []
        init(_ answers: [Result<HTTPResponse, HTTPError>]) { self.answers = answers }
    }

    private static let paired = HTTPResponse(status: 200, body: Data(#"{"success":true,"deviceId":"d-1","device":{"userId":"u-1"}}"#.utf8))
    private static let refused = HTTPResponse(status: 400, body: Data(#"{"error":"registration_failed","error_description":"invalid or expired pairing token"}"#.utf8))

    private func register(
        _ server: Server, after delay: Duration = .seconds(2), token: String? = nil, stillWanted: @MainActor () throws -> Void = {}
    ) async throws -> PairedAccount {
        var clock = ContinuousClock.now
        var client = PairingClient()
        client.send = { _, body, headers in
            server.requests.append((body, headers))
            return try server.answers.removeFirst().get()
        }
        client.pause = { clock = clock.advanced(by: delay) }
        client.now = { clock }
        return try await client.register(
            pairing: QrPairing(serverUrl: "https://id.example.com", pairingToken: token, pinCode: token == nil ? "123456" : nil, userId: "u-1"),
            deviceName: "iPhone", deviceIdentifier: "inst-1", pushToken: "tok", pushKeys: .generate(), publicKey: "PK",
            appAttest: AppAttestation(keyId: "kid", attestation: "obj"), pairingId: "new", stillWanted: stillWanted
        )
    }

    private func gateway(_ status: Int) -> HTTPResponse { HTTPResponse(status: status, body: Data("<html></html>".utf8)) }

    @Test func aLostAnswerIsAskedForOnceMoreByteForByte() async throws {
        for lost in [Result<HTTPResponse, HTTPError>.failure(.unreachable), .success(gateway(502)), .success(gateway(503)), .success(gateway(504))] {
            let server = Server([lost, .success(Self.paired)])
            #expect(try await register(server).deviceId == "d-1")
            #expect(server.requests.count == 2)
            #expect(server.requests[0] == server.requests[1])
        }
        // With a pairing proof, the header is the same too. The unsigned reply is refused, as always.
        let server = Server([.failure(.unreachable), .success(Self.paired)])
        await #expect(throws: PairingError.unconfirmed(PairingClient.unverifiedReply)) { try await register(server, token: "pt") }
        #expect(server.requests[0] == server.requests[1])
        #expect(server.requests[0].headers[PairingProof.header] != nil)
    }

    @Test func anAnswerIsNeverAskedForAgain() async {
        let answers = [Self.refused, gateway(404), HTTPResponse(status: 429, body: Data()), HTTPResponse(status: 500, body: Data()),
                       HTTPResponse(status: 200, body: Data("{}".utf8))]
        for answer in answers {
            let server = Server([.success(answer), .success(Self.paired)])
            await #expect(throws: PairingError.self, "\(answer.status)") { try await register(server) }
            #expect(server.requests.count == 1, "\(answer.status)")
        }
        // Only KyIdentity's own refusal of the first request is clear.
        await #expect(throws: PairingError.invalid("invalid or expired pairing token")) { try await register(Server([.success(Self.refused)])) }
    }

    /// Nor is a gateway's 4xx a refusal: the keys are kept.
    @Test func aRefusalNotInKyIdentitysFormIsUnclear() async {
        for status in [400, 401, 403, 404, 409] {
            for body in ["", "<html></html>", "{}", #"{"error":"x"}"#] {
                let server = Server([.success(HTTPResponse(status: status, body: Data(body.utf8)))])
                await #expect("\(status) \(body)", performing: { try await register(server) }, throws: { if case PairingError.unconfirmed = $0 { true } else { false } })
            }
        }
    }

    /// 408 and 429 never are, whatever they say; of the others only KyIdentity's two refusals.
    @Test func onlyItsOwnTwoErrorsRefuseARegistration() async {
        for status in [400, 403, 408, 409, 429] {
            for error in ["registration_failed", "invalid_request", "rate_limited", "device_authentication_failed"] {
                let body = Data(#"{"error":"\#(error)","error_description":"x"}"#.utf8)
                let server = Server([.success(HTTPResponse(status: status, body: body)), .success(Self.paired)])
                let clear = ![408, 429].contains(status) && ["registration_failed", "invalid_request"].contains(error)
                await #expect("\(status) \(error)", performing: { try await register(server) }, throws: {
                    switch $0 {
                    case PairingError.invalid: clear
                    case PairingError.unconfirmed: !clear
                    default: false
                    }
                })
                #expect(server.requests.count == 1)
            }
        }
    }

    @Test func aRefusedOrLostRetryIsUnclearAndTheLast() async {
        for second in [Result<HTTPResponse, HTTPError>.success(Self.refused), .failure(.unreachable), .success(gateway(503)), .success(HTTPResponse(status: 429, body: Data()))] {
            let server = Server([.failure(.unreachable), second, .success(Self.paired)])
            await #expect(performing: { try await register(server) }, throws: { if case PairingError.unconfirmed = $0 { true } else { false } })
            #expect(server.requests.count == 2)
        }
    }

    /// The clock only runs forward: the phone's date plays no part.
    @Test func nothingIsSentLaterThan90SecondsAfterTheFirstRequest() async throws {
        let inTime = Server([.failure(.unreachable), .success(Self.paired)])
        _ = try await register(inTime, after: .seconds(90))
        #expect(inTime.requests.count == 2)
        let late = Server([.failure(.unreachable), .success(Self.paired)])
        await #expect(throws: PairingError.self) { try await register(late, after: .seconds(91)) }
        #expect(late.requests.count == 1)
    }

    @Test func aPairingGivenUpMeanwhileSendsNothingMore() async {
        let server = Server([.failure(.unreachable), .success(Self.paired)])
        await #expect(throws: PairingError.self) { try await register(server, stillWanted: { throw PairingError.invalid("erased") }) }
        #expect(server.requests.count == 1)
    }
}

struct KeyAnswerTests {
    @Test func readsTheServersAnswer() {
        func answer(_ status: Int, _ body: String = "") -> KeyAnswer { KeyAnswer(HTTPResponse(status: status, body: Data(body.utf8))) }
        #expect(answer(204) == .held)
        #expect(answer(409, #"{"error":"replayed_request"}"#) == .replayed)
        #expect(answer(401, #"{"error":"device_authentication_failed"}"#) == .notHeld)
        #expect(answer(400, #"{"error":"stale_request","error_description":"x"}"#) == .clockOff)
        for (status, body) in [(200, ""), (401, ""), (401, "<html>"), (409, "{}"), (400, "{}"), (404, ""), (429, ""), (500, ""), (503, "")] {
            #expect(answer(status, body) == .unknown, "\(status) \(body)")
        }
    }
}

// MARK: - The keys

private let keychainWorks: Bool = {
    defer { Keychain.delete("probe-pending") }
    return (try? Keychain.set(Data([1]), for: "probe-pending")) != nil
}()

extension MultiServerKeychainTests {
    /// In this serialized suite because both use the pairing list.
    @MainActor
    @Suite(.serialized, .enabled(if: keychainWorks))
    struct Pending {
        private static let ids = [PairingItem.legacyId, "old", "new", "newer"]
        init() { Self.clean() }

        private static func clean() {
            for item in ["pairing", "pairings", "pending-pairings"] { Keychain.delete(item) }
            for item in [PairingItem.deviceKey, PairingItem.pushKeys, PairingItem.challenge] {
                for id in ids { Keychain.delete(PairingItem.name(item, id)) }
            }
        }

        private let old = PairedAccount(serverUrl: server, deviceId: "d-1", deviceName: "iPhone", userId: "u-1", canSignOn: true, id: "old")

        private func pending(_ id: String = "new", user: String = "u-1", deviceId: String? = "d-1", named: Bool? = nil) -> PendingPairing {
            PendingPairing(id: id, serverUrl: server, userId: user, username: nil, deviceName: "iPhone", deviceId: deviceId, serverNamedDevice: named)
        }

        private func saveKeys(_ id: String, _ keys: PushKeys = .generate()) throws {
            try Keychain.set(Data(id.utf8), for: PairingItem.name(PairingItem.deviceKey, id))
            try PushKeyStore.save(keys, id)
        }

        /// A device key that signs without Face ID.
        @discardableResult
        private func saveSoftwareKey(_ id: String) throws -> P256.Signing.PrivateKey {
            let key = P256.Signing.PrivateKey()
            let stored = try JSONSerialization.data(withJSONObject: ["kind": "software", "data": key.rawRepresentation.base64EncodedString()])
            try Keychain.set(stored, for: PairingItem.name(PairingItem.deviceKey, id))
            return key
        }

        private func hasKeys(_ id: String) throws -> Bool {
            let device = DeviceSigningKey.exists(id)
            let push = try PushKeyStore.load(id) != nil
            #expect(device == push, "\(id) has one key without the other")
            return device
        }

        private func restarted() -> AppModel {
            PairingStore.removeOrphans()
            return AppModel(pushState: PushState(latestToken: "t"))
        }

        /// Pairs again (or first) and loses the answer.
        private func unclear(_ one: PendingPairing, _ model: AppModel, keys: PushKeys = .generate()) async throws {
            try saveKeys(one.id, keys)
            await #expect(performing: {
                try await model.replacePairing(one, pushToken: "t") { throw PairingError.unconfirmed("offline") }
            }, throws: { if case PairingError.unconfirmed(let text) = $0 { text.contains("not confirmed yet") } else { false } })
        }

        private func pairedPhone() throws -> AppModel {
            try PairingStore.save(old)
            try saveKeys("old")
            return restarted()
        }

        /// The server holds `key`; every question is recorded.
        private func check(_ model: AppModel, holds key: String?, otherwise: KeyAnswer = .notHeld) async -> [String] {
            var asked: [String] = []
            await model.settlePairing(on: server, pushToken: "t", since: model.pairingSnapshot()) { one in
                asked.append(one.id)
                #expect(one.deviceId == "d-1")
                return one.id == key ? .held : otherwise
            }
            return asked
        }

        @Test func aPairingThatSucceedsReplacesEverythingBeforeIt() async throws {
            defer { Self.clean() }
            let model = try pairedPhone()
            try await unclear(pending(), model)
            try saveKeys("newer")
            let paired = pending("newer").account(deviceId: "d-1")
            try await model.replacePairing(pending("newer"), pushToken: "t") { paired }
            #expect(model.accounts == [paired])
            #expect(try PairingStore.accounts() == [paired])
            #expect(try PendingPairingStore.all() == [])
            #expect(model.pendingPairings.isEmpty)
            #expect(try hasKeys("newer"))
            #expect(try !hasKeys("old"))
            #expect(try !hasKeys("new"))
            // Not needsPushRefresh: the simulator may have a real token of its own.
            #expect(PushStore.load().registeredTokens["newer"] == "t")
        }

        @Test func aClearRefusalLeavesOnlyWhatWasThere() async throws {
            defer { Self.clean() }
            let model = try pairedPhone()
            try saveKeys("new")
            await #expect(throws: PairingError.invalid("no")) {
                try await model.replacePairing(pending(), pushToken: "t") { throw PairingError.invalid("no") }
            }
            #expect(try PendingPairingStore.all() == [])
            #expect(try PairingStore.accounts() == [old])
            #expect(try hasKeys("old"))
        }

        /// It is saved before the request goes out: KyAuth may end while the answer is on its way.
        @Test func thePendingPairingIsSavedBeforeAnythingIsSent() async throws {
            defer { Self.clean() }
            let model = try pairedPhone()
            try saveKeys("new")
            try await model.replacePairing(pending(), pushToken: "t") { () async throws -> PairedAccount in
                #expect(try PendingPairingStore.all() == [pending()])
                #expect(restarted().pendingPairings == [pending()])
                #expect(try hasKeys("new"))
                #expect(try hasKeys("old"))
                return pending().account(deviceId: "d-1")
            }
            // Not saved: nothing may be sent.
            let failing = Keychain.Writes(update: { _, _ in errSecDiskFull }, add: { _ in errSecDiskFull })
            await #expect(throws: KeychainError.self) {
                try await Keychain.$writes.withValue(failing) {
                    try await model.replacePairing(pending("newer"), pushToken: "t") {
                        Issue.record("sent")
                        throw PairingError.invalid("")
                    }
                }
            }
        }

        @Test func anUnclearPairingKeepsBothAcrossARestart() async throws {
            defer { Self.clean() }
            try await unclear(pending(), try pairedPhone())
            let model = restarted()
            #expect(model.accounts == [old])
            #expect(model.pendingPairings == [pending()])
            #expect(try hasKeys("old"))
            #expect(try hasKeys("new"))
        }

        @Test func theServerHoldsTheNewKey() async throws {
            defer { Self.clean() }
            try await unclear(pending(), try pairedPhone())
            let model = restarted()
            #expect(await check(model, holds: "new") == ["new"])
            #expect(model.notice == "Paired with \(Brand.identityName)")
            #expect(model.accounts == [pending().account(deviceId: "d-1")])
            #expect(model.accounts.first?.canSignOn == false) // only the lost answer said
            #expect(try hasKeys("new"))
            #expect(try !hasKeys("old"))
            #expect(restarted().accounts == model.accounts)
            #expect(restarted().pendingPairings.isEmpty)
        }

        @Test func theServerHoldsTheOldKey() async throws {
            defer { Self.clean() }
            try await unclear(pending(), try pairedPhone())
            let model = restarted()
            #expect(await check(model, holds: "old") == ["new", "old"])
            #expect(model.notice == "The old pairing with id.example.com is still valid. The new one was not accepted.")
            #expect(restarted().accounts == [old])
            #expect(model.pendingPairings.isEmpty)
            #expect(try hasKeys("old"))
            #expect(try !hasKeys("new"))
        }

        /// Paired before KyAuth had push keys: the check itself, down to the signed request.
        @Test func anOldPairingWithoutPushKeysIsAsked() async throws {
            for readable in [true, false] {
                defer { Self.clean() }
                let model = try pairedPhone()
                try await unclear(pending(), model)
                let key = try saveSoftwareKey("old")
                try saveSoftwareKey("new")
                PushKeyStore.delete("old")
                if !readable { try Keychain.set(Data("broken".utf8), for: PairingItem.name(PairingItem.pushKeys, "old")) }

                model.evaluatePresence = { _ in LAContext() }
                var sealed: [Bool] = []
                // KyIdentity still holds the old key.
                model.refreshClient.http = { _, data in
                    let body = HTTPResponse(status: 0, body: data).json
                    sealed.append(body["pushP256dh"] != nil)
                    let issuedAt = try #require(body["issuedAt"] as? Int64)
                    let message = try PushRefreshClient.message(
                        serverUrl: server, deviceId: "d-1", issuedAtMs: issuedAt, pushToken: "t", keys: nil
                    )
                    let der = try #require(Data(base64Encoded: body["signature"] as? String ?? ""))
                    let signature = try P256.Signing.ECDSASignature(derRepresentation: der)
                    return key.publicKey.isValidSignature(signature, for: message)
                        ? HTTPResponse(status: 204, body: Data())
                        : HTTPResponse(status: 401, body: Data(#"{"error":"device_authentication_failed"}"#.utf8))
                }
                #expect(await model.checkPairing(on: server) == .finished)
                #expect(sealed == (readable ? [true, false] : [true]))
                #expect(model.accounts == [old])
                #expect(model.pendingPairings.isEmpty == readable)
                #expect(DeviceSigningKey.exists("old"))
                #expect(DeviceSigningKey.exists("new") != readable)
                #expect((model.pairingStatus(on: server) == nil) == readable)
            }
        }

        /// Paired before KyAuth saved whose account it is.
        @Test func anOldPairingWithoutAnAccountIsConfirmedToo() async throws {
            defer { Self.clean() }
            let nameless = PairedAccount(serverUrl: server, deviceId: "d-1", deviceName: "iPhone", id: "old")
            try PairingStore.save(nameless)
            try saveKeys("old")
            let model = restarted()
            try await unclear(pending(), model)
            #expect(await check(model, holds: "old") == ["new", "old"])
            #expect(model.accounts == [nameless])
            #expect(model.pendingPairings.isEmpty)
            #expect(try !hasKeys("new"))
        }

        @Test func theNewestOfSeveralIsAskedFirst() async throws {
            defer { Self.clean() }
            let model = try pairedPhone()
            try await unclear(pending(), model)
            try await unclear(pending("newer"), model)
            #expect(await check(model, holds: "new") == ["newer", "new"])
            #expect(model.accounts.map(\.id) == ["new"])
            #expect(try hasKeys("new"))
            #expect(try !hasKeys("old"))
            #expect(try !hasKeys("newer"))
        }

        @Test func noOtherAnswerDeletesAKey() async throws {
            defer { Self.clean() }
            try await unclear(pending(), try pairedPhone())
            for answer in [KeyAnswer.notHeld, .clockOff, .unknown] {
                let model = restarted()
                #expect(await check(model, holds: nil, otherwise: answer) == (answer == .notHeld ? ["new", "old"] : ["new"]))
                #expect(model.pairingStatus(on: server) != nil)
                #expect(restarted().accounts == [old])
                #expect(restarted().pendingPairings == [pending()])
                #expect(try hasKeys("old"))
            #expect(try hasKeys("new"))
            }
        }

        /// Another person's pairing on the same server is another device there: it says nothing about this one.
        @Test func anotherPersonsPairingIsNotAsked() async throws {
            defer { Self.clean() }
            let model = try pairedPhone()
            try await unclear(pending(user: "u-2", deviceId: nil), model)
            #expect(await check(model, holds: "old").isEmpty)
            #expect(model.accounts == [old] && model.pendingPairings.count == 1)
        }

        /// Whatever changed while the question was out, its late answer changes nothing.
        @Test func aLateAnswerIsDropped() async throws {
            // Paired once more meanwhile, for the same person.
            for answer in [KeyAnswer.held, .notHeld] {
                defer { Self.clean() }
                let model = try pairedPhone()
                try await unclear(pending(), model)
                var asked = 0
                await model.settlePairing(on: server, pushToken: "t", since: model.pairingSnapshot()) { _ in
                    asked += 1
                    try? await unclear(pending("newer"), model)
                    return answer
                }
                #expect(asked == 1)
                #expect(restarted().accounts == [old])
                #expect(restarted().pendingPairings == [pending("newer"), pending()])
                for id in ["old", "new", "newer"] { #expect(try hasKeys(id)) }
            }
            // The old pairing was removed meanwhile: it does not come back, and the new key stays.
            defer { Self.clean() }
            let model = try pairedPhone()
            try await unclear(pending(), model)
            await model.settlePairing(on: server, pushToken: "t", since: model.pairingSnapshot()) { one in
                guard one.id == "old" else { return .notHeld }
                model.unpair(old)
                return .held
            }
            #expect(restarted().accounts.isEmpty)
            #expect(restarted().pendingPairings == [pending()])
            #expect(try hasKeys("new"))
            #expect(try !hasKeys("old"))
        }

        /// A registration that starts while the person is at the Face ID prompt has a key the check knows nothing of.
        @Test func aRegistrationDuringTheFaceIDWaitStopsTheCheck() async throws {
            defer { Self.clean() }
            _ = try pairedPhone()
            let model = pushReady()
            try await unclear(pending(), model)
            // Saved by the time the prompt closes.
            model.evaluatePresence = { _ in
                try await self.unclear(self.pending("newer"), model)
                return LAContext()
            }
            #expect(await model.checkPairing(on: server) == .finished)
            #expect(model.pairingStatus(on: server) == nil, "the server was asked")
            #expect(model.pendingPairings.map(\.id) == ["newer", "new"])
            for id in ["old", "new", "newer"] { #expect(try hasKeys(id)) }

            // Still on its way: here it waits for the answer about another person.
            for startsDuringTheQuestion in [false, true] {
                var asked = 0
                var registration: Task<Void, Never>?
                func start() async {
                    registration = Task { try? await model.pair(QrPairing(serverUrl: server, pinCode: "123456", userId: "u-2"), deviceName: "iPhone") }
                    for _ in 0..<1000 where model.replacementQuestion == nil { try? await Task.sleep(for: .milliseconds(5)) }
                    #expect(model.replacementQuestion != nil)
                }
                if !startsDuringTheQuestion { await start() }
                await model.settlePairing(on: server, pushToken: "t", since: model.pairingSnapshot()) { _ in
                    asked += 1
                    if startsDuringTheQuestion { await start() }
                    return .held
                }
                #expect(asked == (startsDuringTheQuestion ? 1 : 0))
                #expect(model.accounts == [old] && model.pendingPairings.count == 2)
                model.answerReplacement(false)
                await registration?.value
                for id in ["old", "new", "newer"] { #expect(try hasKeys(id)) }
            }
        }

        /// A proxy's or a captive portal's page is not KyIdentity's answer. Checked on a first pairing, where
        /// KyIdentity's own 401 does delete the key.
        @Test func anAnswerNotInKyIdentitysFormDeletesNothing() async throws {
            defer { Self.clean() }
            let model = restarted()
            try await unclear(pending(named: true), model)
            for status in [400, 401, 403, 404, 407, 409, 429] {
                for body in ["", "<html><body>Sign in</body></html>", "{}", #"{"error":"unauthorized"}"#] {
                    let answer = KeyAnswer(HTTPResponse(status: status, body: Data(body.utf8)))
                    _ = await check(model, holds: nil, otherwise: answer)
                    #expect(restarted().pendingPairings == [pending(named: true)], "\(status) \(body)")
                    #expect(try hasKeys("new"))
                }
            }
            _ = await check(model, holds: nil, otherwise: KeyAnswer(HTTPResponse(status: 401, body: Data(#"{"error":"device_authentication_failed"}"#.utf8))))
            #expect(try !hasKeys("new"))
        }

        /// Opens a sign-on request; `letter` makes its nonce.
        private func openSignOn(_ letter: String, _ model: AppModel, _ root: URL) throws -> String {
            let nonce = String(repeating: letter, count: 43)
            let json: [String: Any] = [
                "v": 1, "nonce": nonce, "consumer": "org.kysecurity.mail", "clientId": "kypost",
                "origin": "https://relay.example.com", "issuer": server, "createdAtMs": Int64(Date().timeIntervalSince1970 * 1000),
            ]
            try FileManager.default.createDirectory(at: root.appendingPathComponent("requests"), withIntermediateDirectories: true)
            try JSONSerialization.data(withJSONObject: json).write(to: root.appendingPathComponent("requests/\(nonce).json"))
            model.handleOpenURL(URL(string: "kyauth://signon?nonce=\(nonce)")!)
            return nonce
        }

        private func signOnStatus(_ nonce: String, _ root: URL) throws -> String? {
            HTTPResponse(status: 0, body: try Data(contentsOf: root.appendingPathComponent("responses/\(nonce).json"))).json["status"] as? String
        }

        /// The same pairing ID, for another device, person or server: what a second look has to notice.
        private var changed: [PairedAccount] {
            [
                PairedAccount(serverUrl: server, deviceId: "d-2", deviceName: "iPhone", userId: "u-1", id: "old"),
                PairedAccount(serverUrl: server, deviceId: "d-1", deviceName: "iPhone", userId: "u-2", id: "old"),
                PairedAccount(serverUrl: "https://other.example.com", deviceId: "d-1", deviceName: "iPhone", userId: "u-1", id: "old"),
            ]
        }

        private func change(_ model: AppModel, to one: PairedAccount) async throws {
            let pending = PendingPairing(id: one.id, serverUrl: one.serverUrl, userId: one.userId ?? "", username: nil, deviceName: "iPhone", deviceId: one.deviceId)
            try await model.replacePairing(pending, pushToken: "t") { one }
        }

        @Test func aSignOnIsComparedAgainBeforeSigningAndBeforeTheTokenIsHandedOver() async throws {
            enum When { case never, duringFaceID, duringTheRequest }
            for (when, one) in [(When.never, old)] + changed.flatMap({ [(.duringFaceID, $0), (.duringTheRequest, $0)] }) {
                defer { Self.clean() }
                let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
                defer { try? FileManager.default.removeItem(at: root) }
                _ = try pairedPhone()
                try saveSoftwareKey("old")
                let model = AppModel(pushState: PushState(latestToken: "t"), makeHandoff: { SignOnHandoff(root: root) })
                let nonce = try openSignOn("A", model, root)
                var sent = 0
                model.evaluatePresence = { _ in
                    if when == .duringFaceID { try await self.change(model, to: one) }
                    return LAContext()
                }
                model.tokenClient.http = { _, _ in
                    sent += 1
                    if when == .duringTheRequest { try await self.change(model, to: one) }
                    return HTTPResponse(status: 200, body: Data(#"{"id_token":"a.b.c"}"#.utf8))
                }
                await model.approveSignOn()
                #expect(sent == (when == .duringFaceID ? 0 : 1), "\(when) \(one)")
                #expect(try signOnStatus(nonce, root) == (when == .never ? "ok" : "error"), "\(when) \(one)")
            }
        }

        /// The first request ended during a Face ID prompt, the check's or the signature's, and another took
        /// its place.
        @Test func approvingOneSignOnNeverAnswersAnother() async throws {
            for (checks, confirmed) in [(true, true), (true, false), (false, true)] {
                defer { Self.clean() }
                let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
                defer { try? FileManager.default.removeItem(at: root) }
                _ = try pairedPhone()
                let model = AppModel(pushState: PushState(latestToken: "t"), makeHandoff: { SignOnHandoff(root: root) })
                if checks {
                    try await unclear(pending(), model)
                    try saveSoftwareKey("new")
                }
                try saveSoftwareKey("old")
                let first = try openSignOn("A", model, root)
                var second = ""
                model.evaluatePresence = { _ in
                    if second.isEmpty {
                        model.cancelSignOn()
                        second = try self.openSignOn("B", model, root)
                    }
                    guard confirmed else { throw UserPresenceError.cancelled }
                    return LAContext()
                }
                model.refreshClient.http = { _, _ in HTTPResponse(status: 204, body: Data()) }
                model.tokenClient.http = { _, _ in Issue.record("signed for the second"); throw HTTPError.unreachable }
                await model.approveSignOn()
                #expect(try signOnStatus(first, root) == "cancelled")
                #expect(model.signOnRequest?.nonce == second)
            }
        }

        @Test func aSignInRequestIsComparedAgainBeforeSigning() async throws {
            for one in changed {
                defer { Self.clean() }
                _ = try pairedPhone()
                try saveSoftwareKey("old")
                let model = pushReady()
                let keys = PushKeys.generate()
                try PushKeyStore.save(keys, "old")
                model.handlePush(try push(sealed: keys))
                let challenge = try #require(model.pendingChallenge)
                model.evaluatePresence = { _ in
                    try await self.change(model, to: one)
                    return LAContext()
                }
                await model.answer(challenge, approve: false, digits: "")
                #expect(model.notice?.hasPrefix("The pairing changed") == true, "\(one)")
                #expect((model.pendingChallenge == nil) == (one.deviceId != old.deviceId))
            }
        }

        @Test func aNewerSignInRequestIsNotAnsweredInstead() async throws {
            defer { Self.clean() }
            _ = try pairedPhone()
            try saveSoftwareKey("old")
            let model = pushReady()
            let keys = PushKeys.generate()
            try PushKeyStore.save(keys, "old")
            model.handlePush(try push(sealed: keys))
            let first = try #require(model.pendingChallenge)
            model.evaluatePresence = { _ in
                model.handlePush(try self.push(sealed: keys, challenge: "c-2"))
                return LAContext()
            }
            await model.answer(first, approve: true, digits: "42")
            #expect(model.notice?.hasPrefix("This request is no longer open") == true)
            #expect(model.pendingChallenge?.challengeId == "c-2")
        }

        @Test func aRequestIsAnsweredOnlyByTheDeviceItNames() throws {
            defer { Self.clean() }
            let model = try pairedPhone()
            for deviceId in [nil, "d-2", "d-1"] {
                MfaChallengeStore.save(MfaChallenge(
                    challengeId: "c", serverUrl: server, purpose: "login", expiresAtEpochMs: .max, pairingId: "old", deviceId: deviceId
                ))
                model.dismissExpiredChallenge() // reads the stored ones again
                #expect((model.pendingChallenge != nil) == (deviceId == "d-1"))
                #expect(Keychain.exists(PairingItem.name(PairingItem.challenge, "old")) == (deviceId == "d-1"))
            }
            model.unpair(old)
            #expect(model.pendingChallenge == nil)
            #expect(!Keychain.exists(PairingItem.name(PairingItem.challenge, "old")))
        }

        /// The server took that request before, so which push address it has is not known.
        @Test func aReplayedAnswerAsksToReconnect() async throws {
            let saved = try Keychain.get("push")
            defer {
                Self.clean()
                if let saved { try? Keychain.set(saved, for: "push") } else { Keychain.delete("push") }
            }
            for writable in [true, false] {
                Self.clean()
                let model = try pairedPhone()
                try await unclear(pending(), model)
                PushStore.update { $0.registeredTokens = ["old": "t", "new": "t"] }
                if !writable { try Keychain.set(Data("broken".utf8), for: "push") }
                await model.settlePairing(on: server, pushToken: "t", since: model.pairingSnapshot()) { $0.id == "old" ? .replayed : .notHeld }
                #expect(model.pendingPairings.isEmpty == writable)
                #expect(try hasKeys("old"))
                #expect(try hasKeys("new") != writable)
                if writable {
                    #expect(PushStore.load().registeredTokens["old"] == nil)
                    #expect(model.notice?.hasPrefix("The old pairing with id.example.com is still valid.") == true)
                    #expect(model.notice?.hasSuffix("open Settings and tap Reconnect sign-in requests.") == true)
                } else {
                    #expect(model.pairingStatus(on: server) != nil)
                }
            }
            // The new one: known to the server, but not yet a success.
            Self.clean()
            Keychain.delete("push")
            let model = try pairedPhone()
            try await unclear(pending(), model)
            await model.settlePairing(on: server, pushToken: "t", since: model.pairingSnapshot()) { _ in .replayed }
            #expect(model.accounts.map(\.id) == ["new"])
            #expect(model.notice?.contains("Paired") == false)
            #expect(model.notice?.hasSuffix("open Settings and tap Reconnect sign-in requests.") == true)
        }

        /// The server had removed this phone, the same person paired again, and both answers were lost: the
        /// new key is there under an ID this phone never heard.
        @Test func twoRefusalsUnderTheOldIdSettleNothing() async throws {
            defer { Self.clean() }
            _ = try pairedPhone()
            let model = pushReady()
            let keys = PushKeys.generate()
            try await unclear(pending(), model, keys: keys)
            #expect(await check(model, holds: nil) == ["new", "old"])
            let status = try #require(model.pairingStatus(on: server))
            #expect(status.hasPrefix("The old pairing with id.example.com no longer works. The new pairing is not confirmed yet."))
            #expect(!status.contains("not paired") && !status.lowercased().contains("remove"))
            #expect(try hasKeys("old") && hasKeys("new"))

            // Without the old one it is no different: the ID still came from there.
            model.unpair(old)
            #expect(await check(model, holds: nil) == ["new"])
            #expect(model.pairingStatus(on: server)?.hasPrefix("The new pairing is not confirmed yet.") == true)
            #expect(try hasKeys("new"))

            model.handlePush(try push(device: "d-9", sealed: keys))
            #expect(restarted().pendingPairings == [pending(deviceId: "d-9", named: true)])
            await model.settlePairing(on: server, pushToken: "t", since: model.pairingSnapshot()) { $0.deviceId == "d-9" ? .held : .notHeld }
            #expect(restarted().accounts == [pending().account(deviceId: "d-9")])
            #expect(restarted().pendingPairings.isEmpty)
        }

        /// Beside an old pairing for the same device nothing is dropped, whoever named the ID.
        @Test func aRefusalWithTheOldPairingKeepsBoth() async throws {
            defer { Self.clean() }
            let model = try pairedPhone()
            try await unclear(pending(named: true), model)
            #expect(await check(model, holds: nil) == ["new", "old"])
            #expect(restarted().accounts == [old] && restarted().pendingPairings == [pending(named: true)])
            #expect(try hasKeys("old") && hasKeys("new"))
        }

        /// Refused under the ID the server named: that one is over, the old one is another device.
        @Test func aRefusalUnderTheNamedIdLeavesTheOldPairing() async throws {
            defer { Self.clean() }
            let model = try pairedPhone()
            try await unclear(pending(deviceId: "d-9", named: true), model)
            await model.settlePairing(on: server, pushToken: "t", since: model.pairingSnapshot()) { _ in .notHeld }
            #expect(model.notice == "The new pairing with id.example.com is no longer valid. The old one was not changed.")
            #expect(restarted().accounts == [old] && restarted().pendingPairings.isEmpty)
            #expect(try hasKeys("old") && !hasKeys("new"))
        }

        /// With every key refused nothing on this phone can answer: no second prompt, and the reason is shown.
        @Test func aRequestIsNotSignedWhenEveryKeyWasRefused() async throws {
            defer { Self.clean() }
            let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: root) }
            _ = try pairedPhone()
            let model = AppModel(pushState: PushState(latestToken: "t"), makeHandoff: { SignOnHandoff(root: root) })
            try await unclear(pending(), model)
            let keys = PushKeys.generate()
            try PushKeyStore.save(keys, "old")
            for id in ["old", "new"] { try saveSoftwareKey(id) }
            var prompts = 0
            model.evaluatePresence = { _ in prompts += 1; return LAContext() }
            model.refreshClient.http = { _, _ in HTTPResponse(status: 401, body: Data(#"{"error":"device_authentication_failed"}"#.utf8)) }
            model.tokenClient.http = { _, _ in Issue.record("signed"); throw HTTPError.unreachable }

            model.handlePush(try push(sealed: keys))
            await model.answer(try #require(model.pendingChallenge), approve: true, digits: "42")
            #expect(prompts == 1)
            #expect(model.notice?.contains("no longer works") == true)
            #expect(model.pendingChallenge != nil)

            let nonce = try openSignOn("A", model, root)
            await model.approveSignOn()
            #expect(prompts == 2)
            #expect(try signOnStatus(nonce, root) == "error")
        }

        /// An older TestFlight build deletes the keys of a pending pairing when it starts.
        @Test func aPendingPairingWithoutItsKeyIsSkipped() async throws {
            for held in ["new", "old", nil] {
                defer { Self.clean() }
                _ = try pairedPhone()
                let model = pushReady()
                try await unclear(pending(), model)
                try await unclear(pending("newer"), model)
                let keys = ["old": try saveSoftwareKey("old"), "new": try saveSoftwareKey("new")]
                DeviceSigningKey.delete("newer")
                PushKeyStore.delete("newer")
                model.evaluatePresence = { _ in LAContext() }
                var sent = 0
                model.refreshClient.http = { _, data in
                    sent += 1
                    // Newest first: "new", then "old".
                    let asked = sent == 1 ? "new" : "old"
                    let body = HTTPResponse(status: 0, body: data).json
                    let message = try PushRefreshClient.message(
                        serverUrl: server, deviceId: "d-1", issuedAtMs: try #require(body["issuedAt"] as? Int64),
                        pushToken: "t", keys: try PushKeyStore.load(asked)
                    )
                    let der = try #require(Data(base64Encoded: body["signature"] as? String ?? ""))
                    #expect(try #require(keys[asked]).publicKey.isValidSignature(try P256.Signing.ECDSASignature(derRepresentation: der), for: message))
                    return asked == held
                        ? HTTPResponse(status: 204, body: Data())
                        : HTTPResponse(status: 401, body: Data(#"{"error":"device_authentication_failed"}"#.utf8))
                }
                #expect(await model.checkPairing(on: server) == (held == nil ? .refused : .finished))
                #expect(sent == (held == "new" ? 1 : 2))
                #expect(restarted().accounts.map(\.id) == [held ?? "old"])
                #expect(restarted().pendingPairings == (held == nil ? [pending("newer"), pending()] : []))
            }
        }

        /// It stays for the person to remove, and is never called unconfirmed: signing in cannot finish it.
        @Test func onlyAPendingPairingWithoutItsKeyIsNotCalledUnconfirmed() async throws {
            for paired in [true, false] {
                defer { Self.clean() }
                let model = paired ? try pairedPhone() : restarted()
                try await unclear(pending(named: true), model)
                await model.settlePairing(on: server, pushToken: "t", since: model.pairingSnapshot()) { $0.id == "new" ? .noKey : .notHeld }
                let status = try #require(model.pairingStatus(on: server))
                #expect(status.hasSuffix("The key of the new pairing is no longer on this device. Pair again."))
                #expect(status.hasPrefix("The old pairing") == paired)
                #expect(restarted().pendingPairings == [pending(named: true)])
            }
        }

        /// Both count as gone. (A failed Keychain read throws its own error; no test can make one.)
        @Test func aMissingOrBrokenKeyCountsAsGone() throws {
            defer { Self.clean() }
            #expect(throws: DeviceKeyError.missing) { try DeviceSigningKey.sign(Data(), pairing: "new", context: LAContext()) }
            try Keychain.set(Data("broken".utf8), for: PairingItem.name(PairingItem.deviceKey, "new"))
            #expect(throws: DeviceKeyError.missing) { try DeviceSigningKey.sign(Data(), pairing: "new", context: LAContext()) }
        }

        @Test func afterUnlockingThereIsOnlyANotice() async throws {
            defer { Self.clean() }
            let model = try pairedPhone()
            model.remindOfPendingPairings()
            #expect(model.notice == nil)
            try await unclear(pending(), model)
            model.evaluatePresence = { _ in Issue.record("asked"); throw UserPresenceError.cancelled }
            model.remindOfPendingPairings()
            #expect(model.notice?.contains("not confirmed yet") == true)
            model.notice = nil
            model.remindOfPendingPairings()
            #expect(model.notice == nil)
        }

        /// Starts a pairing that waits for the answer about another person.
        private func startPairing(_ model: AppModel) async throws -> Task<Void, Never> {
            let task = Task { () -> Void in
                try? await model.pair(QrPairing(serverUrl: server, pinCode: "123456", userId: "u-2"), deviceName: "iPhone")
            }
            for _ in 0..<1000 where model.replacementQuestion == nil { try? await Task.sleep(for: .milliseconds(5)) }
            try #require(model.replacementQuestion != nil && model.isPairing)
            return task
        }

        @Test func aSignOnWaitsForThePairing() async throws {
            enum End: CaseIterable { case pairingEnds, cancelled, consumerGone, replaced }
            for end in End.allCases {
                defer { Self.clean() }
                let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
                defer { try? FileManager.default.removeItem(at: root) }
                _ = try pairedPhone()
                let model = AppModel(pushState: PushState(latestToken: "t"), makeHandoff: { SignOnHandoff(root: root) })
                let nonce = try openSignOn("A", model, root)
                try await unclear(pending(), model)
                var prompts = 0
                model.evaluatePresence = { _ in
                    prompts += 1
                    if end == .replaced { model.cancelSignOn() }
                    throw UserPresenceError.cancelled
                }
                let pairing = try await startPairing(model)
                var late: TimeInterval = 0
                let signOn = Task { await model.approveSignOn(now: { Date().addingTimeInterval(late) }) }
                try await Task.sleep(for: .milliseconds(500))
                #expect(prompts == 0 && model.signOnRequest != nil, "it did not wait")
                switch end {
                case .pairingEnds, .replaced: model.answerReplacement(false)
                case .cancelled: model.cancelSignOn()
                case .consumerGone: late = 81
                }
                await signOn.value
                #expect(prompts == (end == .pairingEnds || end == .replaced ? 1 : 0))
                #expect(model.signOnRequest == nil)
                #expect(try signOnStatus(nonce, root) == (end == .consumerGone ? "error" : "cancelled"))
                model.answerReplacement(false)
                await pairing.value
            }
        }

        /// The pairing begins at the check's own Face ID prompt, and is still open or already over when it closes.
        @Test func aCheckOvertakenByAPairingRunsAgain() async throws {
            for overAtOnce in [true, false] {
                defer { Self.clean() }
                let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
                defer { try? FileManager.default.removeItem(at: root) }
                _ = try pairedPhone()
                let model = AppModel(pushState: PushState(latestToken: "t"), makeHandoff: { SignOnHandoff(root: root) })
                _ = try openSignOn("A", model, root)
                try await unclear(pending(), model)
                var prompts: [String] = []
                var pairing: Task<Void, Never>?
                model.refreshClient.http = { _, _ in Issue.record("asked"); throw HTTPError.unreachable }
                model.evaluatePresence = { reason in
                    prompts.append(reason)
                    guard prompts.count == 1 else { throw UserPresenceError.cancelled }
                    pairing = try await self.startPairing(model)
                    if overAtOnce {
                        // Another registration was lost meanwhile, so what this check knew is out of date.
                        model.answerReplacement(false)
                        await pairing?.value
                        try await self.unclear(self.pending("newer"), model)
                    }
                    return LAContext()
                }
                let signOn = Task { await model.approveSignOn() }
                for _ in 0..<1000 where pairing == nil { try? await Task.sleep(for: .milliseconds(5)) }
                if !overAtOnce {
                    try await Task.sleep(for: .milliseconds(500))
                    #expect(prompts.count == 1)
                    model.answerReplacement(false)
                }
                await pairing?.value
                await signOn.value
                // The second one is the check again, not the sign-on itself.
                #expect(prompts.count == 2 && prompts.first == prompts.last)
            }
        }

        @Test func aPushRequestIsNotAnsweredDuringAPairing() async throws {
            for (beginsAtThePrompt, endsAtThePrompt) in [(false, false), (true, false), (true, true)] {
                defer { Self.clean() }
                _ = try pairedPhone()
                let model = pushReady()
                try await unclear(pending(), model)
                let keys = PushKeys.generate()
                try PushKeyStore.save(keys, "old")
                model.handlePush(try push(sealed: keys))
                let challenge = try #require(model.pendingChallenge)
                var prompts = 0
                var pairing: Task<Void, Never>?
                model.evaluatePresence = { _ in
                    prompts += 1
                    guard prompts == 1 else { throw UserPresenceError.cancelled }
                    pairing = try await self.startPairing(model)
                    if endsAtThePrompt {
                        model.answerReplacement(false)
                        await pairing?.value
                    }
                    return LAContext()
                }
                if !beginsAtThePrompt { pairing = try await startPairing(model) }
                await model.answer(challenge, approve: false, digits: "")
                #expect(prompts == (beginsAtThePrompt ? 1 : 0))
                #expect(model.notice == (endsAtThePrompt
                    ? "\(Brand.name) was pairing meanwhile. Answer the request again."
                    : "Finish pairing first, then answer the request."))
                #expect(model.pendingChallenge != nil)
                model.answerReplacement(false)
                await pairing?.value
            }
        }

        /// Pairing again put another person on that server while a sign-in was waiting.
        @Test func aWaitingSignOnNeverGoesToAnotherPerson() async throws {
            defer { Self.clean() }
            let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: root) }
            _ = try pairedPhone()
            let model = AppModel(pushState: PushState(latestToken: "t"), makeHandoff: { SignOnHandoff(root: root) })
            let nonce = try openSignOn("A", model, root)
            let request = try #require(model.signOnRequest)
            #expect(model.signOnAccount(request) == old)

            // The same person's newer pairing may answer it.
            let same = pending().account(deviceId: "d-1")
            try saveKeys("new")
            try await model.replacePairing(pending(), pushToken: "t") { same }
            #expect(model.signOnAccount(request) == same)

            let other = pending("newer", user: "u-2").account(deviceId: "d-2")
            try saveKeys("newer")
            try await model.replacePairing(pending("newer", user: "u-2"), pushToken: "t") { other }
            #expect(model.accounts == [other])
            // Required: approving would otherwise wait for a Face ID prompt.
            try #require(model.signOnAccount(request) == nil)
            await model.approveSignOn()
            #expect(model.signOnRequest == nil)
            #expect(try signOnStatus(nonce, root) == "error")
        }

        // MARK: Another person

        /// Pairs `user` through the form's own path and answers the question, if one is asked.
        private func pair(_ user: String, _ model: AppModel, answer: Bool) async throws -> (asked: ReplacementQuestion?, sent: Int, error: Error?) {
            var sent = 0
            model.pairingClient.pause = {}
            model.pairingClient.send = { _, _, _ in
                sent += 1
                return HTTPResponse(status: 400, body: Data(#"{"error":"registration_failed","error_description":"no"}"#.utf8))
            }
            let pairing = try QrPairing(serverUrl: server, pinCode: "123456", userId: user)
            var result: Error?
            var done = false
            let task = Task {
                do { try await model.pair(pairing, deviceName: "iPhone") } catch { result = error }
                done = true
            }
            while !done, model.replacementQuestion == nil { try await Task.sleep(for: .milliseconds(5)) }
            let asked = model.replacementQuestion
            #expect(sent == 0 || asked == nil)
            if asked != nil { model.answerReplacement(answer) }
            await task.value
            #expect(model.replacementQuestion == nil && !model.isPairing)
            return (asked, sent, result)
        }

        private func pushReady() -> AppModel { AppModel(pushState: PushState(latestToken: "t")) }

        @Test func pairingAnotherPersonAsksFirstAndCancelChangesNothing() async throws {
            defer { Self.clean() }
            _ = try pairedPhone()
            let model = pushReady()
            let before = Keychain.accounts().sorted()
            let result = try await pair("u-2", model, answer: false)
            #expect(result.asked == ReplacementQuestion(host: "id.example.com", people: ["u-1"]))
            #expect(result.error is PairingDeclined)
            #expect(result.sent == 0)
            #expect(Keychain.accounts().sorted() == before)
            #expect(model.accounts == [old] && model.pendingPairings.isEmpty)
            #expect(try hasKeys("old"))
        }

        @Test func anUnconfirmedPairingOfAnotherPersonIsAskedAboutToo() async throws {
            defer { Self.clean() }
            let model = pushReady()
            try await unclear(pending(deviceId: nil), model)
            let result = try await pair("u-2", model, answer: false)
            #expect(result.asked?.people == ["u-1"])
            #expect(restarted().pendingPairings == [pending(deviceId: nil)])
            #expect(try hasKeys("new"))
        }

        /// Confirmed, it goes on as for anybody; the simulator without a passcode stops at the next step.
        @Test func aConfirmedReplacementGoesOn() async throws {
            defer { Self.clean() }
            _ = try pairedPhone()
            let result = try await pair("u-2", pushReady(), answer: true)
            #expect(result.asked != nil)
            #expect(result.error != nil && !(result.error is PairingDeclined))
            #expect(try hasKeys("old"))
        }

        @Test func theSamePersonIsNotAsked() async throws {
            defer { Self.clean() }
            _ = try pairedPhone()
            let result = try await pair("u-1", pushReady(), answer: false)
            #expect(result.asked == nil)
            #expect(!(result.error is PairingDeclined))
        }

        // MARK: First pairing

        private func push(user: String = "u-1", device: String = "d-1", sealed keys: PushKeys?, challenge: String = "c-1") throws -> [AnyHashable: Any] {
            let fields = [
                "type": "mfa_challenge", "challengeId": challenge, "deviceId": device, "deviceUserId": user, "purpose": "login",
                "expiresAtEpochMs": String(Int64(Date().timeIntervalSince1970 * 1000) + 60_000),
            ]
            guard let keys else { return fields }
            return ["type": "mfa_challenge", "kyauth": try seal(JSONSerialization.data(withJSONObject: fields), to: keys)]
        }

        @Test func aFirstPairingLearnsItsDeviceFromASealedRequestAndCanAnswerIt() async throws {
            defer { Self.clean() }
            let keys = PushKeys.generate()
            try await unclear(pending(deviceId: nil), restarted(), keys: keys)
            let model = restarted()
            #expect(model.pendingPairings == [pending(deviceId: nil)] && !model.canCheckPairing(on: server))
            model.handlePush(try push(sealed: keys))
            #expect(restarted().pendingPairings == [pending(named: true)])
            #expect(model.pendingChallenge?.challengeId == "c-1")
            #expect(await check(model, holds: "new") == ["new"])
            #expect(restarted().accounts == [pending().account(deviceId: "d-1")])
            // The same request is still there for the pairing it came to.
            #expect(model.pendingChallenge?.pairingId == model.accounts.first?.id)
        }

        @Test func nothingElseTeachesADeviceId() async throws {
            defer { Self.clean() }
            let keys = PushKeys.generate()
            try await unclear(pending(deviceId: nil), restarted(), keys: keys)
            let model = restarted()
            for message in [try push(sealed: nil), try push(sealed: .generate()), try push(user: "u-2", sealed: keys)] {
                model.handlePush(message)
                #expect(model.pendingPairings == [pending(deviceId: nil)])
                #expect(model.pendingChallenge == nil)
            }
            #expect(await check(model, holds: "new").isEmpty)
            #expect(try hasKeys("new"))
        }

        @Test func aFirstPairingEndsOnlyWhenRefusedUnderItsLearnedIdOrRemoved() async throws {
            defer { Self.clean() }
            let keys = PushKeys.generate()
            try await unclear(pending(deviceId: nil), restarted(), keys: keys)
            let model = restarted()
            model.handlePush(try push(sealed: keys))
            for answer in [KeyAnswer.clockOff, .unknown] {
                _ = await check(model, holds: nil, otherwise: answer)
                #expect(try hasKeys("new"))
            }
            _ = await check(model, holds: nil)
            #expect(restarted().pendingPairings.isEmpty)
            #expect(model.pairingStatus(on: server) == nil, "an earlier check's text is left")
            #expect(try !hasKeys("new"))

            try await unclear(pending(deviceId: nil), model)
            model.removePending(pending(deviceId: nil))
            #expect(restarted().pendingPairings.isEmpty)
            #expect(try !hasKeys("new"))
        }

        @Test func anUnreadableListDeletesNoKey() throws {
            defer { Self.clean() }
            try saveKeys("new")
            try Keychain.set(Data("not json".utf8), for: "pending-pairings")
            let model = restarted()
            #expect(model.pairingsError != nil)
            #expect(try hasKeys("new"))
            #expect(throws: PairingStoreError.unreadable) { try PendingPairingStore.all() }
        }
    }
}

/// RFC 8291 as KyIdentity seals a push.
private func seal(_ message: Data, to keys: PushKeys) throws -> String {
    let sender = P256.KeyAgreement.PrivateKey()
    let receiver = keys.privateKey.publicKey
    let salt = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
    let ikm = try sender.sharedSecretFromKeyAgreement(with: receiver).hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: keys.auth,
        sharedInfo: Data("WebPush: info\0".utf8) + receiver.x963Representation + sender.publicKey.x963Representation, outputByteCount: 32
    )
    func derive(_ info: String, _ count: Int) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: salt, info: Data(info.utf8), outputByteCount: count)
    }
    let nonce = derive("Content-Encoding: nonce\0", 12).withUnsafeBytes { Data($0) }
    let box = try AES.GCM.seal(message + [2], using: derive("Content-Encoding: aes128gcm\0", 16), nonce: AES.GCM.Nonce(data: nonce))
    let size = withUnsafeBytes(of: UInt32(4096).bigEndian) { Data($0) }
    return Base64URL.encode(salt + size + [65] + sender.publicKey.x963Representation + box.ciphertext + box.tag)
}
