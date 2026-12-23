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
        #expect(answer(409, #"{"error":"replayed_request"}"#) == .held)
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

        private func pending(_ id: String = "new", user: String = "u-1", deviceId: String? = "d-1") -> PendingPairing {
            PendingPairing(id: id, serverUrl: server, userId: user, username: nil, deviceName: "iPhone", deviceId: deviceId)
        }

        private func saveKeys(_ id: String, _ keys: PushKeys = .generate()) throws {
            try Keychain.set(Data(id.utf8), for: PairingItem.name(PairingItem.deviceKey, id))
            try PushKeyStore.save(keys, id)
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
                let key = P256.Signing.PrivateKey()
                for id in ["old", "new"] {
                    let raw = id == "old" ? key.rawRepresentation : P256.Signing.PrivateKey().rawRepresentation
                    let stored = try JSONSerialization.data(withJSONObject: ["kind": "software", "data": raw.base64EncodedString()])
                    try Keychain.set(stored, for: PairingItem.name(PairingItem.deviceKey, id))
                }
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
                #expect(await model.checkPairing(on: server))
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
            #expect(await model.checkPairing(on: server))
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
            try await unclear(pending(), model)
            for status in [400, 401, 403, 404, 407, 409, 429] {
                for body in ["", "<html><body>Sign in</body></html>", "{}", #"{"error":"unauthorized"}"#] {
                    let answer = KeyAnswer(HTTPResponse(status: status, body: Data(body.utf8)))
                    _ = await check(model, holds: nil, otherwise: answer)
                    #expect(restarted().pendingPairings == [pending()], "\(status) \(body)")
                    #expect(try hasKeys("new"))
                }
            }
            _ = await check(model, holds: nil, otherwise: KeyAnswer(HTTPResponse(status: 401, body: Data(#"{"error":"device_authentication_failed"}"#.utf8))))
            #expect(try !hasKeys("new"))
        }

        /// Pairing again put another person on that server while a sign-in was waiting.
        @Test func aWaitingSignOnNeverGoesToAnotherPerson() async throws {
            defer { Self.clean() }
            let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: root) }
            _ = try pairedPhone()
            let model = AppModel(pushState: PushState(latestToken: "t"), makeHandoff: { SignOnHandoff(root: root) })
            let nonce = String(repeating: "A", count: 43)
            let json: [String: Any] = [
                "v": 1, "nonce": nonce, "consumer": "org.kysecurity.mail", "clientId": "kypost",
                "origin": "https://relay.example.com", "issuer": server, "createdAtMs": Int64(Date().timeIntervalSince1970 * 1000),
            ]
            try FileManager.default.createDirectory(at: root.appendingPathComponent("requests"), withIntermediateDirectories: true)
            try JSONSerialization.data(withJSONObject: json).write(to: root.appendingPathComponent("requests/\(nonce).json"))
            model.handleOpenURL(URL(string: "kyauth://signon?nonce=\(nonce)")!)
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
            let written = try JSONSerialization.jsonObject(
                with: Data(contentsOf: root.appendingPathComponent("responses/\(nonce).json"))
            ) as? [String: Any]
            #expect(written?["status"] as? String == "error")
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

        private func push(user: String = "u-1", sealed keys: PushKeys?) throws -> [AnyHashable: Any] {
            let fields = [
                "type": "mfa_challenge", "challengeId": "c-1", "deviceId": "d-1", "deviceUserId": user, "purpose": "login",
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
            #expect(restarted().pendingPairings == [pending()])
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
