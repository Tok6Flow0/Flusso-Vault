import CryptoKit
import Foundation
import XCTest
@testable import VaultCore

final class ChannelTests: XCTestCase {
    private let now: Int64 = 1_712_345_678_901
    private let device = Device()
    private let account = UUID()
    private let connection = UUID()
    private let txid = "OAAAAA-00000-111111"
    private let order = ["cl_ord_id": "0123456789abcdef0123456789abcdef", "ordertype": "limit",
                         "pair": "XBT/USD", "type": "buy", "price": "32500.25", "volume": "0.001"]
    private let key = Credential(apiKey: "fixture", secret: Data(0..<64).base64EncodedString())
    private var owner: VaultChannel.Owner {
        get throws { try .init(account: account, connection: connection, device: device) }
    }

    private func challenge(_ operation: String, _ parameters: [String: String],
                           extra: [String: Any] = [:]) throws -> VaultChallenge {
        var body: [String: Any] = ["id": UUID().uuidString, "expiresAtMs": now + 20_000,
                                   "operation": operation, "parameters": parameters]
        body.merge(extra) { _, value in value }
        return try VaultChallenge(JSONSerialization.data(withJSONObject: body), owner: owner, now: now)
    }

    private func object(_ data: Data) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    private func decode(_ text: String) throws -> Data {
        let standard = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        return try XCTUnwrap(Data(base64Encoded: standard + String(repeating: "=", count: (4 - standard.count % 4) % 4)))
    }

    func testDeviceSignsTheExactEnvelopeAndUsesFreshNonces() throws {
        let id = UUID().uuidString.lowercased()
        var nonces = Set<String>()
        for body in [nil, nil, Data("synthetic".utf8)] {
            let wire = try VaultChannel.envelope(id: id, device: device, owner: owner, reply: body)
            let message = try object(wire)
            XCTAssertEqual(message["jsonrpc"] as? String, "2.0")
            XCTAssertEqual(message["method"] as? String, "stream.flusso/vault")
            XCTAssertEqual(message["id"] as? String, id)
            let p = try XCTUnwrap(message["params"] as? [String: Any])
            XCTAssertEqual(p.count, 10)
            let nonce = try XCTUnwrap(p["nonce"] as? String)
            XCTAssertTrue(nonces.insert(nonce).inserted)
            XCTAssertEqual(UUID(uuidString: nonce)?.uuidString.lowercased(), nonce)
            let issued = try XCTUnwrap(p["issuedAtMs"] as? Int64)
            let expected = ["vault.channel.v1", account.uuidString.lowercased(), connection.uuidString.lowercased(),
                            "kraken", body == nil ? "poll" : "reply", nonce, String(issued),
                            try owner.publicKey, body?.urlEncoded ?? "e30"]
            let fields = ["schemaVersion", "accountId", "connectionId", "venue", "action", "nonce", "issuedAtMs", "publicKey", "body"]
            for (name, value) in zip(fields, expected) where name != "issuedAtMs" {
                XCTAssertEqual(p[name] as? String, value)
            }
            let bytes = try decode(XCTUnwrap(p["signature"] as? String))
            let publicKey = try decode(owner.publicKey)
            XCTAssertEqual(bytes.count, 64)
            XCTAssertEqual(publicKey.count, 65)
            let signer = try P256.Signing.PublicKey(x963Representation: publicKey)
            let signature = try P256.Signing.ECDSASignature(rawRepresentation: bytes)
            let text = expected.joined(separator: "\n")
            XCTAssertTrue(signer.isValidSignature(signature, for: Data(text.utf8)))
            XCTAssertFalse(signer.isValidSignature(signature, for: Data((text + "x").utf8)))
        }
        XCTAssertThrowsError(try VaultChannel.envelope(id: id, device: Device(), owner: owner, reply: nil))
        XCTAssertThrowsError(try VaultChannel.envelope(id: id, device: device, owner: owner, reply: Data(count: 6145)))
    }

    func testAllowlistedOperationsRejectAdditionalFieldsOrMultipleOrders() throws {
        XCTAssertNoThrow(try challenge("BalanceEx", [:]))
        XCTAssertNoThrow(try challenge("QueryOrders", ["txid": txid, "trades": "true"]))
        XCTAssertNoThrow(try challenge("CancelOrder", ["txid": txid, "pair": "XBTUSD"]))
        XCTAssertNoThrow(try challenge("AddOrder", order))
        for (op, fields) in [
            ("BalanceEx", ["account_id": "other"]), ("Balance", [:]), ("Withdraw", [:]),
            ("QueryOrders", ["txid": txid]), ("QueryOrders", ["txid": txid, "trades": "false"]),
            ("QueryOrders", ["txid": txid + "," + txid, "trades": "true"]),
            ("CancelOrder", ["txid": "12345", "pair": "XBTUSD"]), ("CancelOrder", ["txid": txid]),
            ("AddOrder", ["ordertype": "limit"])
        ] { XCTAssertThrowsError(try challenge(op, fields)) }
        for (key, value) in [
            ("leverage", "2"), ("nonce", "1"), ("type", "short"), ("ordertype", "market"),
            ("price", "0"), ("price", "+1"), ("volume", "1e-3"), ("volume", "-1"),
            ("volume", "1.0&extra"), ("volume", "1\n"), ("pair", "XBT/USD&extra"),
            ("cl_ord_id", String(repeating: "a", count: 33)), ("oflags", "viqc"), ("timeinforce", "GTD")
        ] {
            var invalid = order
            invalid[key] = value
            XCTAssertThrowsError(try challenge("AddOrder", invalid))
        }
        XCTAssertThrowsError(try challenge("BalanceEx", [:], extra: ["url": "https://example.org"]))
        let duplicate = #"{"id":"\#(UUID())","operation":"BalanceEx","operation":"AddOrder","expiresAtMs":\#(now+10000),"parameters":{}}"#
        XCTAssertThrowsError(try VaultChallenge(Data(duplicate.utf8), owner: owner, now: now))
    }

    func testChallengeOwnerExpiryAndSingleUse() async throws {
        let c = try challenge("AddOrder", order)
        XCTAssertNoThrow(try c.check(owner: owner, now: now, approving: true))
        for altered in [
            try VaultChannel.Owner(account: UUID(), connection: connection, device: device),
            try VaultChannel.Owner(account: account, connection: UUID(), device: device),
            try VaultChannel.Owner(account: account, connection: connection, device: Device())
        ] { XCTAssertThrowsError(try c.check(owner: altered, now: now, approving: true)) }
        XCTAssertThrowsError(try c.check(owner: owner, now: c.expiresAtMs - 2_999, approving: true))
        XCTAssertThrowsError(try c.check(owner: owner, now: c.expiresAtMs, approving: false))
        for value in [now, now - 1, now + 30_001, Int64.max] {
            XCTAssertThrowsError(try challenge("BalanceEx", [:], extra: ["expiresAtMs": value]))
        }
        let requests = VaultChannel.Requests()
        try await requests.receive(c.id)
        do { try await requests.receive(c.id); XCTFail("Repeated challenge") } catch FlussoError.denied { }
        try await requests.consume(c.id)
        do { try await requests.consume(c.id); XCTFail("Repeated reply") } catch FlussoError.denied { }
        do { try await requests.receive(c.id); XCTFail("Reopened request") } catch FlussoError.denied { }
    }

    func testKrakenApprovalKnownAnswerAndDenial() throws {
        let request = try challenge("AddOrder", order)
        let approved = try VaultChannel.replyBody(request, credential: key, approve: true, nonce: UInt64(now))
        XCTAssertFalse(String(decoding: approved, as: UTF8.self).contains(key.secret))
        let reply = try object(approved)
        XCTAssertEqual(Set(reply.keys), ["id", "approved", "apiKey", "nonce", "deadline", "apiSign"])
        XCTAssertEqual(reply["approved"] as? Bool, true)
        XCTAssertEqual(reply["id"] as? String, request.id.uuidString.lowercased())
        XCTAssertEqual(reply["nonce"] as? String, "1712345678901")
        XCTAssertEqual(reply["apiKey"] as? String, "fixture")
        XCTAssertEqual(reply["deadline"] as? String, "2024-04-05T19:34:58.901Z")
        // Independent Python hmac vector, sorted fields, %2F for the pair, %3A in the final deadline.
        XCTAssertEqual(reply["apiSign"] as? String,
                       "qRGY5ctB/tguLf1KKnOfUkLXAFtYULWj+Qc4BGNe9FBne90hHaXEyn61SalTF3cCTQ1BbXxP6ivgGv9MQAh12w==")
        let denied = try object(VaultChannel.replyBody(request, credential: key, approve: false, nonce: UInt64(now)))
        XCTAssertEqual(denied["approved"] as? Bool, false)
        for field in ["apiKey", "nonce", "deadline", "apiSign"] { XCTAssertEqual(denied[field] as? String, "") }
        let wallet = try challenge("BalanceEx", [:])
        let read = try object(VaultChannel.replyBody(wallet, credential: key, approve: true, nonce: UInt64(now)))
        XCTAssertEqual(read["deadline"] as? String, "")
    }

    func testResponseBoundToRPCAndStage() throws {
        func read(_ status: String, body: String = "", id: String = "fixture", poll: Bool = true) throws -> Data? {
            let response = try JSONSerialization.data(withJSONObject: [
                "jsonrpc": "2.0", "id": id,
                "result": ["schemaVersion": "vault.channel.v1", "status": status, "body": body]
            ])
            return try VaultChannel.response(response, type: "application/json", id: "fixture", polling: poll)
        }
        XCTAssertNil(try read("idle"))
        XCTAssertNil(try read("accepted", poll: false))
        XCTAssertEqual(try read("challenge", body: "e30"), Data("{}".utf8))
        XCTAssertThrowsError(try read("challenge", body: "e30="))
        XCTAssertThrowsError(try read("challenge", body: "e30", poll: false))
        XCTAssertThrowsError(try read("challenge", body: String(repeating: "A", count: 8193)))
        XCTAssertThrowsError(try read("challenge", body: "e30", id: "wrong"))
        XCTAssertThrowsError(try read("accepted"))
        XCTAssertThrowsError(try read("idle", body: "e30"))
    }
}
