import CryptoKit
import Foundation
import XCTest
@testable import VaultCore

final class CheckTests: XCTestCase {
    private let account = UUID()
    private let nonce = UUID()
    private let connection = UUID()

    private var request: String {
        "stream.flusso.vault://check?account=\(account)&venue=kraken&challenge=\(nonce)"
    }

    func testLinkHasNoArbitraryActions() throws {
        let valid = try XCTUnwrap(Check(XCTUnwrap(URL(string: request))))
        XCTAssertEqual(valid.venue, .kraken)
        XCTAssertEqual(valid.account, account)
        XCTAssertEqual(valid.challenge, nonce)
        for invalid in [request + "#extra", request + "&venue=binance", request + "&action=remove",
                        request + "&return=https://example.org", request.replacingOccurrences(of: "check?", with: "check/?"),
                        request.replacingOccurrences(of: "kraken", with: "futures"),
                        request.replacingOccurrences(of: "://", with: "://x@"),
                        request.replacingOccurrences(of: "kraken", with: "%6Braken")] {
            XCTAssertNil(Check(try XCTUnwrap(URL(string: invalid))))
        }
    }

    func testExpiredAndCrossAccountConfirmationsFail() throws {
        let url = try XCTUnwrap(URL(string: request))
        let check = try XCTUnwrap(Check(url))
        let expired = try XCTUnwrap(Check(url, now: .now - .seconds(180)))
        let device = Device()
        XCTAssertThrowsError(try device.receipt(for: check, account: UUID(), venue: .kraken, connection: connection))
        XCTAssertThrowsError(try device.receipt(for: check, account: account, venue: .binance, connection: connection))
        XCTAssertThrowsError(try device.receipt(for: expired, account: account, venue: .kraken, connection: connection))
    }

    func testConfirmationSignsExactlyOneOriginBoundCheck() throws {
        let check = try XCTUnwrap(Check(XCTUnwrap(URL(string: request))))
        let device = Device()
        let url = try device.receipt(for: check, account: account, venue: .kraken, connection: connection)
        XCTAssertEqual(url.host, "flusso.stream")
        XCTAssertEqual(url.scheme, "https")
        XCTAssertEqual(url.path, "/app/accounts/connections")
        XCTAssertNil(url.query)
        let parts = try XCTUnwrap(url.fragment).components(separatedBy: ".")
        XCTAssertEqual(parts.count, 7)
        XCTAssertEqual(Array(parts.prefix(5)), ["vault1", nonce.uuidString.lowercased(), account.uuidString.lowercased(),
                                                "kraken", connection.uuidString.lowercased()])
        func decode(_ text: String) throws -> Data {
            let value = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            return try XCTUnwrap(Data(base64Encoded: value + String(repeating: "=", count: (4 - value.count % 4) % 4)))
        }
        let key = try P256.Signing.PublicKey(x963Representation: decode(parts[5]))
        let fingerprint = try decode(String(device.clientName.suffix(22)))
        XCTAssertEqual(fingerprint, Data(SHA256.hash(data: key.x963Representation).prefix(16)))
        let message = parts.dropLast().joined(separator: ".")
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: decode(parts.last!))
        XCTAssertTrue(key.isValidSignature(signature, for: Data(message.utf8)))
        XCTAssertFalse(key.isValidSignature(signature, for: Data(message.replacingOccurrences(of: "kraken", with: "binance").utf8)))
    }

    func testLocalKeychainIsolationAndRemoval() throws {
        let store = LocalStore(testID: UUID())
        let slot = LocalStore.Slot.exchange(.kraken)
        defer { try? store.remove(slot) }
        XCTAssertNil(try store.read(String.self, from: slot))
        XCTAssertThrowsError(try store.write("missing", to: slot, replacing: true))
        try store.write("synthetic", to: slot)
        XCTAssertThrowsError(try store.write("duplicate", to: slot))
        XCTAssertNil(try store.read(String.self, from: .exchange(.binance)))
        XCTAssertNil(try store.read(String.self, from: .link))
        XCTAssertEqual(try store.read(String.self, from: slot), "synthetic")
        try store.write("rotation", to: slot, replacing: true)
        XCTAssertEqual(try store.read(String.self, from: slot), "rotation")
        try store.remove(slot)
        XCTAssertNil(try store.read(String.self, from: slot))
    }

    func testTradingReceiptIncludesOnlyKeyDigestAndFreshBoundApproval() throws {
        let device = Device()
        let key = UUID().uuidString
        let check = try XCTUnwrap(Check(XCTUnwrap(URL(string: request))))
        let url = try device.receipt(for: check, account: account, venue: .kraken, connection: connection, tradingKeyID: key)
        XCTAssertFalse(url.absoluteString.contains(key))
        let fields = try XCTUnwrap(url.fragment).components(separatedBy: ".")
        XCTAssertEqual(fields.count, 9)
        XCTAssertEqual(fields[0], "vault2")
        XCTAssertEqual(fields[6], Data(SHA256.hash(data: Data(key.utf8))).urlEncoded)
        XCTAssertEqual(try XCTUnwrap(Double(fields[7])) / 1000, Date().timeIntervalSince1970, accuracy: 2)
        let raw = fields[8].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let sig = try P256.Signing.ECDSASignature(rawRepresentation: XCTUnwrap(Data(base64Encoded: raw + "==")))
        let message = fields.dropLast().joined(separator: ".")
        XCTAssertTrue(try device.signingIdentity.publicKey.isValidSignature(sig, for: Data(message.utf8)))
        XCTAssertFalse(try device.signingIdentity.publicKey.isValidSignature(sig, for: Data((message + "0").utf8)))
        let other = try XCTUnwrap(Check(XCTUnwrap(URL(string: request.replacingOccurrences(of: "kraken", with: "binance")))))
        XCTAssertThrowsError(try device.receipt(for: other, account: account, venue: .binance, connection: connection, tradingKeyID: key))
        XCTAssertThrowsError(try device.receipt(for: check, account: account, venue: .kraken, connection: Flusso.zeroID))
    }

    func testPermissionCheckRejectsMismatchedAndOverprivilegedKeys() throws {
        func verify(_ permissions: [String], trading: Bool, key: String = "fixture") throws {
            let data = try JSONSerialization.data(withJSONObject: [
                "error": [], "result": ["apiKey": "fixture", "permissions": permissions]
            ])
            try Exchange.checkPermissions(data, key: key, trading: trading)
        }
        let reads = ["query-funds"]
        let trades = reads + ["query-open-trades", "query-closed-trades", "modify-trades", "close-trades"]
        XCTAssertNoThrow(try verify(reads, trading: false))
        XCTAssertNoThrow(try verify(trades, trading: true))
        XCTAssertThrowsError(try verify(trades, trading: false))
        XCTAssertThrowsError(try verify(trades, trading: true, key: "different"))
        XCTAssertThrowsError(try verify(reads, trading: true))
        for extra in ["withdraw-funds", "add-withdraw-address", "create-ws-token", "unknown"] {
            XCTAssertThrowsError(try verify(trades + [extra], trading: true))
            XCTAssertThrowsError(try verify(reads + [extra], trading: false))
        }
    }
}
