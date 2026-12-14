import CryptoKit
import XCTest
@testable import VaultCore

final class TokenBalancesTests: XCTestCase {
    func testOnlyFixedAccountReadsAndFreshOneUseTokens() throws {
        let key = P256.Signing.PrivateKey()
        for method in [TokenBalances.coinbase, .upbit, .bithumb] {
            let fields = method == .coinbase ? ["apiKey": "fixture", "privateKey": key.pemRepresentation]
                                             : ["apiKey": "example", "apiSecret": "synthetic"]
            let request = try method.request(fields)
            XCTAssertEqual(request.httpMethod, "GET")
            XCTAssertEqual(request.url?.scheme, "https")
            XCTAssertEqual(request.url?.host, method == .coinbase ? "api.coinbase.com" : method == .upbit ? "api.upbit.com" : "api.bithumb.com")
            let token = try XCTUnwrap(request.value(forHTTPHeaderField: "Authorization"))
            XCTAssertNotEqual(token, try method.request(fields).value(forHTTPHeaderField: "Authorization"))
            let segments = token.dropFirst(7).components(separatedBy: ".")
            XCTAssertEqual(segments.count, 3)
            let data = Data(segments.prefix(2).joined(separator: ".").utf8)
            if method == .coinbase {
                let sig = segments[2].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + "=="
                let proof = try P256.Signing.ECDSASignature(rawRepresentation: XCTUnwrap(Data(base64Encoded: sig)))
                XCTAssertTrue(key.publicKey.isValidSignature(proof, for: data))
            } else {
                let identity = SymmetricKey(data: Data("synthetic".utf8))
                let expected = method == .upbit ? Data(HMAC<SHA512>.authenticationCode(for: data, using: identity))
                                                 : Data(HMAC<SHA256>.authenticationCode(for: data, using: identity))
                XCTAssertEqual(segments[2], expected.urlEncoded)
            }
        }
    }

    func testCompleteBalancesOnly() throws {
        let row = #"{"currency":"USD","balance":"12.50","locked":"2.50"}"#
        for method in [TokenBalances.upbit, .bithumb] {
            XCTAssertEqual(try method.decode(Data("[\(row)]".utf8)), [.init(asset: "USD", amount: 15)])
            XCTAssertThrowsError(try method.decode(Data("[\(row),\(row)]".utf8)))
        }
        let account = #"{"uuid":"\#(UUID())","currency":"BTC","available_balance":{"currency":"BTC","value":"1"},"hold":{"currency":"BTC","value":"2"}}"#
        let page = #"{"accounts":[\#(account)],"has_next":false}"#
        XCTAssertEqual(try TokenBalances.coinbase.decode(Data(page.utf8)), [.init(asset: "BTC", amount: 3)])
        XCTAssertThrowsError(try TokenBalances.coinbase.decode(Data(page.replacingOccurrences(of: "false", with: "true").utf8)))
    }
}
