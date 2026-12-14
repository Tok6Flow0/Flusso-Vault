import Foundation
import Security
import XCTest
@testable import VaultCore

final class AccountBalancesTests: XCTestCase {
    private typealias Read = AccountBalances.Read
    private let bearer = ["apiKey": "synthetic-token"]

    func testOnlyCataloguedBrokerageAndKalshiScopesAreRouted() {
        let enabled = Provider.all.flatMap { provider in
            provider.scopes.compactMap { scope in
                AccountBalances.supports(provider.id, scope.id) ? provider.id + "~" + scope.id : nil
            }
        }
        XCTAssertEqual(enabled.sorted(), ["alpaca~all", "kalshi~api", "oanda~access_token", "tradier~access_token"])
        let cash = Connection.all.filter { $0.canRead && $0.balanceLabel == "Cash" }
        XCTAssertEqual(cash.map(\.id).sorted(), enabled.sorted())
        for scope in ["spot", "wallet", "api_keypair", "all\n", ""] {
            XCTAssertFalse(AccountBalances.supports("alpaca", scope))
        }
    }

    func testAlpacaUsesLiveAccountAndCashOnly() throws {
        let fields = ["apiKey": "synthetic-id", "apiSecret": "synthetic-secret"]
        let request = try Read.alpaca.request(fields)
        checkRead(request, "https://api.alpaca.markets/v2/account")
        XCTAssertEqual(request.value(forHTTPHeaderField: "APCA-API-KEY-ID"), fields["apiKey"])
        XCTAssertEqual(request.value(forHTTPHeaderField: "APCA-API-SECRET-KEY"), fields["apiSecret"])
        let data = Data(#"{"status":"ACTIVE","currency":"USD","cash":"-12.34","equity":"245","buying_power":"100"}"#.utf8)
        XCTAssertEqual(try Read.alpaca.decode(data), [Balance(asset: "USD", amount: Decimal(-1234) / 100)])
        for row in [
            #"{"status":"INACTIVE","currency":"USD","cash":"0"}"#,
            #"{"status":"ACTIVE","currency":"USD","cash":null}"#,
            #"{"status":"ACTIVE","currency":"USD","cash":"10USD"}"#,
            #"{"status":"ACTIVE","currency":"USD\n","cash":"10"}"#
        ] { XCTAssertThrowsError(try Read.alpaca.decode(Data(row.utf8))) }
    }

    func testOandaLinksSummaryToOneReturnedAccount() throws {
        let read = Read.oanda
        checkRead(try read.request(bearer), "https://api-fxtrade.oanda.com/v3/accounts")
        let account = try read.account(from: Data(#"{"accounts":[{"id":"001-002-123456-003"}]}"#.utf8))
        let request = try read.request(bearer, account: account)
        checkRead(request, "https://api-fxtrade.oanda.com/v3/accounts/001-002-123456-003/summary")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer synthetic-token")
        let row = Data(#"{"account":{"id":"001-002-123456-003","balance":"56.78","NAV":"98.01","currency":"CAD"}}"#.utf8)
        XCTAssertEqual(try read.decode(row, account: account), [Balance(asset: "CAD", amount: Decimal(5678) / 100)])
        XCTAssertThrowsError(try read.decode(row, account: "001-002-654321-003"))
        XCTAssertThrowsError(try read.account(from: Data(#"{"accounts":[]}"#.utf8)))
        XCTAssertThrowsError(try read.account(from: Data(#"{"accounts":[{"id":"1"},{"id":"2"}]}"#.utf8)))
    }

    func testTradierSupportsSingletonEncodingAndRejectsAmbiguousAccounts() throws {
        let read = Read.tradier
        checkRead(try read.request(bearer), "https://api.tradier.com/v1/user/profile")
        let row = #"{"account_number":"TEST123","status":"active"}"#
        func account(_ items: String) throws -> String? {
            try read.account(from: Data(#"{"profile":{"account":\#(items)}}"#.utf8))
        }
        XCTAssertEqual(try account(row), "TEST123")
        XCTAssertEqual(try account("[\(row)]"), "TEST123")
        XCTAssertThrowsError(try account("[\(row),\(row)]"))
        XCTAssertThrowsError(try account(row.replacingOccurrences(of: "active", with: "closed")))
        let request = try read.request(bearer, account: account(row))
        checkRead(request, "https://api.tradier.com/v1/accounts/TEST123/balances")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer synthetic-token")
        let data = Data(#"{"balances":{"account_number":"TEST123","total_cash":1234.56,"total_equity":87654.32}}"#.utf8)
        XCTAssertEqual(try read.decode(data, account: "TEST123"), [Balance(asset: "USD", amount: Decimal(123456) / 100)])
        XCTAssertThrowsError(try read.decode(data, account: "OTHER"))
        XCTAssertThrowsError(try read.decode(Data(#"{"balances":{"account_number":"TEST123"}}"#.utf8), account: "TEST123"))
    }

    func testKalshiSignsExactlyOneReadAndUsesDollarPrecision() throws {
        let attributes = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048] as CFDictionary
        let key = try XCTUnwrap(SecKeyCreateRandomKey(attributes, nil))
        let der = try XCTUnwrap(SecKeyCopyExternalRepresentation(key, nil)) as Data
        let pem = "-----BEGIN RSA PRIVATE KEY-----\n\(der.base64EncodedString())\n-----END RSA PRIVATE KEY-----"
        let fields = ["apiKey": "synthetic-id", "privateKey": pem]
        let request = try Read.kalshi.request(fields, timestamp: 1_700_000_000_001)
        checkRead(request, "https://external-api.kalshi.com/trade-api/v2/portfolio/balance")
        XCTAssertEqual(request.value(forHTTPHeaderField: "KALSHI-ACCESS-TIMESTAMP"), "1700000000001")
        XCTAssertEqual(request.value(forHTTPHeaderField: "KALSHI-ACCESS-KEY"), "synthetic-id")
        let signature = try XCTUnwrap(Data(base64Encoded: request.value(forHTTPHeaderField: "KALSHI-ACCESS-SIGNATURE") ?? ""))
        let verifier = try XCTUnwrap(SecKeyCopyPublicKey(key))
        let message = Data("1700000000001GET/trade-api/v2/portfolio/balance".utf8)
        XCTAssertTrue(SecKeyVerifySignature(verifier, .rsaSignatureMessagePSSSHA256, message as CFData, signature as CFData, nil))
        XCTAssertFalse(SecKeyVerifySignature(verifier, .rsaSignatureMessagePKCS1v15SHA256, message as CFData, signature as CFData, nil))
        XCTAssertFalse(request.allHTTPHeaderFields?.values.contains(pem) == true)
        let data = Data(#"{"balance":123,"balance_dollars":"1.2345","portfolio_value_dollars":"50.00"}"#.utf8)
        XCTAssertEqual(try Read.kalshi.decode(data), [Balance(asset: "USD", amount: Decimal(12345) / 10000)])
        XCTAssertEqual(try Read.kalshi.decode(Data(#"{"balance_dollars":"0.0000"}"#.utf8)), [])
        XCTAssertThrowsError(try Read.kalshi.decode(Data(#"{"portfolio_value_dollars":"50.00"}"#.utf8)))
        XCTAssertThrowsError(try Read.kalshi.request(["apiKey": "synthetic-id", "privateKey": "invalid"]))
    }

    func testNoCallerSuppliedPathsOrExtraCredentials() {
        for read in [Read.oanda, .tradier] {
            for path in ["", "../other", "https://example.invalid", "A?x=1", "A%2FB", "@example.test", "BAD\n"] {
                XCTAssertThrowsError(try read.request(bearer, account: path))
            }
            XCTAssertThrowsError(try read.request(["apiKey": "fake\r\nextra:header"]))
            XCTAssertThrowsError(try read.request(["apiKey": "fake", "apiSecret": "extra"]))
        }
        XCTAssertThrowsError(try Read.alpaca.request(["apiKey": "copy", "apiSecret": "copy"]))
        XCTAssertThrowsError(try Read.alpaca.request(["apiKey": "test", "apiSecret": "line\nbreak"]))
    }

    private func checkRead(_ request: URLRequest, _ destination: String) {
        XCTAssertEqual(request.url?.absoluteString, destination)
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Accept"), "application/json")
        XCTAssertNil(request.httpBody)
        XCTAssertNil(request.url?.query)
    }
}
