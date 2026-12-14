import Foundation
import XCTest
@testable import VaultCore

final class ExchangeTests: XCTestCase {
    private let timestamp: UInt64 = 1_712_345_678_901
    private let sample = Credential(apiKey: "fixture", secret: "synthetic-secret")

    // Known answers computed separately with Python's hmac and hashlib.
    func testKrakenSignsTheExactJSONBodyAndPath() throws {
        let key = Credential(apiKey: "fixture", secret: Data(0..<64).base64EncodedString())
        let request = try Exchange.request(.kraken, credential: key, timestamp: timestamp)
        XCTAssertEqual(request.httpMethod, "POST")
        XCTAssertEqual(request.url?.absoluteString, "https://api.kraken.com/0/private/Balance")
        XCTAssertEqual(request.httpBody, Data(#"{"nonce":1712345678901,"assetVersion":1}"#.utf8))
        XCTAssertEqual(request.value(forHTTPHeaderField: "API-Key"), key.apiKey)
        XCTAssertEqual(request.value(forHTTPHeaderField: "API-Sign"),
                       "n+HinHSvzFE3cxY2oPBhbGO38QGl5gI8quRgnHLcMmwOw3dbHlK9/s43lzE2MVooB2y4OsNBgokR3eMy9mbR/g==")
    }

    func testKrakenNoncesIncreaseEvenWhenTheClockDoesNot() async {
        let clock = Exchange.Nonce()
        let first = await clock.next(timestamp)
        let second = await clock.next(timestamp)
        let third = await clock.next(timestamp - 1_000)
        XCTAssertEqual([first, second, third], [timestamp, timestamp + 1, timestamp + 2])
    }

    func testBinanceSignsOnlyTheBalanceQuery() throws {
        let request = try Exchange.request(.binance, credential: sample, timestamp: timestamp)
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertNil(request.httpBody)
        XCTAssertEqual(request.value(forHTTPHeaderField: "X-MBX-APIKEY"), sample.apiKey)
        XCTAssertEqual(request.url?.absoluteString,
                       "https://api.binance.com/api/v3/account?omitZeroBalances=true&timestamp=1712345678901&signature=" +
                       "3fbf2fcf509277430a691fd2311322a9a598046b662031c02519c6ce3dce7b52")
    }

    func testKuCoinSignsRequestAndPassphraseSeparately() throws {
        let key = Credential(apiKey: sample.apiKey, secret: sample.secret, passphrase: "synthetic-passphrase")
        let request = try Exchange.request(.kucoin, credential: key, timestamp: timestamp)
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertNil(request.httpBody)
        XCTAssertEqual(request.url?.absoluteString, "https://api.kucoin.com/api/v1/accounts")
        XCTAssertEqual(request.value(forHTTPHeaderField: "KC-API-KEY"), key.apiKey)
        XCTAssertEqual(request.value(forHTTPHeaderField: "KC-API-KEY-VERSION"), "2")
        XCTAssertEqual(request.value(forHTTPHeaderField: "KC-API-TIMESTAMP"), "1712345678901")
        XCTAssertEqual(request.value(forHTTPHeaderField: "KC-API-SIGN"), "4FqlNcyPl5DSphiD5y5+uRQnPp4c9vuZDlFm8A0RBjg=")
        XCTAssertEqual(request.value(forHTTPHeaderField: "KC-API-PASSPHRASE"), "aWH6nW60qqIau5Ixj+9pmQDNYO0W9wZzskMM/CYZl0o=")
        let headers = try XCTUnwrap(request.allHTTPHeaderFields)
        for value in headers.values {
            XCTAssertFalse(value.contains(key.secret) || value.contains(key.passphrase))
        }
    }

    func testMalformedCredentialsRejectedBeforeNetworkAndDescriptionsAreRedacted() {
        for invalid in ["", " ", "api\r\nX-Other:value", "a\0b", String(repeating: "a", count: 513)] {
            let key = Credential(apiKey: invalid, secret: sample.secret)
            XCTAssertThrowsError(try Exchange.request(.binance, credential: key, timestamp: timestamp))
        }
        XCTAssertThrowsError(try sample.validate(for: .kraken))
        XCTAssertThrowsError(try sample.validate(for: .kucoin))
        XCTAssertThrowsError(try Credential(apiKey: sample.apiKey, secret: "").validate(for: .binance))
        XCTAssertFalse(String(reflecting: sample).contains(sample.secret))
        XCTAssertTrue(Mirror(reflecting: sample).children.isEmpty)
    }

    func testTransportRejectsRedirectsAndDoesNotPersist() async throws {
        let config = Exchange.configuration()
        XCTAssertNil(config.urlCredentialStorage)
        XCTAssertNil(config.urlCache)
        XCTAssertNil(config.httpCookieStorage)
        XCTAssertFalse(config.httpShouldSetCookies)
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        let request = try Exchange.request(.binance, credential: sample, timestamp: timestamp)
        let url = try XCTUnwrap(request.url)
        let response = try XCTUnwrap(HTTPURLResponse(url: url, statusCode: 307, httpVersion: nil, headerFields: nil))
        let redirect = URLRequest(url: try XCTUnwrap(URL(string: "https://invalid.example/")))
        let result = await Exchange.NoRedirect().urlSession(
            session, task: session.dataTask(with: request),
            willPerformHTTPRedirection: response, newRequest: redirect
        )
        XCTAssertNil(result)
    }

    func testBalancesUseDecimalQuantitiesAndExplicitZeroOnly() throws {
        let kraken = #"{"error":[],"result":{"USD":"0","ETH2.S":"0.000000000000000001","BTC":"-0.2"}}"#
        XCTAssertEqual(try Exchange.decode(.kraken, data: Data(kraken.utf8)), [
            Balance(asset: "BTC", amount: -2 / Decimal(10)),
            Balance(asset: "ETH2.S", amount: Decimal(sign: .plus, exponent: -18, significand: 1))
        ])
        let binance = #"{"accountType":"SPOT","balances":[{"asset":"ETH","free":"0.1","locked":"0.2"}]}"#
        XCTAssertEqual(try Exchange.decode(.binance, data: Data(binance.utf8)),
                       [Balance(asset: "ETH", amount: 3 / Decimal(10))])
        let kucoin = """
            {"code":"200000","data":[
              {"id":"1","type":"trade","currency":"USD","balance":"1.1"},
              {"id":"2","type":"main","currency":"USD","balance":"2.2"},
              {"id":"3","type":"margin","currency":"USD","balance":"100"}]}
            """
        XCTAssertEqual(try Exchange.decode(.kucoin, data: Data(kucoin.utf8)),
                       [Balance(asset: "USD", amount: 33 / Decimal(10))])
    }

    func testRejectsPartialInvalidAndOversizeBalances() {
        for amount in ["", ".", "0.", ".2", "1e4", "1.5 BTC", "−1", "1.2.3", "NaN", "12 ", String(repeating: "9", count: 39)] {
            let body = #"{"error":[],"result":{"USD":"100","BTC":"\#(amount)"}}"#
            XCTAssertThrowsError(try Exchange.decode(.kraken, data: Data(body.utf8)))
        }
        let malformed: [(Venue, String)] = [
            (.kraken, #"{"error":["rejected"],"result":{}}"#),
            (.kraken, #"{"result":{}}"#),
            (.kraken, #"{"error":[],"result":{"USD\nspoof":"1"}}"#),
            (.kraken, #"{"error":[],"result":{"BTC":0}}"#),
            (.binance, #"{"accountType":"SPOT","balances":[{"asset":"BTC","free":"1"}]}"#),
            (.binance, #"{"accountType":"SPOT","balances":[{"asset":"BTC","free":"1","locked":"-1"}]}"#),
            (.binance, #"{"accountType":"SPOT","code":-1,"balances":[]}"#),
            (.binance, #"{"accountType":"SPOT","balances":[{"asset":"A","free":"0","locked":"0"},{"asset":"A","free":"1","locked":"0"}]}"#),
            (.kucoin, #"{"code":"400005","data":[]}"#),
            (.kucoin, #"{"code":"200000","data":[{"id":"1","currency":"USD","type":"unknown","balance":"1"}]}"#),
            (.kucoin, #"{"code":"200000","data":[{"id":"1","currency":"USD","type":"main","balance":"1"},{"id":"1","currency":"USD","type":"trade","balance":"1"}]}"#)
        ]
        for (venue, body) in malformed {
            XCTAssertThrowsError(try Exchange.decode(venue, data: Data(body.utf8)))
        }
        let padded = Data(#"{"error":[],"result":{}}"#.utf8) + Data(repeating: 32, count: 1_048_576)
        XCTAssertThrowsError(try Exchange.decode(.kraken, data: padded))
    }
}
