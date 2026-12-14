import CryptoKit
import Foundation
import XCTest
@testable import VaultCore

final class AdditionalBalancesTests: XCTestCase {
    private let ms: UInt64 = 1_712_345_678_901
    private let fields = ["apiKey": "fixture", "apiSecret": "synthetic-secret"]

    // Independent Python hmac/hashlib known answers for the exact wire formats.
    func testSigningAndDestinations() throws {
        let vectors = [
            ("bitfinex", "margin", "api.bitfinex.com/v2/auth/r/wallets", "bfx-signature",
             "3323c34dd938cc91379a9e592c5c306c44c2c3a25dedbbc6a70f7b3fc3a087e7758b967f107a2a57815c1a4fd8fe6f91"),
            ("btcturk", "spot", "api.btcturk.com/api/v1/users/balances", "X-Signature",
             "H+TDUXSjgJNndhuA6r7oTyHAQO5lyqXjQH/YwFjhfSM="),
            ("bitflyer", "all", "api.bitflyer.com/v1/me/getbalance", "ACCESS-SIGN",
             "2f39be1c9ce35f4e33c3a4cf6a923bf4e986540b796eab5045fc05146cb3e1c9"),
            ("bitvavo", "all", "api.bitvavo.com/v2/balance", "Bitvavo-Access-Signature",
             "0c1dbe5aabf049b9325f24a7ad5fdb1635e1e0e8cd637127c52b5387165c9839"),
            ("poloniex", "spot", "api.poloniex.com/accounts/balances", "signature",
             "Qh53EpGmUHpv8x+b7iX6AvWi/DN8pJMUgpzYITfZY6c="),
            ("poloniex", "futures", "api.poloniex.com/v3/account/balance", "signature",
             "1ta8D8p1NeZkZcMHY5rfa3paRBVzc60cppDpYRq+7Ns="),
            ("kraken", "futures", "futures.kraken.com/derivatives/api/v3/accounts", "Authent",
             "YBhCDOIA6RE16YWpeLkrbW7hyZ1JtE/7OIbYNbjXW4gwrqjPj452wHdRlpQdXbgab2/e0T+72uvsz8rtJPIO8g=="),
            ("kucoin", "all", "api.kucoin.com/api/v1/accounts", "KC-API-SIGN",
             "4FqlNcyPl5DSphiD5y5+uRQnPp4c9vuZDlFm8A0RBjg="),
            ("bybit", "all", "api.bybit.com/v5/account/wallet-balance?accountType=UNIFIED", "X-BAPI-SIGN",
             "72cf2552e519694faa95afd7839b1a445e0a84beee3b87de80b6620f6b40ee86"),
            ("okx", "spot", "openapi.okx.com/api/v5/account/balance", "OK-ACCESS-SIGN",
             "iXLb36Qcj3v4Yq78CawUKnmoaPm8x18/EQVj4icQ298="),
            ("gate", "spot", "api.gateio.ws/api/v4/spot/accounts", "SIGN",
             "a4442f1462f1edb9bdce7e1138e28acc95cd38429e29bf8dfeb4acf230579b6fa57f0ae583c9a2f61650c99bd16e625873885114a49805468d01ff9361b0d954"),
            ("mexc", "futures", "api.mexc.com/api/v1/private/account/assets", "Signature",
             "d5b9003727dd9c8a9afc7b54616716ec0edf8498b00bcbbb6b536a3a36d7286b"),
            ("bitget", "spot", "api.bitget.com/api/v2/spot/account/assets", "ACCESS-SIGN",
             "V7DjwDafpVCwIfvTHlEpgvPNxQWqV8kWZCbaBSTstT0="),
            ("bitget", "futures", "api.bitget.com/api/v2/mix/account/accounts?productType=USDT-FUTURES", "ACCESS-SIGN",
             "FMTwe3xIh5vTiUFpSvDl3SZsimUXpsPAgdGrukSIe5w="),
            ("gemini", "spot", "api.gemini.com/v1/balances", "X-GEMINI-SIGNATURE",
             "25c273c9b8057075fa60e595bcaacde1ad4dbc8069d973c32a42e5827218ea3914be25ebe29e32007f2bd6147289671d")
        ]
        for (venue, type, url, header, signature) in vectors {
            var key = fields
            if venue == "kraken" || venue == "btcturk" { key["apiSecret"] = Data(0..<64).base64EncodedString() }
            if ["kucoin", "bitget", "okx"].contains(venue) { key["passphrase"] = "synthetic-passphrase" }
            if venue == "kucoin" { key["keyVersion"] = "3" }
            let request = try AdditionalBalances.request(venue, type, key, timestamp: ms)
            XCTAssertEqual(request.url?.absoluteString, "https://" + url)
            XCTAssertEqual(request.httpMethod, ["gemini", "bitfinex"].contains(venue) ? "POST" : "GET")
            XCTAssertEqual(request.value(forHTTPHeaderField: header), signature, venue)
            XCTAssertEqual(request.value(forHTTPHeaderField: "Cache-Control"), "no-store")
            for value in try XCTUnwrap(request.allHTTPHeaderFields).values {
                XCTAssertFalse(value.contains(try XCTUnwrap(key["apiSecret"])))
            }
            if venue == "kucoin" {
                XCTAssertEqual(request.value(forHTTPHeaderField: "KC-API-KEY-VERSION"), "3")
                XCTAssertNotEqual(request.value(forHTTPHeaderField: "KC-API-PASSPHRASE"), key["passphrase"])
            }
        }
    }

    func testDirectExchangeAuthorization() throws {
        let luno = try AdditionalBalances.request("luno", "spot", fields, timestamp: ms)
        XCTAssertEqual(luno.url?.absoluteString, "https://api.luno.com/api/1/balance")
        XCTAssertEqual(luno.value(forHTTPHeaderField: "Authorization"),
                       "Basic " + Data("fixture:synthetic-secret".utf8).base64EncodedString())
        let bitso = try AdditionalBalances.request("bitso", "spot", fields, timestamp: ms)
        XCTAssertEqual(bitso.url?.absoluteString, "https://api.bitso.com/v3/balance/")
        let auth = try XCTUnwrap(bitso.value(forHTTPHeaderField: "Authorization"))
        XCTAssertNotNil(auth.wholeMatch(of: /Bitso fixture:1712345678901[0-9]{6}:[a-f0-9]{64}/))
        var key = fields
        key["passphrase"] = "synthetic-memo"
        let bitmart = try AdditionalBalances.request("bitmart", "spot", key, timestamp: ms)
        XCTAssertEqual(bitmart.url?.absoluteString, "https://api-cloud.bitmart.com/spot/v1/wallet")
        XCTAssertEqual(bitmart.value(forHTTPHeaderField: "X-BM-KEY"), "fixture")
        XCTAssertEqual(bitmart.allHTTPHeaderFields?.count, 3)
    }

    func testQuerySignedScopesAndPEMVariants() throws {
        let seed = Curve25519.Signing.PrivateKey()
        let der = Data([0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20]) + seed.rawRepresentation
        let pem = ["-----BEGIN PRIVATE KEY-----", der.base64EncodedString(), "-----END PRIVATE KEY-----"].joined(separator: "\n")
        for (venue, scope, endpoint) in [
            ("binance", "futures", "fapi.binance.com/fapi/v3/balance"),
            ("binance", "coinm_futures", "dapi.binance.com/dapi/v1/balance"),
            ("binance", "margin", "api.binance.com/sapi/v1/margin/account"),
            ("binance", "options", "eapi.binance.com/eapi/v1/marginAccount"),
            ("binance", "spot", "api.binance.com/api/v3/account"),
            ("mexc", "spot", "api.mexc.com/api/v3/account"),
            ("bitrue", "spot", "openapi.bitrue.com/api/v1/account")
        ] {
            if venue != "binance" || scope != "spot" {
                let hmac = try AdditionalBalances.request(venue, scope, fields, timestamp: ms)
                XCTAssertEqual(hmac.url?.absoluteString, "https://" + endpoint +
                    "?timestamp=1712345678901&signature=151d1fb86d139f70d0221eeb20d7ee8c3e75f31d287c879f10a4fa15a749148b")
                XCTAssertEqual(hmac.value(forHTTPHeaderField: venue == "mexc" ? "X-MEXC-APIKEY" : "X-MBX-APIKEY"), "fixture")
            }
            guard venue == "binance" else { continue }
            let key = ["apiKey": "fixture", "privateKey": pem]
            let request = try AdditionalBalances.request(venue, scope + "_ed25519", key, timestamp: ms)
            let query = (scope == "spot" ? "omitZeroBalances=true&" : "") + "timestamp=1712345678901"
            let prefix = "https://" + endpoint + "?" + query + "&signature="
            let url = try XCTUnwrap(request.url?.absoluteString)
            XCTAssertTrue(url.hasPrefix(prefix))
            let encoded = String(url.dropFirst(prefix.count))
            XCTAssertFalse(encoded.contains("+") || encoded.contains("/") || encoded.contains("="))
            let signature = try XCTUnwrap(Data(base64Encoded: XCTUnwrap(encoded.removingPercentEncoding)))
            XCTAssertTrue(seed.publicKey.isValidSignature(signature, for: Data(query.utf8)))
            XCTAssertThrowsError(try AdditionalBalances.request(venue, scope + "_rsa", key, timestamp: ms))
        }
    }

    func testBalanceMeaningForEachScope() throws {
        let wallets = #"[["exchange","BTC",1],["margin","USD",2],["margin","USTF0",3],["funding","EUR",4]]"#
        let rows: [(String, String, String, String, Decimal)] = [
            ("bitfinex", "spot", wallets, "BTC", 1),
            ("bitfinex", "margin", wallets, "USD", 2),
            ("bitfinex", "derivatives", wallets, "USTF0", 3),
            ("bitflyer", "all", #"[{"currency_code":"JPY","amount":125}]"#, "JPY", 125),
            ("bitmart", "spot", #"{"code":1000,"data":{"wallet":[{"id":"BTC","available":"2","frozen":"3"}]}}"#, "BTC", 5),
            ("bitrue", "spot", #"{"balances":[{"asset":"BTC","free":"0.5","locked":"1"}]}"#, "BTC", 1.5),
            ("bitso", "spot", #"{"success":true,"payload":{"balances":[{"currency":"mxn","total":"55"}]}}"#, "MXN", 55),
            ("bitvavo", "all", #"[{"symbol":"EUR","available":"2","inOrder":"5"}]"#, "EUR", 7),
            ("btcturk", "spot", #"{"code":0,"success":true,"data":[{"asset":"TRY","balance":"3,15"}]}"#, "TRY", 3.15),
            ("luno", "spot", #"{"balance":[{"account_id":"1","asset":"ZAR","balance":"1"},{"account_id":"2","asset":"ZAR","balance":"4"}]}"#, "ZAR", 5),
            ("poloniex", "spot", #"[{"accountType":"SPOT","balances":[{"currency":"BTC","available":"-1.2","hold":"1"}]}]"#, "BTC", -0.2),
            ("poloniex", "futures", #"{"code":200,"data":{"details":[{"ccy":"USDT","eq":"6.4"}]}}"#, "USDT", 6.4),
            ("kraken", "futures", #"{"result":"success","accounts":{"cash":{"type":"cashAccount","balances":{"xbt":"1.5"}},"flex":{"type":"multiCollateralMarginAccount","currencies":{"XBT":{"quantity":0.125}}}}}"#, "XBT", 1.625),
            ("kucoin", "all", #"{"code":"200000","data":[{"id":"1","type":"main","currency":"USD","balance":"1"}]}"#, "USD", 1),
            ("binance", "spot_rsa", #"{"accountType":"SPOT","balances":[{"asset":"BTC","free":"1","locked":"2"}]}"#, "BTC", 3),
            ("binance", "futures", #"[{"asset":"USDT","balance":"12","availableBalance":"3"}]"#, "USDT", 12),
            ("binance", "coinm_futures", #"[{"asset":"BTC","balance":"0.123"}]"#, "BTC", 0.123),
            ("binance", "margin", #"{"userAssets":[{"asset":"USDT","netAsset":"-1.2"}]}"#, "USDT", -1.2),
            ("binance", "options", #"{"asset":[{"asset":"USDT","equity":"112"}]}"#, "USDT", 112),
            ("bybit", "spot", #"{"retCode":0,"result":{"list":[{"accountType":"UNIFIED","coin":[{"coin":"BTC","equity":"1.1"}]}]}}"#, "BTC", 1.1),
            ("okx", "futures", #"{"code":"0","data":[{"details":[{"ccy":"ETH","eq":"0.2"}]}]}"#, "ETH", 0.2),
            ("gate", "spot", #"[{"currency":"USD","available":"3","locked":"4"}]"#, "USD", 7),
            ("gate", "margin", #"[{"currency_pair":"ETH_USDT","base":{"currency":"ETH","available":"1","locked":"1","borrowed":"2","interest":"0"},"quote":{"currency":"USDT","available":"3","locked":"4","borrowed":"1","interest":"0.01"}}]"#, "USDT", 5.99),
            ("gate", "futures", #"{"currency":"USDT","total":"55.5"}"#, "USDT", 55.5),
            ("mexc", "spot", #"{"accountType":"SPOT","balances":[{"asset":"BTC","free":"1","locked":"2"}]}"#, "BTC", 3),
            ("mexc", "futures", #"{"success":true,"code":0,"data":[{"currency":"USDT","equity":12.125}]}"#, "USDT", 12.125),
            ("bitget", "spot", #"{"code":"00000","data":[{"coin":"BTC","available":"1","frozen":"0.2","locked":"0.1"}]}"#, "BTC", 1.3),
            ("bitget", "futures", #"{"code":"00000","data":[{"marginCoin":"USDT","accountEquity":"23"}]}"#, "USDT", 23),
            ("gemini", "spot", #"[{"type":"exchange","currency":"USD","amount":"0.11"}]"#, "USD", 0.11)
        ]
        for (venue, type, json, asset, amount) in rows {
            XCTAssertTrue(AdditionalBalances.supports(venue, type))
            XCTAssertEqual(try AdditionalBalances.decode(venue, type, Data(json.utf8)), [Balance(asset: asset, amount: amount)])
            XCTAssertThrowsError(try AdditionalBalances.decode(venue, type, Data("{}".utf8)))
        }
    }

    func testMalformedInputAndResponsesDoNotBecomeValidEmptyBalances() {
        for (venue, scope, key) in [
            ("bybit", "spot", ["apiKey": "header\r\nnonce:bad", "apiSecret": "example"]),
            ("bybit", "futures_rsa", fields), ("kucoin", "all", fields), ("kraken", "futures", fields),
            ("binance", "spot_ed25519", fields), ("bitget", "spot", fields), ("okx", "all", fields),
            ("gate", "spot", ["apiKey": "a", "apiSecret": "a"]),
            ("gate", "spot", ["apiKey": "a", "apiSecret": "b", "subaccount": "c"]),
            ("kraken", "futures/withdraw", fields), ("unknown", "spot", fields)
        ] {
            XCTAssertThrowsError(try AdditionalBalances.request(venue, scope, key, timestamp: ms))
        }
        for (venue, scope, response) in [
            ("bybit", "all", #"{"retCode":0,"result":{"list":[{"accountType":"OTHER","coin":[]}]}}"#),
            ("okx", "all", #"{"code":"500","data":[{"details":[]}]}"#),
            ("gate", "spot", #"[{"currency":"USD\n","available":"1","locked":"0"}]"#),
            ("mexc", "futures", #"{"success":false,"code":0,"data":[]}"#),
            ("kraken", "futures", #"{"result":"success","accounts":{}}"#),
            ("binance", "futures", #"[{"asset":"BTC","balance":"1"},{"asset":"BTC","balance":"2"}]"#),
            ("binance", "futures", #"[{"asset":"BTC","balance":"1.2xyz"}]"#),
            ("bitget", "spot", #"{"code":"00000","data":[{"coin":"BTC","available":"1"}]}"#)
        ] {
            XCTAssertThrowsError(try AdditionalBalances.decode(venue, scope, Data(response.utf8)))
        }
    }
}
