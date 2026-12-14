import CryptoKit
import Foundation

public struct KeyField: Hashable, Sendable {
    public let id: String
    public let label: String
    public let optional: Bool

    fileprivate init(_ id: String, _ label: String, optional: Bool = false) {
        self.id = id
        self.label = label
        self.optional = optional
    }
}

public struct KeyScope: Identifiable, Hashable, Sendable {
    public let id: String
    public let label: String
    public let fields: [KeyField]
    private let tron: Bool

    fileprivate init(_ id: String, _ label: String, _ fields: [KeyField], tron: Bool = false) {
        self.id = id
        self.label = label
        self.fields = fields
        self.tron = tron
    }

    /// A wallet entry holds one public address. Never accept a recovery phrase or a signing key.
    public func acceptsAddress(_ text: String) -> Bool {
        guard id == "wallet" else { return false }
        if !tron {
            return text.utf8.count == 42 && text.hasPrefix("0x")
                && text.dropFirst(2).allSatisfy { $0.isASCII && $0.isHexDigit }
                && text.dropFirst(2).contains { $0 != "0" }
        }

        // TRON addresses contain a network byte, 20 address bytes and a Base58Check checksum.
        guard text.utf8.count == 34, text.hasPrefix("T") else { return false }
        let alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".utf8)
        var bytes = [UInt8](repeating: 0, count: 25)
        for byte in text.utf8 {
            guard var carry = alphabet.firstIndex(of: byte) else { return false }
            for i in bytes.indices.reversed() {
                carry += 58 * Int(bytes[i])
                bytes[i] = UInt8(truncatingIfNeeded: carry)
                carry >>= 8
            }
            guard carry == 0 else { return false }
        }
        let hash = SHA256.hash(data: Data(bytes.prefix(21)))
        return bytes[0] == 0x41 && bytes[1...20].contains { $0 != 0 }
            && bytes.suffix(4).elementsEqual(SHA256.hash(data: Data(hash)).prefix(4))
    }
}

/// A local form describes what can be saved. Reads and signing have their own allowlists.
public struct Provider: Identifiable, Hashable, Sendable {
    public let id: String
    public let name: String
    public let scopes: [KeyScope]
    public let docs: URL?
    public let category: String

    private init(_ id: String, _ name: String, _ category: String, _ help: String, _ scopes: [KeyScope] = []) {
        self.id = id
        self.name = name
        self.category = category
        self.docs = URL(string: help)
        self.scopes = scopes
    }

    public static let all: [Provider] = {
        let key = KeyField("apiKey", "API key")
        let secret = KeyField("apiSecret", "API secret")
        let access = KeyField("apiKey", "Access key")
        let secretKey = KeyField("apiSecret", "Secret key")
        let apiID = KeyField("apiKey", "API key ID")
        let account = KeyField("subaccount", "Account ID", optional: true)
        let passphrase = KeyField("passphrase", "Passphrase")
        let clientID = KeyField("apiKey", "OAuth client ID")
        let clientSecret = KeyField("apiSecret", "OAuth client secret")
        let token = KeyField("passphrase", "Access token")
        let refresh = KeyField("privateKey", "OAuth refresh token", optional: true)
        let rsa = KeyField("privateKey", "RSA API private key (PEM)")
        let pair = [key, secret]
        let wallet = [KeyScope("wallet", "Public address", [.init("apiKey", "Public EVM address (0x…)")])]
        let tron = [KeyScope("wallet", "Public address", [.init("apiKey", "Public TRON address")], tron: true)]
        func unified(_ fields: [KeyField]) -> [KeyScope] { [.init("all", "Unified account", fields)] }
        func spot(_ fields: [KeyField]) -> [KeyScope] { [.init("spot", "Spot", fields)] }
        func markets(_ fields: [KeyField], futures: String = "Futures") -> [KeyScope] {
            spot(fields) + [.init("futures", futures, fields)]
        }
        let binance = [("spot", "Spot"), ("futures", "USDⓈ-M futures"), ("coinm_futures", "COIN-M futures"),
                       ("margin", "Margin"), ("options", "Options")].flatMap { id, label -> [KeyScope] in
            [.init(id, label + " · HMAC", [key, .init("apiSecret", "HMAC API secret")]),
             .init(id + "_rsa", label + " · RSA", [key, rsa]),
             .init(id + "_ed25519", label + " · Ed25519", [key, .init("privateKey", "Ed25519 API private key (PEM)")])]
        }
        let okx = [key, secretKey, passphrase]
        let bybit = [key, KeyField("apiSecret", "HMAC API secret")]

        return [
            Provider("alpaca", "Alpaca", "brokerage", "https://docs.alpaca.markets/us/docs/using-oauth2-and-trading-api", unified([apiID, secretKey])),
            Provider("augur", "Augur", "prediction", "https://www.augur.net/faq/"),
            Provider("betdaq", "Betdaq", "prediction", "https://api.betdaq.com/v2.0/docs/intro.aspx",
                     unified([.init("apiKey", "Username"), .init("apiSecret", "Account password")])),
            Provider("betfair", "Betfair Exchange", "prediction", "https://developer.betfair.com/exchange-api/",
                     unified([.init("apiKey", "Application key"), .init("apiSecret", "Username"), .init("passphrase", "Account password")])),
            Provider("binance", "Binance", "crypto", "https://developers.binance.com/en/docs/products/spot/rest-api", binance),
            Provider("binance_wallet", "Binance Wallet", "wallet", "https://www.binance.com/en/web3wallet", wallet),
            Provider("bitfinex", "Bitfinex", "crypto", "https://docs.bitfinex.com/docs/rest-auth",
                     spot(pair) + [.init("margin", "Margin", pair), .init("derivatives", "Derivatives", pair)]),
            Provider("bitflyer", "bitFlyer", "crypto", "https://lightning.bitflyer.com/docs/api", unified(pair)),
            Provider("bitget", "Bitget", "crypto", "https://www.bitget.com/api-doc/uta/guide",
                     markets([key, .init("apiSecret", "HMAC secret", optional: true),
                              .init("privateKey", "RSA API private key (PEM)", optional: true), passphrase])),
            Provider("bitget_wallet", "Bitget Wallet", "wallet", "https://web3.bitget.com/en/docs/resource/guide/web-dapp", wallet),
            Provider("bithumb", "Bithumb", "crypto", "https://apidocs.bithumb.com/", unified([access, secretKey])),
            Provider("bitmart", "BitMart", "crypto", "https://developer-pro.bitmart.com/en/spot/",
                     spot(pair + [.init("passphrase", "Memo or passphrase")])),
            Provider("bitmex", "BitMEX", "crypto", "https://www.bitmex.com/app/apiOverview", [.init("futures", "Futures", pair)]),
            Provider("bitrue", "Bitrue", "crypto", "https://www.bitrue.com/api_docs_includes_file/spot/index.html",
                     markets(pair, futures: "USDT/USDC futures")),
            Provider("bitso", "Bitso", "crypto", "https://docs.bitso.com/bitso-api/docs/api-overview", spot(pair)),
            Provider("bitstamp", "Bitstamp", "crypto", "https://www.bitstamp.net/api/",
                     markets(pair + [.init("subaccount", "Subaccount ID", optional: true)], futures: "Perpetuals")),
            Provider("bitvavo", "Bitvavo", "crypto", "https://docs.bitvavo.com/docs/rest-api/introduction/",
                     unified(pair + [.init("subaccount", "Operator ID", optional: true)])),
            Provider("brave_wallet", "Brave Wallet", "wallet", "https://wallet-docs.brave.com/provider-objects/", wallet),
            Provider("btcturk", "BTCTurk", "crypto", "https://docs.btcturk.com/",
                     spot([.init("apiKey", "Public key"), .init("apiSecret", "API private key")])),
            Provider("bybit", "Bybit", "crypto", "https://bybit-exchange.github.io/docs/v5/broker/api-broker/guidance",
                     [.init("all", "Unified account · HMAC", bybit), .init("futures", "Futures · HMAC", bybit),
                      .init("spot", "Spot · HMAC", bybit), .init("futures_rsa", "Futures · RSA", [key, rsa])]),
            Provider("capital", "Capital.com", "brokerage", "https://open-api.capital.com/",
                     unified([key, .init("subaccount", "Login identifier"), .init("apiSecret", "Custom API password")])),
            Provider("schwab", "Charles Schwab", "brokerage", "https://developer.schwab.com/user-guides/get-started/authenticate-with-oauth"),
            Provider("coinbase", "Coinbase", "crypto", "https://docs.cdp.coinbase.com/coinbase-app/advanced-trade-apis/rest-api",
                     [.init("api", "Advanced Trade", [.init("apiKey", "API key name"), .init("privateKey", "API private key (PEM)")])]),
            Provider("coinbase_wallet", "Coinbase Wallet", "wallet", "https://www.coinbase.com/wallet/downloads", wallet),
            Provider("coinex", "CoinEx", "crypto", "https://www.coinex.com/en/announcements/detail/53539656293908"),
            Provider("cryptocom", "Crypto.com", "crypto", "https://exchange-developer.crypto.com/exchange/v1", unified(pair)),
            Provider("deribit", "Deribit", "crypto", "https://docs.deribit.com/articles/authentication",
                     unified([.init("apiKey", "Client ID"), .init("apiSecret", "Client secret")])),
            Provider("ellipal", "ELLIPAL", "wallet", "https://github.com/ELLIPAL/air-gapped_qrcode_data_format", wallet),
            Provider("ecb", "European Central Bank", "other", "https://data.ecb.europa.eu/help/api/overview"),
            Provider("exodus", "Exodus", "wallet", "https://www.exodus.com/support/en/articles/8598807-getting-started-with-exodus-web3-wallet", wallet),
            Provider("fyers", "FYERS", "brokerage", "https://support.fyers.in/portal/en/kb/fyers-api-integrations/fyers-api/api-v3",
                     [.init("oauth", "OAuth", [.init("apiKey", "App ID"), .init("apiSecret", "App secret"), token])]),
            Provider("gate", "Gate", "crypto", "https://www.gate.com/docs/developers/apiv4/en/",
                     markets([key, secretKey]) + [.init("margin", "Margin", [key, secretKey])]),
            Provider("gemini", "Gemini", "crypto", "https://developer.gemini.com/authentication/oauth", spot(pair)),
            Provider("gnosis", "Gnosis", "other", "https://docs.gnosischain.com/"),
            Provider("htx", "HTX", "crypto", "https://www.htx.com/en-us/opend/newApiPages/", spot([access, secretKey])),
            Provider("ig", "IG", "brokerage", "https://labs.ig.com/rest-trading-api-guide.html",
                     [.init("cfd", "CFD", [key, .init("apiSecret", "Account password"), .init("subaccount", "Username or identifier")])]),
            Provider("ibkr", "Interactive Brokers", "brokerage", "https://www.interactivebrokers.com/docs/web-api/",
                     [.init("brokerage", "Brokerage", [.init("apiKey", "OAuth consumer key"), .init("apiSecret", "OAuth access token"),
                         .init("passphrase", "Live session token"), .init("subaccount", "Account ID"),
                         .init("privateKey", "API signing and encryption keys", optional: true)])]),
            Provider("kalshi", "Kalshi", "prediction", "https://docs.kalshi.com/getting_started/quick_start_authenticated_requests",
                     [.init("api", "Trading API", [apiID, rsa])]),
            Provider("keystone", "Keystone", "wallet", "https://github.com/KeystoneHQ/Keystone-developer-hub/blob/main/Integration_guide.md", wallet),
            Provider("kraken", "Kraken", "crypto", "https://docs.kraken.com/", markets([key, .init("apiSecret", "API private key")])),
            Provider("kucoin", "KuCoin", "crypto", "https://www.kucoin.com/docs-new",
                     unified(pair + [.init("passphrase", "API passphrase"), .init("keyVersion", "API key version")])),
            Provider("ledger", "Ledger", "wallet", "https://developers.ledger.com/docs/ledger-wallet-provider/api-reference", wallet),
            Provider("luno", "Luno", "crypto", "https://www.luno.com/en/developers/api", spot([apiID, .init("apiSecret", "API key secret")])),
            Provider("manifold", "Manifold", "prediction", "https://docs.manifold.markets/api"),
            Provider("matchbook", "Matchbook", "prediction", "https://developers.matchbook.com/docs/getting-started",
                     unified([.init("apiKey", "Username"), .init("apiSecret", "Password"), .init("passphrase", "MFA code", optional: true)])),
            Provider("metamask", "MetaMask", "wallet", "https://support.metamask.io/start/getting-started-with-metamask/"),
            Provider("metatrader5", "MetaTrader 5", "other", "https://www.metatrader5.com/en/trading-platform"),
            Provider("mexc", "MEXC", "crypto", "https://mexcdevelop.github.io/apidocs/", markets([access, secretKey])),
            Provider("ninjatrader", "NinjaTrader", "brokerage", "https://docs.ninjatrader.com/api/oauth",
                     [.init("oauth", "OAuth", [token, refresh, .init("apiKey", "OAuth client ID", optional: true),
                         .init("apiSecret", "OAuth client secret", optional: true), account])]),
            Provider("oanda", "OANDA", "brokerage", "https://developer.oanda.com/docs/jp/v1/auth/",
                     [.init("access_token", "Personal access", [.init("apiKey", "Personal access token")])]),
            Provider("okx", "OKX", "crypto", "https://www.okx.com/docs-v5/en/", unified(okx) + markets(okx)),
            Provider("okx_wallet", "OKX Wallet", "wallet", "https://web3.okx.com/onchainos/dev-docs/wallet/dapp-connect/okx-wallet-integration-introduction", wallet),
            Provider("omen", "Omen", "prediction", "https://omen.eth.limo/", wallet),
            Provider("onekey", "OneKey", "wallet", "https://developer.onekey.so/en/connect-to-software/provider/", wallet),
            Provider("phantom", "Phantom", "wallet", "https://docs.phantom.com/sdks/browser-sdk/connect", wallet),
            Provider("phemex", "Phemex", "crypto", "https://phemex-docs.github.io/", spot(pair)),
            Provider("pinnacle", "Pinnacle", "prediction", "https://pinnacleapi.github.io/",
                     unified([.init("apiKey", "API username"), .init("apiSecret", "API password")])),
            Provider("plotx", "PlotX", "prediction", "https://docs.plotx.io/"),
            Provider("polkamarkets", "Polkamarkets", "prediction", "https://help.polkamarkets.com/developers/polkamarkets-protocol-for-developers", wallet),
            Provider("poloniex", "Poloniex", "crypto", "https://api-docs.poloniex.com/", markets(pair)),
            Provider("polymarket", "Polymarket", "prediction", "https://docs.polymarket.com/trading/session-keys"),
            Provider("predictit", "PredictIt", "prediction", "https://www.predictit.org/api/marketdata/all/"),
            Provider("prophetx", "Prophet X", "prediction", "https://docs.prophetx.co/docs/integration",
                     [.init("prediction", "Trading API", [access, secretKey])]),
            Provider("pu_prime", "PU Prime", "brokerage", "https://www.puprimepartners.com/apis/"),
            Provider("rabby", "Rabby", "wallet", "https://rabby.io/docs/integrating-rabby-wallet", wallet),
            Provider("rainbow", "Rainbow", "wallet", "https://rainbow.me/en-us/support/app/connect-to-a-website-or-app", wallet),
            Provider("safepal", "SafePal", "wallet", "https://devdocs.safepal.com/Connect-wallet/Web/ethereum.html", wallet),
            Provider("saxo", "Saxo", "brokerage", "https://www.developer.saxo/openapi/learn/oauth-authorization-code-grant",
                     [.init("oauth", "OAuth", [clientID, clientSecret, .init("passphrase", "Access token", optional: true), refresh,
                         .init("subaccount", "Saxo account key", optional: true)])]),
            Provider("smarkets", "Smarkets", "prediction", "https://docs.smarkets.com/",
                     unified([.init("apiKey", "Username or email"), .init("apiSecret", "Account password"),
                              .init("passphrase", "TOTP code", optional: true)])),
            Provider("tinkoff", "T-Invest", "brokerage", "https://developer.tbank.ru/invest/api",
                     unified([.init("apiKey", "API token"), account])),
            Provider("tangem", "Tangem", "wallet", "https://tangem.com/en-GB/help-center/tangem-dapps/", wallet),
            Provider("tastytrade", "tastytrade", "brokerage", "https://developer.tastytrade.com/docs/authentication/oauth2/",
                     [.init("oauth", "OAuth", [clientID, clientSecret, .init("privateKey", "OAuth refresh token")])]),
            Provider("thales", "Thales", "prediction", "https://docs.overtime.io/overtime-v2-integration/overtime-v2-markets-protected", wallet),
            Provider("tokenpocket", "TokenPocket", "wallet", "https://help.tokenpocket.pro/developer-en/extension-wallet/api-reference/ethereum-provider-api", wallet),
            Provider("topstep", "Topstep", "propfirm", "https://gateway.docs.projectx.com/docs/intro",
                     [.init("api_key", "TopstepX", [.init("apiKey", "TopstepX username"), .init("apiSecret", "API key")])]),
            Provider("tradestation", "TradeStation", "brokerage", "https://api.tradestation.com/docs/specification/"),
            Provider("tradier", "Tradier", "brokerage", "https://docs.tradier.com/docs/authentication",
                     [.init("access_token", "Personal access", [.init("apiKey", "Personal API access token")])]),
            Provider("tradovate", "Tradovate", "brokerage", "https://docs.ninjatrader.com/api/oauth",
                     [.init("oauth", "OAuth", [clientID, clientSecret, token, refresh, account])]),
            Provider("trezor", "Trezor", "wallet", "https://connect.trezor.io/9/methods/ethereum/ethereumGetAddress/", wallet),
            Provider("tronlink", "TronLink", "wallet", "https://docs.tronlink.org/dapp/getting-started/", tron),
            Provider("trust", "Trust Wallet", "wallet", "https://developer.trustwallet.com/developer/develop-for-trust/browser-extension/evm", wallet),
            Provider("upbit", "Upbit", "crypto", "https://global-docs.upbit.com/", spot([access, secretKey])),
            Provider("upstox", "Upstox", "brokerage", "https://upstox.com/developer/api-documentation/authorize/",
                     [.init("oauth", "OAuth", [token])]),
            Provider("vantage", "Vantage", "brokerage", "https://connect.vantagemarkets.co.uk/trading-solutions/api-solutions/"),
            Provider("vest", "Vest", "crypto", "https://docs.vestmarkets.com/vest-api",
                     [.init("futures", "Perpetuals", [key, .init("apiSecret", "Delegated API signing key"),
                         .init("passphrase", "Public account address"), .init("subaccount", "Account group", optional: true)])]),
            Provider("zerion", "Zerion", "wallet", "https://github.com/zeriontech/zerion-wallet-extension", wallet),
            Provider("zerodha", "Zerodha", "brokerage", "https://www.kite.trade/docs/connect/v3/user/")
        ]
    }()
}
