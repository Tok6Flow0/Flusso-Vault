import CryptoKit
import Foundation

/// Local, read-only probes. A credential scope selects a fixed endpoint, never a caller-supplied URL.
public enum AdditionalBalances {
    private typealias Failure = Exchange.Failure

    private enum Read {
        case kraken, kucoin, binanceSpot, usdM, coinM, margin, options, bybit, okx
        case gateSpot, gateMargin, gateFutures, mexcSpot, mexcFutures, bitgetSpot, bitgetFutures, gemini
        case bitfinex, bitflyer, bitmart, bitrue, bitso, bitvavo, btcturk, luno
        case poloniexSpot, poloniexFutures

        init?(_ venue: String, _ type: String) {
            switch (venue, type) {
            case ("kraken", "futures"): self = .kraken
            case ("kucoin", "all"): self = .kucoin
            case ("binance", "spot_rsa"), ("binance", "spot_ed25519"): self = .binanceSpot
            case ("binance", "futures"), ("binance", "futures_rsa"), ("binance", "futures_ed25519"): self = .usdM
            case ("binance", "coinm_futures"), ("binance", "coinm_futures_rsa"), ("binance", "coinm_futures_ed25519"): self = .coinM
            case ("binance", "margin"), ("binance", "margin_rsa"), ("binance", "margin_ed25519"): self = .margin
            case ("binance", "options"), ("binance", "options_rsa"), ("binance", "options_ed25519"): self = .options
            case ("bybit", "all"), ("bybit", "spot"), ("bybit", "futures"), ("bybit", "futures_rsa"): self = .bybit
            case ("okx", "all"), ("okx", "spot"), ("okx", "futures"): self = .okx
            case ("gate", "spot"): self = .gateSpot
            case ("gate", "margin"): self = .gateMargin
            case ("gate", "futures"): self = .gateFutures
            case ("mexc", "spot"): self = .mexcSpot
            case ("mexc", "futures"): self = .mexcFutures
            case ("bitget", "spot"): self = .bitgetSpot
            case ("bitget", "futures"): self = .bitgetFutures
            case ("gemini", "spot"): self = .gemini
            case ("bitfinex", "spot"), ("bitfinex", "margin"), ("bitfinex", "derivatives"): self = .bitfinex
            case ("bitflyer", "all"): self = .bitflyer
            case ("bitmart", "spot"): self = .bitmart
            case ("bitrue", "spot"): self = .bitrue
            case ("bitso", "spot"): self = .bitso
            case ("bitvavo", "all"): self = .bitvavo
            case ("btcturk", "spot"): self = .btcturk
            case ("luno", "spot"): self = .luno
            case ("poloniex", "spot"): self = .poloniexSpot
            case ("poloniex", "futures"): self = .poloniexFutures
            default: return nil
            }
        }
    }

    public static func supports(_ venue: String, _ type: String) -> Bool { Read(venue, type) != nil }

    public static func balances(_ venue: String, _ type: String, _ fields: [String: String]) async throws -> [Balance] {
        let timestamp = await Exchange.nonce.next(UInt64(Date().timeIntervalSince1970 * 1_000))
        let request = try request(venue, type, fields, timestamp: timestamp)
        let data = try await Exchange.send(request)
        guard let rows = try? decode(venue, type, data) else { throw Failure.unavailable }
        return rows
    }

    private static func hex(_ bytes: some Sequence<UInt8>) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    static func request(_ venue: String, _ type: String, _ fields: [String: String], timestamp: UInt64) throws -> URLRequest {
        guard let read = Read(venue, type) else { throw Failure.credential }
        let api = fields["apiKey"] ?? "", secret = fields["apiSecret"] ?? ""
        let pem = fields["privateKey"] ?? "", pass = fields["passphrase"] ?? ""
        let usePEM = type.hasSuffix("_rsa") || type.hasSuffix("_ed25519") || (venue == "bitget" && !pem.isEmpty)
        func valid(_ value: String) -> Bool {
            (1...512).contains(value.utf8.count) && value.utf8.allSatisfy { (33...126).contains($0) }
        }
        // Bitvavo's operator ID is for order changes only.
        guard valid(api), api != secret, read == .bitvavo || (fields["subaccount"] ?? "").isEmpty,
              usePEM ? secret.isEmpty && (1...16_384).contains(pem.utf8.count) : valid(secret) && pem.isEmpty,
              ["kucoin", "okx", "bitget", "bitmart"].contains(venue) ? valid(pass) && pass != secret && pass != api : pass.isEmpty
        else { throw Failure.credential }

        let key = SymmetricKey(data: Data(secret.utf8))
        let ms = String(timestamp), seconds = String(timestamp / 1_000)
        func sign(_ message: String, base64: Bool = false) throws -> String {
            let data = Data(message.utf8)
            if usePEM { return try KeySignature.sign(data, pem: pem, ed25519: type.hasSuffix("_ed25519")) }
            let mac = Data(HMAC<SHA256>.authenticationCode(for: data, using: key))
            return base64 ? mac.base64EncodedString() : hex(mac)
        }
        func get(_ address: String, _ headers: [String: String]) throws -> URLRequest {
            guard let url = URL(string: address) else { throw Failure.unavailable }
            var request = URLRequest(url: url)
            request.allHTTPHeaderFields = headers
            request.setValue("application/json", forHTTPHeaderField: "Accept")
            request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
            return request
        }

        switch read {
        case .kraken:
            guard let raw = Data(base64Encoded: secret), [32, 64].contains(raw.count) else { throw Failure.credential }
            let digest = SHA256.hash(data: Data((ms + "/api/v3/accounts").utf8))
            let mac = HMAC<SHA512>.authenticationCode(for: Data(digest), using: SymmetricKey(data: raw))
            return try get("https://futures.kraken.com/derivatives/api/v3/accounts",
                           ["APIKey": api, "Nonce": ms, "Authent": Data(mac).base64EncodedString()])
        case .kucoin:
            guard let version = fields["keyVersion"], version == "2" || version == "3" else { throw Failure.credential }
            var request = try Exchange.request(.kucoin, credential: Credential(apiKey: api, secret: secret, passphrase: pass),
                                               timestamp: timestamp)
            request.setValue(version, forHTTPHeaderField: "KC-API-KEY-VERSION")
            return request
        case .binanceSpot, .usdM, .coinM, .margin, .options, .mexcSpot, .bitrue:
            let endpoint: String
            switch read {
            case .binanceSpot: endpoint = "https://api.binance.com/api/v3/account"
            case .usdM: endpoint = "https://fapi.binance.com/fapi/v3/balance"
            case .coinM: endpoint = "https://dapi.binance.com/dapi/v1/balance"
            case .margin: endpoint = "https://api.binance.com/sapi/v1/margin/account"
            case .options: endpoint = "https://eapi.binance.com/eapi/v1/marginAccount"
            case .mexcSpot: endpoint = "https://api.mexc.com/api/v3/account"
            case .bitrue: endpoint = "https://openapi.bitrue.com/api/v1/account"
            default: throw Failure.credential
            }
            let query = (read == .binanceSpot ? "omitZeroBalances=true&" : "") + "timestamp=" + ms
            guard let signature = try sign(query).addingPercentEncoding(withAllowedCharacters: .alphanumerics) else {
                throw Failure.credential
            }
            return try get(endpoint + "?" + query + "&signature=" + signature,
                           [read == .mexcSpot ? "X-MEXC-APIKEY" : "X-MBX-APIKEY": api])
        case .bybit:
            let query = "accountType=UNIFIED"
            return try get("https://api.bybit.com/v5/account/wallet-balance?" + query, [
                "X-BAPI-API-KEY": api, "X-BAPI-TIMESTAMP": ms, "X-BAPI-RECV-WINDOW": "5000",
                "X-BAPI-SIGN": sign(ms + api + "5000" + query)
            ])
        case .okx, .bitgetSpot, .bitgetFutures:
            let time: String, path: String
            if read == .okx {
                let formatter = ISO8601DateFormatter()
                formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
                time = formatter.string(from: Date(timeIntervalSince1970: Double(timestamp) / 1_000))
                path = "/api/v5/account/balance"
            } else {
                time = ms
                path = read == .bitgetSpot ? "/api/v2/spot/account/assets" : "/api/v2/mix/account/accounts?productType=USDT-FUTURES"
            }
            let prefix = read == .okx ? "OK-ACCESS-" : "ACCESS-"
            return try get((read == .okx ? "https://openapi.okx.com" : "https://api.bitget.com") + path, [
                prefix + "KEY": api, prefix + "PASSPHRASE": pass, prefix + "TIMESTAMP": time,
                prefix + "SIGN": sign(time + "GET" + path, base64: true)
            ])
        case .gateSpot, .gateMargin, .gateFutures:
            let category = read == .gateSpot ? "spot" : read == .gateMargin ? "margin" : "futures/usdt"
            let path = "/api/v4/" + category + "/accounts"
            let message = ["GET", path, "", hex(SHA512.hash(data: Data())), seconds].joined(separator: "\n")
            let mac = HMAC<SHA512>.authenticationCode(for: Data(message.utf8), using: key)
            return try get("https://api.gateio.ws" + path, ["KEY": api, "Timestamp": seconds, "SIGN": hex(mac)])
        case .mexcFutures:
            return try get("https://api.mexc.com/api/v1/private/account/assets", [
                "ApiKey": api, "Request-Time": ms, "Signature": sign(api + ms)
            ])
        case .bitfinex:
            let path = "/v2/auth/r/wallets"
            let nonce = ms + "000"
            let payload = Data(("/api" + path + nonce + "{}").utf8)
            let mac = HMAC<SHA384>.authenticationCode(for: payload, using: key)
            var request = try get("https://api.bitfinex.com" + path, [
                "bfx-apikey": api, "bfx-nonce": nonce, "bfx-signature": hex(mac), "Content-Type": "application/json"
            ])
            request.httpMethod = "POST"
            request.httpBody = Data("{}".utf8)
            return request
        case .bitflyer:
            let path = "/v1/me/getbalance"
            return try get("https://api.bitflyer.com" + path, [
                "ACCESS-KEY": api, "ACCESS-TIMESTAMP": ms, "ACCESS-SIGN": sign(ms + "GET" + path)
            ])
        case .bitmart:
            // BitMart's KEYED wallet endpoint accepts the API key alone.
            return try get("https://api-cloud.bitmart.com/spot/v1/wallet", ["X-BM-KEY": api])
        case .bitso:
            let nonce = ms + String(Int.random(in: 100_000...999_999))
            let path = "/v3/balance/"
            let auth = "Bitso " + api + ":" + nonce + ":" + (try sign(nonce + "GET" + path))
            return try get("https://api.bitso.com" + path, ["Authorization": auth])
        case .bitvavo:
            let path = "/v2/balance"
            return try get("https://api.bitvavo.com" + path, [
                "Bitvavo-Access-Key": api, "Bitvavo-Access-Timestamp": ms, "Bitvavo-Access-Signature": sign(ms + "GET" + path)
            ])
        case .btcturk:
            guard let raw = Data(base64Encoded: secret), raw.count >= 16 else { throw Failure.credential }
            let mac = HMAC<SHA256>.authenticationCode(for: Data((api + ms).utf8), using: SymmetricKey(data: raw))
            return try get("https://api.btcturk.com/api/v1/users/balances", [
                "X-PCK": api, "X-Stamp": ms, "X-Signature": Data(mac).base64EncodedString()
            ])
        case .luno:
            // Luno requires the key ID and secret directly via HTTPS Basic auth.
            guard !api.contains(":") else { throw Failure.credential }
            let basic = Data((api + ":" + secret).utf8).base64EncodedString()
            return try get("https://api.luno.com/api/1/balance", ["Authorization": "Basic " + basic])
        case .poloniexSpot, .poloniexFutures:
            let path = read == .poloniexSpot ? "/accounts/balances" : "/v3/account/balance"
            let message = "GET\n" + path + "\nsignTimestamp=" + ms
            return try get("https://api.poloniex.com" + path, [
                "key": api, "signTimestamp": ms, "signatureMethod": "HmacSHA256",
                "signatureVersion": "2", "signature": sign(message, base64: true)
            ])
        case .gemini:
            let payload = Data(#"{"request":"/v1/balances","nonce":\#(seconds)}"#.utf8).base64EncodedString()
            let mac = HMAC<SHA384>.authenticationCode(for: Data(payload.utf8), using: key)
            var request = try get("https://api.gemini.com/v1/balances", [
                "X-GEMINI-APIKEY": api, "X-GEMINI-PAYLOAD": payload, "X-GEMINI-SIGNATURE": hex(mac),
                "Content-Type": "text/plain"
            ])
            request.httpMethod = "POST"
            return request
        }
    }

    // Kraken and MEXC use both JSON numbers and decimal strings. Never bridge via Double.
    private struct Amount: Decodable {
        let value: Decimal
        init(from decoder: Decoder) throws {
            let field = try decoder.singleValueContainer()
            if let text = try? field.decode(String.self) {
                value = try Exchange.quantity(text, signed: true)
            } else {
                value = try field.decode(Decimal.self)
                guard value.isFinite else { throw Failure.unavailable }
            }
        }
    }

    static func decode(_ venue: String, _ type: String, _ data: Data) throws -> [Balance] {
        guard let read = Read(venue, type), data.count <= 1_048_576 else { throw Failure.unavailable }
        let decoder = JSONDecoder()
        var totals: [String: Decimal] = [:]
        func record(_ asset: String, _ amount: Decimal, combine: Bool = false) throws {
            guard asset.utf8.count <= 48, asset.wholeMatch(of: /[\p{L}0-9][\p{L}0-9._-]*/) != nil,
                  combine || totals[asset] == nil else { throw Failure.unavailable }
            totals[asset] = try Exchange.add(totals[asset, default: 0], amount)
        }
        func net(_ text: String) throws -> Decimal { try Exchange.quantity(text, signed: true) }

        switch read {
        case .kraken:
            struct Reply: Decodable {
                struct Wallet: Decodable {
                    struct Currency: Decodable { let quantity: Amount }
                    let type: String
                    let balances: [String: Amount]?
                    let currencies: [String: Currency]?
                }
                let result: String
                let accounts: [String: Wallet]
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.result == "success", !response.accounts.isEmpty else { throw Failure.unavailable }
            for wallet in response.accounts.values {
                switch wallet.type {
                case "cashAccount", "marginAccount":
                    guard let rows = wallet.balances else { throw Failure.unavailable }
                    for (asset, amount) in rows { try record(asset.uppercased(), amount.value, combine: true) }
                case "multiCollateralMarginAccount":
                    guard let rows = wallet.currencies else { throw Failure.unavailable }
                    for (asset, row) in rows { try record(asset.uppercased(), row.quantity.value, combine: true) }
                default: throw Failure.unavailable
                }
            }
        case .kucoin: return try Exchange.decode(.kucoin, data: data)
        case .binanceSpot, .mexcSpot: return try Exchange.decode(.binance, data: data)
        case .usdM, .coinM:
            struct Row: Decodable { let asset, balance: String }
            for row in try decoder.decode([Row].self, from: data) { try record(row.asset, net(row.balance)) }
        case .margin:
            struct Reply: Decodable {
                struct Row: Decodable { let asset, netAsset: String }
                let userAssets: [Row]
                let code: Int?
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.code == nil else { throw Failure.unavailable }
            for row in response.userAssets { try record(row.asset, net(row.netAsset)) }
        case .options:
            struct Reply: Decodable {
                struct Row: Decodable { let asset, equity: String }
                let asset: [Row]
                let code: Int?
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.code == nil else { throw Failure.unavailable }
            for row in response.asset { try record(row.asset, net(row.equity)) }
        case .bybit:
            struct Reply: Decodable {
                struct Row: Decodable { let coin, equity: String }
                struct Wallet: Decodable { let accountType: String; let coin: [Row] }
                struct Result: Decodable { let list: [Wallet] }
                let retCode: Int
                let result: Result
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.retCode == 0, response.result.list.count == 1,
                  let wallet = response.result.list.first, wallet.accountType == "UNIFIED" else { throw Failure.unavailable }
            for row in wallet.coin { try record(row.coin, net(row.equity)) }
        case .okx:
            struct Reply: Decodable {
                struct Row: Decodable { let ccy, eq: String }
                struct Account: Decodable { let details: [Row] }
                let code: String
                let data: [Account]
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.code == "0", response.data.count == 1, let account = response.data.first else {
                throw Failure.unavailable
            }
            for row in account.details { try record(row.ccy, net(row.eq)) }
        case .gateSpot:
            struct Row: Decodable { let currency, available, locked: String }
            for row in try decoder.decode([Row].self, from: data) {
                try record(row.currency, Exchange.add(Exchange.quantity(row.available), Exchange.quantity(row.locked)))
            }
        case .gateMargin:
            struct Pair: Decodable {
                struct Row: Decodable { let currency, available, locked, borrowed, interest: String }
                let currency_pair: String
                let base, quote: Row
            }
            var seen = Set<String>()
            for pair in try decoder.decode([Pair].self, from: data) {
                guard pair.currency_pair == pair.base.currency + "_" + pair.quote.currency,
                      seen.insert(pair.currency_pair).inserted else { throw Failure.unavailable }
                for row in [pair.base, pair.quote] {
                    let funds = try Exchange.add(Exchange.quantity(row.available), Exchange.quantity(row.locked))
                    let debt = try Exchange.add(Exchange.quantity(row.borrowed), Exchange.quantity(row.interest))
                    try record(row.currency, Exchange.add(funds, -debt), combine: true)
                }
            }
        case .gateFutures:
            struct Reply: Decodable { let currency, total: String }
            let account = try decoder.decode(Reply.self, from: data)
            guard account.currency == "USDT" else { throw Failure.unavailable }
            try record(account.currency, net(account.total))
        case .mexcFutures:
            struct Reply: Decodable {
                struct Row: Decodable { let currency: String; let equity: Amount }
                let success: Bool
                let code: Int
                let data: [Row]
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.success, response.code == 0 else { throw Failure.unavailable }
            for row in response.data { try record(row.currency, row.equity.value) }
        case .bitgetSpot:
            struct Reply: Decodable {
                struct Row: Decodable { let coin, available, frozen, locked: String }
                let code: String
                let data: [Row]
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.code == "00000" else { throw Failure.unavailable }
            for row in response.data {
                let held = try Exchange.add(Exchange.quantity(row.frozen), Exchange.quantity(row.locked))
                try record(row.coin, Exchange.add(Exchange.quantity(row.available), held))
            }
        case .bitgetFutures:
            struct Reply: Decodable {
                struct Row: Decodable { let marginCoin, accountEquity: String }
                let code: String
                let data: [Row]
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.code == "00000" else { throw Failure.unavailable }
            for row in response.data { try record(row.marginCoin, net(row.accountEquity)) }
        case .gemini:
            struct Row: Decodable { let type, currency, amount: String }
            for row in try decoder.decode([Row].self, from: data) {
                guard row.type == "exchange" else { throw Failure.unavailable }
                try record(row.currency, net(row.amount))
            }
        case .bitfinex:
            struct Wallet: Decodable {
                let kind, asset: String
                let amount: Amount
                init(from decoder: Decoder) throws {
                    var row = try decoder.unkeyedContainer()
                    kind = try row.decode(String.self)
                    asset = try row.decode(String.self)
                    amount = try row.decode(Amount.self)
                }
            }
            for wallet in try decoder.decode([Wallet].self, from: data) {
                // Bitfinex identifies derivatives collateral by its F0 suffix inside the margin wallet.
                let scope: String
                switch wallet.kind {
                case "exchange": scope = "spot"
                case "funding": continue
                case "margin": scope = wallet.asset.hasSuffix("F0") ? "derivatives" : "margin"
                default: throw Failure.unavailable
                }
                if scope == type { try record(wallet.asset, wallet.amount.value) }
            }
        case .bitflyer:
            struct Row: Decodable { let currency_code: String; let amount: Amount }
            for row in try decoder.decode([Row].self, from: data) { try record(row.currency_code, row.amount.value) }
        case .bitmart:
            struct Reply: Decodable {
                struct Row: Decodable { let id, available, frozen: String }
                struct Body: Decodable { let wallet: [Row] }
                let code: Int
                let data: Body
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.code == 1000 else { throw Failure.unavailable }
            for row in response.data.wallet {
                try record(row.id, Exchange.add(Exchange.quantity(row.available), Exchange.quantity(row.frozen)))
            }
        case .bitrue:
            struct Reply: Decodable {
                struct Row: Decodable { let asset, free, locked: String }
                let code: Int?
                let balances: [Row]
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.code == nil else { throw Failure.unavailable }
            for row in response.balances {
                try record(row.asset, Exchange.add(Exchange.quantity(row.free), Exchange.quantity(row.locked)))
            }
        case .bitso:
            struct Reply: Decodable {
                struct Row: Decodable { let currency, total: String }
                struct Body: Decodable { let balances: [Row] }
                let success: Bool
                let payload: Body
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.success else { throw Failure.unavailable }
            for row in response.payload.balances { try record(row.currency.uppercased(), net(row.total)) }
        case .bitvavo:
            struct Row: Decodable { let symbol, available, inOrder: String }
            for row in try decoder.decode([Row].self, from: data) {
                try record(row.symbol, Exchange.add(Exchange.quantity(row.available), Exchange.quantity(row.inOrder)))
            }
        case .btcturk:
            struct Reply: Decodable {
                struct Row: Decodable { let asset, balance: String }
                let code: Int
                let success: Bool
                let data: [Row]
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.success, response.code == 0 else { throw Failure.unavailable }
            for row in response.data {
                try record(row.asset, net(row.balance.replacingOccurrences(of: ",", with: ".")))
            }
        case .luno:
            struct Reply: Decodable {
                struct Row: Decodable { let account_id, asset, balance: String }
                let balance: [Row]
            }
            var ids = Set<String>()
            for row in try decoder.decode(Reply.self, from: data).balance {
                guard !row.account_id.isEmpty, ids.insert(row.account_id).inserted else { throw Failure.unavailable }
                try record(row.asset, net(row.balance), combine: true)
            }
        case .poloniexSpot:
            struct Account: Decodable {
                struct Row: Decodable { let currency, available, hold: String }
                let accountType: String
                let balances: [Row]
            }
            let accounts = try decoder.decode([Account].self, from: data)
            guard accounts.count == 1, let account = accounts.first, account.accountType == "SPOT" else {
                throw Failure.unavailable
            }
            for row in account.balances {
                try record(row.currency, Exchange.add(net(row.available), Exchange.quantity(row.hold)))
            }
        case .poloniexFutures:
            struct Reply: Decodable {
                struct Row: Decodable { let ccy, eq: String }
                struct Account: Decodable { let details: [Row] }
                let code: Int
                let data: Account
            }
            let response = try decoder.decode(Reply.self, from: data)
            guard response.code == 200 else { throw Failure.unavailable }
            for row in response.data.details { try record(row.ccy, net(row.eq)) }
        }
        return totals.compactMap { asset, amount in
            amount == 0 ? nil : Balance(asset: asset, amount: amount)
        }.sorted { $0.asset < $1.asset }
    }
}
