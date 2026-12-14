import CryptoKit
import Foundation

public enum Venue: String, Codable, CaseIterable, Sendable {
    case kraken, binance, kucoin

    public var title: String {
        switch self {
        case .kraken: "Kraken"
        case .binance: "Binance"
        case .kucoin: "KuCoin"
        }
    }
}

public struct Credential: Codable, Sendable, CustomStringConvertible, CustomReflectable {
    public let apiKey, secret, passphrase: String

    public init(apiKey: String, secret: String, passphrase: String = "") {
        self.apiKey = apiKey
        self.secret = secret
        self.passphrase = passphrase
    }

    public var description: String { "Credential(locked)" }
    public var customMirror: Mirror { Mirror(self, children: [:]) }

    public func validate(for venue: Venue) throws {
        func valid(_ text: String) -> Bool {
            (1...512).contains(text.utf8.count) && text.utf8.allSatisfy { (33...126).contains($0) }
        }
        guard valid(apiKey), valid(secret), apiKey != secret, venue == .kucoin ? valid(passphrase) : passphrase.isEmpty else {
            throw Exchange.Failure.credential
        }
        if venue == .kraken, Data(base64Encoded: secret)?.count != 64 {
            throw Exchange.Failure.credential
        }
    }
}

public struct Balance: Sendable, Equatable {
    public let asset: String
    public let amount: Decimal

    public init(asset: String, amount: Decimal) {
        self.asset = asset
        self.amount = amount
    }
}

public enum Exchange {
    public enum Failure: Error { case credential, unavailable, permissions }

    // Keep both the destination and the signed operation local and fixed.
    public static func balances(_ venue: Venue, credential: Credential) async throws -> [Balance] {
        let clock = UInt64(Date().timeIntervalSince1970 * 1_000)
        let timestamp = venue == .kraken ? await nonce.next(clock) : clock
        let request = try request(venue, credential: credential, timestamp: timestamp)
        return try decode(venue, data: await send(request))
    }

    public static func verifyKraken(_ credential: Credential, trading: Bool) async throws {
        let timestamp = await nonce.next(UInt64(Date().timeIntervalSince1970 * 1_000))
        let request = try krakenRequest(.info, credential, timestamp)
        try checkPermissions(await send(request), key: credential.apiKey, trading: trading)
    }

    static func checkPermissions(_ data: Data, key: String, trading: Bool) throws {
        struct Info: Decodable {
            struct Result: Decodable { let apiKey: String; let permissions: [String] }
            let error: [String]
            let result: Result
        }
        var required: Set<String> = ["query-funds"]
        if trading { required.formUnion(["query-open-trades", "query-closed-trades", "modify-trades", "close-trades"]) }
        guard let response = try? JSONDecoder().decode(Info.self, from: data), response.error.isEmpty,
              response.result.apiKey == key, Set(response.result.permissions) == required else { throw Failure.permissions }
    }

    static func send(_ request: URLRequest) async throws -> Data {
        let session = URLSession(configuration: configuration(), delegate: NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        do {
            try Task.checkCancellation()
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200,
                  http.url == request.url, http.mimeType == "application/json",
                  http.expectedContentLength <= maxBytes else { throw Failure.unavailable }
            var body = Data()
            for try await byte in bytes {
                guard body.count < maxBytes else { throw Failure.unavailable }
                body.append(byte)
            }
            try Task.checkCancellation()
            return body
        } catch {
            // Transport errors can contain signed URLs. Never forward them to the UI.
            try Task.checkCancellation()
            throw Failure.unavailable
        }
    }

    static let nonce = Nonce()
    private static let maxBytes = 1_048_576

    actor Nonce {
        private var last: UInt64 = 0
        func next(_ now: UInt64) -> UInt64 {
            last = max(last + 1, now)
            return last
        }
    }

    final class NoRedirect: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? { nil }
    }

    static func configuration() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForResource = 15
        return config
    }

    enum KrakenMethod: String {
        case info = "GetApiKeyInfo", balance = "Balance", extended = "BalanceEx", add = "AddOrder"
        case query = "QueryOrders", cancel = "CancelOrder"
    }

    static func krakenSignature(_ method: KrakenMethod, body: String, nonce: UInt64, credential: Credential) throws -> String {
        try credential.validate(for: .kraken)
        guard let secret = Data(base64Encoded: credential.secret) else { throw Failure.credential }
        let path = "/0/private/" + method.rawValue
        let hash = SHA256.hash(data: Data(("\(nonce)" + body).utf8))
        let signature = HMAC<SHA512>.authenticationCode(
            for: Data(path.utf8) + Data(hash), using: SymmetricKey(data: secret)
        )
        return Data(signature).base64EncodedString()
    }

    private static func krakenRequest(_ method: KrakenMethod, _ credential: Credential, _ timestamp: UInt64) throws -> URLRequest {
        guard method == .balance || method == .info else { throw Failure.unavailable }
        let body = method == .info ? #"{"nonce":\#(timestamp)}"# : #"{"nonce":\#(timestamp),"assetVersion":1}"#
        let signature = try krakenSignature(method, body: body, nonce: timestamp, credential: credential)
        var request = URLRequest(url: URL(string: "https://api.kraken.com/0/private/" + method.rawValue)!)
        request.httpMethod = "POST"
        request.httpBody = Data(body.utf8)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(credential.apiKey, forHTTPHeaderField: "API-Key")
        request.setValue(signature, forHTTPHeaderField: "API-Sign")
        return request
    }

    static func request(_ venue: Venue, credential: Credential, timestamp: UInt64) throws -> URLRequest {
        try credential.validate(for: venue)
        func mac(_ text: String) -> Data {
            let key = SymmetricKey(data: Data(credential.secret.utf8))
            return Data(HMAC<SHA256>.authenticationCode(for: Data(text.utf8), using: key))
        }

        var request: URLRequest
        switch venue {
        case .kraken:
            request = try krakenRequest(.balance, credential, timestamp)
        case .binance:
            let query = "omitZeroBalances=true&timestamp=\(timestamp)"
            let signature = mac(query).map { String(format: "%02x", $0) }.joined()
            let url = "https://api.binance.com/api/v3/account?\(query)&signature=\(signature)"
            request = URLRequest(url: URL(string: url)!)
            request.setValue(credential.apiKey, forHTTPHeaderField: "X-MBX-APIKEY")
        case .kucoin:
            let path = "/api/v1/accounts"
            let signature = mac("\(timestamp)GET" + path)
            request = URLRequest(url: URL(string: "https://api.kucoin.com" + path)!)
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue(credential.apiKey, forHTTPHeaderField: "KC-API-KEY")
            request.setValue("2", forHTTPHeaderField: "KC-API-KEY-VERSION")
            request.setValue(String(timestamp), forHTTPHeaderField: "KC-API-TIMESTAMP")
            request.setValue(signature.base64EncodedString(), forHTTPHeaderField: "KC-API-SIGN")
            request.setValue(mac(credential.passphrase).base64EncodedString(), forHTTPHeaderField: "KC-API-PASSPHRASE")
        }
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        return request
    }

    static func decode(_ venue: Venue, data: Data) throws -> [Balance] {
        guard data.count <= maxBytes else { throw Failure.unavailable }
        let decoder = JSONDecoder()
        var amounts: [String: Decimal] = [:]
        switch venue {
        case .kraken:
            struct Kraken: Decodable { let error: [String]; let result: [String: String] }
            let reply = try decoder.decode(Kraken.self, from: data)
            guard reply.error.isEmpty else { throw Failure.unavailable }
            amounts = try reply.result.mapValues { try quantity($0, signed: true) }
        case .binance:
            struct Binance: Decodable {
                struct Row: Decodable { let asset, free, locked: String }
                let balances: [Row]
                let accountType: String
                let code: Int?
            }
            let reply = try decoder.decode(Binance.self, from: data)
            guard reply.code == nil, reply.accountType == "SPOT" else { throw Failure.unavailable }
            for row in reply.balances {
                guard amounts[row.asset] == nil else { throw Failure.unavailable }
                amounts[row.asset] = try add(quantity(row.free), quantity(row.locked))
            }
        case .kucoin:
            struct KuCoin: Decodable {
                struct Row: Decodable { let id, currency, type, balance: String }
                let code: String
                let data: [Row]
            }
            let reply = try decoder.decode(KuCoin.self, from: data)
            guard reply.code == "200000" else { throw Failure.unavailable }
            var ids = Set<String>()
            for row in reply.data {
                guard !row.id.isEmpty, ids.insert(row.id).inserted else { throw Failure.unavailable }
                switch row.type {
                case "main", "trade", "trade_hf":
                    amounts[row.currency] = try add(amounts[row.currency, default: 0], quantity(row.balance))
                case "margin", "margin_v2", "isolated", "isolated_v2": continue
                default: throw Failure.unavailable
                }
            }
        }
        return try amounts.compactMap { asset, amount in
            guard asset.utf8.count <= 48,
                  asset.wholeMatch(of: /[\p{L}0-9][\p{L}0-9._-]*/) != nil else { throw Failure.unavailable }
            return amount == 0 ? nil : Balance(asset: asset, amount: amount)
        }.sorted { $0.asset < $1.asset }
    }

    // Decimal(string:) alone accepts partial input and silently rounds long strings.
    static func quantity(_ text: String, signed: Bool = false) throws -> Decimal {
        guard text.utf8.count <= 40, text.wholeMatch(of: /-?[0-9]+(?:\.[0-9]+)?/) != nil,
              signed || !text.hasPrefix("-"), text.filter(\.isNumber).count <= 38,
              let value = Decimal(string: text, locale: Locale(identifier: "en_US_POSIX")) else {
            throw Failure.unavailable
        }
        return value
    }

    static func add(_ a: Decimal, _ b: Decimal) throws -> Decimal {
        var a = a, b = b, total = Decimal()
        guard NSDecimalAdd(&total, &a, &b, .plain) == .noError else { throw Failure.unavailable }
        return total
    }
}
