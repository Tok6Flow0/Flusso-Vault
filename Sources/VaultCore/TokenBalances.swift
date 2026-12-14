import CryptoKit
import Foundation

/// Single balance reads for venues that use a signed JWT.
enum TokenBalances: String {
    case coinbase = "coinbase~api", upbit = "upbit~spot", bithumb = "bithumb~all"

    func balances(_ fields: [String: String]) async throws -> [Balance] {
        let request = try request(fields)
        let data = try await Exchange.send(request)
        guard let rows = try? decode(data) else { throw Exchange.Failure.unavailable }
        return rows
    }

    func request(_ fields: [String: String]) throws -> URLRequest {
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let nonce = UUID().uuidString.lowercased()
        guard let key = fields["apiKey"], key.wholeMatch(of: /[A-Za-z0-9_\/-]{1,256}/) != nil else {
            throw Exchange.Failure.credential
        }
        func segment(_ object: [String: Any]) throws -> String {
            try JSONSerialization.data(withJSONObject: object, options: [.withoutEscapingSlashes]).urlEncoded
        }
        let input: String, signature: Data, url: URL
        switch self {
        case .coinbase:
            guard let pem = fields["privateKey"], pem.utf8.count <= 16_384 else { throw Exchange.Failure.credential }
            let identity = try P256.Signing.PrivateKey(pemRepresentation: pem.replacingOccurrences(of: "\\n", with: "\n"))
            let address = "api.coinbase.com/api/v3/brokerage/accounts"
            let header = try segment(["alg": "ES256", "typ": "JWT", "kid": key, "nonce": nonce.replacingOccurrences(of: "-", with: "")])
            let payload = try segment(["iss": "cdp", "sub": key, "nbf": now / 1000, "exp": now / 1000 + 60, "uri": "GET " + address])
            input = header + "." + payload
            signature = try identity.signature(for: Data(input.utf8)).rawRepresentation
            url = URL(string: "https://" + address + "?limit=250")!
        case .upbit, .bithumb:
            guard let secret = fields["apiSecret"], secret != key, (1...512).contains(secret.utf8.count),
                  secret.utf8.allSatisfy({ (33...126).contains($0) }) else { throw Exchange.Failure.credential }
            var payload: [String: Any] = ["access_key": key, "nonce": nonce]
            if self == .bithumb { payload["timestamp"] = now }
            let header = try segment(["typ": "JWT", "alg": self == .upbit ? "HS512" : "HS256"])
            input = try header + "." + segment(payload)
            let identity = SymmetricKey(data: Data(secret.utf8))
            signature = self == .upbit
                ? Data(HMAC<SHA512>.authenticationCode(for: Data(input.utf8), using: identity))
                : Data(HMAC<SHA256>.authenticationCode(for: Data(input.utf8), using: identity))
            url = URL(string: self == .upbit ? "https://api.upbit.com/v1/accounts" : "https://api.bithumb.com/v1/accounts")!
        }
        var request = URLRequest(url: url)
        request.setValue("Bearer " + input + "." + signature.urlEncoded, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        return request
    }

    func decode(_ data: Data) throws -> [Balance] {
        struct Row: Decodable { let currency, balance, locked: String }
        struct Page: Decodable {
            struct Amount: Decodable { let value, currency: String }
            struct Account: Decodable {
                let uuid: UUID
                let currency: String
                let available_balance, hold: Amount
            }
            let accounts: [Account]
            let has_next: Bool
        }
        let rows: [Row]
        if self == .coinbase {
            let result = try JSONDecoder().decode(Page.self, from: data)
            guard !result.has_next else { throw Exchange.Failure.unavailable }
            var ids = Set<UUID>()
            rows = try result.accounts.map { account in
                guard ids.insert(account.uuid).inserted, account.currency == account.available_balance.currency,
                      account.currency == account.hold.currency else { throw Exchange.Failure.unavailable }
                return Row(currency: account.currency, balance: account.available_balance.value, locked: account.hold.value)
            }
        } else {
            rows = try JSONDecoder().decode([Row].self, from: data)
        }
        var amounts: [String: Decimal] = [:]
        for row in rows {
            guard row.currency.wholeMatch(of: /[A-Z0-9][A-Z0-9._-]{0,31}/) != nil,
                  self == .coinbase || amounts[row.currency] == nil else { throw Exchange.Failure.unavailable }
            let total = try Exchange.add(Exchange.quantity(row.balance), Exchange.quantity(row.locked))
            amounts[row.currency] = try Exchange.add(amounts[row.currency, default: 0], total)
        }
        return amounts.filter { $0.value != 0 }.map { Balance(asset: $0.key, amount: $0.value) }.sorted { $0.asset < $1.asset }
    }
}
