import Foundation

/// Cash only. Positions, equity and buying power are different measures.
public enum AccountBalances {
    public static func supports(_ venue: String, _ type: String) -> Bool { Read(venue, type) != nil }

    public static func balances(_ venue: String, _ type: String, _ fields: [String: String]) async throws -> [Balance] {
        guard let read = Read(venue, type) else { throw Exchange.Failure.credential }
        try Task.checkCancellation()
        let first = try read.request(fields)
        do {
            let data = try await Exchange.send(first)
            if let id = try read.account(from: data) {
                try Task.checkCancellation()
                let account = try read.request(fields, account: id)
                return try read.decode(try await Exchange.send(account), account: id)
            }
            return try read.decode(data)
        } catch {
            try Task.checkCancellation()
            throw Exchange.Failure.unavailable
        }
    }

    enum Read {
        case alpaca, oanda, tradier, kalshi

        init?(_ venue: String, _ type: String) {
            switch (venue, type) {
            case ("alpaca", "all"): self = .alpaca
            case ("oanda", "access_token"): self = .oanda
            case ("tradier", "access_token"): self = .tradier
            case ("kalshi", "api"): self = .kalshi
            default: return nil
            }
        }

        func request(_ fields: [String: String], account: String? = nil,
                     timestamp: Int64 = Int64(Date().timeIntervalSince1970 * 1_000)) throws -> URLRequest {
            func valid(_ value: String) -> Bool {
                (1...4096).contains(value.utf8.count) && value.utf8.allSatisfy { (33...126).contains($0) }
            }
            guard let key = fields["apiKey"], valid(key), key != account else { throw Exchange.Failure.credential }
            var request: URLRequest
            switch self {
            case .alpaca:
                guard account == nil, fields.count == 2, let secret = fields["apiSecret"], valid(secret), secret != key
                else { throw Exchange.Failure.credential }
                request = URLRequest(url: URL(string: "https://api.alpaca.markets/v2/account")!)
                request.setValue(key, forHTTPHeaderField: "APCA-API-KEY-ID")
                request.setValue(secret, forHTTPHeaderField: "APCA-API-SECRET-KEY")
            case .kalshi:
                guard account == nil, fields.count == 2, let pem = fields["privateKey"], pem.utf8.count <= 16_384,
                      key.wholeMatch(of: /[a-zA-Z0-9_-]{1,128}/) != nil else { throw Exchange.Failure.credential }
                let path = "/trade-api/v2/portfolio/balance"
                request = URLRequest(url: URL(string: "https://external-api.kalshi.com" + path)!)
                let signature = try KeySignature.sign(Data(("\(timestamp)GET" + path).utf8), pem: pem, ed25519: false, pss: true)
                request.setValue(key, forHTTPHeaderField: "KALSHI-ACCESS-KEY")
                request.setValue(String(timestamp), forHTTPHeaderField: "KALSHI-ACCESS-TIMESTAMP")
                request.setValue(signature, forHTTPHeaderField: "KALSHI-ACCESS-SIGNATURE")
            case .oanda, .tradier:
                guard fields.count == 1 else { throw Exchange.Failure.credential }
                var url = self == .oanda ? "https://api-fxtrade.oanda.com/v3/accounts" : "https://api.tradier.com/v1/user/profile"
                if let account {
                    if self == .oanda {
                        guard account.wholeMatch(of: /[0-9]{3}-[0-9]{3}-[0-9]{1,20}-[0-9]{3}/) != nil
                        else { throw Exchange.Failure.unavailable }
                        url += "/\(account)/summary"
                    } else {
                        guard account.wholeMatch(of: /[A-Z0-9]{1,32}/) != nil else { throw Exchange.Failure.unavailable }
                        url = "https://api.tradier.com/v1/accounts/\(account)/balances"
                    }
                }
                guard let endpoint = URL(string: url) else { throw Exchange.Failure.unavailable }
                request = URLRequest(url: endpoint)
                request.setValue("Bearer " + key, forHTTPHeaderField: "Authorization")
            }
            request.httpMethod = "GET"
            request.setValue("application/json", forHTTPHeaderField: "Accept")
            return request
        }

        // Never guess which account to show or aggregate multiple accounts under one connection.
        func account(from data: Data) throws -> String? {
            let decoder = JSONDecoder()
            switch self {
            case .oanda:
                struct List: Decodable {
                    struct Item: Decodable { let id: String }
                    let accounts: [Item]
                }
                let rows = try decoder.decode(List.self, from: data).accounts
                guard rows.count == 1 else { throw Exchange.Failure.unavailable }
                return rows[0].id
            case .tradier:
                struct Item: Decodable { let account_number, status: String }
                struct List<T: Decodable>: Decodable {
                    struct Profile: Decodable { let account: T }
                    let profile: Profile
                }
                // Tradier can encode a single account as an object or a one-element array.
                let rows: [Item]
                if let single = try? decoder.decode(List<Item>.self, from: data) {
                    rows = [single.profile.account]
                } else {
                    rows = try decoder.decode(List<[Item]>.self, from: data).profile.account
                }
                guard rows.count == 1, rows[0].status == "active" else { throw Exchange.Failure.unavailable }
                return rows[0].account_number
            case .alpaca, .kalshi: return nil
            }
        }

        func decode(_ data: Data, account: String? = nil) throws -> [Balance] {
            let decoder = JSONDecoder()
            let currency: String
            let amount: Decimal
            switch self {
            case .alpaca:
                struct Reply: Decodable { let cash, currency, status: String }
                let row = try decoder.decode(Reply.self, from: data)
                guard row.status == "ACTIVE" else { throw Exchange.Failure.unavailable }
                currency = row.currency
                amount = try Exchange.quantity(row.cash, signed: true)
            case .kalshi:
                struct Reply: Decodable { let balance_dollars: String }
                currency = "USD"
                amount = try Exchange.quantity(decoder.decode(Reply.self, from: data).balance_dollars)
            case .oanda:
                struct Reply: Decodable {
                    struct Account: Decodable { let id, currency, balance: String }
                    let account: Account
                }
                let row = try decoder.decode(Reply.self, from: data).account
                guard row.id == account else { throw Exchange.Failure.unavailable }
                currency = row.currency
                amount = try Exchange.quantity(row.balance, signed: true)
            case .tradier:
                struct Reply: Decodable {
                    struct Cash: Decodable { let account_number: String; let total_cash: Decimal }
                    let balances: Cash
                }
                let row = try decoder.decode(Reply.self, from: data).balances
                guard row.account_number == account else { throw Exchange.Failure.unavailable }
                currency = "USD"
                amount = row.total_cash
            }
            guard currency.wholeMatch(of: /[A-Z]{3}/) != nil, amount.isFinite else { throw Exchange.Failure.unavailable }
            return amount == 0 ? [] : [Balance(asset: currency, amount: amount)]
        }
    }
}
