import Foundation

/// The credential type is part of the storage key and the account binding.
/// An unsupported type never falls back to a similarly named exchange.
public struct Connection: Hashable, Sendable, Identifiable {
    public let provider: Provider
    public let scope: KeyScope
    public var id: String { provider.id + "~" + scope.id }
    public var title: String { provider.name }
    public var label: String { scope.label }
    public var receiptID: String { legacyVenue?.rawValue ?? id }

    public static let kraken = Connection("kraken", type: "spot")!
    public static let binance = Connection("binance", type: "spot")!
    public static let kucoin = Connection("kucoin", type: "all")!

    public init?(_ id: String, type: String?) {
        guard let provider = Provider.all.first(where: { $0.id == id }) else { return nil }
        let fallback = id == "kucoin" ? "all" : (id == "kraken" || id == "binance" ? "spot" : "")
        guard let scope = provider.scopes.first(where: { $0.id == (type ?? fallback) }),
              !scope.fields.isEmpty else { return nil }
        self.provider = provider
        self.scope = scope
    }

    public static func open(_ url: URL) -> Connection? {
        let raw = url.absoluteString
        guard raw.utf8.count <= 120, raw.hasPrefix("stream.flusso.vault://open?venue="),
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems,
              items.map(\.name) == ["venue","scope"], let venue = items[0].value, let scope = items[1].value,
              raw == "stream.flusso.vault://open?venue=\(venue)&scope=\(scope)" else { return nil }
        return Connection(venue, type: scope)
    }

    public static let all = Provider.all.flatMap { provider in
        provider.scopes.compactMap { Connection(provider.id, type: $0.id) }
    }

    var legacyVenue: Venue? {
        switch id {
        case "kraken~spot": .kraken
        case "binance~spot": .binance
        case "kucoin~all": .kucoin
        default: nil
        }
    }

    public var canRead: Bool {
        legacyVenue != nil || TokenBalances(rawValue: id) != nil || AdditionalBalances.supports(provider.id, scope.id) || AccountBalances.supports(provider.id, scope.id)
    }

    public var balanceLabel: String {
        if AccountBalances.supports(provider.id, scope.id) { return "Cash" }
        if ["bybit","okx"].contains(provider.id) { return "Unified equity" }
        if ["gate","bitget"].contains(provider.id), scope.id == "futures" { return "USDT futures" }
        if self == .kucoin { return "Classic spot" }
        return "Balance"
    }

    public var savedFields: [KeyField] {
        scope.fields.filter { !(["matchbook", "smarkets"].contains(provider.id) && $0.id == "passphrase") }
    }

    public func validate(_ fields: [String: String]) throws {
        guard Set(fields.keys).isSubset(of: Set(savedFields.map(\.id))),
              savedFields.allSatisfy({ field in
                  let text = fields[field.id] ?? ""
                  if text.isEmpty { return field.optional }
                  guard text.utf8.count <= (field.id == "privateKey" ? 16_384 : 4_096),
                        text == text.trimmingCharacters(in: .whitespacesAndNewlines) else { return false }
                  if field.id == "privateKey" { return !text.contains("\0") }
                  return text.utf8.allSatisfy { (32...126).contains($0) }
              }) else { throw Exchange.Failure.credential }
        if scope.id == "wallet", !scope.acceptsAddress(fields["apiKey"] ?? "") { throw Exchange.Failure.credential }
        if provider.id == "bitget", (fields["apiSecret"] ?? "").isEmpty == (fields["privateKey"] ?? "").isEmpty {
            throw Exchange.Failure.credential
        }
        if provider.id == "kucoin", !["2","3"].contains(fields["keyVersion"]) { throw Exchange.Failure.credential }
    }

    public func balances(_ fields: [String: String]) async throws -> [Balance] {
        try validate(fields)
        try Task.checkCancellation()
        if let venue = legacyVenue, venue != .kucoin || fields["keyVersion"] == "2" {
            return try await Exchange.balances(venue, credential: Credential(fields))
        }
        guard canRead else { throw Exchange.Failure.unavailable }
        if let jwt = TokenBalances(rawValue: id) { return try await jwt.balances(fields) }
        if AccountBalances.supports(provider.id, scope.id) {
            return try await AccountBalances.balances(provider.id, scope.id, fields)
        }
        return try await AdditionalBalances.balances(provider.id, scope.id, fields)
    }
}

extension Credential {
    public init(_ fields: [String: String]) {
        self.init(apiKey: fields["apiKey"] ?? "", secret: fields["apiSecret"] ?? "", passphrase: fields["passphrase"] ?? "")
    }
}

public enum LockDelay: Int, CaseIterable, Sendable {
    case five = 5, ten = 10, twenty = 20, never = 0

    public static func preference(_ saved: Int?) -> Self {
        saved.flatMap(Self.init(rawValue:)) ?? .five
    }
}
