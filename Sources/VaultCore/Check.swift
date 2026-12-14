import CryptoKit
import Foundation

/// Opening the app only stages a request. No URL can specify an endpoint, order,
/// credential, callback address or an instruction to remove anything.
public struct Check: Equatable, Sendable {
    public let account: UUID
    public let venue: Connection
    public let challenge: UUID
    private let received: ContinuousClock.Instant

    public init?(_ url: URL, now: ContinuousClock.Instant = .now) {
        let raw = url.absoluteString
        guard raw.utf8.count <= 180, raw.hasPrefix("stream.flusso.vault://check?"),
              !raw.contains("%"), !raw.contains("#"),
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems,
              items.map(\.name) == ["account", "venue", "challenge"]
                || items.map(\.name) == ["account", "venue", "challenge", "scope"],
              let id = UUID(uuidString: items[0].value ?? ""),
              id != Flusso.zeroID, let venue = Connection(items[1].value ?? "", type: items.count == 3 ? nil : (items[3].value ?? "")),
              venue.canRead, (items.count == 3) == (venue.legacyVenue != nil),
              let nonce = UUID(uuidString: items[2].value ?? ""), nonce != Flusso.zeroID else { return nil }
        self.account = id
        self.venue = venue
        self.challenge = nonce
        received = now
    }

    public func current(at now: ContinuousClock.Instant = .now) -> Bool {
        now >= received && now - received < .seconds(180)
    }
}

public struct Device: Codable, Sendable {
    private let key: Data
    public init() { key = P256.Signing.PrivateKey().rawRepresentation }

    var signingIdentity: P256.Signing.PrivateKey {
        get throws { try P256.Signing.PrivateKey(rawRepresentation: key) }
    }

    public var clientName: String {
        get throws {
            let digest = SHA256.hash(data: try signingIdentity.publicKey.x963Representation)
            return "Vault by Flusso · " + Data(digest.prefix(16)).urlEncoded
        }
    }

    /// The website receives a signed check result only in a URL fragment. The
    /// requesting tab checks the challenge and the linked device fingerprint.
    public func receipt(for check: Check, account: UUID, venue: Connection, connection: UUID,
                        tradingKeyID: String? = nil) throws -> URL {
        guard connection != Flusso.zeroID, check.current(), check.account == account, check.venue == venue else { throw CheckError.mismatch }
        let signingKey = try signingIdentity
        var fields = [tradingKeyID == nil ? "vault1" : "vault2", check.challenge.uuidString.lowercased(), account.uuidString.lowercased(),
                       venue.receiptID, connection.uuidString.lowercased(),
                       signingKey.publicKey.x963Representation.urlEncoded]
        if let tradingKeyID {
            guard venue == .kraken, !tradingKeyID.isEmpty else { throw CheckError.mismatch }
            fields.append(Data(SHA256.hash(data: Data(tradingKeyID.utf8))).urlEncoded)
            fields.append(String(Int64(Date().timeIntervalSince1970 * 1_000)))
        }
        let payload = fields.joined(separator: ".")
        let signature = try signingKey.signature(for: Data(payload.utf8))
        guard let url = URL(string: "https://flusso.stream/app/accounts/connections#" + payload + "." + signature.rawRepresentation.urlEncoded)
        else { throw CheckError.mismatch }
        return url
    }

    private enum CheckError: Error { case mismatch }
}

extension Data {
    var urlEncoded: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}
