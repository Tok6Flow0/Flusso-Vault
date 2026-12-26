import CryptoKit
import Foundation

/// Immutable terms shown to the owner. Only a successful, account-bound poll creates a challenge.
public struct VaultChallenge: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let expiresAtMs: Int64
    public let parameters: [String: String]
    public var requiresDecision: Bool { method == .add || method == .cancel }
    public var reviewUntil: Date {
        Date(timeIntervalSince1970: Double(expiresAtMs) / 1000 - (method == .add ? 3.5 : 1))
    }
    public var operation: String { method.rawValue }
    fileprivate let method: Exchange.KrakenMethod
    fileprivate let owner: VaultChannel.Owner
    private let deadline: ContinuousClock.Instant

    init(_ data: Data, owner: VaultChannel.Owner, now: Int64) throws {
        struct Wire: Decodable {
            let id: UUID
            let expiresAtMs: Int64
            let operation: String
            let parameters: [String: String]
        }
        // No accepted field contains a colon. Count separators too, since JSONDecoder
        // alone ignores unknown keys and silently accepts duplicate object members.
        guard data.count <= 6144, let wire = try? JSONDecoder().decode(Wire.self, from: data),
              data.filter({ $0 == 58 }).count == 4 + wire.parameters.count,
              wire.id != Flusso.zeroID, wire.expiresAtMs > now, wire.expiresAtMs <= now + 30_000,
              let method = Exchange.KrakenMethod(rawValue: wire.operation),
              Self.allowed(method, wire.parameters) else { throw FlussoError.invalidResponse }
        self.id = wire.id
        self.expiresAtMs = wire.expiresAtMs
        self.parameters = wire.parameters
        self.method = method
        self.owner = owner
        self.deadline = .now + .milliseconds(wire.expiresAtMs - now)
    }

    func check(owner: VaultChannel.Owner, now: Int64, approving: Bool) throws {
        let margin: Int64 = approving && method == .add ? 3_000 : 0
        guard self.owner == owner else { throw FlussoError.denied }
        guard expiresAtMs > now + margin, expiresAtMs <= now + 30_000,
              deadline > .now + .milliseconds(margin) else { throw FlussoError.timedOut }
    }

    private static func allowed(_ method: Exchange.KrakenMethod, _ p: [String: String]) -> Bool {
        let keys = Set(p.keys)
        let txid = p["txid"]?.wholeMatch(of: /O[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{6}/) != nil
        let pair = p["pair"]?.wholeMatch(of: /[A-Z0-9]{2,16}\/?[A-Z0-9]{2,16}/) != nil
        func positive(_ text: String?) -> Bool {
            guard let text, text.utf8.count <= 30,
                  text.wholeMatch(of: /(?:0|[1-9][0-9]*)(?:\.[0-9]+)?/) != nil,
                  let amount = Decimal(string: text, locale: Locale(identifier: "en_US_POSIX")) else { return false }
            return amount > 0
        }
        switch method {
        case .extended: return p.isEmpty
        case .query: return keys == ["txid", "trades"] && txid && p["trades"] == "true"
        case .cancel: return keys == ["txid", "pair"] && txid && pair
        case .add:
            guard keys.isSubset(of: ["pair", "type", "ordertype", "volume", "price", "cl_ord_id", "oflags", "timeinforce"]),
                  pair, p["ordertype"] == "limit", p["type"] == "buy" || p["type"] == "sell",
                  positive(p["volume"]), positive(p["price"]),
                  p["oflags"] == nil || p["oflags"] == "post",
                  ["GTC", "IOC", "FOK"].contains(p["timeinforce"] ?? "GTC"),
                  p["oflags"] == nil || (p["timeinforce"] ?? "GTC") == "GTC" else { return false }
            if let reference = p["cl_ord_id"] {
                return reference.wholeMatch(of: /(?:[A-Za-z0-9_-]{1,18}|[A-Fa-f0-9]{32})/) != nil
            }
            return true
        case .balance, .info: return false
        }
    }
}

public enum VaultChannel {
    private static let schema = "vault.channel.v1"
    private static var now: Int64 { Int64(Date().timeIntervalSince1970 * 1_000) }
    private static let requests = Requests()

    struct Owner: Sendable, Equatable {
        let account, connection: UUID
        let publicKey: String

        init(account: UUID, connection: UUID, device: Device) throws {
            guard account != Flusso.zeroID, connection != Flusso.zeroID else { throw FlussoError.denied }
            self.account = account
            self.connection = connection
            self.publicKey = try device.signingIdentity.publicKey.x963Representation.urlEncoded
        }
    }

    // Consume before signing. A timeout or a lost response cannot re-arm the same request.
    actor Requests {
        private var seen: [UUID: ContinuousClock.Instant] = [:]
        private var pending: Set<UUID> = []

        func receive(_ id: UUID) throws {
            let now = ContinuousClock.now
            seen = seen.filter { $0.value > now }
            pending.formIntersection(seen.keys)
            guard seen.count < 512, seen[id] == nil else { throw FlussoError.denied }
            seen[id] = now + .seconds(60)
            pending.insert(id)
        }

        func consume(_ id: UUID) throws {
            guard pending.remove(id) != nil else { throw FlussoError.denied }
        }
    }

    public static func poll(grant: Grant, device: Device, account: UUID) async throws -> VaultChallenge? {
        let owner = try Owner(account: account, connection: grant.connectionID, device: device)
        guard let body = try await call(grant, device, owner, reply: nil) else { return nil }
        let challenge = try VaultChallenge(body, owner: owner, now: now)
        try await requests.receive(challenge.id)
        return challenge
    }

    /// The Mac signs a single Kraken form. Only the public API identifier and the
    /// exact request's authentication code are sent to Flusso over HTTPS.
    public static func reply(grant: Grant, device: Device, account: UUID, challenge: VaultChallenge,
                             credential: Credential, approve: Bool) async throws {
        let owner = try Owner(account: account, connection: grant.connectionID, device: device)
        try Task.checkCancellation()
        try Flusso.requireAccess(grant)
        try challenge.check(owner: owner, now: now, approving: approve)
        try await requests.consume(challenge.id)
        let nonce = await Exchange.nonce.next(UInt64(now))
        try Task.checkCancellation()
        try Flusso.requireAccess(grant)
        try challenge.check(owner: owner, now: now, approving: approve)
        let body = try replyBody(challenge, credential: credential, approve: approve, nonce: nonce)
        _ = try await call(grant, device, owner, reply: body)
    }

    static func replyBody(_ challenge: VaultChallenge, credential: Credential, approve: Bool,
                          nonce: UInt64) throws -> Data {
        var deadline = "", signature = ""
        if approve {
            guard credential.apiKey != credential.secret else { throw FlussoError.denied }
            let seconds = challenge.expiresAtMs / 1_000
            if challenge.method == .add {
                let date = Date(timeIntervalSince1970: TimeInterval(seconds))
                deadline = String(date.ISO8601Format().dropLast()) + String(format: ".%03dZ", Int(challenge.expiresAtMs % 1_000))
            }
            var form = "nonce=\(nonce)"
            for (key, value) in challenge.parameters.sorted(by: { $0.key < $1.key }) {
                form += "&" + Flusso.form([key: value])
            }
            if !deadline.isEmpty { form += "&" + Flusso.form(["deadline": deadline]) }
            signature = try Exchange.krakenSignature(challenge.method, body: form, nonce: nonce, credential: credential)
        }
        return try JSONSerialization.data(withJSONObject: [
            "id": challenge.id.uuidString.lowercased(), "approved": approve, "apiKey": approve ? credential.apiKey : "",
            "nonce": approve ? String(nonce) : "", "deadline": deadline, "apiSign": signature
        ])
    }

    private static func call(_ grant: Grant, _ device: Device, _ owner: Owner, reply: Data?) async throws -> Data? {
        try Task.checkCancellation()
        try Flusso.requireAccess(grant)
        let id = UUID().uuidString.lowercased()
        let request = try envelope(id: id, device: device, owner: owner, reply: reply)
        let (data, type) = try await Flusso.rpc(grant, body: request, timeout: 12)
        try Task.checkCancellation()
        return try response(data, type: type, id: id, polling: reply == nil)
    }

    static func envelope(id: String, device: Device, owner: Owner, reply: Data?) throws -> Data {
        let account = owner.account.uuidString.lowercased(), connection = owner.connection.uuidString.lowercased()
        let action = reply == nil ? "poll" : "reply"
        let nonce = UUID().uuidString.lowercased(), issued = now
        let body = reply?.urlEncoded ?? "e30"
        let key = try device.signingIdentity
        guard key.publicKey.x963Representation.urlEncoded == owner.publicKey,
              (1...8192).contains(body.utf8.count) else { throw FlussoError.denied }
        let signed = [schema, account, connection, "kraken", action, nonce, String(issued), owner.publicKey, body]
            .joined(separator: "\n")
        let signature = try key.signature(for: Data(signed.utf8)).rawRepresentation.urlEncoded
        let params: [String: Any] = [
            "schemaVersion": schema, "accountId": account, "connectionId": connection, "venue": "kraken",
            "action": action, "nonce": nonce, "issuedAtMs": issued, "publicKey": owner.publicKey,
            "body": body, "signature": signature
        ]
        return try JSONSerialization.data(withJSONObject: [
            "jsonrpc": "2.0", "id": id, "method": "stream.flusso/vault", "params": params
        ])
    }

    static func response(_ data: Data, type: String, id: String, polling: Bool) throws -> Data? {
        struct Result: Decodable { let schemaVersion, status, body: String }
        struct RPC: Decodable { let jsonrpc, id: String; let result: Result }
        let bodies = try Flusso.rpcBodies(data, type: type).filter { !$0.isEmpty }
        guard bodies.count == 1, let raw = bodies.first, raw.count <= 10_240,
              raw.filter({ $0 == 58 }).count == 6,
              let rpc = try? JSONDecoder().decode(RPC.self, from: raw),
              rpc.id == id, rpc.jsonrpc == "2.0", rpc.result.schemaVersion == schema else {
            throw FlussoError.invalidResponse
        }
        let body = rpc.result.body
        if rpc.result.status == (polling ? "idle" : "accepted"), body.isEmpty { return nil }
        guard polling, rpc.result.status == "challenge", (1...8192).contains(body.utf8.count) else {
            throw FlussoError.invalidResponse
        }
        let standard = body.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard let decoded = Data(base64Encoded: standard + String(repeating: "=", count: (4 - standard.count % 4) % 4)),
              decoded.urlEncoded == body else { throw FlussoError.invalidResponse }
        return decoded
    }
}
