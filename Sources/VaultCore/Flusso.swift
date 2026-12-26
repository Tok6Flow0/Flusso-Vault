import AppKit
import CryptoKit
import Foundation

/// Store the entire grant in the local Keychain. Renewals replace it, including the refresh token.
public struct Grant: Codable, Sendable, CustomStringConvertible, CustomReflectable {
    public let connectionID: UUID
    public let connectionExpiresAt: Date?
    public let expiresAt: Date
    fileprivate let clientID, access, refresh: String

    public private(set) var profile: ConnectionProfile?
    public private(set) var rejected: Bool?
    // Older Keychain grants have no marker. A missing label must not cause repeated renewals.
    fileprivate let profileRequested: Bool?

    public func needsRenewal(at date: Date = Date()) -> Bool {
        rejected != true && (connectionExpiresAt ?? .distantFuture) > date && (profileRequested != true || expiresAt <= date)
    }

    public mutating func markRejected() {
        rejected = true
        profile = nil
    }

    public var description: String { "Grant(locked)" }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}

/// Optional display details only. Account authorization always uses the signed grant and directory.
public struct ConnectionProfile: Codable, Sendable, CustomStringConvertible, CustomReflectable {
    public let fullName: String?
    public let email: String

    fileprivate init?(_ value: Any?) {
        guard let fields = value as? [String: Any],
              let address = fields["email"] as? String, address.utf8.count <= 254,
              address.split(separator: "@", omittingEmptySubsequences: false).count == 2,
              !address.hasPrefix("@"), !address.hasSuffix("@"),
              address.rangeOfCharacter(from: .controlCharacters.union(.whitespacesAndNewlines)) == nil else { return nil }
        email = address
        if let raw = fields["fullName"], !(raw is NSNull) {
            guard let name = raw as? String, name.utf16.count <= 120, name.isEmpty || Flusso.validName(name) else { return nil }
            fullName = name.isEmpty ? nil : name
        } else { fullName = nil }
    }

    public var description: String { "ConnectionProfile(locked)" }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}

public struct VaultAccount: Sendable, Identifiable, Hashable, Decodable {
    public let id: UUID
    public let name: String

    enum CodingKeys: String, CodingKey { case id, name = "displayName" }
}

public enum FlussoError: Error { case unavailable, denied, accessDenied, invalidResponse, timedOut }

/// Native OAuth and authenticated requests to Flusso's MCP endpoint.
public enum Flusso {
    static let origin = "https://flusso.stream"
    private static let resource = origin + "/mcp"
    private static let scope = "mcp:read offline_access"

    @MainActor public static func connect(clientName: String) async throws -> Grant {
        guard validName(clientName) else { throw FlussoError.invalidResponse }
        let state = randomString()
        let verifier = randomString()
        guard let receiver = try? Callback(state: state) else { throw FlussoError.unavailable }
        defer { receiver.stop() }
        let redirect = try await receiver.start()
        let body: [String: Any] = [
            "client_name": clientName, "client_kind": "listener", "redirect_uris": [redirect],
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
            "token_endpoint_auth_method": "none"
        ]
        let (data, _) = try await post(.registration, body: JSONSerialization.data(withJSONObject: body))
        let client = try parseRegistration(data, clientName: clientName, redirect: redirect)
        let auth = authorizationURL(client: client, redirect: redirect, state: state, verifier: verifier)
        try Task.checkCancellation()
        guard NSWorkspace.shared.open(auth) else { throw FlussoError.unavailable }
        let code = try await receiver.next()
        try Task.checkCancellation()
        return try await token(client: client, parameters: [
            "grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": verifier
        ])
    }

    static func parseRegistration(_ data: Data, clientName: String, redirect: String) throws -> String {
        struct Registration: Decodable {
            let client_id, client_kind, client_name, token_endpoint_auth_method: String
            let redirect_uris: [String]
        }
        guard let client = try? JSONDecoder().decode(Registration.self, from: data),
              client.client_kind == "listener", client.client_name == clientName,
              client.redirect_uris == [redirect], client.token_endpoint_auth_method == "none",
              validOpaque(client.client_id, max: 160) else { throw FlussoError.invalidResponse }
        return client.client_id
    }

    public static func renew(_ grant: Grant) async throws -> Grant {
        guard grant.rejected != true, !expired(grant.connectionExpiresAt), validOpaque(grant.refresh) else { throw FlussoError.denied }
        return try await token(client: grant.clientID, parameters: [
            "grant_type": "refresh_token", "refresh_token": grant.refresh
        ], previous: grant)
    }

    public static func accounts(_ grant: Grant) async throws -> [VaultAccount] {
        let id = UUID().uuidString
        let (data, type) = try await rpc(grant, body: accountRequest(id: id))
        return try parseAccounts(data, type: type, id: id)
    }

    static func requireAccess(_ grant: Grant) throws {
        guard grant.rejected != true, !expired(grant.connectionExpiresAt), !expired(grant.expiresAt), validOpaque(grant.access) else {
            throw FlussoError.denied
        }
    }

    static func rpc(_ grant: Grant, body: Data, timeout: TimeInterval = 15) async throws -> (Data, String) {
        try requireAccess(grant)
        return try await post(.directory, body: body, access: grant.access, timeout: timeout)
    }

    // RFC 8252 / RFC 7636. The verifier is sent only to the pinned token endpoint.
    private static func randomString() -> String {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).urlEncoded }
    }

    static func authorizationURL(client: String, redirect: String, state: String, verifier: String) -> URL {
        let query = form([
            "response_type": "code", "client_id": client, "redirect_uri": redirect, "resource": resource,
            "scope": scope, "state": state, "code_challenge_method": "S256",
            "code_challenge": Data(SHA256.hash(data: Data(verifier.utf8))).urlEncoded
        ])
        return URL(string: origin + "/oauth/authorize?" + query)!
    }

    static func form(_ fields: [String: String]) -> String {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
        return fields.map { key, value in key + "=" + value.addingPercentEncoding(withAllowedCharacters: allowed)! }
            .joined(separator: "&")
    }

    private static func token(client: String, parameters: [String: String], previous: Grant? = nil) async throws -> Grant {
        guard validOpaque(client, max: 160) else { throw FlussoError.invalidResponse }
        var fields = parameters
        fields["client_id"] = client
        fields["resource"] = resource
        fields["include_connection_profile"] = "true"
        let (data, _) = try await post(.token, body: Data(form(fields).utf8))
        return try parseToken(data, client: client, previous: previous)
    }

    static func parseToken(_ data: Data, client: String, previous: Grant? = nil) throws -> Grant {
        struct Token: Decodable {
            let access_token, refresh_token, scope, token_type: String
            let expires_in: Int
            let connection_id: UUID
            let connection_expires_at: String?
        }
        guard let value = try? JSONDecoder().decode(Token.self, from: data),
              let fields = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              fields.keys.contains("connection_expires_at"), value.token_type.lowercased() == "bearer",
              validOpaque(value.access_token), validOpaque(value.refresh_token), value.access_token != value.refresh_token,
              value.scope.split(separator: " ").sorted() == scope.split(separator: " "),
              (1...3600).contains(value.expires_in), value.connection_id != zeroID else {
            throw FlussoError.invalidResponse
        }
        var end: Date?
        if let timestamp = value.connection_expires_at {
            end = try? Date(timestamp, strategy: Date.ISO8601FormatStyle(includingFractionalSeconds: timestamp.contains(".")))
            guard let end, !expired(end) else { throw FlussoError.invalidResponse }
        }
        if let previous {
            guard previous.connectionID == value.connection_id, previous.clientID == client,
                  previous.connectionExpiresAt == end, previous.refresh != value.refresh_token else {
                throw FlussoError.invalidResponse
            }
        }
        let expiry = Date().addingTimeInterval(Double(value.expires_in))
        return Grant(connectionID: value.connection_id, connectionExpiresAt: end, expiresAt: min(end ?? expiry, expiry),
                     clientID: client, access: value.access_token, refresh: value.refresh_token,
                     profile: ConnectionProfile(fields["connection_profile"]), profileRequested: true)
    }

    static func accountRequest(id: String) throws -> Data {
        // Public read_flusso operation. Select only account identifiers and labels.
        try JSONSerialization.data(withJSONObject: [
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": ["name": "read_flusso", "arguments": [
                "operationId": "listTradingAccounts", "detail": "full", "fields": ["id", "displayName"]
            ]]
        ])
    }

    static func parseAccounts(_ data: Data, type: String, id: String) throws -> [VaultAccount] {
        struct Directory: Decodable { let schemaVersion: String; let rows: [VaultAccount] }
        struct Read: Decodable { let operationId, outcome: String; let status: Int; let ok: Bool; let result: Directory }
        struct Content: Decodable { let type, text: String }
        struct Tool: Decodable { let isError: Bool?; let structuredContent: Read?; let content: [Content]? }
        struct RPC: Decodable { let jsonrpc, id: String; let result: Tool; let error: Bool? }

        let bodies = try rpcBodies(data, type: type)
        let decoder = JSONDecoder()
        let matches = bodies.compactMap { try? decoder.decode(RPC.self, from: $0) }.filter { $0.id == id }
        guard matches.count == 1, let rpc = matches.first, rpc.jsonrpc == "2.0",
              rpc.error == nil, rpc.result.isError != true else { throw FlussoError.invalidResponse }
        var read = rpc.result.structuredContent
        if read == nil, let content = rpc.result.content?.first, content.type == "text" {
            read = try? decoder.decode(Read.self, from: Data(content.text.utf8))
        }
        guard let read, read.ok, read.status == 200, read.outcome == "succeeded", read.operationId == "listTradingAccounts",
              read.result.schemaVersion == "product.trading_accounts.v1", read.result.rows.count <= 1000,
              Set(read.result.rows.map(\.id)).count == read.result.rows.count,
              read.result.rows.allSatisfy({ $0.id != zeroID && validName($0.name) }) else {
            throw FlussoError.invalidResponse
        }
        return read.result.rows
    }

    static func rpcBodies(_ data: Data, type: String) throws -> [Data] {
        // MCP may use a JSON response or a finite stream of server-sent events.
        if type == "text/event-stream", let text = String(data: data, encoding: .utf8) {
            let events = text.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n\n")
            guard events.count < 128 else { throw FlussoError.invalidResponse }
            return events.map { event in
                Data(event.split(separator: "\n").filter { $0.hasPrefix("data:") }
                    .map { $0.dropFirst(5) }.joined(separator: "\n").utf8)
            }
        } else if type == "application/json" { return [data] }
        else { throw FlussoError.invalidResponse }
    }

    static let zeroID = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!

    private static func expired(_ date: Date?) -> Bool { date.map { $0 <= Date() } ?? false }

    fileprivate static func validName(_ name: String) -> Bool {
        (1...120).contains(name.count) && name == name.trimmingCharacters(in: .whitespacesAndNewlines)
            && name.rangeOfCharacter(from: .controlCharacters.union(.newlines)) == nil
    }

    static func validOpaque(_ value: String, max: Int = 16384) -> Bool {
        (1...max).contains(value.utf8.count) && value.utf8.allSatisfy { (33...126).contains($0) }
    }

    private enum Endpoint: String { case registration = "/oauth/register", token = "/oauth/token", directory = "/mcp" }

    private static func post(_ endpoint: Endpoint, body: Data, access: String? = nil,
                             timeout: TimeInterval = 15) async throws -> (Data, String) {
        var request = URLRequest(url: URL(string: origin + endpoint.rawValue)!)
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue(endpoint == .token ? "application/x-www-form-urlencoded" : "application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if endpoint == .directory, let access {
            request.setValue("Bearer " + access, forHTTPHeaderField: "Authorization")
            request.setValue("2025-06-18", forHTTPHeaderField: "MCP-Protocol-Version")
            request.setValue("application/json, text/event-stream", forHTTPHeaderField: "Accept")
        }
        let config = Exchange.configuration()
        config.timeoutIntervalForResource = timeout
        let session = URLSession(configuration: config, delegate: Exchange.NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        do {
            try Task.checkCancellation()
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse, http.url == request.url else { throw FlussoError.unavailable }
            if [401, 403].contains(http.statusCode) || (endpoint == .token && http.statusCode == 400) {
                throw FlussoError.accessDenied
            }
            guard http.statusCode == (endpoint == .registration ? 201 : 200),
                  let type = http.mimeType, type == "application/json" || (type == "text/event-stream" && endpoint == .directory)
            else { throw FlussoError.unavailable }
            let limit = endpoint == .directory ? 1_048_576 : 65_536
            guard http.expectedContentLength <= limit else { throw FlussoError.invalidResponse }
            var data = Data()
            for try await byte in bytes {
                guard data.count < limit else { throw FlussoError.invalidResponse }
                data.append(byte)
            }
            return (data, type)
        } catch let error as FlussoError { throw error }
        catch {
            try Task.checkCancellation()
            throw FlussoError.unavailable
        }
    }
}
