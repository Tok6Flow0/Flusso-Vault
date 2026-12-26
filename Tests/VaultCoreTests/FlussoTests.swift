import Foundation
import XCTest
@testable import VaultCore

final class FlussoTests: XCTestCase {
    func testRegistrationIsBoundToThisDeviceAndCallback() throws {
        let uri = "http://127.0.0.1:53543/oauth/callback"
        let name = "Vault by Flusso · fixture"
        let response: [String: Any] = ["client_id": "client", "client_kind": "listener", "client_name": name,
                                       "token_endpoint_auth_method": "none", "redirect_uris": [uri]]
        func parse(_ changes: [String: Any]) throws -> String {
            let data = try JSONSerialization.data(withJSONObject: response.merging(changes) { _, new in new })
            return try Flusso.parseRegistration(data, clientName: name, redirect: uri)
        }
        XCTAssertEqual(try parse([:]), "client")
        XCTAssertThrowsError(try parse(["client_kind": "mcp"]))
        XCTAssertThrowsError(try parse(["client_name": "Other device"]))
        XCTAssertThrowsError(try parse(["redirect_uris": [uri, "https://example.org/"]]))
        XCTAssertThrowsError(try parse(["token_endpoint_auth_method": "client_secret_post"]))
    }

    func testNativeAuthorizationUsesReadOnlyPKCE() throws {
        // RFC 7636 Appendix B example
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        let redirect = "http://127.0.0.1:53543/oauth/callback"
        let url = Flusso.authorizationURL(client: "client+1", redirect: redirect, state: "the-state", verifier: verifier)
        XCTAssertEqual(url.scheme, "https")
        XCTAssertEqual(url.host, "flusso.stream")
        XCTAssertEqual(url.path, "/oauth/authorize")
        let fields = try XCTUnwrap(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems)
        let query = Dictionary(uniqueKeysWithValues: fields.map { ($0.name, $0.value ?? "") })
        XCTAssertEqual(query, [
            "response_type": "code", "code_challenge_method": "S256", "state": "the-state", "client_id": "client+1",
            "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "scope": "mcp:read offline_access", "resource": "https://flusso.stream/mcp", "redirect_uri": redirect
        ])
        XCTAssertFalse(url.absoluteString.contains(verifier))
        XCTAssertEqual(Flusso.form(["code": "a+b &=?"]), "code=a%2Bb%20%26%3D%3F")
    }

    func testCallbackRejectsCrossClientOrAmbiguousReplies() throws {
        let query = "state=the-state&iss=https%3A%2F%2Fflusso.stream&code=approved"
        func parse(_ value: String, host: String = "127.0.0.1:54001", method: String = "GET", path: String = "/oauth/callback") -> Result<String, FlussoError>? {
            let request = "\(method) \(path)?\(value) HTTP/1.1\r\nHost: \(host)\r\n\r\n"
            return Callback.parse(Data(request.utf8), port: 54001, state: "the-state")
        }
        XCTAssertEqual(try parse(query)?.get(), "approved")
        XCTAssertThrowsError(try parse("state=the-state&iss=https://flusso.stream&error=access_denied")?.get())
        for bad in [
            "code=approved", "state=the-state&code=approved", query + "&state=the-state", query + "&code=again",
            query + "&error=denied", query + "%00", query + "%0D%0A", query + "#extra",
            query.replacingOccurrences(of: "the-state", with: "old-state"),
            query.replacingOccurrences(of: "flusso.stream", with: "flusso.stream.example.org"),
            query.replacingOccurrences(of: "code=", with: "state="), query + String(repeating: "a", count: 4096)
        ] { XCTAssertNil(parse(bad)) }
        XCTAssertNil(parse(query, method: "POST"))
        XCTAssertNil(parse(query, path: "//example.org/oauth/callback"))
        XCTAssertNil(parse(query, host: "localhost:54001"))
        XCTAssertNil(parse(query, host: "127.0.0.1:54002"))
        XCTAssertNil(parse(query, host: "127.0.0.1:54001\r\nHost: 127.0.0.1:54001"))
        XCTAssertNil(parse(query, host: "127.0.0.1:54001\r\n\r\nPOST / HTTP/1.1"))
    }

    @MainActor func testEphemeralLoopbackReceivesOneCodeWithoutReflectingIt() async throws {
        let callback = try Callback(state: "test-only")
        defer { callback.stop() }
        let redirect = try await callback.start(timeout: .seconds(5))
        XCTAssertTrue(redirect.hasPrefix("http://127.0.0.1:"))
        let url = try XCTUnwrap(URL(string: redirect + "?code=test-code&state=test-only&iss=https%3A%2F%2Fflusso.stream"))
        let config = Exchange.configuration()
        config.timeoutIntervalForResource = 3
        let session = URLSession(configuration: config, delegate: Exchange.NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (reply, response) = try await session.data(from: url)
        let code = try await callback.next()
        XCTAssertEqual(code, "test-code")
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual((response as? HTTPURLResponse)?.value(forHTTPHeaderField: "Cache-Control"), "no-store")
        XCTAssertFalse(String(decoding: reply, as: UTF8.self).contains(code))
        do { _ = try await callback.next(); XCTFail("Repeated callback") } catch { }
    }

    @MainActor func testReceiverTimesOut() async throws {
        let callback = try Callback(state: "timeout")
        defer { callback.stop() }
        do {
            _ = try await callback.start(timeout: .milliseconds(100))
            _ = try await callback.next()
            XCTFail("Timeout required")
        } catch FlussoError.timedOut { }
    }

    func testGrantRotationRequiresSameIdentityLifetimeAndScope() throws {
        let id = UUID()
        let token: [String: Any] = [
            "access_token": "fixture-access", "refresh_token": "fixture-renewal", "token_type": "Bearer",
            "scope": "mcp:read offline_access", "expires_in": 3600,
            "connection_id": id.uuidString, "connection_expires_at": "2099-02-01T13:45:01.0112345Z"
        ]
        func grant(_ changes: [String: Any], previous: Grant? = nil) throws -> Grant {
            let data = try JSONSerialization.data(withJSONObject: token.merging(changes) { _, new in new })
            return try Flusso.parseToken(data, client: "client", previous: previous)
        }
        let original = try grant([:])
        XCTAssertEqual(original.connectionID, id)
        XCTAssertFalse(String(reflecting: original).contains("fixture"))
        XCTAssertNotNil(original.connectionExpiresAt)
        let stored = try JSONDecoder().decode(Grant.self, from: JSONEncoder().encode(original))
        let next = try grant(["refresh_token": "fixture-rotated"], previous: stored)
        XCTAssertEqual(next.connectionID, id)
        XCTAssertNil(try grant(["connection_expires_at": NSNull()]).connectionExpiresAt)
        XCTAssertThrowsError(try grant([:], previous: original))
        XCTAssertThrowsError(try grant(["refresh_token": "next", "connection_id": UUID().uuidString], previous: original))
        XCTAssertThrowsError(try grant(["refresh_token": "next", "connection_expires_at": NSNull()], previous: original))
        for invalid: [String: Any] in [
            ["access_token": "abc\n"], ["scope": "mcp:read mcp:write offline_access"], ["scope": "mcp:read"],
            ["token_type": "Basic"], ["expires_in": 0], ["connection_expires_at": "2000-01-01T00:00:00Z"],
            ["connection_expires_at": "never"], ["access_token": "fixture-renewal"], ["refresh_token": ""]
        ] { XCTAssertThrowsError(try grant(invalid)) }
        let missing = try JSONSerialization.data(withJSONObject: token.filter { $0.key != "connection_expires_at" })
        XCTAssertThrowsError(try Flusso.parseToken(missing, client: "client"))
    }

    private func profiledGrant(_ profile: Any?, replacing previous: Grant? = nil) throws -> Grant {
        var token: [String: Any] = [
            "access_token": "fixture-access", "refresh_token": UUID().uuidString, "token_type": "Bearer",
            "scope": "mcp:read offline_access", "expires_in": 3600,
            "connection_id": (previous?.connectionID ?? UUID()).uuidString,
            "connection_expires_at": "2099-02-01T13:45:01Z"
        ]
        token["connection_profile"] = profile
        return try Flusso.parseToken(JSONSerialization.data(withJSONObject: token), client: "client", previous: previous)
    }

    func testProfileIsPrivateAndUpdatedOnlyByTheRenewedGrant() throws {
        let original = try profiledGrant(["fullName": "Taylor Example", "email": "taylor@example.invalid"])
        let encoded = try JSONEncoder().encode(original)
        let stored = try JSONDecoder().decode(Grant.self, from: encoded)
        let profile = try XCTUnwrap(stored.profile)
        XCTAssertEqual(profile.fullName, "Taylor Example")
        XCTAssertEqual(profile.email, "taylor@example.invalid")
        XCTAssertFalse(String(reflecting: stored).contains(profile.email))
        XCTAssertFalse(String(reflecting: profile).contains("Taylor"))
        XCTAssertFalse(String(describing: profile).contains(profile.email))
        let next = try profiledGrant(["email": "new@example.invalid"], replacing: stored)
        XCTAssertEqual(next.profile?.email, "new@example.invalid")
        XCTAssertNil(next.profile?.fullName)
        let noName = try profiledGrant(["fullName": "", "email": profile.email], replacing: next)
        XCTAssertEqual(noName.profile?.email, profile.email)
        XCTAssertNil(noName.profile?.fullName)
        XCTAssertNil(try profiledGrant(nil, replacing: noName).profile)
    }

    func testInvalidOptionalDetailsDoNotBreakRotationOrRetainOldLabels() throws {
        let email = "fixture@example.invalid"
        let grant = try profiledGrant(["fullName": "Taylor Example", "email": email])
        let invalid: [Any] = [
            NSNull(), "invalid", ["fullName": "Missing email"], ["email": "@host"], ["email": "user@"],
            ["email": "a@@b"], ["email": "a@b c"], ["email": "a@b\n"], ["email": "a@b\u{202e}"],
            ["email": String(repeating: "a", count: 253) + "@b"],
            ["email": email, "fullName": "A\u{202e}B"], ["email": email, "fullName": "A\nB"],
            ["email": email, "fullName": String(repeating: "a", count: 121)], ["email": email, "fullName": 1]
        ]
        for value in invalid {
            let next = try profiledGrant(value, replacing: grant)
            XCTAssertEqual(next.connectionID, grant.connectionID)
            XCTAssertNil(next.profile)
            XCTAssertFalse(next.needsRenewal())
        }
    }

    func testDeniedGrantCannotRestoreItsOldLabelOrRenewOnUnlock() throws {
        var grant = try profiledGrant(["email": "fixture@example.invalid"])
        XCTAssertNotNil(grant.profile)
        XCTAssertNoThrow(try Flusso.requireAccess(grant))
        grant.markRejected()
        let stored = try JSONDecoder().decode(Grant.self, from: JSONEncoder().encode(grant))
        XCTAssertNil(stored.profile)
        XCTAssertEqual(stored.rejected, true)
        XCTAssertThrowsError(try Flusso.requireAccess(stored))
        XCTAssertFalse(stored.needsRenewal(at: stored.expiresAt))
    }

    func testLegacyGrantMigratesOnceAndExpiredConnectionsDoNotRenew() throws {
        let grant = try profiledGrant(nil)
        var old = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(grant)) as? [String: Any])
        old.removeValue(forKey: "profileRequested")
        let legacy = try JSONDecoder().decode(Grant.self, from: JSONSerialization.data(withJSONObject: old))
        XCTAssertTrue(legacy.needsRenewal())
        let renewed = try profiledGrant(nil, replacing: legacy)
        XCTAssertFalse(renewed.needsRenewal())
        XCTAssertTrue(renewed.needsRenewal(at: renewed.expiresAt))
        XCTAssertFalse(renewed.needsRenewal(at: try XCTUnwrap(renewed.connectionExpiresAt)))
    }

    func testOnlyVerifiedOwnedAccountsAreReturned() throws {
        let request = try Flusso.accountRequest(id: "request")
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: request) as? [String: Any])
        let params = try XCTUnwrap(json["params"] as? [String: Any])
        XCTAssertEqual(params["name"] as? String, "read_flusso")
        let args = try XCTUnwrap(params["arguments"] as? [String: Any])
        XCTAssertEqual(args["operationId"] as? String, "listTradingAccounts")
        XCTAssertEqual(args["fields"] as? [String], ["id", "displayName"])

        let account = UUID()
        let row = ["id": account.uuidString, "displayName": "Research"]
        func payload(_ rows: [[String: String]], ok: Bool = true, schema: String = "product.trading_accounts.v1") throws -> Data {
            let value: [String: Any] = ["operationId": "listTradingAccounts", "ok": ok, "status": 200, "outcome": "succeeded",
                                      "result": ["schemaVersion": schema, "rows": rows]]
            let text = String(decoding: try JSONSerialization.data(withJSONObject: value), as: UTF8.self)
            return try JSONSerialization.data(withJSONObject: [
                "jsonrpc": "2.0", "id": "request", "result": ["content": [["type": "text", "text": text]]]
            ])
        }
        func read(_ data: Data) throws -> [VaultAccount] {
            try Flusso.parseAccounts(data, type: "application/json", id: "request")
        }
        let data = try payload([row])
        let event = Data("event: message\r\ndata: ".utf8) + data + Data("\r\n\r\n".utf8)
        XCTAssertEqual(try read(data).first?.id, account)
        XCTAssertEqual(try Flusso.parseAccounts(event, type: "text/event-stream", id: "request"), try read(data))
        XCTAssertThrowsError(try Flusso.parseAccounts(event + event, type: "text/event-stream", id: "request"))
        XCTAssertThrowsError(try Flusso.parseAccounts(data, type: "application/json", id: "different"))
        XCTAssertThrowsError(try read(payload([row, row])))
        XCTAssertThrowsError(try read(payload([row], ok: false)))
        XCTAssertThrowsError(try read(payload([row], schema: "unknown")))
        XCTAssertThrowsError(try read(payload([["id": account.uuidString, "displayName": "fake\nlabel"]])))
        XCTAssertThrowsError(try read(payload([["id": "invalid", "displayName": "Demo"]])))
    }
}
