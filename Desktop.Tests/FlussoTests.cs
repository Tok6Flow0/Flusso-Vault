using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Vault.Tests;

public sealed class FlussoTests
{
    private readonly Guid account = Guid.NewGuid();
    private readonly byte[] device = Signing.NewKey();
    private readonly Grant grant = new(Guid.NewGuid(), null, DateTimeOffset.UtcNow.AddHours(1), "client", "access", "refresh");
    private const long Now = 1_712_345_678_901;
    private const string Link = "stream.flusso.vault://";
    private const string Order = """{"cl_ord_id":"0123456789abcdef0123456789abcdef","ordertype":"limit","pair":"XBT/USD","type":"buy","price":"32500.25","volume":"0.001"}""";
    private DeviceOwner Owner => Signing.Owner(grant, device, account);

    private static byte[] Decode(string value) =>
        Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/') + new string('=', (4 - value.Length % 4) % 4));

    [Fact]
    public void OAuthPinsPublicClientAndUsesPkce()
    {
        const string verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        const string redirect = "http://127.0.0.1:51727/oauth/callback";
        var address = Flusso.AuthorizationUrl("app&client", redirect, "only-this-state", verifier);
        Assert.StartsWith("https://flusso.stream/oauth/authorize?", address);
        Assert.Contains("client_id=app%26client", address);
        Assert.Contains("code_challenge_method=S256", address);
        Assert.Contains("code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", address);
        Assert.Contains("scope=mcp%3Aread%20offline_access", address);
        Assert.DoesNotContain(verifier, address);
        var name = Signing.ClientName(device);
        var registration = JsonSerializer.SerializeToElement(new
        {
            client_id = "fixture", client_name = name, client_kind = "listener",
            redirect_uris = new[] { redirect }, token_endpoint_auth_method = "none"
        });
        Assert.Equal("fixture", Flusso.ParseRegistration(registration, name, redirect));
        Assert.Throws<InvalidDataException>(() => Flusso.ParseRegistration(registration, name, redirect + "/"));
        Assert.Throws<InvalidDataException>(() => Flusso.ParseRegistration(registration, "different", redirect));
    }

    [Fact]
    public async Task CallbackAcceptsOnlyTheExpectedStateIssuerHostAndCode()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        const string query = "state=owner&iss=https%3A%2F%2Fflusso.stream&code=synthetic";
        byte[] Request(string q, string headers = "") =>
            Encoding.ASCII.GetBytes($"GET /oauth/callback?{q} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{headers}\r\n");
        foreach (var invalid in new[] { query.Replace("owner", "other"), query.Replace(".stream", ".stream.invalid"),
            query + "%00", query + "%0A", query + "#other", query + "&state=owner", query + "&error=denied" })
            Assert.Null(Flusso.ParseCallback(Request(invalid), port, "owner"));
        Assert.Null(Flusso.ParseCallback(Request(query, "Host: localhost\r\n"), port, "owner"));
        Assert.Null(Flusso.ParseCallback(Request(query), port + 1, "owner"));
        Assert.Equal("", Flusso.ParseCallback(Request(query.Replace("code=", "error=")), port, "owner"));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var result = Flusso.ReceiveAsync(listener, "owner", deadline.Token);
        using var browser = new TcpClient();
        await browser.ConnectAsync(IPAddress.Loopback, port, deadline.Token);
        await browser.GetStream().WriteAsync(Request(query), deadline.Token);
        using var reader = new StreamReader(browser.GetStream());
        var reply = await reader.ReadToEndAsync(deadline.Token);
        Assert.Contains("Cache-Control: no-store", reply);
        Assert.DoesNotContain("synthetic", reply);
        Assert.Equal("synthetic", await result);
        deadline.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Flusso.ReceiveAsync(listener, "owner", deadline.Token));
    }

    [Fact]
    public void RefreshMustRotateAndPreserveIdentityScopeAndLifetime()
    {
        JsonElement Response(string refresh = "rotated", string scope = "mcp:read offline_access",
            Guid? id = null, DateTimeOffset? end = null, int duration = 300) => JsonSerializer.SerializeToElement(new
        {
            access_token = "access-next", refresh_token = refresh, token_type = "bearer", scope, expires_in = duration,
            connection_id = id ?? grant.ConnectionId, connection_expires_at = end
        });
        var next = Flusso.ParseGrant(Response(), "client", grant);
        Assert.Equal(grant.ConnectionId, next.ConnectionId);
        Assert.DoesNotContain(next.AccessToken, next.ToString());
        Assert.DoesNotContain(next.RefreshToken, next.ToString());
        foreach (var invalid in new[] { Response(grant.RefreshToken), Response(scope: "mcp:read mcp:write offline_access"),
            Response(id: Guid.NewGuid()), Response(id: Guid.Empty), Response(end: DateTimeOffset.UtcNow.AddHours(2)),
            Response(duration: 3601), Response(duration: 0) })
            Assert.Throws<InvalidDataException>(() => Flusso.ParseGrant(invalid, "client", grant));
        Assert.Throws<InvalidDataException>(() => Flusso.ParseGrant(Response(), "another", grant));
    }

    [Fact]
    public void ProfileIsOptionalDisplayDataAndNeverBlocksRotation()
    {
        Grant Rotate(object? profile) => Flusso.ParseGrant(JsonSerializer.SerializeToElement(new
        {
            access_token = "next", refresh_token = "replacement", token_type = "bearer", scope = "mcp:read offline_access",
            expires_in = 300, connection_id = grant.ConnectionId, connection_expires_at = (DateTimeOffset?)null,
            connection_profile = profile
        }), "client", grant);

        const string email = "avery@example.test";
        var refreshed = Rotate(new { fullName = "Avery Lane", email });
        Assert.Equal(new ConnectionProfile("Avery Lane", email), refreshed.Profile);
        Assert.DoesNotContain(email, refreshed.ToString());
        Assert.DoesNotContain("Avery", refreshed.Profile!.ToString());
        Assert.Equal(new ConnectionProfile("", email), Rotate(new { fullName = "", email }).Profile);
        Assert.Equal(new ConnectionProfile("", email), Rotate(new { email }).Profile);
        foreach (var invalid in new object?[] { null, 7, new { fullName = "Avery" }, new { fullName = "A\nB", email },
            new { fullName = "A\u202eB", email }, new { fullName = new string('x', 121), email },
            new { fullName = 4, email }, new { email = "a b@example.test" }, new { email = "a@b@c" },
            new { email = "@invalid" }, new { email = "a@b\u200bc" }, new { email = new string('x', 253) + "@a" } })
        {
            var next = Rotate(invalid);
            Assert.Null(next.Profile);
            Assert.Equal("replacement", next.RefreshToken);
            Assert.False(next.NeedsRefresh(DateTimeOffset.UtcNow));
        }
        var now = DateTimeOffset.UtcNow;
        Assert.True(grant.NeedsRefresh(now));
        Assert.False(refreshed.NeedsRefresh(now));
        Assert.True(refreshed.NeedsRefresh(refreshed.ExpiresAt));
        Assert.False((grant with { Rejected = true }).NeedsRefresh(now));
        Assert.False((grant with { ConnectionExpiresAt = now }).NeedsRefresh(now));
    }

    [Fact]
    public async Task DeniedGrantsAndLockedSessionsStopBeforeTheOrderDecision()
    {
        var denied = grant with { Rejected = true };
        var locked = new CancellationToken(canceled: true);
        var challenge = Challenge("AddOrder", Order);
        var fields = new Dictionary<string, string>();
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => Flusso.RenewAsync(denied, locked));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => Flusso.RpcAsync(denied, "id", [], locked));
        foreach (var invalid in new[] { denied, grant with { ExpiresAt = DateTimeOffset.UtcNow },
            grant with { ConnectionExpiresAt = DateTimeOffset.UtcNow }, grant with { AccessToken = "" } })
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                Signing.ReplyAsync(invalid, device, account, challenge, fields, true, locked));
        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            Signing.ReplyAsync(grant, device, account, challenge, fields, true, locked));
        // Neither rejected path consumed the synthetic challenge.
        challenge.Consume(Owner, false, Now);
    }

    [Fact]
    public void OnlyTheMatchedAccountDirectoryIsAccepted()
    {
        byte[] Body(params string[] names) => JsonSerializer.SerializeToUtf8Bytes(new
        {
            jsonrpc = "2.0", id = "request", result = new { structuredContent = new
            {
                operationId = "listTradingAccounts", ok = true, status = 200, outcome = "succeeded",
                result = new { schemaVersion = "product.trading_accounts.v1", rows = names.Select(displayName => new { id = account, displayName }) }
            } }
        });
        var body = Body("Main");
        var stream = Encoding.UTF8.GetBytes("event: message\r\ndata: " + Encoding.UTF8.GetString(body) + "\r\n\r\n");
        Assert.Equal(new VaultAccount(account, "Main"), Assert.Single(Flusso.ParseAccounts(Flusso.ParseRpc(stream, true, "request", false))));
        Assert.Throws<InvalidOperationException>(() => Flusso.ParseRpc(stream.Concat(stream).ToArray(), true, "request", false));
        Assert.Throws<InvalidOperationException>(() => Flusso.ParseRpc(body, false, "wrong", false));
        foreach (var invalid in new[] { Body("Main", "Second"), Body("line\nbreak"), Body(" Main") })
            Assert.Throws<InvalidDataException>(() => Flusso.ParseAccounts(Flusso.ParseRpc(invalid, false, "request", false)));
    }

    private static void Verify(string encoded, string message, string signature)
    {
        var point = Decode(encoded);
        Assert.Equal(65, point.Length);
        Assert.Equal(4, point[0]);
        using var verifier = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = point[1..33], Y = point[33..] }
        });
        Assert.True(verifier.VerifyData(Encoding.UTF8.GetBytes(message), Decode(signature), HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    [Fact]
    public void LinksBindExactAccountVenueScopeConnectionAndDevice()
    {
        var challenge = Guid.NewGuid();
        var raw = $"{Link}check?account={account:D}&venue=kraken&challenge={challenge:D}";
        var check = Assert.IsType<Check>(Check.Parse(raw));
        Assert.True(check.Current);
        Assert.Equal("spot", check.Scope);
        Assert.Null(Check.Parse(raw + "&scope=spot"));
        Assert.Null(Check.Parse(raw + "&scope=wallet"));
        Assert.Null(Check.Parse(raw + "#ignored"));
        Assert.Null(Check.Parse(raw.Replace(challenge.ToString(), Guid.Empty.ToString())));
        var open = Assert.IsType<Check>(Check.Parse(Link + "open?venue=kraken&scope=spot"));
        Assert.True(open.IsOpen);
        Assert.False(open.Current);
        Assert.Throws<InvalidOperationException>(() => Signing.Receipt(device, open, account, "kraken", "spot", grant.ConnectionId));
        Assert.Throws<InvalidOperationException>(() => Signing.Receipt(device, check, Guid.NewGuid(), "kraken", "spot", grant.ConnectionId));
        var futures = Assert.IsType<Check>(Check.Parse(raw + "&scope=futures"));
        Assert.Throws<InvalidOperationException>(() => Signing.Receipt(device, futures, account, "kraken", "futures", grant.ConnectionId, "key"));
        var read = Signing.Receipt(device, futures, account, "kraken", "futures", grant.ConnectionId);
        Assert.Contains(".kraken~futures.", read);
        var receipt = Signing.Receipt(device, check, account, "kraken", "spot", grant.ConnectionId, "synthetic-key");
        Assert.StartsWith($"{Flusso.ReceiptBase}vault2.{challenge:D}.{account:D}.kraken.{grant.ConnectionId:D}.", receipt);
        var parts = receipt[Flusso.ReceiptBase.Length..].Split('.');
        Assert.Equal(9, parts.Length);
        Assert.Equal("Vault by Flusso · " + Flusso.Encode(SHA256.HashData(Decode(parts[5]))[..16]), Signing.ClientName(device));
        Assert.Equal(Flusso.Encode(SHA256.HashData("synthetic-key"u8)), parts[6]);
        Verify(parts[5], string.Join('.', parts[..8]), parts[^1]);
        Assert.Throws<InvalidDataException>(() => Flusso.OpenUrl("https://flusso.stream.invalid/"));
        Assert.Throws<InvalidDataException>(() => Flusso.OpenUrl(receipt + " &"));
    }

    [Fact]
    public void ChannelVerifiesMethodSignatureNonceStageAndBoundedResult()
    {
        var nonces = new HashSet<Guid>();
        foreach (var reply in new byte[]?[] { null, null, "response"u8.ToArray() })
        {
            var frame = Flusso.Json(Signing.Envelope("request", device, Owner, reply));
            Assert.Equal("stream.flusso/vault", Flusso.Text(frame, "method"));
            var p = frame.GetProperty("params");
            Assert.Equal(10, p.EnumerateObject().Count());
            var nonce = p.GetProperty("nonce").GetGuid();
            Assert.True(nonces.Add(nonce));
            var time = p.GetProperty("issuedAtMs").GetInt64();
            var message = $"vault.channel.v1\n{account:D}\n{grant.ConnectionId:D}\nkraken\n{(reply == null ? "poll" : "reply")}\n{nonce:D}\n{time}\n{Owner.PublicKey}\n{(reply == null ? "e30" : Flusso.Encode(reply))}";
            Verify(Owner.PublicKey, message, Flusso.Text(p, "signature"));
        }
        JsonElement Result(string status, string body = "") => JsonSerializer.SerializeToElement(new { schemaVersion = "vault.channel.v1", status, body });
        Assert.Null(Signing.Response(Result("idle"), true));
        Assert.Null(Signing.Response(Result("accepted"), false));
        Assert.Equal("{}"u8.ToArray(), Signing.Response(Result("challenge", "e30"), true));
        Assert.Throws<InvalidDataException>(() => Signing.Response(Result("challenge", "e30"), false));
        Assert.Throws<InvalidDataException>(() => Signing.Response(Result("accepted", "e30"), false));
        Assert.Throws<InvalidDataException>(() => Signing.Response(Result("challenge", "e30="), true));
        Assert.Throws<InvalidOperationException>(() => Signing.Envelope("id", Signing.NewKey(), Owner, null));
    }

    private VaultChallenge Challenge(string operation, string parameters, long end = Now + 20_000, Guid? id = null) =>
        new(Encoding.UTF8.GetBytes($$"""{"id":"{{id ?? Guid.NewGuid()}}","expiresAtMs":{{end}},"operation":"{{operation}}","parameters":{{parameters}}}"""), Owner, Now);

    [Fact]
    public void ExactKrakenApprovalMatchesIndependentHmacVectorAndIsSingleUse()
    {
        var c = Challenge("AddOrder", Order);
        Assert.True(c.RequiresDecision);
        Assert.Throws<InvalidOperationException>(() => c.Consume(Owner with { Account = Guid.NewGuid() }, true, Now));
        Assert.Throws<InvalidOperationException>(() => c.Consume(Owner with { Connection = Guid.NewGuid() }, true, Now));
        Assert.Throws<InvalidOperationException>(() => c.Consume(Owner with { PublicKey = "other" }, true, Now));
        Assert.Throws<InvalidOperationException>(() => c.Consume(Owner, true, Now + 17_000));
        c.Consume(Owner, true, Now);
        Assert.Throws<InvalidOperationException>(() => c.Consume(Owner, true, Now));
        Assert.Throws<InvalidDataException>(() => Challenge("BalanceEx", "{}", id: c.Id));
        var secret = Convert.ToBase64String(Enumerable.Range(0, 64).Select(i => (byte)i).ToArray());
        var fields = new Dictionary<string, string> { ["apiKey"] = "fixture", ["apiSecret"] = secret };
        var body = Flusso.Json(Signing.ReplyBody(c, fields, true, Now));
        Assert.DoesNotContain(secret, body.GetRawText());
        Assert.Equal("2024-04-05T19:34:58.901Z", Flusso.Text(body, "deadline"));
        Assert.Equal("qRGY5ctB/tguLf1KKnOfUkLXAFtYULWj+Qc4BGNe9FBne90hHaXEyn61SalTF3cCTQ1BbXxP6ivgGv9MQAh12w==", Flusso.Text(body, "apiSign"));
        var denied = Flusso.Json(Signing.ReplyBody(c, fields, false, Now));
        foreach (var name in new[] { "apiKey", "nonce", "deadline", "apiSign" }) Assert.Empty(Flusso.Text(denied, name));
    }

    [Fact]
    public void OnlyTheExactReadCancelAndLimitFormsAreAccepted()
    {
        Assert.False(Challenge("BalanceEx", "{}").RequiresDecision);
        Assert.False(Challenge("QueryOrders", """{"txid":"OAAAAA-00000-111111","trades":"true"}""").RequiresDecision);
        Assert.True(Challenge("CancelOrder", """{"txid":"OAAAAA-00000-111111","pair":"XBT/USD"}""").RequiresDecision);
        foreach (var op in new[] { "Balance", "GetApiKeyInfo", "Withdraw", "CancelAll", "Transfer", "" })
            Assert.Throws<InvalidDataException>(() => Challenge(op, "{}"));
        foreach (var invalid in new[] { Order.Replace("limit", "market"), Order.Replace("0.001", "0.000"),
            Order.Replace("0.001", "1e8"), Order.Replace("XBT/USD", "XBT&test"), Order.Replace("buy", "BUY"),
            Order[..^1] + ",\"leverage\":\"2\"}", Order[..^1] + ",\"oflags\":\"post\",\"timeinforce\":\"IOC\"}" })
            Assert.Throws<InvalidDataException>(() => Challenge("AddOrder", invalid));
        Assert.Throws<JsonException>(() => Challenge("AddOrder", Order[..^1] + ",\"price\":\"100\"}"));
        foreach (var expiry in new[] { Now, Now - 1, Now + 30_001, long.MaxValue })
            Assert.Throws<InvalidDataException>(() => Challenge("BalanceEx", "{}", expiry));
    }
}
