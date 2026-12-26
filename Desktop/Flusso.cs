using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Vault;

internal sealed record ConnectionProfile(string FullName, string Email)
{
    public override string ToString() => "Private profile";
}

internal sealed record Grant(Guid ConnectionId, DateTimeOffset? ConnectionExpiresAt, DateTimeOffset ExpiresAt,
    string ClientId, string AccessToken, string RefreshToken, ConnectionProfile? Profile = null,
    bool ProfileRequested = false, bool Rejected = false)
{
    // Older vault files have no profile. Upgrade once on unlock, then use normal token rotation.
    public bool NeedsRefresh(DateTimeOffset now) => !Rejected && !(ConnectionExpiresAt <= now)
        && (!ProfileRequested || ExpiresAt <= now);
    public override string ToString() => "Grant (locked)";
}

internal sealed record VaultAccount(Guid Id, string Name);

internal static class Flusso
{
    internal sealed class AccessDenied : UnauthorizedAccessException;
    private const string Origin = "https://flusso.stream";
    private const string Resource = Origin + "/mcp";
    private const string Scope = "mcp:read offline_access";
    private const string CallbackPath = "/oauth/callback";
    internal const string ReceiptBase = Origin + "/app/accounts/connections#";
    private static readonly HttpClient Http = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false, UseCookies = false, UseProxy = false, Credentials = null,
        ActivityHeadersPropagator = null, MaxResponseHeadersLength = 32, PooledConnectionLifetime = TimeSpan.FromMinutes(5)
    });

    internal static byte[] Payload(JsonObject value) => Encoding.UTF8.GetBytes(value.ToJsonString());
    internal static string Encode(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    internal static bool Opaque(string? text, int max = 16_384) =>
        !string.IsNullOrEmpty(text) && text.Length <= max && text.All(c => c is >= '!' and <= '~');

    private static void Browser(string address) =>
        Process.Start(new ProcessStartInfo(address) { UseShellExecute = true })?.Dispose();

    internal static void OpenUrl(string address)
    {
        if (address.Length > 1024 || !address.StartsWith(ReceiptBase, StringComparison.Ordinal)
            || address[ReceiptBase.Length..].Split('.')[0] is not ("vault1" or "vault2")
            || !address[ReceiptBase.Length..].All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' or '~'))
            throw new InvalidDataException();
        Browser(address);
    }

    internal static async Task<Grant> ConnectAsync(byte[] key, CancellationToken ct)
    {
        var name = Signing.ClientName(key);
        var state = Encode(RandomNumberGenerator.GetBytes(32));
        var verifier = Encode(RandomNumberGenerator.GetBytes(32));
        string client, code, redirect;
        using (var listener = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true })
        {
            listener.Start(16);
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            redirect = $"http://127.0.0.1:{port}{CallbackPath}";
            var registration = Payload(new()
            {
                ["client_name"] = name, ["client_kind"] = "listener", ["redirect_uris"] = new JsonArray(redirect),
                ["grant_types"] = new JsonArray("authorization_code", "refresh_token"), ["response_types"] = new JsonArray("code"),
                ["token_endpoint_auth_method"] = "none"
            });
            var result = await PostAsync("/oauth/register", registration, null, ct);
            client = ParseRegistration(Json(result.Bytes), name, redirect);
            ct.ThrowIfCancellationRequested();
            Browser(AuthorizationUrl(client, redirect, state, verifier));
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
            budget.CancelAfter(TimeSpan.FromMinutes(5));
            code = await ReceiveAsync(listener, state, budget.Token);
        }
        return await TokenAsync(client, new()
        {
            ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = redirect, ["code_verifier"] = verifier
        }, null, ct);
    }

    internal static string AuthorizationUrl(string client, string redirect, string state, string verifier) =>
        Origin + "/oauth/authorize?" + Form(new()
        {
            ["client_id"] = client, ["response_type"] = "code", ["redirect_uri"] = redirect, ["resource"] = Resource,
            ["scope"] = Scope, ["state"] = state, ["code_challenge_method"] = "S256",
            ["code_challenge"] = Encode(SHA256.HashData(Encoding.UTF8.GetBytes(verifier)))
        });

    private static string Form(Dictionary<string, string> fields) =>
        string.Join('&', fields.Select(x => x.Key + "=" + Uri.EscapeDataString(x.Value)));

    internal static string ParseRegistration(JsonElement value, string name, string redirect)
    {
        var id = Text(value, "client_id");
        var uris = value.GetProperty("redirect_uris");
        if (Text(value, "client_kind") != "listener" || Text(value, "client_name") != name
            || Text(value, "token_endpoint_auth_method") != "none" || !Opaque(id, 160)
            || uris.GetArrayLength() != 1 || uris[0].GetString() != redirect) throw new InvalidDataException();
        return id;
    }

    // Ignore unrelated loopback traffic, including browser preconnects and favicon requests.
    internal static async Task<string> ReceiveAsync(TcpListener listener, string state, CancellationToken ct)
    {
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var buffer = new byte[16_384];
        while (true)
        {
            using var client = await listener.AcceptTcpClientAsync(ct);
            if (client.Client.RemoteEndPoint is not IPEndPoint peer || !peer.Address.Equals(IPAddress.Loopback)) continue;
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
            budget.CancelAfter(TimeSpan.FromSeconds(4));
            try
            {
                using var stream = client.GetStream();
                var count = 0;
                while (count < buffer.Length)
                {
                    var read = await stream.ReadAsync(buffer.AsMemory(count), budget.Token);
                    if (read == 0) break;
                    count += read;
                    if (buffer.AsSpan(0, count).IndexOf("\r\n\r\n"u8) >= 0) break;
                }
                var code = ParseCallback(buffer.AsSpan(0, count), port, state);
                if (code is null) continue;
                const string reply = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\n" +
                    "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'\r\n\r\n" +
                    "Return to Vault to see your connection status. You can close this tab.";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(reply), budget.Token);
                if (code.Length == 0) throw new UnauthorizedAccessException();
                return code;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
            catch (IOException) { }
            catch (SocketException) { }
        }
    }

    // A null result is unrelated traffic. An empty result is a state-bound denial.
    internal static string? ParseCallback(ReadOnlySpan<byte> data, int port, string state)
    {
        if (data.Length is < 4 or > 16_384 || data.IndexOf("\r\n\r\n"u8) != data.Length - 4) return null;
        foreach (var b in data)
            if (b > 126 || (b < 32 && b != '\r' && b != '\n')) return null;
        var lines = Encoding.ASCII.GetString(data[..^4]).Split("\r\n");
        var first = lines[0].Split(' ');
        if (first is not ["GET", var target, "HTTP/1.1"] || !target.StartsWith(CallbackPath + "?", StringComparison.Ordinal)
            || target.Contains('#') || lines.Any(x => x.Contains('\n') || x.Contains('\r'))) return null;
        var hosts = 0;
        foreach (var line in lines.Skip(1))
        {
            var colon = line.IndexOf(':');
            if (colon <= 0 || !line[..colon].All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) return null;
            var name = line[..colon].ToLowerInvariant();
            if (name is "transfer-encoding" or "content-length") return null;
            if (name == "host" && (++hosts != 1 || line[(colon + 1)..].Trim() != $"127.0.0.1:{port}")) return null;
        }
        if (hosts != 1) return null;
        var query = new Dictionary<string, string>();
        foreach (var part in target[(CallbackPath.Length + 1)..].Split('&'))
        {
            var pair = part.Split('=', 2);
            if (pair.Length != 2 || !query.TryAdd(pair[0], Uri.UnescapeDataString(pair[1]))) return null;
        }
        if (query.Count != 3 || query.GetValueOrDefault("state") != state || query.GetValueOrDefault("iss") != Origin) return null;
        if (query.ContainsKey("error")) return "";
        return query.TryGetValue("code", out var code) && Opaque(code, 4096) ? code : null;
    }

    internal static Task<Grant> RenewAsync(Grant grant, CancellationToken ct)
    {
        if (grant.Rejected || grant.ConnectionId == Guid.Empty || grant.ConnectionExpiresAt <= DateTimeOffset.UtcNow || !Opaque(grant.RefreshToken))
            throw new UnauthorizedAccessException();
        return TokenAsync(grant.ClientId, new() { ["grant_type"] = "refresh_token", ["refresh_token"] = grant.RefreshToken }, grant, ct);
    }

    private static async Task<Grant> TokenAsync(string client, Dictionary<string, string> fields, Grant? previous, CancellationToken ct)
    {
        if (!Opaque(client, 160)) throw new InvalidDataException();
        fields["client_id"] = client;
        fields["resource"] = Resource;
        fields["include_connection_profile"] = "true";
        var result = await PostAsync("/oauth/token", Encoding.UTF8.GetBytes(Form(fields)), null, ct);
        return ParseGrant(Json(result.Bytes), client, previous);
    }

    internal static Grant ParseGrant(JsonElement root, string client, Grant? previous = null)
    {
        var id = root.GetProperty("connection_id").GetGuid();
        var expiry = root.GetProperty("connection_expires_at");
        DateTimeOffset? end = expiry.ValueKind == JsonValueKind.Null ? null : expiry.GetDateTimeOffset();
        var lifetime = root.GetProperty("expires_in").GetInt32();
        var access = Text(root, "access_token");
        var refresh = Text(root, "refresh_token");
        var now = DateTimeOffset.UtcNow;
        if (id == Guid.Empty || !Opaque(client, 160) || !Opaque(access) || !Opaque(refresh) || access == refresh
            || end <= now || lifetime is < 1 or > 3600 || !Text(root, "token_type").Equals("Bearer", StringComparison.OrdinalIgnoreCase)
            || !Text(root, "scope").Split(' ', StringSplitOptions.RemoveEmptyEntries).Order(StringComparer.Ordinal).SequenceEqual(Scope.Split(' '))
            || previous != null && (previous.ConnectionId != id || previous.ClientId != client
                || previous.ConnectionExpiresAt != end || previous.RefreshToken == refresh)) throw new InvalidDataException();
        var expires = now.AddSeconds(lifetime);
        return new(id, end, end < expires ? end.Value : expires, client, access, refresh,
            ParseProfile(root), ProfileRequested: true);
    }

    private static bool SafeLabel(string text) => text == text.Trim() && !text.EnumerateRunes().Any(c =>
        Rune.GetUnicodeCategory(c) is UnicodeCategory.Control or UnicodeCategory.Format or
            UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator);

    // Display metadata is optional. Never lose a valid rotated grant to an invalid label.
    private static ConnectionProfile? ParseProfile(JsonElement root)
    {
        try
        {
            if (!root.TryGetProperty("connection_profile", out var profile) || profile.ValueKind != JsonValueKind.Object
                || !profile.TryGetProperty("email", out var email) || email.GetString() is not { Length: > 2 and <= 254 } address
                || !SafeLabel(address) || address.Any(char.IsWhiteSpace) || address.StartsWith('@') || address.EndsWith('@')
                || address.Count(c => c == '@') != 1) return null;
            var name = profile.TryGetProperty("fullName", out var value) ? value.GetString() ?? "" : "";
            return name.Length <= 120 && SafeLabel(name) ? new(name, address) : null;
        }
        catch (InvalidOperationException) { return null; }
    }

    internal static async Task<VaultAccount[]> AccountsAsync(Grant grant, CancellationToken ct)
    {
        var id = Guid.NewGuid().ToString("D");
        var request = Payload(new()
        {
            ["jsonrpc"] = "2.0", ["id"] = id, ["method"] = "tools/call",
            ["params"] = new JsonObject { ["name"] = "read_flusso", ["arguments"] = new JsonObject
            {
                ["operationId"] = "listTradingAccounts", ["detail"] = "full", ["fields"] = new JsonArray("id", "displayName")
            } }
        });
        return ParseAccounts(await RpcAsync(grant, id, request, ct));
    }

    internal static VaultAccount[] ParseAccounts(JsonElement result)
    {
        if (result.TryGetProperty("isError", out var error) && error.GetBoolean()) throw new InvalidDataException();
        if (!result.TryGetProperty("structuredContent", out var read))
        {
            var content = result.GetProperty("content")[0];
            if (Text(content, "type") != "text") throw new InvalidDataException();
            read = Json(Encoding.UTF8.GetBytes(Text(content, "text")));
        }
        var directory = read.GetProperty("result");
        var rows = directory.GetProperty("rows");
        if (!read.GetProperty("ok").GetBoolean() || read.GetProperty("status").GetInt32() != 200
            || Text(read, "operationId") != "listTradingAccounts" || Text(read, "outcome") != "succeeded"
            || Text(directory, "schemaVersion") != "product.trading_accounts.v1" || rows.GetArrayLength() > 1000)
            throw new InvalidDataException();
        var seen = new HashSet<Guid>();
        return rows.EnumerateArray().Select(row =>
        {
            var id = row.GetProperty("id").GetGuid();
            var name = Text(row, "displayName");
            if (id == Guid.Empty || !seen.Add(id) || name.Length is 0 or > 120 || !SafeLabel(name))
                throw new InvalidDataException();
            return new VaultAccount(id, name);
        }).ToArray();
    }

    internal static JsonElement Json(byte[] bytes)
    {
        using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 24 });
        return doc.RootElement.Clone();
    }

    internal static string Text(JsonElement item, string name) => item.GetProperty(name).GetString() ?? throw new InvalidDataException();

    internal static void RequireAccess(Grant grant)
    {
        var now = DateTimeOffset.UtcNow;
        if (grant.Rejected || grant.ConnectionId == Guid.Empty || grant.ConnectionExpiresAt <= now
            || grant.ExpiresAt <= now || !Opaque(grant.AccessToken))
            throw new UnauthorizedAccessException();
    }

    internal static async Task<JsonElement> RpcAsync(Grant grant, string id, byte[] body, CancellationToken ct, bool channel = false)
    {
        RequireAccess(grant);
        var response = await PostAsync("/mcp", body, grant.AccessToken, ct, channel);
        ct.ThrowIfCancellationRequested();
        return ParseRpc(response.Bytes, response.Stream, id, channel);
    }

    internal static JsonElement ParseRpc(byte[] bytes, bool stream, string id, bool channel)
    {
        IEnumerable<JsonElement> messages;
        if (stream)
        {
            var events = new UTF8Encoding(false, true).GetString(bytes).Replace("\r\n", "\n").Split("\n\n", 128, StringSplitOptions.None);
            if (events.Length >= 128) throw new InvalidDataException();
            messages = events.Select(e => string.Join('\n', e.Split('\n').Where(x => x.StartsWith("data:", StringComparison.Ordinal))
                    .Select(line => line[5..]))).Where(x => x.Length != 0).Select(x => Json(Encoding.UTF8.GetBytes(x)));
        }
        else messages = [Json(bytes)];
        var rpc = channel ? messages.Single() : messages.Single(x => x.TryGetProperty("id", out var rpcId) && rpcId.GetString() == id);
        if (Text(rpc, "jsonrpc") != "2.0" || Text(rpc, "id") != id || rpc.TryGetProperty("error", out _)
            || channel && rpc.EnumerateObject().Count() != 3) throw new InvalidDataException();
        return rpc.GetProperty("result");
    }

    private static async Task<(byte[] Bytes, bool Stream)> PostAsync(string path, byte[] body, string? access,
        CancellationToken ct, bool channel = false)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(channel ? 12 : 15));
        using var request = new HttpRequestMessage(HttpMethod.Post, Origin + path) { Content = new ByteArrayContent(body) };
        request.Content.Headers.ContentType = new(path == "/oauth/token" ? "application/x-www-form-urlencoded" : "application/json");
        request.Headers.Accept.Add(new("application/json"));
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        if (access != null)
        {
            request.Headers.Authorization = new("Bearer", access);
            request.Headers.Add("MCP-Protocol-Version", "2025-06-18");
            request.Headers.Accept.Add(new("text/event-stream"));
        }
        using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, budget.Token);
        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden
            || path == "/oauth/token" && response.StatusCode == HttpStatusCode.BadRequest) throw new AccessDenied();
        var type = response.Content.Headers.ContentType?.MediaType?.ToLowerInvariant();
        var limit = channel ? 10_240 : access == null ? 65_536 : 1_048_576;
        if ((int)response.StatusCode != (path == "/oauth/register" ? 201 : 200)
            || (type != "application/json" && !(type == "text/event-stream" && access != null))
            || response.Content.Headers.ContentLength > limit) throw new InvalidDataException();
        using var input = await response.Content.ReadAsStreamAsync(budget.Token);
        var buffer = new byte[limit + 1];
        var count = await input.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken: budget.Token);
        if (count > limit) throw new InvalidDataException();
        return (buffer[..count], type == "text/event-stream");
    }
}
