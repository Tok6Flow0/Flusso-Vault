using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using Fields = System.Collections.Generic.IReadOnlyDictionary<string, string>;

namespace Vault;

// Only these scope pairs may read a balance. Each request below fixes its own destination and method.
internal static class Balances
{
    private const int MaxBytes = 1_048_576;
    private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;
    private static readonly HttpClient Client = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
        Credentials = null, ActivityHeadersPropagator = null, MaxResponseHeadersLength = 32,
        PooledConnectionLifetime = TimeSpan.FromMinutes(2)
    }) { Timeout = TimeSpan.FromSeconds(15), MaxResponseContentBufferSize = MaxBytes };

    private static long lastNonce;
    internal static long NextNonce()
    {
        long last, next;
        do
        {
            last = Interlocked.Read(ref lastNonce);
            next = Math.Max(last + 1, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        } while (Interlocked.CompareExchange(ref lastNonce, next, last) != last);
        return next;
    }

    private static string Market(string venue, string scope)
    {
        if (venue == "binance" && scope.EndsWith("_ed25519", StringComparison.Ordinal)) return scope[..^8];
        if (venue is "binance" or "bybit" && scope.EndsWith("_rsa", StringComparison.Ordinal)) return scope[..^4];
        return scope;
    }

    internal static bool Supports(string venue, string scope) => (venue, Market(venue, scope)) switch
    {
        ("binance", "spot" or "futures" or "coinm_futures" or "margin" or "options") => true,
        ("bybit", "all" or "spot" or "futures") => scope is "all" or "spot" or "futures" or "futures_rsa",
        ("okx", "all" or "spot" or "futures") => true,
        ("kraken" or "bitget" or "mexc" or "poloniex", "spot" or "futures") => true,
        ("gate", "spot" or "futures" or "margin") => true,
        ("bitfinex", "spot" or "derivatives" or "margin") => true,
        ("bitflyer" or "bitvavo" or "bithumb" or "kucoin" or "alpaca", "all") => true,
        ("bitmart" or "bitrue" or "bitso" or "btcturk" or "gemini" or "luno" or "upbit", "spot") => true,
        ("coinbase" or "kalshi", "api") => true,
        ("oanda" or "tradier", "access_token") => true,
        _ => false
    };

    internal static async Task<IReadOnlyList<Balance>> ReadAsync(string venue, string scope, Fields fields, CancellationToken ct)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            using var first = Request(venue, scope, fields, NextNonce());
            using var response = await SendAsync(first, ct).ConfigureAwait(false);
            if (venue is not ("oanda" or "tradier")) return Decode(venue, scope, response.RootElement);
            var id = Account(venue, response.RootElement);
            using var summary = Request(venue, scope, fields, NextNonce(), id);
            using var data = await SendAsync(summary, ct).ConfigureAwait(false);
            return Decode(venue, scope, data.RootElement, id);
        }
        catch
        {
            ct.ThrowIfCancellationRequested();
            // Network exceptions can include signed URLs. Do not propagate them, even as inner exceptions.
            throw new InvalidOperationException("Couldn’t read this balance. Check your connection and key permissions.");
        }
    }

    internal static async Task VerifyKrakenAsync(Fields fields, bool trading, CancellationToken ct)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            using var request = Request("kraken", "spot", fields, NextNonce(), permissions: true);
            using var response = await SendAsync(request, ct).ConfigureAwait(false);
            Permissions(response.RootElement, fields["apiKey"], trading);
        }
        catch
        {
            ct.ThrowIfCancellationRequested();
            throw new InvalidOperationException("Couldn’t verify the required Kraken permissions.");
        }
    }

    internal static void Permissions(JsonElement root, string apiKey, bool trading)
    {
        var result = root.GetProperty("result");
        HashSet<string> required = ["query-funds"];
        if (trading) required.UnionWith(["query-open-trades", "query-closed-trades", "modify-trades", "close-trades"]);
        Require(root.GetProperty("error").GetArrayLength() == 0 && Text(result, "apiKey") == apiKey);
        foreach (var permission in result.GetProperty("permissions").EnumerateArray())
            Require(required.Remove(permission.GetString()!));
        Require(required.Count == 0);
    }

    private static async Task<JsonDocument> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        using var response = await Client.SendAsync(request, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);
        return await ParseAsync(request, response, ct).ConfigureAwait(false);
    }

    internal static async Task<JsonDocument> ParseAsync(HttpRequestMessage request, HttpResponseMessage response, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        Require(response.StatusCode == HttpStatusCode.OK && response.RequestMessage?.RequestUri == request.RequestUri
            && response.Content.Headers.ContentLength is not > MaxBytes
            && string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase));
        var bytes = await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        Require(bytes.Length <= MaxBytes);
        var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 24 });
        try { UniqueFields(document.RootElement); return document; }
        catch { document.Dispose(); throw; }
    }

    // Different JSON parsers choose different values for duplicate keys.
    private static void UniqueFields(JsonElement item)
    {
        if (item.ValueKind == JsonValueKind.Object)
        {
            HashSet<string> seen = new(StringComparer.Ordinal);
            foreach (var field in item.EnumerateObject())
            {
                Require(seen.Add(field.Name));
                UniqueFields(field.Value);
            }
        }
        else if (item.ValueKind == JsonValueKind.Array)
            foreach (var row in item.EnumerateArray()) UniqueFields(row);
    }

    private static void Require(bool valid)
    {
        if (!valid) throw new InvalidDataException("Invalid credential or account response.");
    }

    private static byte[] Bytes(string text) => Encoding.UTF8.GetBytes(text);
    private static string Hex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();
    private static string B64(byte[] bytes) => Convert.ToBase64String(bytes);
    private static string Url64(byte[] bytes) => B64(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static string KrakenSignature(string method, string body, long nonce, string base64Secret)
    {
        Require(method is "Balance" or "GetApiKeyInfo" or "BalanceEx" or "QueryOrders" or "AddOrder" or "CancelOrder");
        Require(base64Secret.Length == 88 && nonce > 0);
        var key = Convert.FromBase64String(base64Secret);
        try
        {
            Require(key.Length == 64);
            var hash = SHA256.HashData(Bytes(nonce.ToString(Invariant) + body));
            byte[] input = [.. Bytes("/0/private/" + method), .. hash];
            return B64(HMACSHA512.HashData(key, input));
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static string SignPem(string pem, string message, bool ed, bool pss)
    {
        if (!ed)
        {
            using var rsa = RSA.Create();
            rsa.ImportFromPem(pem);
            Require(rsa.KeySize >= 2048);
            return B64(rsa.SignData(Bytes(message), HashAlgorithmName.SHA256,
                pss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1));
        }

        // RFC 8410 PKCS#8 PrivateKeyInfo for Ed25519 with a 32-byte seed, as in the Mac client.
        var fields = PemEncoding.Find(pem);
        Require(!pss && pem[fields.Label] == "PRIVATE KEY" && pem[fields.Location] == pem.Trim());
        var der = Convert.FromBase64String(pem[fields.Base64Data]);
        try
        {
            ReadOnlySpan<byte> prefix = [0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20];
            Require(der.Length == 48 && der.AsSpan().StartsWith(prefix));
            var data = Bytes(message);
            var signature = new byte[64];
            Ed25519.Sign(der, prefix.Length, data, 0, data.Length, signature, 0);
            return B64(signature);
        }
        finally { CryptographicOperations.ZeroMemory(der); }
    }

    private static HttpRequestMessage Get(string address, params (string Key, string Value)[] headers)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, address);
        request.Headers.Add("Accept", "application/json");
        request.Headers.Add("Cache-Control", "no-store");
        foreach (var (name, value) in headers) request.Headers.Add(name, value);
        return request;
    }

    private static HttpRequestMessage Post(HttpRequestMessage request, string body, string contentType = "application/json")
    {
        request.Method = HttpMethod.Post;
        request.Content = new StringContent(body, Encoding.UTF8, contentType);
        return request;
    }

    private static HttpRequestMessage TokenRequest(string venue, string api, string secret, string pem, long time)
    {
        Require(Regex.IsMatch(api, @"\A[A-Za-z0-9_/-]{1,256}\z"));
        static string Segment(JsonObject value) => Url64(Bytes(value.ToJsonString()));
        string url, message;
        byte[] signature;
        var nonce = Guid.NewGuid();
        if (venue == "coinbase")
        {
            const string hostPath = "api.coinbase.com/api/v3/brokerage/accounts";
            url = "https://" + hostPath + "?limit=250";
            var header = Segment(new() { ["alg"] = "ES256", ["typ"] = "JWT", ["kid"] = api, ["nonce"] = nonce.ToString("N") });
            message = header + "." + Segment(new()
            {
                ["iss"] = "cdp", ["sub"] = api, ["nbf"] = time / 1000, ["exp"] = time / 1000 + 60, ["uri"] = "GET " + hostPath
            });
            using var ec = ECDsa.Create();
            ec.ImportFromPem(pem.Replace("\\n", "\n"));
            Require(ec.ExportParameters(false).Curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value);
            signature = ec.SignData(Bytes(message), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        else
        {
            var upbit = venue == "upbit";
            url = upbit ? "https://api.upbit.com/v1/accounts" : "https://api.bithumb.com/v1/accounts";
            var header = Segment(new() { ["typ"] = "JWT", ["alg"] = upbit ? "HS512" : "HS256" });
            var payload = new JsonObject { ["access_key"] = api, ["nonce"] = nonce.ToString("D") };
            if (!upbit) payload["timestamp"] = time;
            message = header + "." + Segment(payload);
            signature = upbit ? HMACSHA512.HashData(Bytes(secret), Bytes(message)) : HMACSHA256.HashData(Bytes(secret), Bytes(message));
        }
        return Get(url, ("Authorization", "Bearer " + message + "." + Url64(signature)));
    }

    internal static HttpRequestMessage Request(string venue, string scope, Fields fields, long timestamp,
        string? account = null, bool permissions = false)
    {
        Require(Supports(venue, scope) && (!permissions || (venue, scope) == ("kraken", "spot")));
        var api = fields["apiKey"];
        var secret = fields.GetValueOrDefault("apiSecret", "");
        var pem = fields.GetValueOrDefault("privateKey", "");
        var pass = fields.GetValueOrDefault("passphrase", "");
        var market = Market(venue, scope);
        var ms = timestamp.ToString(Invariant);
        var seconds = (timestamp / 1000).ToString(Invariant);
        var ed = scope.EndsWith("_ed25519", StringComparison.Ordinal);
        var asymmetric = ed || scope.EndsWith("_rsa", StringComparison.Ordinal) || venue is "kalshi" or "coinbase"
            || venue == "bitget" && pem.Length > 0;
        var bearer = venue is "oanda" or "tradier";
        var needsPass = venue is "kucoin" or "bitget" or "okx" or "bitmart";
        static bool Valid(string text, int max = 512) => text.Length > 0 && text.Length <= max && text.All(c => c is >= '!' and <= '~');
        Require(Valid(api, bearer || venue == "alpaca" ? 4096 : 512) && api != secret && api != account);
        Require(bearer || account == null);
        Require(fields.Keys.All(name => name switch
        {
            "apiKey" => true, "apiSecret" => !bearer && (!asymmetric || venue == "bitget"),
            "privateKey" => asymmetric || venue == "bitget", "passphrase" => needsPass,
            "keyVersion" => venue == "kucoin", "subaccount" => venue == "bitvavo", _ => false
        }));
        if (needsPass) Require(Valid(pass) && pass != secret && pass != api);
        if (asymmetric) Require(secret.Length == 0 && pem.Length is > 0 and <= 16_384);
        else if (!bearer) Require(Valid(secret, venue == "alpaca" ? 4096 : 512));

        string Sign(string text, bool base64 = false)
        {
            if (asymmetric) return SignPem(pem, text, ed, venue == "kalshi");
            var mac = HMACSHA256.HashData(Bytes(secret), Bytes(text));
            return base64 ? B64(mac) : Hex(mac);
        }

        switch (venue)
        {
            case "kraken" when market == "spot":
            {
                var method = permissions ? "GetApiKeyInfo" : "Balance";
                var body = "{\"nonce\":" + ms + (permissions ? "}" : ",\"assetVersion\":1}");
                return Post(Get("https://api.kraken.com/0/private/" + method, ("API-Key", api),
                    ("API-Sign", KrakenSignature(method, body, timestamp, secret))), body);
            }
            case "kraken":
            {
                var raw = Convert.FromBase64String(secret);
                try
                {
                    Require(raw.Length is 32 or 64);
                    var hash = SHA256.HashData(Bytes(ms + "/api/v3/accounts"));
                    return Get("https://futures.kraken.com/derivatives/api/v3/accounts",
                        ("APIKey", api), ("Nonce", ms), ("Authent", B64(HMACSHA512.HashData(raw, hash))));
                }
                finally { CryptographicOperations.ZeroMemory(raw); }
            }
            case "kucoin":
            {
                var version = fields["keyVersion"];
                Require(version is "2" or "3");
                const string path = "/api/v1/accounts";
                var request = Get("https://api.kucoin.com" + path, ("KC-API-KEY", api),
                    ("KC-API-KEY-VERSION", version), ("KC-API-TIMESTAMP", ms),
                    ("KC-API-SIGN", Sign(ms + "GET" + path, true)), ("KC-API-PASSPHRASE", Sign(pass, true)));
                request.Content = new StringContent("", Encoding.UTF8, "application/json");
                return request;
            }
            case "binance" or "bitrue" or "mexc" when venue != "mexc" || market == "spot":
            {
                var url = (venue, market) switch
                {
                    ("binance", "spot") => "https://api.binance.com/api/v3/account",
                    ("binance", "futures") => "https://fapi.binance.com/fapi/v3/balance",
                    ("binance", "coinm_futures") => "https://dapi.binance.com/dapi/v1/balance",
                    ("binance", "margin") => "https://api.binance.com/sapi/v1/margin/account",
                    ("binance", "options") => "https://eapi.binance.com/eapi/v1/marginAccount",
                    ("mexc", "spot") => "https://api.mexc.com/api/v3/account",
                    ("bitrue", "spot") => "https://openapi.bitrue.com/api/v1/account",
                    _ => throw new InvalidDataException()
                };
                var query = (venue == "binance" && market == "spot" ? "omitZeroBalances=true&" : "") + "timestamp=" + ms;
                return Get(url + "?" + query + "&signature=" + Uri.EscapeDataString(Sign(query)),
                    (venue == "mexc" ? "X-MEXC-APIKEY" : "X-MBX-APIKEY", api));
            }
            case "mexc":
                return Get("https://api.mexc.com/api/v1/private/account/assets",
                    ("ApiKey", api), ("Request-Time", ms), ("Signature", Sign(api + ms)));
            case "bybit":
                const string queryString = "accountType=UNIFIED";
                return Get("https://api.bybit.com/v5/account/wallet-balance?" + queryString, ("X-BAPI-API-KEY", api),
                    ("X-BAPI-TIMESTAMP", ms), ("X-BAPI-RECV-WINDOW", "5000"), ("X-BAPI-SIGN", Sign(ms + api + "5000" + queryString)));
            case "okx" or "bitget":
            {
                var okx = venue == "okx";
                var time = okx ? DateTimeOffset.FromUnixTimeMilliseconds(timestamp).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", Invariant) : ms;
                var path = okx ? "/api/v5/account/balance" : market == "spot"
                    ? "/api/v2/spot/account/assets" : "/api/v2/mix/account/accounts?productType=USDT-FUTURES";
                var prefix = okx ? "OK-ACCESS-" : "ACCESS-";
                return Get((okx ? "https://openapi.okx.com" : "https://api.bitget.com") + path,
                    (prefix + "KEY", api), (prefix + "TIMESTAMP", time), (prefix + "PASSPHRASE", pass),
                    (prefix + "SIGN", Sign(time + "GET" + path, true)));
            }
            case "gate":
            {
                var path = "/api/v4/" + (market == "futures" ? "futures/usdt" : market) + "/accounts";
                var text = "GET\n" + path + "\n\n" + Hex(SHA512.HashData(Array.Empty<byte>())) + "\n" + seconds;
                return Get("https://api.gateio.ws" + path, ("KEY", api), ("Timestamp", seconds),
                    ("SIGN", Hex(HMACSHA512.HashData(Bytes(secret), Bytes(text)))));
            }
            case "bitfinex":
            {
                const string path = "/v2/auth/r/wallets";
                var nonce = ms + "000";
                var mac = HMACSHA384.HashData(Bytes(secret), Bytes("/api" + path + nonce + "{}"));
                return Post(Get("https://api.bitfinex.com" + path, ("bfx-apikey", api),
                    ("bfx-nonce", nonce), ("bfx-signature", Hex(mac))), "{}");
            }
            case "bitflyer":
                return Get("https://api.bitflyer.com/v1/me/getbalance", ("ACCESS-KEY", api),
                    ("ACCESS-TIMESTAMP", ms), ("ACCESS-SIGN", Sign(ms + "GET/v1/me/getbalance")));
            case "bitmart":
                return Get("https://api-cloud.bitmart.com/spot/v1/wallet", ("X-BM-KEY", api));
            case "bitso":
            {
                var nonce = ms + RandomNumberGenerator.GetInt32(100_000, 1_000_000).ToString(Invariant);
                return Get("https://api.bitso.com/v3/balance/",
                    ("Authorization", "Bitso " + api + ":" + nonce + ":" + Sign(nonce + "GET/v3/balance/")));
            }
            case "bitvavo":
                return Get("https://api.bitvavo.com/v2/balance", ("Bitvavo-Access-Key", api),
                    ("Bitvavo-Access-Timestamp", ms), ("Bitvavo-Access-Signature", Sign(ms + "GET/v2/balance")));
            case "btcturk":
            {
                var raw = Convert.FromBase64String(secret);
                try
                {
                    Require(raw.Length >= 16);
                    return Get("https://api.btcturk.com/api/v1/users/balances", ("X-PCK", api), ("X-Stamp", ms),
                        ("X-Signature", B64(HMACSHA256.HashData(raw, Bytes(api + ms)))));
                }
                finally { CryptographicOperations.ZeroMemory(raw); }
            }
            case "luno":
                Require(!api.Contains(':'));
                return Get("https://api.luno.com/api/1/balance", ("Authorization", "Basic " + B64(Bytes(api + ":" + secret))));
            case "poloniex":
            {
                var path = market == "spot" ? "/accounts/balances" : "/v3/account/balance";
                return Get("https://api.poloniex.com" + path, ("key", api), ("signTimestamp", ms), ("signatureMethod", "HmacSHA256"),
                    ("signatureVersion", "2"), ("signature", Sign("GET\n" + path + "\nsignTimestamp=" + ms, true)));
            }
            case "gemini":
            {
                var payload = B64(Bytes("{\"request\":\"/v1/balances\",\"nonce\":" + seconds + "}"));
                var mac = HMACSHA384.HashData(Bytes(secret), Bytes(payload));
                return Post(Get("https://api.gemini.com/v1/balances", ("X-GEMINI-APIKEY", api),
                    ("X-GEMINI-PAYLOAD", payload), ("X-GEMINI-SIGNATURE", Hex(mac))), "", "text/plain");
            }
            case "coinbase" or "upbit" or "bithumb":
                return TokenRequest(venue, api, secret, pem, timestamp);
            case "alpaca":
                return Get("https://api.alpaca.markets/v2/account", ("APCA-API-KEY-ID", api), ("APCA-API-SECRET-KEY", secret));
            case "kalshi":
                Require(Regex.IsMatch(api, @"\A[A-Za-z0-9_-]{1,128}\z"));
                const string portfolio = "/trade-api/v2/portfolio/balance";
                return Get("https://external-api.kalshi.com" + portfolio, ("KALSHI-ACCESS-KEY", api),
                    ("KALSHI-ACCESS-TIMESTAMP", ms), ("KALSHI-ACCESS-SIGNATURE", Sign(ms + "GET" + portfolio)));
            case "oanda":
                Require(account == null || Regex.IsMatch(account, @"\A[0-9]{3}-[0-9]{3}-[0-9]{1,20}-[0-9]{3}\z"));
                return Get("https://api-fxtrade.oanda.com/v3/accounts" + (account == null ? "" : "/" + account + "/summary"),
                    ("Authorization", "Bearer " + api));
            case "tradier":
                Require(account == null || Regex.IsMatch(account, @"\A[A-Z0-9]{1,32}\z"));
                return Get(account == null ? "https://api.tradier.com/v1/user/profile"
                    : "https://api.tradier.com/v1/accounts/" + account + "/balances", ("Authorization", "Bearer " + api));
            default: throw new InvalidDataException();
        }
    }

    private static string Text(JsonElement row, string field) =>
        row.GetProperty(field).GetString() ?? throw new InvalidDataException();

    private static JsonElement Only(JsonElement rows)
    {
        Require(rows.GetArrayLength() == 1);
        return rows[0];
    }

    internal static string Account(string venue, JsonElement root)
    {
        if (venue == "oanda") return Text(Only(root.GetProperty("accounts")), "id");
        Require(venue == "tradier");
        var row = root.GetProperty("profile").GetProperty("account");
        if (row.ValueKind == JsonValueKind.Array) row = Only(row);
        Require(Text(row, "status") == "active");
        return Text(row, "account_number");
    }

    // Fail on values decimal.TryParse would silently round. Never convert through binary floating point.
    private static decimal Quantity(string text, bool signed)
    {
        Require(text.Length is > 0 and <= 40 && (signed || text[0] != '-')
            && Regex.IsMatch(text, @"\A-?[0-9]+(?:\.[0-9]+)?\z"));
        var parsed = decimal.Parse(text, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, Invariant);
        static string Normalize(string amount) =>
            (amount.Contains('.') ? amount.TrimEnd('0').TrimEnd('.') : amount).TrimStart('-', '0');
        Require(Normalize(parsed.ToString(Invariant)) == Normalize(text));
        return parsed;
    }

    private static decimal Add(decimal x, decimal y)
    {
        var sum = x + y;
        Require(sum - x == y && sum - y == x);
        return sum;
    }

    internal static IReadOnlyList<Balance> Decode(string venue, string scope, JsonElement root, string? account = null)
    {
        Require(Supports(venue, scope));
        var totals = new SortedDictionary<string, decimal>(StringComparer.Ordinal);
        HashSet<string> ids = new(StringComparer.Ordinal);
        void Unique(string id) => Require(id.Length > 0 && ids.Add(id));
        void Record(string asset, decimal value, bool combine = false)
        {
            Require(Encoding.UTF8.GetByteCount(asset) <= 48 && Regex.IsMatch(asset, @"\A[\p{L}0-9][\p{L}0-9._-]*\z"));
            if (venue is "coinbase" or "upbit" or "bithumb") Require(Regex.IsMatch(asset, @"\A[A-Z0-9][A-Z0-9._-]{0,31}\z"));
            if (venue is "oanda" or "tradier" or "alpaca" or "kalshi") Require(Regex.IsMatch(asset, @"\A[A-Z]{3}\z"));
            if (totals.TryGetValue(asset, out var prior)) Require(combine);
            totals[asset] = Add(prior, value);
        }
        static decimal Net(JsonElement row, string field) => Quantity(Text(row, field), true);
        static decimal Funds(JsonElement row, string field) => Quantity(Text(row, field), false);
        static decimal Amount(JsonElement item) => Quantity(item.ValueKind == JsonValueKind.Number
            ? item.GetRawText() : item.GetString() ?? throw new InvalidDataException(), true);
        static decimal Both(JsonElement row, string a, string b) => Add(Funds(row, a), Funds(row, b));
        static JsonElement.ArrayEnumerator Rows(JsonElement row, string field) => row.GetProperty(field).EnumerateArray();
        var market = Market(venue, scope);
        switch (venue)
        {
            case "kraken" when market == "spot":
                Require(root.GetProperty("error").GetArrayLength() == 0);
                foreach (var row in root.GetProperty("result").EnumerateObject())
                    Record(row.Name, Quantity(row.Value.GetString() ?? throw new InvalidDataException(), true));
                break;
            case "kraken":
                var accounts = root.GetProperty("accounts");
                Require(Text(root, "result") == "success" && accounts.EnumerateObject().Any());
                foreach (var wallet in accounts.EnumerateObject())
                {
                    var kind = Text(wallet.Value, "type");
                    Require(kind is "multiCollateralMarginAccount" or "cashAccount" or "marginAccount");
                    var multi = kind == "multiCollateralMarginAccount";
                    foreach (var row in wallet.Value.GetProperty(multi ? "currencies" : "balances").EnumerateObject())
                        Record(row.Name.ToUpperInvariant(), Amount(multi ? row.Value.GetProperty("quantity") : row.Value), true);
                }
                break;
            case "kucoin":
                Require(Text(root, "code") == "200000");
                foreach (var row in Rows(root, "data"))
                {
                    Unique(Text(row, "id"));
                    var type = Text(row, "type");
                    if (type is "margin" or "margin_v2" or "isolated" or "isolated_v2") continue;
                    Require(type is "main" or "trade" or "trade_hf");
                    Record(Text(row, "currency"), Funds(row, "balance"), true);
                }
                break;
            case "binance" or "mexc" or "bitrue" when market == "spot":
                Require(!root.TryGetProperty("code", out _) && (venue == "bitrue" || Text(root, "accountType") == "SPOT"));
                foreach (var row in Rows(root, "balances")) Record(Text(row, "asset"), Both(row, "free", "locked"));
                break;
            case "binance" when market is "margin" or "options":
                Require(!root.TryGetProperty("code", out _));
                var margin = market == "margin";
                foreach (var row in Rows(root, margin ? "userAssets" : "asset"))
                    Record(Text(row, "asset"), Net(row, margin ? "netAsset" : "equity"));
                break;
            case "binance":
                foreach (var row in root.EnumerateArray()) Record(Text(row, "asset"), Net(row, "balance"));
                break;
            case "bybit":
                Require(root.GetProperty("retCode").GetInt32() == 0);
                var unified = Only(root.GetProperty("result").GetProperty("list"));
                Require(Text(unified, "accountType") == "UNIFIED");
                foreach (var row in Rows(unified, "coin")) Record(Text(row, "coin"), Net(row, "equity"));
                break;
            case "okx":
                Require(Text(root, "code") == "0");
                foreach (var row in Rows(Only(root.GetProperty("data")), "details")) Record(Text(row, "ccy"), Net(row, "eq"));
                break;
            case "gate" when market == "futures":
                Require(Text(root, "currency") == "USDT");
                Record("USDT", Net(root, "total"));
                break;
            case "gate" when market == "margin":
                foreach (var pair in root.EnumerateArray())
                {
                    var left = pair.GetProperty("base");
                    var right = pair.GetProperty("quote");
                    var id = Text(pair, "currency_pair");
                    Require(id == Text(left, "currency") + "_" + Text(right, "currency"));
                    Unique(id);
                    foreach (var row in new[] { left, right })
                        Record(Text(row, "currency"), Add(Both(row, "available", "locked"), -Both(row, "borrowed", "interest")), true);
                }
                break;
            case "gate":
                foreach (var row in root.EnumerateArray()) Record(Text(row, "currency"), Both(row, "available", "locked"));
                break;
            case "mexc" or "btcturk":
                Require(root.GetProperty("success").GetBoolean() && root.GetProperty("code").GetInt32() == 0);
                foreach (var row in Rows(root, "data"))
                {
                    if (venue == "mexc") Record(Text(row, "currency"), Amount(row.GetProperty("equity")));
                    else Record(Text(row, "asset"), Quantity(Text(row, "balance").Replace(',', '.'), true));
                }
                break;
            case "bitget":
                Require(Text(root, "code") == "00000");
                foreach (var row in Rows(root, "data"))
                {
                    if (market == "spot") Record(Text(row, "coin"), Add(Both(row, "frozen", "locked"), Funds(row, "available")));
                    else Record(Text(row, "marginCoin"), Net(row, "accountEquity"));
                }
                break;
            case "gemini":
                foreach (var row in root.EnumerateArray())
                {
                    Require(Text(row, "type") == "exchange");
                    Record(Text(row, "currency"), Net(row, "amount"));
                }
                break;
            case "bitfinex":
                foreach (var wallet in root.EnumerateArray())
                {
                    var asset = wallet[1].GetString() ?? throw new InvalidDataException();
                    var type = wallet[0].GetString() switch
                    {
                        "exchange" => "spot", "funding" => "funding",
                        "margin" => asset.EndsWith("F0", StringComparison.Ordinal) ? "derivatives" : "margin",
                        _ => throw new InvalidDataException()
                    };
                    if (type == market) Record(asset, Amount(wallet[2]));
                }
                break;
            case "bitflyer":
                foreach (var row in root.EnumerateArray()) Record(Text(row, "currency_code"), Amount(row.GetProperty("amount")));
                break;
            case "bitmart":
                Require(root.GetProperty("code").GetInt32() == 1000);
                foreach (var row in Rows(root.GetProperty("data"), "wallet")) Record(Text(row, "id"), Both(row, "available", "frozen"));
                break;
            case "bitso":
                Require(root.GetProperty("success").GetBoolean());
                foreach (var row in Rows(root.GetProperty("payload"), "balances"))
                    Record(Text(row, "currency").ToUpperInvariant(), Net(row, "total"));
                break;
            case "bitvavo":
                foreach (var row in root.EnumerateArray()) Record(Text(row, "symbol"), Both(row, "available", "inOrder"));
                break;
            case "luno":
                foreach (var row in Rows(root, "balance"))
                {
                    Unique(Text(row, "account_id"));
                    Record(Text(row, "asset"), Net(row, "balance"), true);
                }
                break;
            case "poloniex" when market == "spot":
                var spot = Only(root);
                Require(Text(spot, "accountType") == "SPOT");
                foreach (var row in Rows(spot, "balances"))
                    Record(Text(row, "currency"), Add(Net(row, "available"), Funds(row, "hold")));
                break;
            case "poloniex":
                Require(root.GetProperty("code").GetInt32() == 200);
                foreach (var row in Rows(root.GetProperty("data"), "details")) Record(Text(row, "ccy"), Net(row, "eq"));
                break;
            case "coinbase":
                Require(!root.GetProperty("has_next").GetBoolean());
                foreach (var row in Rows(root, "accounts"))
                {
                    Unique(row.GetProperty("uuid").GetGuid().ToString("D"));
                    var currency = Text(row, "currency");
                    var free = row.GetProperty("available_balance");
                    var held = row.GetProperty("hold");
                    Require(Text(free, "currency") == currency && Text(held, "currency") == currency);
                    Record(currency, Add(Funds(free, "value"), Funds(held, "value")), true);
                }
                break;
            case "bithumb" or "upbit":
                foreach (var row in root.EnumerateArray()) Record(Text(row, "currency"), Both(row, "balance", "locked"));
                break;
            case "alpaca":
                Require(Text(root, "status") == "ACTIVE");
                Record(Text(root, "currency"), Net(root, "cash"));
                break;
            case "kalshi":
                Record("USD", Funds(root, "balance_dollars"));
                break;
            case "oanda":
                var summary = root.GetProperty("account");
                Require(Text(summary, "id") == account);
                Record(Text(summary, "currency"), Net(summary, "balance"));
                break;
            case "tradier":
                var balances = root.GetProperty("balances");
                Require(Text(balances, "account_number") == account);
                var cash = balances.GetProperty("total_cash");
                Require(cash.ValueKind == JsonValueKind.Number);
                Record("USD", Amount(cash));
                break;
            default: throw new InvalidDataException();
        }
        return totals.Where(p => p.Value != 0).Select(p => new Balance(p.Key, p.Value)).ToArray();
    }
}
