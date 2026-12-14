using System.Collections.Frozen;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using static Vault.Flusso;

namespace Vault;

// Links can only navigate or stage an account check. They carry no secrets or orders.
internal sealed class Check
{
    private readonly long received = Environment.TickCount64;
    public string Venue { get; }
    public string Scope { get; }
    public Guid Account { get; }
    public Guid Challenge { get; }
    public bool Current => !IsOpen && Environment.TickCount64 - received is >= 0 and < 180_000;
    public bool IsOpen => Challenge == Guid.Empty;
    internal string ReceiptId => DefaultScope(Venue) == Scope ? Venue : Venue + "~" + Scope;

    private Check(string venue, string scope, Guid account = default, Guid challenge = default) =>
        (Venue, Scope, Account, Challenge) = (venue, scope, account, challenge);

    private static string? DefaultScope(string venue) => venue switch
    {
        "kraken" or "binance" => "spot", "kucoin" => "all", _ => null
    };

    internal static Check? Parse(string raw)
    {
        if (!Activation.Valid(raw)) return null;
        var parts = raw.Split('?');
        if (parts.Length == 1) return new("", "");
        // Activation.Valid enforces the exact order, syntax and nonzero identifiers.
        var values = parts[1].Split('&').Select(x => x.Split('=')[1]).ToArray();
        if (parts[0] == "stream.flusso.vault://open")
            return Provider.Find(values[0] + "~" + values[1]) is null ? null : new(values[0], values[1]);
        var account = Guid.ParseExact(values[0], "D");
        var challenge = Guid.ParseExact(values[2], "D");
        var venue = values[1];
        var legacy = DefaultScope(venue);
        var scope = values.Length == 4 ? values[3] : legacy;
        if (scope == null || (scope == legacy && values.Length == 4)
            || Provider.Find(venue + "~" + scope) is not { CanRead: true }) return null;
        return new(venue, scope, account, challenge);
    }
}

internal sealed record DeviceOwner(Guid Account, Guid Connection, string PublicKey);

internal sealed class VaultChallenge
{
    public Guid Id { get; }
    public long ExpiresAtMs { get; }
    public string Operation { get; }
    public IReadOnlyDictionary<string, string> Parameters { get; }
    public bool RequiresDecision => Operation is "AddOrder" or "CancelOrder";
    public DateTimeOffset ReviewUntil => DateTimeOffset.FromUnixTimeMilliseconds(ExpiresAtMs - (Operation == "AddOrder" ? 3500 : 1000));

    private readonly DeviceOwner owner;
    private readonly long deadline;
    private int consumed;
    private static readonly Dictionary<Guid, long> Seen = new();

    internal VaultChallenge(byte[] data, DeviceOwner owner, long now)
    {
        if (data.Length > 6144) throw new InvalidDataException();
        var root = Json(data);
        Id = root.GetProperty("id").GetGuid();
        ExpiresAtMs = root.GetProperty("expiresAtMs").GetInt64();
        Operation = Text(root, "operation");
        Parameters = root.GetProperty("parameters").EnumerateObject()
            .ToFrozenDictionary(p => p.Name, p => p.Value.GetString() ?? throw new InvalidDataException(), StringComparer.Ordinal);
        if (root.EnumerateObject().Count() != 4 || Id == Guid.Empty || ExpiresAtMs <= now
            || ExpiresAtMs > now + 30_000 || !Allowed()) throw new InvalidDataException();
        this.owner = owner;
        var tick = Environment.TickCount64;
        deadline = tick + (ExpiresAtMs - now);
        lock (Seen)
        {
            foreach (var stale in Seen.Where(x => x.Value <= tick).Select(x => x.Key).ToArray()) Seen.Remove(stale);
            if (Seen.Count >= 512 || !Seen.TryAdd(Id, tick + 60_000)) throw new InvalidDataException();
        }
    }

    internal void Consume(DeviceOwner expected, bool approve, long now)
    {
        var margin = approve && Operation == "AddOrder" ? 3000 : 0;
        if (owner != expected || ExpiresAtMs <= now + margin || ExpiresAtMs > now + 30_000
            || deadline <= Environment.TickCount64 + margin || Interlocked.Exchange(ref consumed, 1) != 0)
            throw new InvalidOperationException();
    }

    private bool Allowed()
    {
        var p = Parameters;
        bool Match(string name, string pattern) => p.TryGetValue(name, out var value)
            && value.Length <= 64 && Regex.IsMatch(value, @"\A(?:" + pattern + @")\z");
        bool Positive(string name) => p.TryGetValue(name, out var v) && v.Length <= 30
            && Match(name, @"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?") && v.Any(c => c is >= '1' and <= '9');
        bool Pair() => Match("pair", "[A-Z0-9]{2,16}/?[A-Z0-9]{2,16}");
        bool TxId() => Match("txid", "O[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{6}");
        return Operation switch
        {
            "BalanceEx" => p.Count == 0,
            "QueryOrders" => p.Count == 2 && TxId() && p.GetValueOrDefault("trades") == "true",
            "CancelOrder" => p.Count == 2 && TxId() && Pair(),
            "AddOrder" => p.Keys.All(k => k is "pair" or "type" or "ordertype" or "volume" or "price" or "cl_ord_id" or "oflags" or "timeinforce")
                && Pair() && p.GetValueOrDefault("ordertype") == "limit" && p.GetValueOrDefault("type") is "buy" or "sell"
                && Positive("price") && Positive("volume")
                && p.GetValueOrDefault("timeinforce", "GTC") is "GTC" or "IOC" or "FOK"
                && (!p.TryGetValue("oflags", out var flags) || flags == "post" && p.GetValueOrDefault("timeinforce", "GTC") == "GTC")
                && (!p.ContainsKey("cl_ord_id") || Match("cl_ord_id", "[A-Za-z0-9_-]{1,18}|[A-Fa-f0-9]{32}")),
            _ => false
        };
    }
}

internal static class Signing
{
    private const string Schema = "vault.channel.v1";
    private static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    internal static byte[] NewKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return key.ExportPkcs8PrivateKey();
    }

    private static byte[] PublicPoint(byte[] key)
    {
        using var signer = ECDsa.Create();
        signer.ImportPkcs8PrivateKey(key, out var read);
        var point = signer.ExportParameters(false);
        if (read != key.Length || point.Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value
            || point.Q.X?.Length != 32 || point.Q.Y?.Length != 32) throw new CryptographicException();
        return [4, .. point.Q.X, .. point.Q.Y];
    }

    internal static string ClientName(byte[] key) => "Vault by Flusso · " + Encode(SHA256.HashData(PublicPoint(key))[..16]);

    private static string Sign(byte[] key, string message)
    {
        using var signer = ECDsa.Create();
        signer.ImportPkcs8PrivateKey(key, out _);
        return Encode(signer.SignData(Encoding.UTF8.GetBytes(message), HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    internal static string Receipt(byte[] key, Check check, Guid account, string venue, string scope, Guid connection,
        string? tradingKeyID = null)
    {
        if (!check.Current || account != check.Account || venue != check.Venue || scope != check.Scope
            || connection == Guid.Empty) throw new InvalidOperationException();
        var version = tradingKeyID == null ? "vault1" : "vault2";
        var proof = $"{version}.{check.Challenge:D}.{account:D}.{check.ReceiptId}.{connection:D}.{Encode(PublicPoint(key))}";
        if (tradingKeyID != null)
        {
            if ((venue, scope) != ("kraken", "spot") || !Opaque(tradingKeyID, 512)) throw new InvalidOperationException();
            proof += "." + Encode(SHA256.HashData(Encoding.UTF8.GetBytes(tradingKeyID))) + "." + Now.ToString(CultureInfo.InvariantCulture);
        }
        return ReceiptBase + proof + "." + Sign(key, proof);
    }

    internal static DeviceOwner Owner(Grant grant, byte[] key, Guid account)
    {
        if (account == Guid.Empty || grant.ConnectionId == Guid.Empty || grant.ExpiresAt <= DateTimeOffset.UtcNow
            || grant.ConnectionExpiresAt <= DateTimeOffset.UtcNow) throw new UnauthorizedAccessException();
        return new(account, grant.ConnectionId, Encode(PublicPoint(key)));
    }

    internal static async Task<VaultChallenge?> PollAsync(Grant grant, byte[] key, Guid account, CancellationToken ct)
    {
        var owner = Owner(grant, key, account);
        var payload = await CallAsync(grant, key, owner, null, ct);
        return payload == null ? null : new VaultChallenge(payload, owner, Now);
    }

    internal static async Task ReplyAsync(Grant grant, byte[] key, Guid account, VaultChallenge challenge,
        IReadOnlyDictionary<string, string> fields, bool approve, CancellationToken ct)
    {
        var owner = Owner(grant, key, account);
        ct.ThrowIfCancellationRequested();
        challenge.Consume(owner, approve, Now);
        var payload = ReplyBody(challenge, fields, approve, Balances.NextNonce());
        await CallAsync(grant, key, owner, payload, ct);
    }

    internal static byte[] ReplyBody(VaultChallenge challenge, IReadOnlyDictionary<string, string> fields, bool approve, long nonce)
    {
        string apiKey = "", apiSign = "", deadline = "", number = "";
        if (approve)
        {
            apiKey = fields["apiKey"];
            var secret = fields["apiSecret"];
            if (!Opaque(apiKey, 512) || apiKey == secret || nonce <= 0) throw new InvalidDataException();
            number = nonce.ToString(CultureInfo.InvariantCulture);
            var form = "nonce=" + number;
            foreach (var p in challenge.Parameters.OrderBy(x => x.Key, StringComparer.Ordinal))
                form += "&" + p.Key + "=" + Uri.EscapeDataString(p.Value);
            if (challenge.Operation == "AddOrder")
            {
                deadline = DateTimeOffset.FromUnixTimeMilliseconds(challenge.ExpiresAtMs)
                    .ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
                form += "&deadline=" + Uri.EscapeDataString(deadline);
            }
            apiSign = Balances.KrakenSignature(challenge.Operation, form, nonce, secret);
        }
        return Payload(new()
        {
            ["id"] = challenge.Id, ["approved"] = approve, ["apiKey"] = apiKey, ["nonce"] = number,
            ["deadline"] = deadline, ["apiSign"] = apiSign
        });
    }

    private static async Task<byte[]?> CallAsync(Grant grant, byte[] key, DeviceOwner owner, byte[]? reply, CancellationToken ct)
    {
        var id = Guid.NewGuid().ToString("D");
        var request = Envelope(id, key, owner, reply);
        return Response(await RpcAsync(grant, id, request, ct, channel: true), reply == null);
    }

    internal static byte[] Envelope(string id, byte[] key, DeviceOwner owner, byte[]? reply)
    {
        var accountId = owner.Account.ToString("D");
        var connectionId = owner.Connection.ToString("D");
        var action = reply == null ? "poll" : "reply";
        var nonce = Guid.NewGuid().ToString("D");
        var issuedAtMs = Now;
        var publicKey = Encode(PublicPoint(key));
        var body = reply == null ? "e30" : Encode(reply);
        if (publicKey != owner.PublicKey || body.Length is < 1 or > 8192) throw new InvalidOperationException();
        var message = string.Join('\n', Schema, accountId, connectionId, "kraken", action, nonce,
            issuedAtMs.ToString(CultureInfo.InvariantCulture), publicKey, body);
        var signature = Sign(key, message);
        return Payload(new()
        {
            ["jsonrpc"] = "2.0", ["id"] = id, ["method"] = "stream.flusso/vault",
            ["params"] = new JsonObject
            {
                ["schemaVersion"] = Schema, ["accountId"] = accountId, ["connectionId"] = connectionId,
                ["venue"] = "kraken", ["action"] = action, ["nonce"] = nonce, ["issuedAtMs"] = issuedAtMs,
                ["publicKey"] = publicKey, ["body"] = body, ["signature"] = signature
            }
        });
    }

    internal static byte[]? Response(JsonElement result, bool polling)
    {
        var status = Text(result, "status");
        var body = Text(result, "body");
        if (Text(result, "schemaVersion") != Schema || result.EnumerateObject().Count() != 3)
            throw new InvalidDataException();
        if (status == (polling ? "idle" : "accepted") && body == "") return null;
        if (!polling || status != "challenge" || body.Length is < 1 or > 8192) throw new InvalidDataException();
        var bytes = Convert.FromBase64String(body.Replace('-', '+').Replace('_', '/') + new string('=', (4 - body.Length % 4) % 4));
        return Encode(bytes) == body ? bytes : throw new InvalidDataException();
    }
}
