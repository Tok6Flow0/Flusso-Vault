using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Vault;

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(Provider[]))]
internal partial class CatalogJson : JsonSerializerContext;

internal sealed record Balance(string Asset, decimal Amount);
internal sealed record Field(string Id, string Label, bool Optional);
internal sealed record Scope(string Id, string Label, Field[] Fields);
internal sealed record Provider(string Id, string Name, string Category, string Docs, Scope[] Scopes)
{
    // Exported from the Swift directory. CatalogTests checks every field against that source.
    internal static readonly Provider[] All = JsonSerializer.Deserialize(
        typeof(Provider).Assembly.GetManifestResourceStream("Vault.catalog.json")!,
        CatalogJson.Default.ProviderArray)!;
    internal static readonly Connection[] Connections = All.SelectMany(p => p.Scopes.Select(s => new Connection(p, s))).ToArray();
    internal static Connection? Find(string id) => Connections.SingleOrDefault(x => x.Id == id);
}

internal sealed record Connection(Provider Venue, Scope Scope)
{
    public string Id => Venue.Id + "~" + Scope.Id;
    public string Label => Venue.Name + " · " + Scope.Label;
    public bool Kraken => Id == "kraken~spot";
    public bool Wallet => Scope.Id == "wallet";
    public bool CanRead => Balances.Supports(Venue.Id, Scope.Id);
    public string Measure => Venue.Id switch
    {
        "alpaca" or "oanda" or "tradier" or "kalshi" => "Cash",
        "bybit" or "okx" => "Unified equity",
        "gate" or "bitget" when Scope.Id == "futures" => "USDT futures",
        "kucoin" => "Classic spot",
        _ => "Balance"
    };

    // Session MFA codes expire. They are never requested or saved by Vault.
    public IEnumerable<Field> Fields => Scope.Fields.Where(f =>
        !(f.Id == "passphrase" && Venue.Id is "matchbook" or "smarkets"));

    public bool Accepts(IReadOnlyDictionary<string, string> values)
    {
        if (values.Keys.Except(Fields.Select(f => f.Id)).Any()) return false;
        foreach (var field in Fields)
        {
            if (!values.TryGetValue(field.Id, out var value) || string.IsNullOrEmpty(value))
            {
                if (field.Optional) continue;
                return false;
            }
            if (value != value.Trim() || value.Contains('\0') ||
                Encoding.UTF8.GetByteCount(value) > (field.Id == "privateKey" ? 16384 : 4096) ||
                field.Id != "privateKey" && value.Any(c => c is < ' ' or > '~')) return false;
        }
        if (Wallet)
        {
            var text = values["apiKey"];
            return Venue.Id == "tronlink" ? ValidTron(text) : text.Length == 42 && text.StartsWith("0x", StringComparison.Ordinal)
                && text.Skip(2).All(char.IsAsciiHexDigit) && text.Skip(2).Any(c => c != '0');
        }
        if (Venue.Id == "bitget" && string.IsNullOrEmpty(values.GetValueOrDefault("apiSecret"))
            == string.IsNullOrEmpty(values.GetValueOrDefault("privateKey"))) return false;
        return Venue.Id != "kucoin" || values.GetValueOrDefault("keyVersion") is "2" or "3";
    }

    private static bool ValidTron(string address)
    {
        if (address.Length != 34 || address[0] != 'T') return false;
        byte[] bytes = new byte[25];
        foreach (var c in address)
        {
            var carry = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".IndexOf(c);
            if (carry < 0) return false;
            for (var i = bytes.Length - 1; i >= 0; --i)
            {
                carry += 58 * bytes[i];
                bytes[i] = (byte)carry;
                carry >>= 8;
            }
            if (carry != 0) return false;
        }
        var hash = SHA256.HashData(SHA256.HashData(bytes[..21]));
        return bytes[0] == 0x41 && bytes.Skip(1).Take(20).Any(b => b != 0) && bytes[21..].SequenceEqual(hash[..4]);
    }
}
