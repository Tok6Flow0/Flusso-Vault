using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Vault;

internal sealed record Entry(Dictionary<string, string> Fields, bool Trading = false, Guid? Account = null, bool Linked = false)
{
    public override string ToString() => "Locked entry";
}

internal sealed record VaultData(Dictionary<string, Entry> Entries, Grant? Grant = null, byte[]? DeviceKey = null,
    int LockMinutes = 5, bool AutoRefresh = true)
{
    internal void Validate()
    {
        if (LockMinutes is not (0 or 5 or 10 or 20) || Entries == null || (Grant == null) != (DeviceKey == null)
            || DeviceKey is { Length: < 32 or > 512 } || Grant?.ConnectionId == Guid.Empty)
            throw new InvalidDataException();
        foreach (var (id, entry) in Entries)
        {
            if (Provider.Find(id) is not { } connection || entry?.Fields == null || !connection.Accepts(entry.Fields)
                || entry.Trading && !connection.Kraken || entry.Account == Guid.Empty
                || entry.Account != null && (Grant == null || !connection.CanRead)
                || entry.Linked && (!entry.Trading || entry.Account == null)) throw new InvalidDataException();
        }
    }
}

// File v1: magic/version, random 128-bit salt, 96-bit nonce, 128-bit tag, ciphertext.
// The format version pins all KDF parameters. No file-controlled work factor or external key file.
internal sealed class LocalStore : IDisposable
{
    internal static readonly string Home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.Create), "Flusso", "Vault");
    internal static string DefaultPath => Path.Combine(Home, "vault.bin");
    private const int HeaderLength = 8 + 16 + 12 + 16;
    private const int Limit = 4 * 1024 * 1024;
    private static ReadOnlySpan<byte> Magic => "FLVAULT1"u8;
    private readonly byte[] key, salt;
    private readonly string file;
    private bool closed;
    public VaultData Data { get; private set; }

    private LocalStore(string file, byte[] salt, byte[] key, VaultData data)
    {
        this.file = file;
        this.salt = salt;
        this.key = key;
        Data = data;
    }

    private static byte[] Derive(string passphrase, byte[] salt)
    {
        if (passphrase.Length is < 12 or > 256 || string.IsNullOrWhiteSpace(passphrase)) throw new ArgumentException();
        return Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, 800_000, HashAlgorithmName.SHA256, 32);
    }

    internal static LocalStore Open(string file, string passphrase, bool create)
    {
        var directory = Path.GetDirectoryName(file)!;
        if (!Path.IsPathFullyQualified(file)) throw new InvalidDataException();
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(directory);
        else Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        if (new DirectoryInfo(directory).LinkTarget != null || new FileInfo(file).LinkTarget != null) throw new IOException();
        if (create)
        {
            var salt = RandomNumberGenerator.GetBytes(16);
            var store = new LocalStore(file, salt, Derive(passphrase, salt), new VaultData(new()));
            try { store.Write(store.Data, false); return store; }
            catch { store.Dispose(); throw; }
        }

        using var stream = File.OpenRead(file);
        if (stream.Length is <= HeaderLength or > Limit) throw new InvalidDataException();
        var raw = new byte[stream.Length];
        stream.ReadExactly(raw);
        if (!raw.AsSpan(0, 8).SequenceEqual(Magic)) throw new InvalidDataException();
        var fileSalt = raw[8..24];
        var plaintext = new byte[raw.Length - HeaderLength];
        var derived = Derive(passphrase, fileSalt);
        try
        {
            using var aes = new AesGcm(derived, 16);
            aes.Decrypt(raw.AsSpan(24,12), raw.AsSpan(HeaderLength), raw.AsSpan(36,16), plaintext, raw.AsSpan(0,24));
            var data = JsonSerializer.Deserialize(plaintext, StoreJson.Default.VaultData) ?? throw new InvalidDataException();
            data.Validate();
            return new LocalStore(file, fileSalt, derived, data);
        }
        catch { CryptographicOperations.ZeroMemory(derived); throw; }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    public bool Authenticate(string passphrase)
    {
        if (closed) return false;
        var derived = Derive(passphrase, salt);
        try { return CryptographicOperations.FixedTimeEquals(key, derived); }
        finally { CryptographicOperations.ZeroMemory(derived); }
    }

    public void Save(VaultData data) => Write(data, true);

    private void Write(VaultData next, bool replace)
    {
        ObjectDisposedException.ThrowIf(closed, this);
        next.Validate();
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(next, StoreJson.Default.VaultData);
        var destination = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            if (plaintext.Length + HeaderLength > Limit) throw new InvalidDataException();
            var raw = new byte[plaintext.Length + HeaderLength];
            Magic.CopyTo(raw);
            salt.CopyTo(raw, 8);
            RandomNumberGenerator.Fill(raw.AsSpan(24,12));
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(raw.AsSpan(24,12), plaintext, raw.AsSpan(HeaderLength), raw.AsSpan(36,16), raw.AsSpan(0,24));
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var output = new FileStream(destination, options)) { output.Write(raw); output.Flush(true); }
            File.Move(destination, file, replace);
            Data = next;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            if (File.Exists(destination)) File.Delete(destination);
        }
    }

    public void Dispose()
    {
        if (closed) return;
        closed = true;
        CryptographicOperations.ZeroMemory(key);
        if (Data.DeviceKey != null) CryptographicOperations.ZeroMemory(Data.DeviceKey);
        Data = new VaultData(new());
    }
}

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(VaultData))]
internal partial class StoreJson : JsonSerializerContext;
