using System.Xml.Linq;
using KerkenezVault.Core.Security;

namespace KerkenezVault.Core.Providers.KeePass;

public enum KdbxCipherKind
{
    Aes256Cbc = 0,
    ChaCha20 = 1
}

public enum KdbxKdfKind
{
    Argon2d = 0,
    Argon2id = 1
}

public enum KdbxSaveConflictMode
{
    AbortOnConflict = 0,
    ForceOverwrite = 1
}

public sealed record KdbxCreationOptions(
    KdbxKdfKind Kdf = KdbxKdfKind.Argon2id,
    KdbxCipherKind Cipher = KdbxCipherKind.Aes256Cbc,
    int MemoryKiB = 65536,
    int Iterations = 3,
    int Parallelism = 2,
    bool EnableGZip = true);

public sealed class KdbxOuterHeader
{
    public ushort VersionMajor { get; set; } = 4;
    public ushort VersionMinor { get; set; }
    public KdbxCipherKind CipherKind { get; set; } = KdbxCipherKind.Aes256Cbc;
    public uint CompressionFlags { get; set; } = 1; // 0 = None, 1 = GZip
    public byte[] MasterSeed { get; set; } = Array.Empty<byte>();
    public byte[] EncryptionIV { get; set; } = Array.Empty<byte>();
    public KdbxVariantDictionary KdfParams { get; set; } = new();
    public KdbxVariantDictionary? PublicCustomData { get; set; }
    public List<(byte FieldId, byte[] Data)> ExtraOuterFields { get; } = new();
    public byte[] RawHeaderBytes { get; set; } = Array.Empty<byte>();
}

public sealed record KdbxInnerBinary(byte Flags, byte[] Data);

/// <summary>
/// In-memory KDBX 4.x database holding the XDocument DOM and CryptProtectMemory-wrapped protected values.
/// Plaintext protected fields are never materialized as System.String during XML parsing or serialization.
/// </summary>
public sealed class KdbxDatabase : IDisposable
{
    private bool _disposed;

    public required KdbxOuterHeader OuterHeader { get; init; }
    public int InnerRandomStreamId { get; set; } = 3; // ChaCha20
    public List<KdbxInnerBinary> Binaries { get; } = new();
    public List<(byte FieldId, byte[] Data)> ExtraInnerFields { get; } = new();
    public required XDocument XmlDoc { get; init; }
    public Dictionary<XElement, ProtectedTransientSecret> ProtectedValues { get; } = new();

    public void SetProtectedValue(XElement valueElement, ReadOnlySpan<byte> plaintextUtf8)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (ProtectedValues.TryGetValue(valueElement, out var existing))
        {
            existing.Dispose();
        }
        ProtectedValues[valueElement] = new ProtectedTransientSecret(plaintextUtf8);
        valueElement.SetAttributeValue("Protected", "True");
        valueElement.Value = string.Empty;
    }

    public SecretBuffer? ExtractProtectedValue(XElement valueElement)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (ProtectedValues.TryGetValue(valueElement, out var secret))
        {
            return secret.ExtractToSecretBuffer();
        }
        return null;
    }

    public void CloneProtectedValuesForElements(XElement sourceSubtree, XElement targetSubtree)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var srcValues = sourceSubtree.Elements()
            .Where(c => c.Name.LocalName != "History")
            .SelectMany(c => c.DescendantsAndSelf())
            .Where(e => e.Name.LocalName == "Value" && IsProtectedElement(e))
            .ToList();
        var dstValues = targetSubtree.Elements()
            .Where(c => c.Name.LocalName != "History")
            .SelectMany(c => c.DescendantsAndSelf())
            .Where(e => e.Name.LocalName == "Value" && IsProtectedElement(e))
            .ToList();
        int count = Math.Min(srcValues.Count, dstValues.Count);
        for (int i = 0; i < count; i++)
        {
            if (ProtectedValues.TryGetValue(srcValues[i], out var srcSecret))
            {
                using var plain = srcSecret.ExtractToSecretBuffer();
                SetProtectedValue(dstValues[i], plain.AsReadOnlySpan());
            }
        }
    }

    public void RemoveProtectedValuesInSubtree(XElement subtree)
    {
        foreach (var el in subtree.DescendantsAndSelf())
        {
            if (ProtectedValues.Remove(el, out var secret))
            {
                secret.Dispose();
            }
        }
    }

    public static bool IsProtectedElement(XElement element)
    {
        var attr = element.Attribute("Protected");
        return attr is not null && string.Equals(attr.Value, "True", StringComparison.OrdinalIgnoreCase);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        foreach (var secret in ProtectedValues.Values)
        {
            secret.Dispose();
        }
        ProtectedValues.Clear();
    }
}
