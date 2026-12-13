using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using KerkenezVault.Core.Security;

namespace KerkenezVault.Core.Providers.KeePass;

/// <summary>
/// Parses KeePass key files (XML v2.0 .keyx with SHA-256 prefix verification, XML v1.0,
/// 32-byte raw binary, 64-byte hex, or hashed fallback) and computes the 32-byte KDBX composite key.
/// </summary>
public static class KdbxKeyFileParser
{
    public static SecretBuffer ComputeCompositeKey(ReadOnlySpan<byte> masterPasswordUtf8, string? keyFilePath)
    {
        bool hasKeyFile = !string.IsNullOrWhiteSpace(keyFilePath);
        bool includePassword = !masterPasswordUtf8.IsEmpty || !hasKeyFile;

        using var hashBuf = new SecretBuffer(64, pinInRam: true);
        int written = 0;

        if (includePassword)
        {
            SHA256.HashData(masterPasswordUtf8, hashBuf.AsSpan()[..32]);
            written += 32;
        }

        if (hasKeyFile)
        {
            using var keyFileComponent = LoadKeyFileComponent(keyFilePath!);
            keyFileComponent.AsReadOnlySpan().CopyTo(hashBuf.AsSpan().Slice(written, 32));
            written += 32;
        }

        var composite = new SecretBuffer(32, pinInRam: true);
        SHA256.HashData(hashBuf.AsReadOnlySpan()[..written], composite.AsSpan());
        return composite;
    }

    public static SecretBuffer LoadKeyFileComponent(string keyFilePath)
    {
        if (!File.Exists(keyFilePath))
        {
            throw new FileNotFoundException("KeePass key file not found.", keyFilePath);
        }

        byte[] fileBytes = File.ReadAllBytes(keyFilePath);
        try
        {
            return ParseKeyFileBytes(fileBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fileBytes);
        }
    }

    public static SecretBuffer ParseKeyFileBytes(ReadOnlySpan<byte> fileBytes)
    {
        if (fileBytes.IsEmpty)
        {
            throw new CryptographicException("KeePass key file is empty.");
        }

        // Try XML v2.0 (.keyx) or XML v1.0 (.key)
        if (LooksLikeXml(fileBytes))
        {
            if (TryParseXmlKeyFile(fileBytes, out var xmlKey))
            {
                return xmlKey!;
            }
            throw new CryptographicException("Invalid or corrupted KeePass XML key file.");
        }

        // Exact 32-byte raw binary key
        if (fileBytes.Length == 32)
        {
            return SecretBuffer.FromBytes(fileBytes, pinInRam: true);
        }

        // Exact 64-byte ASCII hex key
        if (fileBytes.Length == 64 && TryDecodeAsciiHex(fileBytes, out var hexKey))
        {
            return hexKey!;
        }

        // Arbitrary binary fallback -> SHA-256
        var hashed = new SecretBuffer(32, pinInRam: true);
        SHA256.HashData(fileBytes, hashed.AsSpan());
        return hashed;
    }

    private static bool LooksLikeXml(ReadOnlySpan<byte> bytes)
    {
        int i = 0;
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            i = 3;
        }
        while (i < bytes.Length && (bytes[i] == (byte)' ' || bytes[i] == (byte)'\t' || bytes[i] == (byte)'\r' || bytes[i] == (byte)'\n'))
        {
            i++;
        }
        return i < bytes.Length && bytes[i] == (byte)'<';
    }

    private static bool TryParseXmlKeyFile(ReadOnlySpan<byte> xmlBytes, out SecretBuffer? keyOut)
    {
        keyOut = null;
        try
        {
            using var ms = new MemoryStream(xmlBytes.ToArray(), writable: false);
            var doc = XDocument.Load(ms);
            var root = doc.Root;
            if (root is null || !string.Equals(root.Name.LocalName, "KeyFile", StringComparison.Ordinal))
            {
                return false;
            }

            string version = root.Element("Meta")?.Element("Version")?.Value?.Trim() ?? string.Empty;
            var dataElem = root.Element("Key")?.Element("Data");
            if (dataElem is null)
            {
                return false;
            }

            if (version.StartsWith("2.", StringComparison.Ordinal))
            {
                string compactHex = StripWhitespace(dataElem.Value);
                if (compactHex.Length != 64)
                {
                    return false;
                }

                byte[] keyBytes = Convert.FromHexString(compactHex);
                try
                {
                    string? hashHex = dataElem.Attribute("Hash")?.Value?.Trim();
                    if (!string.IsNullOrEmpty(hashHex))
                    {
                        if (hashHex.Length != 8)
                        {
                            return false;
                        }
                        byte[] expectedHashPrefix = Convert.FromHexString(hashHex);
                        Span<byte> actualSha = stackalloc byte[32];
                        SHA256.HashData(keyBytes, actualSha);
                        bool match = CryptographicOperations.FixedTimeEquals(expectedHashPrefix, actualSha[..4]);
                        CryptographicOperations.ZeroMemory(actualSha);
                        if (!match)
                        {
                            return false;
                        }
                    }

                    keyOut = SecretBuffer.FromBytes(keyBytes, pinInRam: true);
                    return true;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(keyBytes);
                }
            }

            // XML v1.00 (Base64 encoded 32-byte key)
            string b64 = StripWhitespace(dataElem.Value);
            byte[] decoded = Convert.FromBase64String(b64);
            try
            {
                if (decoded.Length == 32)
                {
                    keyOut = SecretBuffer.FromBytes(decoded, pinInRam: true);
                }
                else
                {
                    var h = new SecretBuffer(32, pinInRam: true);
                    SHA256.HashData(decoded, h.AsSpan());
                    keyOut = h;
                }
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(decoded);
            }
        }
        catch
        {
            return false;
        }
    }

    private static bool TryDecodeAsciiHex(ReadOnlySpan<byte> ascii, out SecretBuffer? keyOut)
    {
        keyOut = null;
        if ((ascii.Length & 1) != 0) return false;
        for (int i = 0; i < ascii.Length; i++)
        {
            byte b = ascii[i];
            bool isHex = (b is >= (byte)'0' and <= (byte)'9') ||
                         (b is >= (byte)'A' and <= (byte)'F') ||
                         (b is >= (byte)'a' and <= (byte)'f');
            if (!isHex) return false;
        }

        string hexStr = Encoding.ASCII.GetString(ascii);
        byte[] raw = Convert.FromHexString(hexStr);
        try
        {
            keyOut = SecretBuffer.FromBytes(raw, pinInRam: true);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    private static string StripWhitespace(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (char c in s)
        {
            if (!char.IsWhiteSpace(c)) sb.Append(c);
        }
        return sb.ToString();
    }
}
