using System.Security.Cryptography;
using System.Text;
using KerkenezVault.Core.Security;

namespace KerkenezVault.Core.Providers.Bitwarden;

/// <summary>
/// Native C# Bitwarden / Vaultwarden cryptography engine:
/// PBKDF2-SHA256 / Argon2id master key, HKDF-Expand stretch, Type 2 Encrypt-then-MAC (FixedTimeEquals before AES-CBC),
/// per-cipher keys, and RSA-OAEP (Type 4 / Type 6) organization key unwrapping.
/// </summary>
public static class BitwardenCrypto
{
    public static SecretBuffer DeriveMasterKey(
        ReadOnlySpan<byte> masterPasswordUtf8,
        string email,
        KdfParameters kdf)
    {
        if (string.IsNullOrWhiteSpace(email))
        {
            throw new ArgumentException("Account email is required for Bitwarden KDF.", nameof(email));
        }

        string normalizedEmail = email.Trim().ToLowerInvariant();
        byte[] emailUtf8 = Encoding.UTF8.GetBytes(normalizedEmail);
        var masterKey = new SecretBuffer(32, pinInRam: true);

        try
        {
            if (kdf.Type == BitwardenKdfType.Pbkdf2Sha256)
            {
                int iters = Math.Max(1, kdf.Iterations);
                Rfc2898DeriveBytes.Pbkdf2(
                    masterPasswordUtf8,
                    emailUtf8,
                    masterKey.AsSpan(),
                    iters,
                    HashAlgorithmName.SHA256);
            }
            else if (kdf.Type == BitwardenKdfType.Argon2id)
            {
                Span<byte> saltHash = stackalloc byte[32];
                try
                {
                    SHA256.HashData(emailUtf8, saltHash);
                    int memoryKiB = checked(Math.Max(16, kdf.MemoryMB) * 1024);
                    int iters = Math.Max(1, kdf.Iterations);
                    int par = Math.Max(1, kdf.Parallelism);
                    Argon2.DeriveKey(
                        Argon2Type.Argon2id,
                        masterPasswordUtf8,
                        saltHash,
                        memoryKiB,
                        iters,
                        par,
                        masterKey.AsSpan());
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(saltHash);
                }
            }
            else
            {
                throw new NotSupportedException($"Unsupported Bitwarden KDF type: {kdf.Type}");
            }

            return masterKey;
        }
        catch
        {
            masterKey.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(emailUtf8);
        }
    }

    public static SecretBuffer StretchMasterKey(ReadOnlySpan<byte> masterKey32)
    {
        if (masterKey32.Length != 32)
        {
            throw new ArgumentException("Master key must be 32 bytes.", nameof(masterKey32));
        }

        var stretched = new SecretBuffer(64, pinInRam: true);
        try
        {
            Span<byte> dst = stretched.AsSpan();
            HKDF.Expand(HashAlgorithmName.SHA256, masterKey32, dst[..32], "enc"u8);
            HKDF.Expand(HashAlgorithmName.SHA256, masterKey32, dst[32..64], "mac"u8);
            return stretched;
        }
        catch
        {
            stretched.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Bitwarden masterPasswordHash = Base64(PBKDF2-HMAC-SHA256(password: masterKey32, salt: masterPasswordUtf8, iterations: 1)).
    /// </summary>
    public static string ComputeMasterPasswordHash(ReadOnlySpan<byte> masterKey32, ReadOnlySpan<byte> masterPasswordUtf8)
    {
        if (masterKey32.Length != 32)
        {
            throw new ArgumentException("Master key must be 32 bytes.", nameof(masterKey32));
        }

        Span<byte> hash = stackalloc byte[32];
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(masterKey32, masterPasswordUtf8, hash, 1, HashAlgorithmName.SHA256);
            return Convert.ToBase64String(hash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    public static string Base64UrlEncodeUtf8(string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        try
        {
            return Convert.ToBase64String(bytes)
                .TrimEnd('=')
                .Replace('+', '-')
                .Replace('/', '_');
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static SecretBuffer UnwrapUserSymmetricKey(string encKeyString, ReadOnlySpan<byte> stretchedMasterKey64)
    {
        using var unwrapped = DecryptEncStringToBytes(encKeyString, stretchedMasterKey64);
        if (unwrapped.ByteLength != 64 && unwrapped.ByteLength != 32)
        {
            throw new CryptographicException($"Unexpected unwrapped User Symmetric Key length: {unwrapped.ByteLength}");
        }
        if (unwrapped.ByteLength == 64)
        {
            return unwrapped.Clone(pinInRam: true);
        }

        // Legacy 32-byte key: pad/derive? Bitwarden uses 64-byte keys for Type 2; preserve 64 bytes if Type 0 -> 32
        var buf = new SecretBuffer(64, pinInRam: true);
        unwrapped.AsReadOnlySpan().CopyTo(buf.AsSpan());
        return buf;
    }

    public static SecretBuffer UnwrapPerCipherKey(string cipherKeyEncString, ReadOnlySpan<byte> baseKey64)
    {
        using var unwrapped = DecryptEncStringToBytes(cipherKeyEncString, baseKey64);
        if (unwrapped.ByteLength != 64)
        {
            throw new CryptographicException($"Unexpected per-cipher key length: {unwrapped.ByteLength}");
        }
        return unwrapped.Clone(pinInRam: true);
    }

    public static SecretBuffer UnwrapOrganizationKey(string orgKeyEncString, ReadOnlySpan<byte> pkcs8PrivateKeyDer)
    {
        if (string.IsNullOrWhiteSpace(orgKeyEncString))
        {
            throw new CryptographicException("Organization EncString is empty.");
        }

        int dotIdx = orgKeyEncString.IndexOf('.');
        if (dotIdx <= 0 || !int.TryParse(orgKeyEncString.AsSpan(0, dotIdx), out int encType))
        {
            throw new CryptographicException("Malformed RSA EncString header.");
        }

        ReadOnlySpan<char> payload = orgKeyEncString.AsSpan(dotIdx + 1);
        int pipeIdx = payload.IndexOf('|');
        ReadOnlySpan<char> ctB64 = pipeIdx >= 0 ? payload[..pipeIdx] : payload;

        RSAEncryptionPadding padding = encType switch
        {
            3 or 4 => RSAEncryptionPadding.OaepSHA1,
            5 or 6 => RSAEncryptionPadding.OaepSHA256,
            _ => throw new CryptographicException($"Unsupported RSA EncString type {encType}.")
        };

        byte[] ciphertext = Convert.FromBase64String(ctB64.ToString());
        byte[]? plaintext = null;
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(pkcs8PrivateKeyDer, out _);
            plaintext = rsa.Decrypt(ciphertext, padding);
            if (plaintext.Length != 64 && plaintext.Length != 32)
            {
                throw new CryptographicException($"Unexpected organization key length: {plaintext.Length}");
            }
            return SecretBuffer.FromBytes(plaintext, pinInRam: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ciphertext);
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    public static SecretBuffer DecryptEncStringToUtf16(ReadOnlySpan<char> encString, ReadOnlySpan<byte> symKey64)
    {
        using var utf8 = DecryptEncStringToBytes(encString, symKey64);
        ReadOnlySpan<byte> bytes = utf8.AsReadOnlySpan();
        int charCount = Encoding.UTF8.GetCharCount(bytes);
        var chars = new SecretBuffer(checked(charCount * sizeof(char)));
        Encoding.UTF8.GetChars(bytes, chars.AsCharSpan());
        return chars;
    }

    public static string DecryptDisplayText(ReadOnlySpan<char> encString, ReadOnlySpan<byte> symKey64)
    {
        if (encString.IsEmpty) return string.Empty;
        using var utf8 = DecryptEncStringToBytes(encString, symKey64);
        return Encoding.UTF8.GetString(utf8.AsReadOnlySpan());
    }

    public static SecretBuffer DecryptEncStringToBytes(ReadOnlySpan<char> encString, ReadOnlySpan<byte> symKey64)
    {
        if (symKey64.Length != 64)
        {
            throw new ArgumentException("Symmetric key must be 64 bytes (encKey + macKey).", nameof(symKey64));
        }
        if (encString.IsEmpty)
        {
            throw new CryptographicException("EncString is empty.");
        }

        int dotIdx = encString.IndexOf('.');
        if (dotIdx <= 0 || !int.TryParse(encString[..dotIdx], out int encType))
        {
            throw new CryptographicException("Invalid EncString type prefix.");
        }

        ReadOnlySpan<char> body = encString[(dotIdx + 1)..];
        int p1 = body.IndexOf('|');
        if (p1 <= 0)
        {
            throw new CryptographicException("Invalid EncString payload.");
        }

        ReadOnlySpan<char> ivSpan = body[..p1];
        ReadOnlySpan<char> rest = body[(p1 + 1)..];
        int p2 = rest.IndexOf('|');

        byte[] iv = Convert.FromBase64String(ivSpan.ToString());
        byte[]? ct = null;
        byte[]? mac = null;
        byte[]? macInput = null;
        byte[]? computedMac = null;
        byte[]? plain = null;

        try
        {
            if (encType == 2)
            {
                if (p2 <= 0)
                {
                    throw new CryptographicException("Type 2 EncString requires MAC component.");
                }
                ReadOnlySpan<char> ctSpan = rest[..p2];
                ReadOnlySpan<char> macSpan = rest[(p2 + 1)..];

                ct = Convert.FromBase64String(ctSpan.ToString());
                mac = Convert.FromBase64String(macSpan.ToString());

                // Strict Encrypt-then-MAC verification BEFORE AES decryption
                macInput = new byte[iv.Length + ct.Length];
                iv.CopyTo(macInput, 0);
                ct.CopyTo(macInput, iv.Length);

                computedMac = new byte[32];
                HMACSHA256.HashData(symKey64[32..64], macInput, computedMac);

                if (mac.Length != computedMac.Length ||
                    !CryptographicOperations.FixedTimeEquals(computedMac, mac))
                {
                    throw new CryptographicException("Bitwarden EncString MAC verification failed.");
                }
            }
            else if (encType == 0)
            {
                ReadOnlySpan<char> ctSpan = p2 >= 0 ? rest[..p2] : rest;
                ct = Convert.FromBase64String(ctSpan.ToString());
            }
            else
            {
                throw new CryptographicException($"Unsupported symmetric EncString type {encType}.");
            }

            if (iv.Length != 16)
            {
                throw new CryptographicException("Invalid AES-CBC IV length.");
            }

            using var aes = Aes.Create();
            aes.Key = symKey64[..32].ToArray();
            try
            {
                plain = aes.DecryptCbc(ct, iv, PaddingMode.PKCS7);
                return SecretBuffer.FromBytes(plain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aes.Key);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(iv);
            if (ct is not null) CryptographicOperations.ZeroMemory(ct);
            if (mac is not null) CryptographicOperations.ZeroMemory(mac);
            if (macInput is not null) CryptographicOperations.ZeroMemory(macInput);
            if (computedMac is not null) CryptographicOperations.ZeroMemory(computedMac);
            if (plain is not null) CryptographicOperations.ZeroMemory(plain);
        }
    }

    public static string EncryptType2(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> symKey64)
        => EncryptType2Internal(plaintext, symKey64, null);

    public static string EncryptUtf16Type2(ReadOnlySpan<char> chars, ReadOnlySpan<byte> symKey64)
    {
        if (chars.IsEmpty)
        {
            return EncryptType2Internal(ReadOnlySpan<byte>.Empty, symKey64, null);
        }

        int byteCount = Encoding.UTF8.GetByteCount(chars);
        using var utf8 = new SecretBuffer(byteCount);
        Encoding.UTF8.GetBytes(chars, utf8.AsSpan());
        return EncryptType2Internal(utf8.AsReadOnlySpan(), symKey64, null);
    }

    public static string EncryptType2ForTesting(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> symKey64, byte[]? deterministicIv = null)
        => EncryptType2Internal(plaintext, symKey64, deterministicIv);

    private static string EncryptType2Internal(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> symKey64, byte[]? deterministicIv)
    {
        if (symKey64.Length != 64)
        {
            throw new ArgumentException("Key must be 64 bytes.", nameof(symKey64));
        }

        byte[] iv = deterministicIv is not null ? (byte[])deterministicIv.Clone() : RandomNumberGenerator.GetBytes(16);
        byte[]? aesKey = null;
        byte[]? ct = null;
        byte[]? macInput = null;
        byte[]? mac = null;

        try
        {
            using var aes = Aes.Create();
            aesKey = symKey64[..32].ToArray();
            aes.Key = aesKey;
            ct = aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
            macInput = new byte[iv.Length + ct.Length];
            iv.CopyTo(macInput, 0);
            ct.CopyTo(macInput, iv.Length);
            mac = HMACSHA256.HashData(symKey64[32..64], macInput);
            return $"2.{Convert.ToBase64String(iv)}|{Convert.ToBase64String(ct)}|{Convert.ToBase64String(mac)}";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(iv);
            if (aesKey is not null) CryptographicOperations.ZeroMemory(aesKey);
            if (ct is not null) CryptographicOperations.ZeroMemory(ct);
            if (macInput is not null) CryptographicOperations.ZeroMemory(macInput);
            if (mac is not null) CryptographicOperations.ZeroMemory(mac);
        }
    }
}
