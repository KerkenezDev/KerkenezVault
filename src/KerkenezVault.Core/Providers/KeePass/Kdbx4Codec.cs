using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using KerkenezVault.Core.Security;

namespace KerkenezVault.Core.Providers.KeePass;

/// <summary>
/// Pure C# KDBX 4.x binary codec supporting Argon2d / Argon2id, AES-256-CBC / ChaCha20 outer encryption,
/// Header SHA-256 + Header HMAC-SHA256 + Payload HMAC-SHA256 block verification, ChaCha20/Salsa20 inner
/// random streams, and zero-System.String memory-safe Protected Value handling.
/// </summary>
public static class Kdbx4Codec
{
    public const uint Signature1 = 0x9AA2D903;
    public const uint Signature2 = 0xB54BFB67;
    public const ushort FormatMajorVersion4 = 4;
    public const int MaxPayloadBytes = 64 * 1024 * 1024;
    private const int HmacBlockSize = 1024 * 1024;

    private static readonly byte[] Aes256CipherUuid =
    [
        0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50,
        0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF
    ];

    private static readonly byte[] ChaCha20CipherUuid =
    [
        0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5,
        0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A
    ];

    private static readonly byte[] Argon2dKdfUuid =
    [
        0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B,
        0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C
    ];

    private static readonly byte[] Argon2idKdfUuid =
    [
        0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73,
        0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6
    ];

    private static readonly byte[] Salsa20FixedIv =
    [
        0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A
    ];

    public static (KdbxOuterHeader Header, int PayloadOffset) ParseOuterHeader(ReadOnlySpan<byte> fileBytes)
    {
        if (fileBytes.Length < 12)
        {
            throw new CryptographicException("File is too small to be a KDBX 4.x database.");
        }

        uint sig1 = BinaryPrimitives.ReadUInt32LittleEndian(fileBytes.Slice(0, 4));
        uint sig2 = BinaryPrimitives.ReadUInt32LittleEndian(fileBytes.Slice(4, 4));
        if (sig1 != Signature1 || sig2 != Signature2)
        {
            throw new CryptographicException("Invalid KDBX magic signature.");
        }

        ushort minor = BinaryPrimitives.ReadUInt16LittleEndian(fileBytes.Slice(8, 2));
        ushort major = BinaryPrimitives.ReadUInt16LittleEndian(fileBytes.Slice(10, 2));
        if (major != FormatMajorVersion4)
        {
            throw new CryptographicException($"Unsupported KDBX format version {major}.{minor} (KDBX 4.x required).");
        }

        var header = new KdbxOuterHeader
        {
            VersionMajor = major,
            VersionMinor = minor
        };

        int offset = 12;
        bool seenEnd = false;
        while (offset < fileBytes.Length)
        {
            byte fieldId = fileBytes[offset++];
            if (offset + 4 > fileBytes.Length)
            {
                throw new CryptographicException("Truncated KDBX 4.x outer header field length.");
            }
            int fieldLen = BinaryPrimitives.ReadInt32LittleEndian(fileBytes.Slice(offset, 4));
            offset += 4;
            if (fieldLen < 0 || offset + fieldLen > fileBytes.Length)
            {
                throw new CryptographicException("Corrupted KDBX 4.x outer header field length.");
            }

            ReadOnlySpan<byte> fieldData = fileBytes.Slice(offset, fieldLen);
            offset += fieldLen;

            switch (fieldId)
            {
                case 0: // EndOfHeader
                    seenEnd = true;
                    break;
                case 2: // CipherID
                    if (fieldData.SequenceEqual(Aes256CipherUuid))
                    {
                        header.CipherKind = KdbxCipherKind.Aes256Cbc;
                    }
                    else if (fieldData.SequenceEqual(ChaCha20CipherUuid))
                    {
                        header.CipherKind = KdbxCipherKind.ChaCha20;
                    }
                    else
                    {
                        throw new CryptographicException("Unsupported KDBX 4.x outer cipher UUID.");
                    }
                    break;
                case 3: // CompressionFlags
                    if (fieldData.Length != 4)
                    {
                        throw new CryptographicException("Invalid KDBX compression flags length.");
                    }
                    header.CompressionFlags = BinaryPrimitives.ReadUInt32LittleEndian(fieldData);
                    if (header.CompressionFlags > 1)
                    {
                        throw new CryptographicException($"Unsupported KDBX compression flag {header.CompressionFlags}.");
                    }
                    break;
                case 4: // MasterSeed
                    if (fieldData.Length != 32)
                    {
                        throw new CryptographicException("Invalid KDBX MasterSeed length.");
                    }
                    header.MasterSeed = fieldData.ToArray();
                    break;
                case 7: // EncryptionIV
                    header.EncryptionIV = fieldData.ToArray();
                    break;
                case 11: // KdfParameters
                    header.KdfParams = KdbxVariantDictionary.Deserialize(fieldData);
                    break;
                case 12: // PublicCustomData
                    header.PublicCustomData = KdbxVariantDictionary.Deserialize(fieldData);
                    break;
                default:
                    header.ExtraOuterFields.Add((fieldId, fieldData.ToArray()));
                    break;
            }

            if (seenEnd)
            {
                break;
            }
        }

        if (!seenEnd)
        {
            throw new CryptographicException("KDBX 4.x outer header missing EndOfHeader marker.");
        }
        if (header.MasterSeed.Length != 32)
        {
            throw new CryptographicException("KDBX 4.x outer header missing MasterSeed.");
        }

        header.RawHeaderBytes = fileBytes[..offset].ToArray();
        return (header, offset);
    }

    public static SecretBuffer DeriveTransformedKey(ReadOnlySpan<byte> compositeKey32, KdbxVariantDictionary kdfParams)
    {
        if (compositeKey32.Length != 32)
        {
            throw new ArgumentException("Composite key must be 32 bytes.", nameof(compositeKey32));
        }

        if (!kdfParams.TryGetBytes("$UUID", out byte[] uuid) || uuid.Length != 16)
        {
            throw new CryptographicException("KDF parameters missing valid $UUID.");
        }

        Argon2Type argonType;
        if (uuid.AsSpan().SequenceEqual(Argon2dKdfUuid))
        {
            argonType = Argon2Type.Argon2d;
        }
        else if (uuid.AsSpan().SequenceEqual(Argon2idKdfUuid))
        {
            argonType = Argon2Type.Argon2id;
        }
        else
        {
            throw new CryptographicException("Unsupported KDBX 4.x KDF (only Argon2d and Argon2id are supported).");
        }

        if (!kdfParams.TryGetBytes("S", out byte[] salt) || salt.Length < 8)
        {
            throw new CryptographicException("KDF parameters missing valid Argon2 salt.");
        }
        if (!kdfParams.TryGetUInt64("M", out ulong memoryBytes) || memoryBytes < 8192 || memoryBytes > 2UL * 1024 * 1024 * 1024)
        {
            throw new CryptographicException("KDF Argon2 memory parameter is out of range.");
        }
        if (!kdfParams.TryGetUInt64("I", out ulong iterations) || iterations < 1 || iterations > 1_000_000)
        {
            throw new CryptographicException("KDF Argon2 iterations parameter is out of range.");
        }
        if (!kdfParams.TryGetUInt32("P", out uint parallelism) || parallelism < 1 || parallelism > 128)
        {
            throw new CryptographicException("KDF Argon2 parallelism parameter is out of range.");
        }

        kdfParams.TryGetBytes("K", out byte[] secret);
        kdfParams.TryGetBytes("A", out byte[] assocData);

        int memoryKiB = checked((int)(memoryBytes / 1024UL));
        var transformed = new SecretBuffer(32, pinInRam: true);
        try
        {
            Argon2.DeriveKey(
                argonType,
                compositeKey32,
                salt,
                memoryKiB,
                checked((int)iterations),
                checked((int)parallelism),
                transformed.AsSpan(),
                secret,
                assocData);
            return transformed;
        }
        catch
        {
            transformed.Dispose();
            throw;
        }
    }

    public static bool VerifyFileIntegrity(ReadOnlySpan<byte> fileBytes, ReadOnlySpan<byte> transformedKey32, out string error)
    {
        error = string.Empty;
        try
        {
            var (header, offset) = ParseOuterHeader(fileBytes);
            VerifyHeaderAuthAndComputeKeys(
                fileBytes,
                header,
                ref offset,
                transformedKey32,
                out var masterKey32,
                out var hmacKey64);
            using (masterKey32)
            using (hmacKey64)
            {
                byte[] encryptedPayload = ReadAndVerifyHmacBlocks(fileBytes[offset..], hmacKey64.AsReadOnlySpan());
                CryptographicOperations.ZeroMemory(encryptedPayload);
                return true;
            }
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static KdbxDatabase ReadDatabase(ReadOnlySpan<byte> fileBytes, ReadOnlySpan<byte> transformedKey32)
    {
        if (transformedKey32.Length != 32)
        {
            throw new ArgumentException("Transformed key must be 32 bytes.", nameof(transformedKey32));
        }

        var (header, offset) = ParseOuterHeader(fileBytes);
        VerifyHeaderAuthAndComputeKeys(
            fileBytes,
            header,
            ref offset,
            transformedKey32,
            out var masterKey32,
            out var hmacKey64);

        byte[] encryptedPayload = Array.Empty<byte>();
        byte[] decryptedPayload = Array.Empty<byte>();
        byte[] plainStreamBytes = Array.Empty<byte>();

        try
        {
            using (masterKey32)
            using (hmacKey64)
            {
                encryptedPayload = ReadAndVerifyHmacBlocks(fileBytes[offset..], hmacKey64.AsReadOnlySpan());
                decryptedPayload = DecryptOuterPayload(header, masterKey32.AsReadOnlySpan(), encryptedPayload);
            }

            if (header.CompressionFlags == 1)
            {
                plainStreamBytes = DecompressGZip(decryptedPayload);
            }
            else
            {
                plainStreamBytes = decryptedPayload;
                decryptedPayload = Array.Empty<byte>();
            }

            int innerStreamId = 0;
            byte[] innerStreamKey = Array.Empty<byte>();
            var binaries = new List<KdbxInnerBinary>();
            var extraInner = new List<(byte, byte[])>();
            int xmlStartOffset;

            try
            {
                xmlStartOffset = ParseInnerHeader(
                    plainStreamBytes,
                    out innerStreamId,
                    out innerStreamKey,
                    binaries,
                    extraInner);

                if (xmlStartOffset >= plainStreamBytes.Length)
                {
                    throw new CryptographicException("KDBX 4.x payload contains no XML body.");
                }

                // Only Base64 ciphertext exists inside <Value Protected="True"> during XDocument.Load
                XDocument doc;
                using (var xmlMs = new MemoryStream(plainStreamBytes, xmlStartOffset, plainStreamBytes.Length - xmlStartOffset, writable: false))
                {
                    doc = XDocument.Load(xmlMs, LoadOptions.PreserveWhitespace);
                }

                var db = new KdbxDatabase
                {
                    OuterHeader = header,
                    InnerRandomStreamId = innerStreamId == 0 ? 3 : innerStreamId,
                    XmlDoc = doc
                };
                db.Binaries.AddRange(binaries);
                db.ExtraInnerFields.AddRange(extraInner);

                try
                {
                    UnprotectXmlValuesInPlace(db, innerStreamId, innerStreamKey);
                    return db;
                }
                catch
                {
                    db.Dispose();
                    throw;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(innerStreamKey);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encryptedPayload);
            CryptographicOperations.ZeroMemory(decryptedPayload);
            CryptographicOperations.ZeroMemory(plainStreamBytes);
        }
    }

    public static byte[] SerializeDatabase(KdbxDatabase db, ReadOnlySpan<byte> transformedKey32)
    {
        if (transformedKey32.Length != 32)
        {
            throw new ArgumentException("Transformed key must be 32 bytes.", nameof(transformedKey32));
        }

        // Fresh MasterSeed, EncryptionIV, and InnerRandomStreamKey on every save
        var header = db.OuterHeader;
        byte[] freshMasterSeed = new byte[32];
        RandomNumberGenerator.Fill(freshMasterSeed);
        header.MasterSeed = freshMasterSeed;

        int ivLen = header.CipherKind == KdbxCipherKind.ChaCha20 ? 12 : 16;
        byte[] freshIv = new byte[ivLen];
        RandomNumberGenerator.Fill(freshIv);
        header.EncryptionIV = freshIv;

        byte[] rawHeader = BuildRawOuterHeaderBytes(header);
        header.RawHeaderBytes = rawHeader;

        ComputeMasterAndHmacKeys(
            header.MasterSeed,
            transformedKey32,
            out var masterKey32,
            out var hmacKey64,
            out var headerHmacKey64);

        byte[] innerStreamKey = new byte[64];
        RandomNumberGenerator.Fill(innerStreamKey);

        byte[] plainPayload = Array.Empty<byte>();
        byte[] maybeCompressed = Array.Empty<byte>();
        byte[] encryptedPayload = Array.Empty<byte>();

        try
        {
            using (masterKey32)
            using (hmacKey64)
            using (headerHmacKey64)
            {
                plainPayload = BuildPlainInnerPayload(db, innerStreamKey);
                if (header.CompressionFlags == 1)
                {
                    maybeCompressed = CompressGZip(plainPayload);
                }
                else
                {
                    maybeCompressed = plainPayload;
                    plainPayload = Array.Empty<byte>();
                }

                encryptedPayload = EncryptOuterPayload(header, masterKey32.AsReadOnlySpan(), maybeCompressed);

                using var outMs = new MemoryStream(rawHeader.Length + 64 + encryptedPayload.Length + 256);
                outMs.Write(rawHeader);

                Span<byte> hash32 = stackalloc byte[32];
                SHA256.HashData(rawHeader, hash32);
                outMs.Write(hash32);

                HMACSHA256.HashData(headerHmacKey64.AsReadOnlySpan(), rawHeader, hash32);
                outMs.Write(hash32);
                CryptographicOperations.ZeroMemory(hash32);

                WriteHmacBlocks(outMs, encryptedPayload, hmacKey64.AsReadOnlySpan());
                return outMs.ToArray();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(innerStreamKey);
            CryptographicOperations.ZeroMemory(plainPayload);
            CryptographicOperations.ZeroMemory(maybeCompressed);
            CryptographicOperations.ZeroMemory(encryptedPayload);
        }
    }

    public static KdbxDatabase CreateEmptyDatabase(
        string databaseName = "Local Vault",
        KdbxCreationOptions? options = null)
    {
        options ??= new KdbxCreationOptions();
        byte[] salt = new byte[32];
        RandomNumberGenerator.Fill(salt);

        var kdf = new KdbxVariantDictionary();
        kdf.SetBytes("$UUID", options.Kdf == KdbxKdfKind.Argon2d ? Argon2dKdfUuid : Argon2idKdfUuid);
        kdf.SetBytes("S", salt);
        kdf.SetUInt64("M", checked((ulong)Math.Max(8, options.MemoryKiB)) * 1024UL);
        kdf.SetUInt64("I", (ulong)Math.Max(1, options.Iterations));
        kdf.SetUInt32("P", (uint)Math.Max(1, options.Parallelism));
        kdf.SetUInt32("V", 0x13);

        byte[] masterSeed = new byte[32];
        RandomNumberGenerator.Fill(masterSeed);
        byte[] iv = new byte[options.Cipher == KdbxCipherKind.ChaCha20 ? 12 : 16];
        RandomNumberGenerator.Fill(iv);

        var header = new KdbxOuterHeader
        {
            VersionMajor = FormatMajorVersion4,
            VersionMinor = 0,
            CipherKind = options.Cipher,
            CompressionFlags = options.EnableGZip ? 1u : 0u,
            MasterSeed = masterSeed,
            EncryptionIV = iv,
            KdfParams = kdf
        };

        string rootUuid = EncodeUuid(Guid.NewGuid());
        string recycleUuid = EncodeUuid(Guid.NewGuid());
        string nowB64 = EncodeKdbx4Time(DateTimeOffset.UtcNow);

        var rootGroup = new XElement("Group",
            new XElement("UUID", rootUuid),
            new XElement("Name", databaseName),
            new XElement("Notes", string.Empty),
            new XElement("IconID", "49"),
            CreateTimesElement(nowB64),
            new XElement("IsExpanded", "True"),
            new XElement("Group",
                new XElement("UUID", recycleUuid),
                new XElement("Name", "Recycle Bin"),
                new XElement("Notes", string.Empty),
                new XElement("IconID", "43"),
                CreateTimesElement(nowB64),
                new XElement("IsExpanded", "False"),
                new XElement("EnableAutoType", "False"),
                new XElement("EnableSearching", "False")));

        var doc = new XDocument(
            new XDeclaration("1.0", "utf-8", "yes"),
            new XElement("KeePassFile",
                new XElement("Meta",
                    new XElement("Generator", "KerkenezVault"),
                    new XElement("DatabaseName", databaseName),
                    new XElement("DatabaseNameChanged", nowB64),
                    new XElement("DatabaseDescription", string.Empty),
                    new XElement("DatabaseDescriptionChanged", nowB64),
                    new XElement("DefaultUserName", string.Empty),
                    new XElement("DefaultUserNameChanged", nowB64),
                    new XElement("MaintenanceHistoryDays", "365"),
                    new XElement("HistoryMaxItems", "10"),
                    new XElement("HistoryMaxSize", "6291456"),
                    new XElement("RecycleBinEnabled", "True"),
                    new XElement("RecycleBinUUID", recycleUuid),
                    new XElement("RecycleBinChanged", nowB64)),
                new XElement("Root", rootGroup)));

        return new KdbxDatabase
        {
            OuterHeader = header,
            InnerRandomStreamId = 3,
            XmlDoc = doc
        };
    }

    public static XElement CreateTimesElement(string nowB64) =>
        new("Times",
            new XElement("CreationTime", nowB64),
            new XElement("LastModificationTime", nowB64),
            new XElement("LastAccessTime", nowB64),
            new XElement("ExpiryTime", nowB64),
            new XElement("Expires", "False"),
            new XElement("UsageCount", "0"),
            new XElement("LocationChanged", nowB64));

    public static string EncodeUuid(Guid guid)
    {
        Span<byte> bytes = stackalloc byte[16];
        guid.TryWriteBytes(bytes);
        return Convert.ToBase64String(bytes);
    }

    public static string EncodeKdbx4Time(DateTimeOffset utc)
    {
        DateTimeOffset epoch = new(1, 1, 1, 0, 0, 0, TimeSpan.Zero);
        long seconds = (long)(utc.ToUniversalTime() - epoch).TotalSeconds;
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(buf, seconds);
        return Convert.ToBase64String(buf);
    }

    public static DateTimeOffset? DecodeKdbx4Time(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        string trimmed = value.Trim();
        if (DateTimeOffset.TryParse(trimmed, out var iso))
        {
            return iso.ToUniversalTime();
        }
        try
        {
            byte[] raw = Convert.FromBase64String(trimmed);
            if (raw.Length == 8)
            {
                long seconds = BinaryPrimitives.ReadInt64LittleEndian(raw);
                DateTimeOffset epoch = new(1, 1, 1, 0, 0, 0, TimeSpan.Zero);
                return epoch.AddSeconds(seconds);
            }
        }
        catch
        {
            // Ignore malformed timestamps
        }
        return null;
    }

    private static void VerifyHeaderAuthAndComputeKeys(
        ReadOnlySpan<byte> fileBytes,
        KdbxOuterHeader header,
        ref int offset,
        ReadOnlySpan<byte> transformedKey32,
        out SecretBuffer masterKey32,
        out SecretBuffer hmacKey64)
    {
        if (offset + 64 > fileBytes.Length)
        {
            throw new CryptographicException("KDBX 4.x file truncated before header hashes.");
        }

        ReadOnlySpan<byte> expectedHeaderSha = fileBytes.Slice(offset, 32);
        offset += 32;
        ReadOnlySpan<byte> expectedHeaderHmac = fileBytes.Slice(offset, 32);
        offset += 32;

        Span<byte> actualHeaderSha = stackalloc byte[32];
        SHA256.HashData(header.RawHeaderBytes, actualHeaderSha);
        bool shaOk = CryptographicOperations.FixedTimeEquals(expectedHeaderSha, actualHeaderSha);
        CryptographicOperations.ZeroMemory(actualHeaderSha);
        if (!shaOk)
        {
            throw new CryptographicException("KDBX header SHA-256 verification failed (corrupted or tampered header).");
        }

        ComputeMasterAndHmacKeys(
            header.MasterSeed,
            transformedKey32,
            out masterKey32,
            out hmacKey64,
            out var headerHmacKey64);

        using (headerHmacKey64)
        {
            Span<byte> actualHeaderHmac = stackalloc byte[32];
            HMACSHA256.HashData(headerHmacKey64.AsReadOnlySpan(), header.RawHeaderBytes, actualHeaderHmac);
            bool hmacOk = CryptographicOperations.FixedTimeEquals(expectedHeaderHmac, actualHeaderHmac);
            CryptographicOperations.ZeroMemory(actualHeaderHmac);
            if (!hmacOk)
            {
                masterKey32.Dispose();
                hmacKey64.Dispose();
                throw new CryptographicException("KDBX header HMAC-SHA256 verification failed (wrong password/keyfile or tampered header).");
            }
        }
    }

    private static void ComputeMasterAndHmacKeys(
        ReadOnlySpan<byte> masterSeed32,
        ReadOnlySpan<byte> transformedKey32,
        out SecretBuffer masterKey32,
        out SecretBuffer hmacKey64,
        out SecretBuffer headerHmacKey64)
    {
        using var seedBuf = new SecretBuffer(65, pinInRam: true);
        Span<byte> s = seedBuf.AsSpan();
        masterSeed32.CopyTo(s[..32]);
        transformedKey32.CopyTo(s.Slice(32, 32));
        s[64] = 0x01;

        masterKey32 = new SecretBuffer(32, pinInRam: true);
        SHA256.HashData(s[..64], masterKey32.AsSpan());

        hmacKey64 = new SecretBuffer(64, pinInRam: true);
        SHA512.HashData(s, hmacKey64.AsSpan());

        using var hdrSeed = new SecretBuffer(72, pinInRam: true);
        hdrSeed.AsSpan()[..8].Fill(0xFF);
        hmacKey64.AsReadOnlySpan().CopyTo(hdrSeed.AsSpan().Slice(8, 64));

        headerHmacKey64 = new SecretBuffer(64, pinInRam: true);
        SHA512.HashData(hdrSeed.AsReadOnlySpan(), headerHmacKey64.AsSpan());
    }

    private static byte[] ReadAndVerifyHmacBlocks(ReadOnlySpan<byte> streamBytes, ReadOnlySpan<byte> hmacKey64)
    {
        using var payloadMs = new MemoryStream();
        using var blockKey = new SecretBuffer(64, pinInRam: true);
        Span<byte> blockKeyInput = stackalloc byte[72];
        hmacKey64.CopyTo(blockKeyInput.Slice(8, 64));
        Span<byte> actualHmac = stackalloc byte[32];
        Span<byte> sizeLe = stackalloc byte[4];

        try
        {
            int pos = 0;
            ulong blockIndex = 0;
            while (true)
            {
                if (pos + 36 > streamBytes.Length)
                {
                    throw new CryptographicException($"Truncated KDBX HMAC block #{blockIndex}.");
                }

                ReadOnlySpan<byte> expectedHmac = streamBytes.Slice(pos, 32);
                int blockSize = BinaryPrimitives.ReadInt32LittleEndian(streamBytes.Slice(pos + 32, 4));
                pos += 36;

                if (blockSize < 0 || blockSize > MaxPayloadBytes || pos + blockSize > streamBytes.Length)
                {
                    throw new CryptographicException($"Invalid KDBX HMAC block #{blockIndex} size.");
                }

                ReadOnlySpan<byte> blockData = streamBytes.Slice(pos, blockSize);
                pos += blockSize;

                BinaryPrimitives.WriteUInt64LittleEndian(blockKeyInput[..8], blockIndex);
                SHA512.HashData(blockKeyInput, blockKey.AsSpan());

                using var inc = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, blockKey.AsReadOnlySpan());
                inc.AppendData(blockKeyInput[..8]);
                BinaryPrimitives.WriteInt32LittleEndian(sizeLe, blockSize);
                inc.AppendData(sizeLe);
                inc.AppendData(blockData);
                inc.GetHashAndReset(actualHmac);

                if (!CryptographicOperations.FixedTimeEquals(expectedHmac, actualHmac))
                {
                    throw new CryptographicException($"KDBX payload HMAC-SHA256 mismatch at block #{blockIndex} (tampered or corrupted file).");
                }

                if (blockSize == 0)
                {
                    break;
                }

                if (payloadMs.Length + blockSize > MaxPayloadBytes)
                {
                    throw new CryptographicException("KDBX payload exceeds maximum supported size.");
                }
                payloadMs.Write(blockData);
                blockIndex++;
            }

            return payloadMs.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blockKeyInput);
            CryptographicOperations.ZeroMemory(actualHmac);
        }
    }

    private static void WriteHmacBlocks(Stream output, ReadOnlySpan<byte> encryptedPayload, ReadOnlySpan<byte> hmacKey64)
    {
        using var blockKey = new SecretBuffer(64, pinInRam: true);
        Span<byte> blockKeyInput = stackalloc byte[72];
        hmacKey64.CopyTo(blockKeyInput.Slice(8, 64));
        Span<byte> hmac = stackalloc byte[32];
        Span<byte> sizeLe = stackalloc byte[4];

        try
        {
            int offset = 0;
            ulong blockIndex = 0;
            while (offset < encryptedPayload.Length)
            {
                int take = Math.Min(HmacBlockSize, encryptedPayload.Length - offset);
                ReadOnlySpan<byte> slice = encryptedPayload.Slice(offset, take);
                WriteSingleHmacBlock(output, slice, blockIndex, blockKeyInput, blockKey.AsSpan(), sizeLe, hmac);
                offset += take;
                blockIndex++;
            }

            // Final zero-length authenticated terminator block
            WriteSingleHmacBlock(output, ReadOnlySpan<byte>.Empty, blockIndex, blockKeyInput, blockKey.AsSpan(), sizeLe, hmac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blockKeyInput);
            CryptographicOperations.ZeroMemory(hmac);
        }
    }

    private static void WriteSingleHmacBlock(
        Stream output,
        ReadOnlySpan<byte> blockData,
        ulong blockIndex,
        Span<byte> blockKeyInput,
        Span<byte> blockKeyOut,
        Span<byte> sizeLe,
        Span<byte> hmacOut)
    {
        BinaryPrimitives.WriteUInt64LittleEndian(blockKeyInput[..8], blockIndex);
        SHA512.HashData(blockKeyInput, blockKeyOut);

        BinaryPrimitives.WriteInt32LittleEndian(sizeLe, blockData.Length);
        using var inc = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, blockKeyOut);
        inc.AppendData(blockKeyInput[..8]);
        inc.AppendData(sizeLe);
        inc.AppendData(blockData);
        inc.GetHashAndReset(hmacOut);

        output.Write(hmacOut);
        output.Write(sizeLe);
        output.Write(blockData);
    }

    private static byte[] DecryptOuterPayload(KdbxOuterHeader header, ReadOnlySpan<byte> masterKey32, ReadOnlySpan<byte> ciphertext)
    {
        if (header.CipherKind == KdbxCipherKind.ChaCha20)
        {
            if (header.EncryptionIV.Length != 12)
            {
                throw new CryptographicException("Invalid ChaCha20 nonce length in KDBX header.");
            }
            byte[] plain = new byte[ciphertext.Length];
            using var chacha = new ChaCha20Cipher(masterKey32, header.EncryptionIV, initialCounter: 0);
            chacha.Process(ciphertext, plain);
            return plain;
        }

        if (header.EncryptionIV.Length != 16)
        {
            throw new CryptographicException("Invalid AES-256-CBC IV length in KDBX header.");
        }
        using var aes = Aes.Create();
        aes.Key = masterKey32.ToArray();
        aes.IV = header.EncryptionIV;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        try
        {
            return aes.DecryptCbc(ciphertext, header.EncryptionIV, PaddingMode.PKCS7);
        }
        finally
        {
            Array.Clear(aes.Key);
        }
    }

    private static byte[] EncryptOuterPayload(KdbxOuterHeader header, ReadOnlySpan<byte> masterKey32, ReadOnlySpan<byte> plaintext)
    {
        if (header.CipherKind == KdbxCipherKind.ChaCha20)
        {
            byte[] cipher = new byte[plaintext.Length];
            using var chacha = new ChaCha20Cipher(masterKey32, header.EncryptionIV, initialCounter: 0);
            chacha.Process(plaintext, cipher);
            return cipher;
        }

        using var aes = Aes.Create();
        aes.Key = masterKey32.ToArray();
        aes.IV = header.EncryptionIV;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        try
        {
            return aes.EncryptCbc(plaintext, header.EncryptionIV, PaddingMode.PKCS7);
        }
        finally
        {
            Array.Clear(aes.Key);
        }
    }

    private static byte[] DecompressGZip(byte[] compressed)
    {
        using var src = new MemoryStream(compressed, writable: false);
        using var gz = new GZipStream(src, CompressionMode.Decompress);
        using var dst = new MemoryStream();
        byte[] chunk = new byte[16384];
        try
        {
            int read;
            while ((read = gz.Read(chunk, 0, chunk.Length)) > 0)
            {
                if (dst.Length + read > MaxPayloadBytes)
                {
                    throw new CryptographicException("Decompressed KDBX payload exceeds maximum size.");
                }
                dst.Write(chunk, 0, read);
            }
            return dst.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(chunk);
        }
    }

    private static byte[] CompressGZip(byte[] plain)
    {
        using var dst = new MemoryStream();
        using (var gz = new GZipStream(dst, CompressionLevel.Optimal, leaveOpen: true))
        {
            gz.Write(plain, 0, plain.Length);
        }
        return dst.ToArray();
    }

    private static int ParseInnerHeader(
        ReadOnlySpan<byte> streamBytes,
        out int streamId,
        out byte[] streamKey,
        List<KdbxInnerBinary> binaries,
        List<(byte FieldId, byte[] Data)> extraFields)
    {
        streamId = 0;
        streamKey = Array.Empty<byte>();
        int offset = 0;

        while (offset < streamBytes.Length)
        {
            byte fieldId = streamBytes[offset++];
            if (offset + 4 > streamBytes.Length)
            {
                throw new CryptographicException("Truncated KDBX 4.x inner header field length.");
            }
            int len = BinaryPrimitives.ReadInt32LittleEndian(streamBytes.Slice(offset, 4));
            offset += 4;
            if (len < 0 || offset + len > streamBytes.Length)
            {
                throw new CryptographicException("Corrupted KDBX 4.x inner header field length.");
            }
            ReadOnlySpan<byte> data = streamBytes.Slice(offset, len);
            offset += len;

            switch (fieldId)
            {
                case 0: // EndOfHeader
                    return offset;
                case 1: // InnerRandomStreamID
                    if (data.Length != 4)
                    {
                        throw new CryptographicException("Invalid InnerRandomStreamID length.");
                    }
                    streamId = BinaryPrimitives.ReadInt32LittleEndian(data);
                    break;
                case 2: // InnerRandomStreamKey
                    streamKey = data.ToArray();
                    break;
                case 3: // Binary
                    if (data.Length >= 1)
                    {
                        binaries.Add(new KdbxInnerBinary(data[0], data[1..].ToArray()));
                    }
                    break;
                default:
                    extraFields.Add((fieldId, data.ToArray()));
                    break;
            }
        }

        throw new CryptographicException("KDBX 4.x inner header missing EndOfHeader marker.");
    }

    private static IDisposable? CreateInnerStreamCipher(int streamId, ReadOnlySpan<byte> streamKey)
    {
        if (streamId == 0)
        {
            return null;
        }
        if (streamId == 3) // ChaCha20
        {
            Span<byte> h = stackalloc byte[64];
            try
            {
                SHA512.HashData(streamKey, h);
                return new ChaCha20Cipher(h[..32], h.Slice(32, 12), initialCounter: 0);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(h);
            }
        }
        if (streamId == 2) // Salsa20
        {
            Span<byte> k = stackalloc byte[32];
            try
            {
                SHA256.HashData(streamKey, k);
                return new Salsa20Cipher(k, Salsa20FixedIv, initialCounter: 0);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(k);
            }
        }
        throw new CryptographicException($"Unsupported KDBX inner random stream ID {streamId}.");
    }

    private static void XorWithInnerCipher(IDisposable? cipher, Span<byte> buffer)
    {
        if (buffer.IsEmpty || cipher is null) return;
        if (cipher is ChaCha20Cipher cc) cc.XorInPlace(buffer);
        else if (cipher is Salsa20Cipher s20) s20.XorInPlace(buffer);
    }

    private static void UnprotectXmlValuesInPlace(KdbxDatabase db, int innerStreamId, ReadOnlySpan<byte> innerStreamKey)
    {
        using var cipher = CreateInnerStreamCipher(innerStreamId, innerStreamKey);
        if (db.XmlDoc.Root is null) return;

        foreach (var elem in db.XmlDoc.Root.Descendants())
        {
            if (elem.Name.LocalName != "Value" || !KdbxDatabase.IsProtectedElement(elem))
            {
                continue;
            }

            string cipherB64 = elem.Value;
            if (string.IsNullOrEmpty(cipherB64))
            {
                db.SetProtectedValue(elem, ReadOnlySpan<byte>.Empty);
                continue;
            }

            int maxLen = (cipherB64.Length * 3) / 4 + 4;
            using var plainBuf = new SecretBuffer(maxLen, pinInRam: true);
            if (!Convert.TryFromBase64String(cipherB64, plainBuf.AsSpan(), out int decodedLen))
            {
                throw new CryptographicException("Invalid Base64 inside KDBX Protected Value element.");
            }

            Span<byte> dataSpan = plainBuf.AsSpan()[..decodedLen];
            XorWithInnerCipher(cipher, dataSpan);
            db.SetProtectedValue(elem, dataSpan);
        }
    }

    private static byte[] BuildRawOuterHeaderBytes(KdbxOuterHeader header)
    {
        using var ms = new MemoryStream();
        Span<byte> buf4 = stackalloc byte[4];
        Span<byte> buf2 = stackalloc byte[2];

        BinaryPrimitives.WriteUInt32LittleEndian(buf4, Signature1);
        ms.Write(buf4);
        BinaryPrimitives.WriteUInt32LittleEndian(buf4, Signature2);
        ms.Write(buf4);
        BinaryPrimitives.WriteUInt16LittleEndian(buf2, header.VersionMinor);
        ms.Write(buf2);
        BinaryPrimitives.WriteUInt16LittleEndian(buf2, header.VersionMajor);
        ms.Write(buf2);

        WriteOuterField(ms, 2, header.CipherKind == KdbxCipherKind.ChaCha20 ? ChaCha20CipherUuid : Aes256CipherUuid);

        BinaryPrimitives.WriteUInt32LittleEndian(buf4, header.CompressionFlags);
        WriteOuterField(ms, 3, buf4);

        WriteOuterField(ms, 4, header.MasterSeed);
        WriteOuterField(ms, 7, header.EncryptionIV);
        WriteOuterField(ms, 11, header.KdfParams.Serialize());

        if (header.PublicCustomData is not null)
        {
            WriteOuterField(ms, 12, header.PublicCustomData.Serialize());
        }

        foreach (var (fieldId, data) in header.ExtraOuterFields)
        {
            WriteOuterField(ms, fieldId, data);
        }

        ReadOnlySpan<byte> endBytes = [0x0D, 0x0A, 0x0D, 0x0A];
        WriteOuterField(ms, 0, endBytes);

        return ms.ToArray();
    }

    private static void WriteOuterField(Stream ms, byte fieldId, ReadOnlySpan<byte> data)
    {
        ms.WriteByte(fieldId);
        Span<byte> lenBuf = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(lenBuf, data.Length);
        ms.Write(lenBuf);
        ms.Write(data);
    }

    private static byte[] BuildPlainInnerPayload(KdbxDatabase db, ReadOnlySpan<byte> innerStreamKey)
    {
        using var ms = new MemoryStream();
        Span<byte> buf4 = stackalloc byte[4];

        // InnerRandomStreamID = 3 (ChaCha20)
        BinaryPrimitives.WriteInt32LittleEndian(buf4, 3);
        WriteOuterField(ms, 1, buf4);
        WriteOuterField(ms, 2, innerStreamKey);

        foreach (var bin in db.Binaries)
        {
            ms.WriteByte(3);
            BinaryPrimitives.WriteInt32LittleEndian(buf4, 1 + bin.Data.Length);
            ms.Write(buf4);
            ms.WriteByte(bin.Flags);
            ms.Write(bin.Data);
        }

        foreach (var (fieldId, data) in db.ExtraInnerFields)
        {
            WriteOuterField(ms, fieldId, data);
        }

        WriteOuterField(ms, 0, ReadOnlySpan<byte>.Empty);

        using var cipher = CreateInnerStreamCipher(3, innerStreamKey)!;
        var settings = new XmlWriterSettings
        {
            Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            Indent = false,
            CloseOutput = false
        };

        using (var writer = XmlWriter.Create(ms, settings))
        {
            writer.WriteStartDocument(standalone: true);
            if (db.XmlDoc.Root is not null)
            {
                WriteXmlNodeMemorySafe(writer, db.XmlDoc.Root, db, (ChaCha20Cipher)cipher);
            }
            writer.WriteEndDocument();
            writer.Flush();
        }

        return ms.ToArray();
    }

    private static void WriteXmlNodeMemorySafe(
        XmlWriter writer,
        XNode node,
        KdbxDatabase db,
        ChaCha20Cipher innerCipher)
    {
        switch (node)
        {
            case XElement el:
                writer.WriteStartElement(el.Name.LocalName, el.Name.NamespaceName);
                foreach (var attr in el.Attributes())
                {
                    if (attr.IsNamespaceDeclaration)
                    {
                        if (string.IsNullOrEmpty(attr.Name.NamespaceName))
                        {
                            writer.WriteAttributeString("xmlns", attr.Value);
                        }
                        else
                        {
                            writer.WriteAttributeString("xmlns", attr.Name.LocalName, null, attr.Value);
                        }
                    }
                    else
                    {
                        writer.WriteAttributeString(attr.Name.LocalName, attr.Name.NamespaceName, attr.Value);
                    }
                }

                if (el.Name.LocalName == "Value" && KdbxDatabase.IsProtectedElement(el))
                {
                    if (db.ProtectedValues.TryGetValue(el, out var secret))
                    {
                        using var plain = secret.ExtractToSecretBuffer();
                        if (plain.ByteLength > 0)
                        {
                            using var cipherBuf = plain.Clone(pinInRam: true);
                            innerCipher.XorInPlace(cipherBuf.AsSpan());
                            string cipherB64 = Convert.ToBase64String(cipherBuf.AsReadOnlySpan());
                            writer.WriteString(cipherB64);
                        }
                    }
                    writer.WriteEndElement();
                    return;
                }

                foreach (var child in el.Nodes())
                {
                    WriteXmlNodeMemorySafe(writer, child, db, innerCipher);
                }
                writer.WriteEndElement();
                break;

            case XCData cdata:
                writer.WriteCData(cdata.Value);
                break;

            case XText text:
                writer.WriteString(text.Value);
                break;

            case XComment comment:
                writer.WriteComment(comment.Value);
                break;

            case XProcessingInstruction pi:
                writer.WriteProcessingInstruction(pi.Target, pi.Data);
                break;
        }
    }
}
