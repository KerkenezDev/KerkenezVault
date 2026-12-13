using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace KerkenezVault.Core.Providers.KeePass;

public sealed record KdbxVariantEntry(string Key, byte Type, byte[] RawValue);

/// <summary>
/// KDBX 4.x VariantDictionary serializer/deserializer preserving entry order and unknown types.
/// </summary>
public sealed class KdbxVariantDictionary
{
    public const ushort FormatVersion = 0x0100;

    public const byte TypeEnd = 0x00;
    public const byte TypeUInt32 = 0x04;
    public const byte TypeUInt64 = 0x05;
    public const byte TypeBool = 0x08;
    public const byte TypeInt32 = 0x0C;
    public const byte TypeInt64 = 0x0D;
    public const byte TypeString = 0x18;
    public const byte TypeByteArray = 0x42;

    private readonly List<KdbxVariantEntry> _entries = new();

    public IReadOnlyList<KdbxVariantEntry> Entries => _entries;

    public void SetRaw(string key, byte type, ReadOnlySpan<byte> rawValue)
    {
        int idx = _entries.FindIndex(e => string.Equals(e.Key, key, StringComparison.Ordinal));
        var entry = new KdbxVariantEntry(key, type, rawValue.ToArray());
        if (idx >= 0) _entries[idx] = entry;
        else _entries.Add(entry);
    }

    public void SetBytes(string key, ReadOnlySpan<byte> value) => SetRaw(key, TypeByteArray, value);

    public void SetUInt32(string key, uint value)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(buf, value);
        SetRaw(key, TypeUInt32, buf);
    }

    public void SetInt32(string key, int value)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(buf, value);
        SetRaw(key, TypeInt32, buf);
    }

    public void SetUInt64(string key, ulong value)
    {
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(buf, value);
        SetRaw(key, TypeUInt64, buf);
    }

    public void SetInt64(string key, long value)
    {
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(buf, value);
        SetRaw(key, TypeInt64, buf);
    }

    public void SetBool(string key, bool value)
    {
        ReadOnlySpan<byte> b = [value ? (byte)1 : (byte)0];
        SetRaw(key, TypeBool, b);
    }

    public void SetString(string key, string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        SetRaw(key, TypeString, bytes);
    }

    public bool TryGetEntry(string key, out KdbxVariantEntry entry)
    {
        foreach (var e in _entries)
        {
            if (string.Equals(e.Key, key, StringComparison.Ordinal))
            {
                entry = e;
                return true;
            }
        }
        entry = default!;
        return false;
    }

    public bool TryGetBytes(string key, out byte[] value)
    {
        if (TryGetEntry(key, out var e) && e.Type == TypeByteArray)
        {
            value = e.RawValue;
            return true;
        }
        value = Array.Empty<byte>();
        return false;
    }

    public bool TryGetUInt32(string key, out uint value)
    {
        if (TryGetEntry(key, out var e) && e.RawValue.Length == 4)
        {
            if (e.Type == TypeUInt32)
            {
                value = BinaryPrimitives.ReadUInt32LittleEndian(e.RawValue);
                return true;
            }
            if (e.Type == TypeInt32)
            {
                int signed = BinaryPrimitives.ReadInt32LittleEndian(e.RawValue);
                if (signed >= 0)
                {
                    value = (uint)signed;
                    return true;
                }
            }
        }
        value = 0;
        return false;
    }

    public bool TryGetUInt64(string key, out ulong value)
    {
        if (TryGetEntry(key, out var e))
        {
            if (e.Type == TypeUInt64 && e.RawValue.Length == 8)
            {
                value = BinaryPrimitives.ReadUInt64LittleEndian(e.RawValue);
                return true;
            }
            if (e.Type == TypeInt64 && e.RawValue.Length == 8)
            {
                long signed = BinaryPrimitives.ReadInt64LittleEndian(e.RawValue);
                if (signed >= 0)
                {
                    value = (ulong)signed;
                    return true;
                }
            }
            if (e.Type == TypeUInt32 && e.RawValue.Length == 4)
            {
                value = BinaryPrimitives.ReadUInt32LittleEndian(e.RawValue);
                return true;
            }
        }
        value = 0;
        return false;
    }

    public bool TryGetString(string key, out string value)
    {
        if (TryGetEntry(key, out var e) && e.Type == TypeString)
        {
            value = Encoding.UTF8.GetString(e.RawValue);
            return true;
        }
        value = string.Empty;
        return false;
    }

    public static KdbxVariantDictionary Deserialize(ReadOnlySpan<byte> data)
    {
        if (data.Length < 3)
        {
            throw new CryptographicException("Truncated VariantDictionary.");
        }

        ushort version = BinaryPrimitives.ReadUInt16LittleEndian(data[..2]);
        if ((version & 0xFF00) != 0x0100)
        {
            throw new CryptographicException($"Unsupported VariantDictionary version 0x{version:X4}.");
        }

        var dict = new KdbxVariantDictionary();
        int offset = 2;
        while (offset < data.Length)
        {
            byte type = data[offset++];
            if (type == TypeEnd)
            {
                return dict;
            }

            if (offset + 4 > data.Length)
            {
                throw new CryptographicException("Truncated VariantDictionary key length.");
            }
            int keyLen = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(offset, 4));
            offset += 4;
            if (keyLen < 0 || offset + keyLen > data.Length)
            {
                throw new CryptographicException("Invalid VariantDictionary key length.");
            }
            string key = Encoding.UTF8.GetString(data.Slice(offset, keyLen));
            offset += keyLen;

            if (offset + 4 > data.Length)
            {
                throw new CryptographicException("Truncated VariantDictionary value length.");
            }
            int valLen = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(offset, 4));
            offset += 4;
            if (valLen < 0 || offset + valLen > data.Length)
            {
                throw new CryptographicException("Invalid VariantDictionary value length.");
            }
            ReadOnlySpan<byte> val = data.Slice(offset, valLen);
            offset += valLen;

            dict.SetRaw(key, type, val);
        }

        throw new CryptographicException("VariantDictionary missing end terminator.");
    }

    public byte[] Serialize()
    {
        using var ms = new MemoryStream();
        Span<byte> lenBuf = stackalloc byte[4];

        Span<byte> verBuf = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(verBuf, FormatVersion);
        ms.Write(verBuf);

        foreach (var e in _entries)
        {
            ms.WriteByte(e.Type);
            byte[] keyBytes = Encoding.UTF8.GetBytes(e.Key);
            BinaryPrimitives.WriteInt32LittleEndian(lenBuf, keyBytes.Length);
            ms.Write(lenBuf);
            ms.Write(keyBytes);

            BinaryPrimitives.WriteInt32LittleEndian(lenBuf, e.RawValue.Length);
            ms.Write(lenBuf);
            ms.Write(e.RawValue);
        }

        ms.WriteByte(TypeEnd);
        return ms.ToArray();
    }

    public KdbxVariantDictionary Clone()
    {
        var copy = new KdbxVariantDictionary();
        foreach (var e in _entries)
        {
            copy.SetRaw(e.Key, e.Type, e.RawValue);
        }
        return copy;
    }
}
