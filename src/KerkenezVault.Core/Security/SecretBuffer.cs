using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace KerkenezVault.Core.Security;

/// <summary>
/// Unmanaged, optionally VirtualLock-pinned byte/char buffer that zeroes its backing memory on dispose.
/// </summary>
public sealed unsafe class SecretBuffer : IDisposable
{
    private byte* _ptr;
    private int _byteLength;
    private bool _isPinned;
    private bool _disposed;

    public SecretBuffer(int byteLength, bool pinInRam = false)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(byteLength);
        _byteLength = byteLength;
        if (byteLength == 0)
        {
            _ptr = null;
            return;
        }

        _ptr = (byte*)NativeMemory.AllocZeroed((nuint)byteLength);
        if (pinInRam)
        {
            _isPinned = NativeSecurityApi.TryVirtualLock(_ptr, (nuint)byteLength);
        }
    }

    public static SecretBuffer FromBytes(ReadOnlySpan<byte> source, bool pinInRam = false)
    {
        var buffer = new SecretBuffer(source.Length, pinInRam);
        source.CopyTo(buffer.AsSpan());
        return buffer;
    }

    public static SecretBuffer FromChars(ReadOnlySpan<char> source, bool pinInRam = false)
    {
        var buffer = new SecretBuffer(checked(source.Length * sizeof(char)), pinInRam);
        source.CopyTo(buffer.AsCharSpan());
        return buffer;
    }

    public int ByteLength => _disposed ? 0 : _byteLength;

    public int CharLength => _disposed ? 0 : _byteLength / sizeof(char);

    public bool IsPinned => !_disposed && _isPinned;

    public Span<byte> AsSpan()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _byteLength == 0 ? Span<byte>.Empty : new Span<byte>(_ptr, _byteLength);
    }

    public ReadOnlySpan<byte> AsReadOnlySpan()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _byteLength == 0 ? ReadOnlySpan<byte>.Empty : new ReadOnlySpan<byte>(_ptr, _byteLength);
    }

    public Span<char> AsCharSpan()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_byteLength == 0)
        {
            return Span<char>.Empty;
        }
        if ((_byteLength & 1) != 0)
        {
            throw new InvalidOperationException("Byte length is not aligned to UTF-16 char size.");
        }
        return new Span<char>(_ptr, _byteLength / sizeof(char));
    }

    public ReadOnlySpan<char> AsReadOnlyCharSpan() => AsCharSpan();

    public SecretBuffer Clone(bool pinInRam = false)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return FromBytes(AsReadOnlySpan(), pinInRam);
    }

    public override string ToString() => "[SecretBuffer]";

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;

        if (_ptr is not null)
        {
            if (_byteLength > 0)
            {
                CryptographicOperations.ZeroMemory(new Span<byte>(_ptr, _byteLength));
                if (_isPinned)
                {
                    NativeSecurityApi.TryVirtualUnlock(_ptr, (nuint)_byteLength);
                    _isPinned = false;
                }
            }
            NativeMemory.Free(_ptr);
            _ptr = null;
        }

        _byteLength = 0;
        GC.SuppressFinalize(this);
    }

    ~SecretBuffer()
    {
        Dispose();
    }
}
