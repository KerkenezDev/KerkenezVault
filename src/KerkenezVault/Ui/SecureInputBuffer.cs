using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using KerkenezVault.Core.Security;

namespace KerkenezVault.Ui;

/// <summary>
/// Pinned unmanaged character buffer for password/PIN and search input without allocating immutable managed strings.
/// </summary>
public sealed class SecureInputBuffer : IDisposable
{
    private readonly int _maxChars;
    private readonly SecretBuffer _storage;
    private int _length;
    private bool _disposed;

    public SecureInputBuffer(int maxChars = 128)
    {
        _maxChars = maxChars;
        _storage = new SecretBuffer(maxChars * sizeof(char), pinInRam: false);
    }

    public int Length => _disposed ? 0 : _length;

    public ReadOnlySpan<char> AsReadOnlySpan()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _storage.AsReadOnlyCharSpan()[.._length];
    }

    public void AppendChar(char ch)
    {
        if (_disposed || _length >= _maxChars || char.IsControl(ch)) return;
        _storage.AsCharSpan()[_length++] = ch;
    }

    public void Backspace()
    {
        if (_disposed || _length <= 0) return;
        _length--;
        _storage.AsCharSpan()[_length] = '\0';
    }

    public void Clear()
    {
        if (_disposed) return;
        CryptographicOperations.ZeroMemory(_storage.AsSpan());
        _length = 0;
    }

    public SecretBuffer ToUtf8SecretBuffer()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ReadOnlySpan<char> chars = AsReadOnlySpan();
        int byteCount = Encoding.UTF8.GetByteCount(chars);
        var buf = new SecretBuffer(byteCount, pinInRam: true);
        Encoding.UTF8.GetBytes(chars, buf.AsSpan());
        return buf;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _length = 0;
        _storage.Dispose();
    }
}
