using System.Security.Cryptography;

namespace KerkenezVault.Core.Security;

public enum RamRetentionPolicy
{
    LockOnFlyoutClose = 0,
    SessionTimeout = 1,
    PerAction = 2,
    ManualOnly = 3
}

public interface ISecretVaultMemory : IDisposable
{
    bool IsUnlocked { get; }
    bool IsPinnedInRam { get; }
    RamRetentionPolicy Policy { get; }
    TimeSpan SessionTimeout { get; }
    int RemainingTimeoutSeconds { get; }

    event Action? Locked;

    void StoreKey(ReadOnlySpan<byte> key64, RamRetentionPolicy policy, TimeSpan sessionTimeout);
    void UpdatePolicy(RamRetentionPolicy policy, TimeSpan sessionTimeout);
    bool TryUseKey<T>(Func<ReadOnlySpan<byte>, T> operation, out T result);
    bool CheckTimeoutExpired();
    void OnFlyoutClosed();
    void OnSystemLockOrSuspend();
    void LockNow();
}

/// <summary>
/// Holds the active 64-byte User Symmetric Key in VirtualLock-pinned unmanaged memory encrypted in-process
/// via CryptProtectMemory between active decryptions, with immediate zeroization on lock/suspend/dismiss.
/// </summary>
public sealed class SecretVaultMemory : ISecretVaultMemory
{
    private readonly object _gate = new();
    private readonly Func<DateTimeOffset> _clock;
    private SecretBuffer? _keyBuffer;
    private bool _isProtectedInMemory;
    private bool _isUnlocked;
    private RamRetentionPolicy _policy = RamRetentionPolicy.LockOnFlyoutClose;
    private TimeSpan _sessionTimeout = TimeSpan.FromMinutes(5);
    private DateTimeOffset _lastActivityUtc;
    private bool _disposed;

    public SecretVaultMemory(Func<DateTimeOffset>? clock = null)
    {
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _keyBuffer = new SecretBuffer(64, pinInRam: true);
    }

    public event Action? Locked;

    public bool IsUnlocked
    {
        get
        {
            lock (_gate)
            {
                return !_disposed && _isUnlocked;
            }
        }
    }

    public bool IsPinnedInRam
    {
        get
        {
            lock (_gate)
            {
                return !_disposed && _keyBuffer is not null && _keyBuffer.IsPinned;
            }
        }
    }

    public RamRetentionPolicy Policy
    {
        get
        {
            lock (_gate) return _policy;
        }
    }

    public TimeSpan SessionTimeout
    {
        get
        {
            lock (_gate) return _sessionTimeout;
        }
    }

    public int RemainingTimeoutSeconds
    {
        get
        {
            lock (_gate)
            {
                if (!_isUnlocked || _policy != RamRetentionPolicy.SessionTimeout)
                {
                    return 0;
                }
                double rem = (_lastActivityUtc + _sessionTimeout - _clock()).TotalSeconds;
                return rem <= 0 ? 0 : (int)Math.Ceiling(rem);
            }
        }
    }

    public void StoreKey(ReadOnlySpan<byte> key64, RamRetentionPolicy policy, TimeSpan sessionTimeout)
    {
        if (key64.Length != 64)
        {
            throw new ArgumentException("Active symmetric key must be 64 bytes.", nameof(key64));
        }

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _keyBuffer ??= new SecretBuffer(64, pinInRam: true);

            Span<byte> dest = _keyBuffer.AsSpan();
            CryptographicOperations.ZeroMemory(dest);
            key64.CopyTo(dest);

            _policy = policy;
            _sessionTimeout = sessionTimeout > TimeSpan.Zero ? sessionTimeout : TimeSpan.FromMinutes(5);
            _lastActivityUtc = _clock();
            _isProtectedInMemory = NativeSecurityApi.ProtectMemory(dest);
            _isUnlocked = true;
        }
    }

    public void UpdatePolicy(RamRetentionPolicy policy, TimeSpan sessionTimeout)
    {
        bool shouldLock = false;
        lock (_gate)
        {
            _policy = policy;
            if (sessionTimeout > TimeSpan.Zero)
            {
                _sessionTimeout = sessionTimeout;
            }
            if (_isUnlocked && policy == RamRetentionPolicy.PerAction)
            {
                shouldLock = true;
            }
        }

        if (shouldLock)
        {
            LockNow();
        }
    }

    public bool TryUseKey<T>(Func<ReadOnlySpan<byte>, T> operation, out T result)
    {
        ArgumentNullException.ThrowIfNull(operation);
        bool fireLocked = false;

        lock (_gate)
        {
            if (_disposed || !_isUnlocked || _keyBuffer is null)
            {
                result = default!;
                return false;
            }

            if (_policy == RamRetentionPolicy.SessionTimeout && _clock() - _lastActivityUtc >= _sessionTimeout)
            {
                ZeroLockedInternal();
                fireLocked = true;
                result = default!;
            }
            else
            {
                Span<byte> span = _keyBuffer.AsSpan();
                bool unprotected = false;
                try
                {
                    if (_isProtectedInMemory)
                    {
                        unprotected = NativeSecurityApi.UnprotectMemory(span);
                        if (!unprotected)
                        {
                            ZeroLockedInternal();
                            fireLocked = true;
                            result = default!;
                            goto Done;
                        }
                    }

                    result = operation(span);
                    _lastActivityUtc = _clock();
                }
                finally
                {
                    if (_policy == RamRetentionPolicy.PerAction)
                    {
                        ZeroLockedInternal();
                        fireLocked = true;
                    }
                    else if (_isUnlocked)
                    {
                        _isProtectedInMemory = NativeSecurityApi.ProtectMemory(span);
                    }
                }

                if (!fireLocked)
                {
                    return true;
                }
                return true;
            }
        }

    Done:
        if (fireLocked)
        {
            Locked?.Invoke();
        }
        return false;
    }

    public bool CheckTimeoutExpired()
    {
        bool fireLocked = false;
        lock (_gate)
        {
            if (_disposed || !_isUnlocked || _policy != RamRetentionPolicy.SessionTimeout)
            {
                return false;
            }

            if (_clock() - _lastActivityUtc >= _sessionTimeout)
            {
                ZeroLockedInternal();
                fireLocked = true;
            }
        }

        if (fireLocked)
        {
            Locked?.Invoke();
        }
        return fireLocked;
    }

    public void OnFlyoutClosed()
    {
        bool shouldLock;
        lock (_gate)
        {
            shouldLock = _isUnlocked && (_policy == RamRetentionPolicy.LockOnFlyoutClose || _policy == RamRetentionPolicy.PerAction);
        }

        if (shouldLock)
        {
            LockNow();
        }
    }

    public void OnSystemLockOrSuspend() => LockNow();

    public void LockNow()
    {
        bool wasUnlocked;
        lock (_gate)
        {
            wasUnlocked = _isUnlocked;
            ZeroLockedInternal();
        }

        if (wasUnlocked)
        {
            Locked?.Invoke();
        }
    }

    private void ZeroLockedInternal()
    {
        if (_keyBuffer is not null && _keyBuffer.ByteLength > 0)
        {
            CryptographicOperations.ZeroMemory(_keyBuffer.AsSpan());
        }
        _isProtectedInMemory = false;
        _isUnlocked = false;
        _lastActivityUtc = default;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            ZeroLockedInternal();
            _keyBuffer?.Dispose();
            _keyBuffer = null;
        }
        GC.SuppressFinalize(this);
    }
}

/// <summary>
/// Holds an arbitrary-length transient secret (such as a pending 2FA Master Password during the 1-minute UI
/// resume grace period) in VirtualLock-pinned, 16-byte-aligned memory protected via CryptProtectMemory.
/// </summary>
public sealed class ProtectedTransientSecret : IDisposable
{
    private readonly int _actualLength;
    private SecretBuffer? _buffer;
    private bool _protected;
    private bool _disposed;

    public ProtectedTransientSecret(ReadOnlySpan<byte> plaintext)
    {
        _actualLength = plaintext.Length;
        int aligned = Math.Max(16, ((plaintext.Length + 15) / 16) * 16);
        _buffer = new SecretBuffer(aligned, pinInRam: true);
        if (!plaintext.IsEmpty)
        {
            plaintext.CopyTo(_buffer.AsSpan());
        }
        _protected = NativeSecurityApi.ProtectMemory(_buffer.AsSpan());
    }

    public SecretBuffer ExtractToSecretBuffer()
    {
        ObjectDisposedException.ThrowIf(_disposed || _buffer is null, this);
        Span<byte> span = _buffer.AsSpan();
        bool unprotected = false;
        try
        {
            if (_protected)
            {
                unprotected = NativeSecurityApi.UnprotectMemory(span);
                if (!unprotected)
                {
                    throw new CryptographicException("CryptUnprotectMemory failed for transient secret.");
                }
            }
            return SecretBuffer.FromBytes(span[.._actualLength], pinInRam: true);
        }
        finally
        {
            if (unprotected && _buffer is not null)
            {
                _protected = NativeSecurityApi.ProtectMemory(span);
            }
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _buffer?.Dispose();
        _buffer = null;
        GC.SuppressFinalize(this);
    }
}
