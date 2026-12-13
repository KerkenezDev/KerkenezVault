using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using KerkenezVault.Core.Config;

namespace KerkenezVault.Core.Security;

public enum AuthMode
{
    WindowsHello = 0,
    CustomPin = 1,
    MasterPassword = 2,
    ZeroPromptUnsafe = 3
}

public enum UserConsentResult
{
    Verified = 0,
    Unavailable = 1,
    Cancelled = 2,
    Failed = 3
}

public enum UnsealStatus
{
    Success = 0,
    InvalidCredentials = 1,
    Cancelled = 2,
    LockedOutBlobDeleted = 3,
    NoSealedKey = 4,
    HardwareUnavailable = 5
}

public sealed record SealResult(bool Succeeded, bool IsHardwareBacked, string Message);

public sealed record UnsealResult(
    UnsealStatus Status,
    SecretBuffer? KeyBuffer,
    bool IsHardwareBacked,
    int RemainingPinAttempts,
    string Message);

internal sealed class SealedKeyFileModel
{
    public int Version { get; set; } = 1;
    public AuthMode Mode { get; set; }
    public string Provider { get; set; } = string.Empty; // "ncrypt-passport", "ncrypt-tpm", "dpapi-winhello", "dpapi-pin", "dpapi-unsafe"
    public string? KeyName { get; set; }
    public string? SaltB64 { get; set; }
    public int Argon2MemoryKiB { get; set; }
    public int Argon2Iterations { get; set; }
    public int Argon2Parallelism { get; set; }
    public string BlobB64 { get; set; } = string.Empty;
}

internal sealed class PinStateFileModel
{
    public int FailedAttempts { get; set; }
}

[JsonSerializable(typeof(SealedKeyFileModel))]
[JsonSerializable(typeof(PinStateFileModel))]
internal partial class SecurityJsonContext : JsonSerializerContext
{
}

public interface IKeySealer
{
    bool HasSealedKey { get; }
    bool HasSealedKeyForMode(AuthMode mode);
    AuthMode? SealedMode { get; }
    bool IsHardwareBacked { get; }
    int RemainingPinAttempts { get; }

    SealResult SealWithWindowsHello(ReadOnlySpan<byte> key64, bool allowDpapiFallback);
    SealResult SealWithPin(ReadOnlySpan<byte> key64, ReadOnlySpan<char> pinChars);
    SealResult SealZeroPromptUnsafe(ReadOnlySpan<byte> key64);
    void ClearSealedKey();

    UnsealResult UnsealWithWindowsHello(nint ownerHwnd = 0, bool allowDpapiFallback = false);
    UnsealResult UnsealWithPin(ReadOnlySpan<char> pinChars);
    UnsealResult UnsealZeroPromptUnsafe();
}

/// <summary>
/// Seals and unseals the 64-byte User Symmetric Key using CNG TPM/Passport, Argon2id+DPAPI PIN (5-strike wipe), or DPAPI.
/// </summary>
public sealed class KeySealer : IKeySealer
{
    public const int MaxPinAttempts = 5;
    private const string PassportKsp = "Microsoft Passport Key Storage Provider";
    private const string PlatformCryptoKsp = "Microsoft Platform Crypto Provider";
    private const string DefaultKeyName = "KerkenezVault_KeyWrap_v1";
    private static ReadOnlySpan<byte> UnsafeDomainEntropy => "KerkenezVault.ZeroPrompt.v1"u8;

    private readonly string _dataDir;
    private readonly string _sealedPath;
    private readonly string _sealedHelloPath;
    private readonly string _sealedPinPath;
    private readonly string _sealedUnsafePath;
    private readonly string _pinStatePath;
    private readonly string _keyName;
    private readonly int _pinMemoryKiB;
    private readonly int _pinIterations;
    private readonly int _pinParallelism;
    private readonly Func<string, nint, UserConsentResult> _consentPrompt;

    public KeySealer(
        string dataDir,
        int pinMemoryKiB = 65536,
        int pinIterations = 3,
        int pinParallelism = 2,
        Func<string, nint, UserConsentResult>? consentPrompt = null,
        string? keyNameSuffix = null)
    {
        _dataDir = dataDir;
        _sealedPath = Path.Combine(dataDir, "sealed_key.json");
        _sealedHelloPath = Path.Combine(dataDir, "sealed_hello.json");
        _sealedPinPath = Path.Combine(dataDir, "sealed_pin.json");
        _sealedUnsafePath = Path.Combine(dataDir, "sealed_unsafe.json");
        _pinStatePath = Path.Combine(dataDir, "pin_state.json");
        _keyName = ComputeScopedKeyName(dataDir, keyNameSuffix);
        _pinMemoryKiB = pinMemoryKiB;
        _pinIterations = pinIterations;
        _pinParallelism = pinParallelism;
        _consentPrompt = consentPrompt ?? NativeSecurityApi.RequestWindowsHelloVerification;
    }

    internal string EffectiveKeyName => _keyName;

    internal static string ComputeScopedKeyName(string dataDir, string? keyNameSuffix)
    {
        string baseName = string.IsNullOrWhiteSpace(keyNameSuffix) ? DefaultKeyName : $"{DefaultKeyName}_{keyNameSuffix}";
        string fullData = Path.GetFullPath(dataDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string fullDefault = Path.GetFullPath(VaultPaths.DefaultDataDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        bool isProductionDataDir =
            string.Equals(fullData, fullDefault, StringComparison.OrdinalIgnoreCase) ||
            fullData.StartsWith(fullDefault + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

        if (isProductionDataDir)
        {
            return baseName;
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(fullData.ToUpperInvariant()));
        string dirHash = Convert.ToHexString(hash.AsSpan(0, 6)).ToLowerInvariant();
        return $"{baseName}_dir_{dirHash}";
    }

    public bool HasSealedKey =>
        HasSealedKeyForMode(AuthMode.WindowsHello) ||
        HasSealedKeyForMode(AuthMode.CustomPin) ||
        HasSealedKeyForMode(AuthMode.ZeroPromptUnsafe);

    public bool HasSealedKeyForMode(AuthMode mode) => mode switch
    {
        AuthMode.MasterPassword => true,
        _ => ReadSealedFileForMode(mode) is not null
    };

    public AuthMode? SealedMode => ReadSealedFile(_sealedPath)?.Mode;

    public bool IsHardwareBacked
    {
        get
        {
            var m = ReadSealedFileForMode(AuthMode.WindowsHello) ?? ReadSealedFile(_sealedPath);
            return m is not null && (m.Provider == "ncrypt-passport" || m.Provider == "ncrypt-tpm");
        }
    }

    public int RemainingPinAttempts
    {
        get
        {
            var st = ReadPinState();
            return Math.Max(0, MaxPinAttempts - st.FailedAttempts);
        }
    }

    public SealResult SealWithWindowsHello(ReadOnlySpan<byte> key64, bool allowDpapiFallback)
    {
        ValidateKey64(key64);
        ProcessHardening.EnsureUserOnlyDirectory(_dataDir);

        // Try hardware Passport KSP first, then TPM Platform Crypto Provider
        if (NativeSecurityApi.TryNCryptProtect(PassportKsp, _keyName, key64, out byte[] passportBlob, out _))
        {
            WriteSealedFile(new SealedKeyFileModel
            {
                Mode = AuthMode.WindowsHello,
                Provider = "ncrypt-passport",
                KeyName = _keyName,
                BlobB64 = Convert.ToBase64String(passportBlob)
            });
            CryptographicOperations.ZeroMemory(passportBlob);
            return new SealResult(true, true, "Sealed with Windows Hello (Passport TPM KSP).");
        }

        if (NativeSecurityApi.TryNCryptProtect(PlatformCryptoKsp, _keyName, key64, out byte[] tpmBlob, out _))
        {
            WriteSealedFile(new SealedKeyFileModel
            {
                Mode = AuthMode.WindowsHello,
                Provider = "ncrypt-tpm",
                KeyName = _keyName,
                BlobB64 = Convert.ToBase64String(tpmBlob)
            });
            CryptographicOperations.ZeroMemory(tpmBlob);
            return new SealResult(true, true, "Sealed with TPM Platform Crypto Provider.");
        }

        if (!allowDpapiFallback)
        {
            return new SealResult(
                false,
                false,
                "Hardware Windows Hello / TPM KSP is unavailable. Enable DPAPI+UserConsent fallback or choose Custom App PIN.");
        }

        byte[] dpapiBlob = NativeSecurityApi.DpapiProtect(key64, "KerkenezVault.WinHelloFallback.v1"u8);
        try
        {
            WriteSealedFile(new SealedKeyFileModel
            {
                Mode = AuthMode.WindowsHello,
                Provider = "dpapi-winhello",
                BlobB64 = Convert.ToBase64String(dpapiBlob)
            });
            return new SealResult(
                true,
                false,
                "Sealed via DPAPI + Windows Hello prompt fallback (defends against physical walk-up, not same-user malware).");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dpapiBlob);
        }
    }

    public SealResult SealWithPin(ReadOnlySpan<byte> key64, ReadOnlySpan<char> pinChars)
    {
        ValidateKey64(key64);
        if (pinChars.Length < 4)
        {
            return new SealResult(false, false, "PIN must be at least 4 characters.");
        }

        ProcessHardening.EnsureUserOnlyDirectory(_dataDir);
        Span<byte> salt = stackalloc byte[16];
        RandomNumberGenerator.Fill(salt);

        int maxUtf8 = Encoding.UTF8.GetMaxByteCount(pinChars.Length);
        using var pinUtf8 = new SecretBuffer(maxUtf8);
        using var entropy = new SecretBuffer(32);

        int written = Encoding.UTF8.GetBytes(pinChars, pinUtf8.AsSpan());
        Argon2.DeriveKey(
            Argon2Type.Argon2id,
            pinUtf8.AsReadOnlySpan()[..written],
            salt,
            _pinMemoryKiB,
            _pinIterations,
            _pinParallelism,
            entropy.AsSpan());

        byte[] dpapiBlob = NativeSecurityApi.DpapiProtect(key64, entropy.AsReadOnlySpan());
        try
        {
            WriteSealedFile(new SealedKeyFileModel
            {
                Mode = AuthMode.CustomPin,
                Provider = "dpapi-pin",
                SaltB64 = Convert.ToBase64String(salt),
                Argon2MemoryKiB = _pinMemoryKiB,
                Argon2Iterations = _pinIterations,
                Argon2Parallelism = _pinParallelism,
                BlobB64 = Convert.ToBase64String(dpapiBlob)
            });
            ResetPinStrikes();
            return new SealResult(true, false, "Sealed with Argon2id-PIN + DPAPI (5-attempt wipe enabled).");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(dpapiBlob);
        }
    }

    public SealResult SealZeroPromptUnsafe(ReadOnlySpan<byte> key64)
    {
        ValidateKey64(key64);
        ProcessHardening.EnsureUserOnlyDirectory(_dataDir);

        byte[] dpapiBlob = NativeSecurityApi.DpapiProtect(key64, UnsafeDomainEntropy);
        try
        {
            WriteSealedFile(new SealedKeyFileModel
            {
                Mode = AuthMode.ZeroPromptUnsafe,
                Provider = "dpapi-unsafe",
                BlobB64 = Convert.ToBase64String(dpapiBlob)
            });
            ResetPinStrikes();
            return new SealResult(true, false, "Sealed with Zero-Prompt DPAPI (unsafe: bound only to Windows login).");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dpapiBlob);
        }
    }

    public void ClearSealedKey()
    {
        SecureDeleteFile(_sealedPath);
        SecureDeleteFile(_sealedHelloPath);
        SecureDeleteFile(_sealedPinPath);
        SecureDeleteFile(_sealedUnsafePath);
        ResetPinStrikes();
        NativeSecurityApi.TryDeleteNCryptKey(PassportKsp, _keyName);
        NativeSecurityApi.TryDeleteNCryptKey(PlatformCryptoKsp, _keyName);
    }

    public UnsealResult UnsealWithWindowsHello(nint ownerHwnd = 0, bool allowDpapiFallback = false)
    {
        var model = ReadSealedFileForMode(AuthMode.WindowsHello);
        if (model is null || model.Mode != AuthMode.WindowsHello)
        {
            return new UnsealResult(UnsealStatus.NoSealedKey, null, false, RemainingPinAttempts, "No Windows Hello sealed key found.");
        }

        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(model.BlobB64);
        }
        catch (FormatException)
        {
            return new UnsealResult(UnsealStatus.NoSealedKey, null, false, RemainingPinAttempts, "Corrupt sealed key blob.");
        }

        try
        {
            if (model.Provider is "ncrypt-passport" or "ncrypt-tpm")
            {
                if (model.Provider == "ncrypt-tpm")
                {
                    var consent = _consentPrompt("Unlock KerkenezVault", ownerHwnd);
                    if (consent == UserConsentResult.Cancelled)
                    {
                        return new UnsealResult(UnsealStatus.Cancelled, null, true, MaxPinAttempts, "Windows Hello verification cancelled.");
                    }
                    if (consent == UserConsentResult.Unavailable)
                    {
                        return new UnsealResult(UnsealStatus.HardwareUnavailable, null, true, MaxPinAttempts, "Windows Hello is not configured on this device.");
                    }
                    if (consent != UserConsentResult.Verified)
                    {
                        return new UnsealResult(UnsealStatus.InvalidCredentials, null, true, MaxPinAttempts, "Windows Hello verification failed.");
                    }
                }

                string prov = model.Provider == "ncrypt-passport" ? PassportKsp : PlatformCryptoKsp;
                string keyName = string.IsNullOrEmpty(model.KeyName) ? _keyName : model.KeyName;
                if (NativeSecurityApi.TryNCryptUnprotect(prov, keyName, blob, out var keyBuf, out int secStatus) && keyBuf is not null)
                {
                    if (keyBuf.ByteLength == 64)
                    {
                        return new UnsealResult(UnsealStatus.Success, keyBuf, true, MaxPinAttempts, "Unlocked with hardware TPM / Windows Hello.");
                    }
                    keyBuf.Dispose();
                }

                // NTE_USER_CANCELLED = unchecked((int)0x80090036)
                if (secStatus == unchecked((int)0x80090036))
                {
                    return new UnsealResult(UnsealStatus.Cancelled, null, true, MaxPinAttempts, "Windows Hello verification cancelled.");
                }
                // NTE_BAD_KEYSET = unchecked((int)0x80090016): persisted TPM/Passport key missing; clear stale sealed metadata so user can auto-re-seal
                if (secStatus == unchecked((int)0x80090016))
                {
                    SecureDeleteFile(_sealedHelloPath);
                    if (ReadSealedFile(_sealedPath)?.Mode == AuthMode.WindowsHello)
                    {
                        SecureDeleteFile(_sealedPath);
                    }
                    return new UnsealResult(UnsealStatus.NoSealedKey, null, true, MaxPinAttempts, "Windows Hello TPM key is missing (0x80090016). Enter Master Password once to re-seal Windows Hello.");
                }
                return new UnsealResult(UnsealStatus.HardwareUnavailable, null, true, MaxPinAttempts, $"Hardware KSP unwrap failed (0x{secStatus:X8}).");
            }

            if (model.Provider == "dpapi-winhello")
            {
                if (!allowDpapiFallback)
                {
                    return new UnsealResult(UnsealStatus.HardwareUnavailable, null, false, MaxPinAttempts, "DPAPI fallback is disabled in settings.");
                }

                var consent = _consentPrompt("Unlock KerkenezVault", ownerHwnd);
                if (consent == UserConsentResult.Cancelled)
                {
                    return new UnsealResult(UnsealStatus.Cancelled, null, false, MaxPinAttempts, "Windows Hello prompt cancelled.");
                }
                if (consent == UserConsentResult.Unavailable)
                {
                    return new UnsealResult(UnsealStatus.HardwareUnavailable, null, false, MaxPinAttempts, "Windows Hello is not configured on this device.");
                }
                if (consent != UserConsentResult.Verified)
                {
                    return new UnsealResult(UnsealStatus.InvalidCredentials, null, false, MaxPinAttempts, "Windows Hello verification failed.");
                }

                if (NativeSecurityApi.TryDpapiUnprotect(blob, "KerkenezVault.WinHelloFallback.v1"u8, out var keyBuf) && keyBuf is not null)
                {
                    if (keyBuf.ByteLength == 64)
                    {
                        return new UnsealResult(UnsealStatus.Success, keyBuf, false, MaxPinAttempts, "Unlocked via DPAPI + Windows Hello verification.");
                    }
                    keyBuf.Dispose();
                }

                return new UnsealResult(UnsealStatus.InvalidCredentials, null, false, MaxPinAttempts, "DPAPI unprotect failed.");
            }

            return new UnsealResult(UnsealStatus.NoSealedKey, null, false, RemainingPinAttempts, "Unsupported Windows Hello sealing provider.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
        }
    }

    public UnsealResult UnsealWithPin(ReadOnlySpan<char> pinChars)
    {
        var model = ReadSealedFileForMode(AuthMode.CustomPin);
        if (model is null || model.Mode != AuthMode.CustomPin || model.Provider != "dpapi-pin")
        {
            return new UnsealResult(UnsealStatus.NoSealedKey, null, false, RemainingPinAttempts, "No PIN-sealed key found.");
        }

        if (pinChars.IsEmpty)
        {
            return new UnsealResult(UnsealStatus.InvalidCredentials, null, false, RemainingPinAttempts, "Enter your PIN.");
        }

        byte[] salt;
        byte[] blob;
        try
        {
            salt = Convert.FromBase64String(model.SaltB64 ?? string.Empty);
            blob = Convert.FromBase64String(model.BlobB64);
        }
        catch (FormatException)
        {
            return new UnsealResult(UnsealStatus.NoSealedKey, null, false, RemainingPinAttempts, "Corrupt PIN-sealed key.");
        }

        int memKiB = model.Argon2MemoryKiB > 0 ? model.Argon2MemoryKiB : _pinMemoryKiB;
        int iters = model.Argon2Iterations > 0 ? model.Argon2Iterations : _pinIterations;
        int par = model.Argon2Parallelism > 0 ? model.Argon2Parallelism : _pinParallelism;

        int maxUtf8 = Encoding.UTF8.GetMaxByteCount(pinChars.Length);
        using var pinUtf8 = new SecretBuffer(maxUtf8);
        using var entropy = new SecretBuffer(32);

        try
        {
            int written = Encoding.UTF8.GetBytes(pinChars, pinUtf8.AsSpan());
            Argon2.DeriveKey(
                Argon2Type.Argon2id,
                pinUtf8.AsReadOnlySpan()[..written],
                salt,
                memKiB,
                iters,
                par,
                entropy.AsSpan());

            if (NativeSecurityApi.TryDpapiUnprotect(blob, entropy.AsReadOnlySpan(), out var keyBuf) &&
                keyBuf is not null)
            {
                if (keyBuf.ByteLength == 64)
                {
                    ResetPinStrikes();
                    return new UnsealResult(UnsealStatus.Success, keyBuf, false, MaxPinAttempts, "Unlocked with App PIN.");
                }
                keyBuf.Dispose();
            }

            var st = ReadPinState();
            st.FailedAttempts++;
            if (st.FailedAttempts >= MaxPinAttempts)
            {
                SecureDeleteFile(_sealedPinPath);
                if (ReadSealedFile(_sealedPath)?.Mode == AuthMode.CustomPin)
                {
                    SecureDeleteFile(_sealedPath);
                }
                WritePinState(new PinStateFileModel { FailedAttempts = MaxPinAttempts });
                return new UnsealResult(
                    UnsealStatus.LockedOutBlobDeleted,
                    null,
                    false,
                    0,
                    "5 wrong PIN attempts reached. PIN key deleted; re-enroll with Master Password.");
            }

            WritePinState(st);
            int remaining = MaxPinAttempts - st.FailedAttempts;
            return new UnsealResult(
                UnsealStatus.InvalidCredentials,
                null,
                false,
                remaining,
                $"Incorrect PIN. {remaining} attempt{(remaining == 1 ? "" : "s")} remaining before key wipe.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(blob);
        }
    }

    public UnsealResult UnsealZeroPromptUnsafe()
    {
        var model = ReadSealedFileForMode(AuthMode.ZeroPromptUnsafe);
        if (model is null || model.Mode != AuthMode.ZeroPromptUnsafe || model.Provider != "dpapi-unsafe")
        {
            return new UnsealResult(UnsealStatus.NoSealedKey, null, false, RemainingPinAttempts, "No zero-prompt key found.");
        }

        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(model.BlobB64);
        }
        catch (FormatException)
        {
            return new UnsealResult(UnsealStatus.NoSealedKey, null, false, RemainingPinAttempts, "Corrupt sealed key.");
        }

        try
        {
            if (NativeSecurityApi.TryDpapiUnprotect(blob, UnsafeDomainEntropy, out var keyBuf) && keyBuf is not null)
            {
                if (keyBuf.ByteLength == 64)
                {
                    return new UnsealResult(UnsealStatus.Success, keyBuf, false, MaxPinAttempts, "Unlocked (Zero-Prompt Unsafe).");
                }
                keyBuf.Dispose();
            }
            return new UnsealResult(UnsealStatus.InvalidCredentials, null, false, MaxPinAttempts, "DPAPI unprotect failed.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
        }
    }

    private static void ValidateKey64(ReadOnlySpan<byte> key64)
    {
        if (key64.Length != 64)
        {
            throw new ArgumentException("User symmetric key must be exactly 64 bytes.", nameof(key64));
        }
    }

    private string GetPathForMode(AuthMode mode) => mode switch
    {
        AuthMode.WindowsHello => _sealedHelloPath,
        AuthMode.CustomPin => _sealedPinPath,
        AuthMode.ZeroPromptUnsafe => _sealedUnsafePath,
        _ => _sealedPath
    };

    private SealedKeyFileModel? ReadSealedFileForMode(AuthMode mode)
    {
        var dedicated = ReadSealedFile(GetPathForMode(mode));
        if (dedicated is not null && dedicated.Mode == mode)
        {
            return dedicated;
        }
        var legacy = ReadSealedFile(_sealedPath);
        return legacy is not null && legacy.Mode == mode ? legacy : null;
    }

    private static SealedKeyFileModel? ReadSealedFile(string path)
    {
        if (!File.Exists(path)) return null;
        try
        {
            byte[] bytes = File.ReadAllBytes(path);
            return JsonSerializer.Deserialize(bytes, SecurityJsonContext.Default.SealedKeyFileModel);
        }
        catch
        {
            return null;
        }
    }

    private void WriteSealedFile(SealedKeyFileModel model)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(model, SecurityJsonContext.Default.SealedKeyFileModel);
        string modePath = GetPathForMode(model.Mode);
        AtomicWriteFile(modePath, json);
        ProcessHardening.ApplyUserOnlyFileAcl(modePath);
        AtomicWriteFile(_sealedPath, json);
        ProcessHardening.ApplyUserOnlyFileAcl(_sealedPath);
    }

    private PinStateFileModel ReadPinState()
    {
        if (!File.Exists(_pinStatePath)) return new PinStateFileModel();
        try
        {
            byte[] bytes = File.ReadAllBytes(_pinStatePath);
            return JsonSerializer.Deserialize(bytes, SecurityJsonContext.Default.PinStateFileModel) ?? new PinStateFileModel();
        }
        catch
        {
            return new PinStateFileModel();
        }
    }

    private void WritePinState(PinStateFileModel model)
    {
        ProcessHardening.EnsureUserOnlyDirectory(_dataDir);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(model, SecurityJsonContext.Default.PinStateFileModel);
        AtomicWriteFile(_pinStatePath, json);
        ProcessHardening.ApplyUserOnlyFileAcl(_pinStatePath);
    }

    private void ResetPinStrikes()
    {
        if (File.Exists(_pinStatePath))
        {
            SecureDeleteFile(_pinStatePath);
        }
    }

    private static void AtomicWriteFile(string targetPath, byte[] data)
    {
        string tmp = targetPath + ".tmp";
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(data, 0, data.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, targetPath, overwrite: true);
    }

    private static void SecureDeleteFile(string path)
    {
        if (!File.Exists(path)) return;
        try
        {
            long len = new FileInfo(path).Length;
            if (len > 0 && len <= 1024 * 1024)
            {
                byte[] zeros = new byte[len];
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
                fs.Write(zeros, 0, zeros.Length);
                fs.Flush(flushToDisk: true);
            }
        }
        catch
        {
            // Best-effort overwrite before unlink
        }
        File.Delete(path);
    }
}
