using System.Security.Cryptography;
using System.Text;
using KerkenezVault.Core.Config;
using KerkenezVault.Core.Search;
using KerkenezVault.Core.Security;
using KerkenezVault.Tray;
using KerkenezVault.Ui;
using Xunit;

namespace KerkenezVault.Tests;

public sealed class SecurityAndKeySealerTests : IDisposable
{
    private readonly string _tempDir;

    public SecurityAndKeySealerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "KerkenezVault_SecTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private static byte[] MakeTestKey64()
    {
        var key = new byte[64];
        for (int i = 0; i < 64; i++) key[i] = (byte)(i * 3 + 7);
        return key;
    }

    [Fact]
    public void SecretBuffer_Zeroes_Memory_On_Dispose()
    {
        var buf = SecretBuffer.FromBytes([1, 2, 3, 4, 5, 6, 7, 8], pinInRam: true);
        Assert.Equal(8, buf.ByteLength);
        buf.Dispose();
        Assert.Equal(0, buf.ByteLength);
        Assert.False(buf.IsPinned);
        Assert.Throws<ObjectDisposedException>(() => buf.AsSpan());
    }

    [Fact]
    public void SecretVaultMemory_RoundTrip_CryptProtectMemory_And_Policies()
    {
        DateTimeOffset now = new(2026, 12, 13, 12, 0, 0, TimeSpan.Zero);
        using var mem = new SecretVaultMemory(() => now);
        byte[] key64 = MakeTestKey64();

        // 1. LockOnFlyoutClose policy
        mem.StoreKey(key64, RamRetentionPolicy.LockOnFlyoutClose, TimeSpan.FromMinutes(5));
        Assert.True(mem.IsUnlocked);
        Assert.True(mem.IsPinnedInRam);

        bool used = mem.TryUseKey(k => CryptographicOperations.FixedTimeEquals(k, key64), out bool matched);
        Assert.True(used);
        Assert.True(matched);

        mem.OnFlyoutClosed();
        Assert.False(mem.IsUnlocked);

        // 2. SessionTimeout policy + expiry + SystemLock wipe
        mem.StoreKey(key64, RamRetentionPolicy.SessionTimeout, TimeSpan.FromMinutes(5));
        mem.OnFlyoutClosed();
        Assert.True(mem.IsUnlocked); // stays unlocked across flyout close until timeout

        now = now.AddMinutes(6);
        Assert.True(mem.CheckTimeoutExpired());
        Assert.False(mem.IsUnlocked);

        // 3. System lock/suspend wipes immediately regardless of ManualOnly policy
        mem.StoreKey(key64, RamRetentionPolicy.ManualOnly, TimeSpan.FromHours(1));
        Assert.True(mem.IsUnlocked);
        mem.OnSystemLockOrSuspend();
        Assert.False(mem.IsUnlocked);

        // 4. PerAction wipes immediately after single use
        mem.StoreKey(key64, RamRetentionPolicy.PerAction, TimeSpan.FromMinutes(5));
        bool perActionOk = mem.TryUseKey(k => k.Length, out int keyLen);
        Assert.True(perActionOk);
        Assert.Equal(64, keyLen);
        Assert.False(mem.IsUnlocked);
    }

    [Fact]
    public void KeySealer_Pin_RoundTrip_WrongPin_And_5Strike_BlobDeletion()
    {
        var sealer = new KeySealer(_tempDir, pinMemoryKiB: 1024, pinIterations: 2, pinParallelism: 1);
        byte[] key64 = MakeTestKey64();

        var sealRes = sealer.SealWithPin(key64, "948271".AsSpan());
        Assert.True(sealRes.Succeeded);
        Assert.True(sealer.HasSealedKey);
        Assert.Equal(AuthMode.CustomPin, sealer.SealedMode);
        Assert.Equal(5, sealer.RemainingPinAttempts);

        // Valid PIN unseals exact 64-byte key
        var okRes = sealer.UnsealWithPin("948271".AsSpan());
        Assert.Equal(UnsealStatus.Success, okRes.Status);
        Assert.NotNull(okRes.KeyBuffer);
        using (okRes.KeyBuffer)
        {
            Assert.True(CryptographicOperations.FixedTimeEquals(okRes.KeyBuffer.AsReadOnlySpan(), key64));
        }

        // 4 wrong PINs decrement attempts without deleting blob
        for (int attempt = 1; attempt <= 4; attempt++)
        {
            var bad = sealer.UnsealWithPin("000000".AsSpan());
            Assert.Equal(UnsealStatus.InvalidCredentials, bad.Status);
            Assert.Null(bad.KeyBuffer);
            Assert.Equal(5 - attempt, bad.RemainingPinAttempts);
            Assert.True(sealer.HasSealedKey);
        }

        // 5th wrong PIN permanently deletes the sealed blob
        var strike5 = sealer.UnsealWithPin("000000".AsSpan());
        Assert.Equal(UnsealStatus.LockedOutBlobDeleted, strike5.Status);
        Assert.Equal(0, strike5.RemainingPinAttempts);
        Assert.False(sealer.HasSealedKey);

        // Even the real PIN cannot unlock once wiped
        var afterWipe = sealer.UnsealWithPin("948271".AsSpan());
        Assert.Equal(UnsealStatus.NoSealedKey, afterWipe.Status);
    }

    [Fact]
    public void KeySealer_ZeroPromptUnsafe_RoundTrip_And_Clear()
    {
        var sealer = new KeySealer(_tempDir);
        byte[] key64 = MakeTestKey64();

        var seal = sealer.SealZeroPromptUnsafe(key64);
        Assert.True(seal.Succeeded);

        var unseal = sealer.UnsealZeroPromptUnsafe();
        Assert.Equal(UnsealStatus.Success, unseal.Status);
        Assert.NotNull(unseal.KeyBuffer);
        using (unseal.KeyBuffer!)
        {
            Assert.True(CryptographicOperations.FixedTimeEquals(unseal.KeyBuffer.AsReadOnlySpan(), key64));
        }

        sealer.ClearSealedKey();
        Assert.False(sealer.HasSealedKey);
    }

    [Fact]
    public void KeySealer_WindowsHello_DpapiFallback_Respects_Consent_And_Cancel()
    {
        byte[] key64 = MakeTestKey64();
        UserConsentResult nextConsent = UserConsentResult.Verified;
        var sealer = new KeySealer(_tempDir, consentPrompt: (_, _) => nextConsent);
        try
        {
            var seal = sealer.SealWithWindowsHello(key64, allowDpapiFallback: true);
            Assert.True(seal.Succeeded);

            var ok = sealer.UnsealWithWindowsHello(allowDpapiFallback: true);
            Assert.Equal(UnsealStatus.Success, ok.Status);
            Assert.NotNull(ok.KeyBuffer);
            using (ok.KeyBuffer!)
            {
                Assert.True(CryptographicOperations.FixedTimeEquals(ok.KeyBuffer.AsReadOnlySpan(), key64));
            }

            if (!ok.IsHardwareBacked)
            {
                nextConsent = UserConsentResult.Cancelled;
                var cancelled = sealer.UnsealWithWindowsHello(allowDpapiFallback: true);
                Assert.Equal(UnsealStatus.Cancelled, cancelled.Status);
                Assert.Null(cancelled.KeyBuffer);
            }
        }
        finally
        {
            sealer.ClearSealedKey();
        }
    }

    [Fact]
    public void KeySealer_Isolates_Ksp_KeyName_Outside_DefaultDataDirectory()
    {
        var testSealer = new KeySealer(_tempDir);
        Assert.NotEqual("KerkenezVault_KeyWrap_v1", testSealer.EffectiveKeyName);
        Assert.StartsWith("KerkenezVault_KeyWrap_v1_dir_", testSealer.EffectiveKeyName, StringComparison.Ordinal);

        var prodSealer = new KeySealer(VaultPaths.DefaultDataDirectory);
        Assert.Equal("KerkenezVault_KeyWrap_v1", prodSealer.EffectiveKeyName);
    }

    [Fact]
    public void KeySealer_And_Coordinator_Support_Coexisting_Pin_And_WindowsHello_Keys()
    {
        byte[] key64 = MakeTestKey64();
        var sealer = new KeySealer(_tempDir, pinMemoryKiB: 1024, pinIterations: 2, pinParallelism: 1, consentPrompt: (_, _) => UserConsentResult.Verified);
        string coordDir = Path.Combine(_tempDir, "coord");
        using var coord = new VaultCoordinator(coordDir);
        try
        {
            Assert.True(sealer.SealWithPin(key64, "5678".AsSpan()).Succeeded);
            Assert.True(sealer.HasSealedKeyForMode(AuthMode.CustomPin));
            Assert.False(sealer.HasSealedKeyForMode(AuthMode.WindowsHello));

            // Sealing Windows Hello preserves the PIN key so inline PIN fallback remains usable
            Assert.True(sealer.SealWithWindowsHello(key64, allowDpapiFallback: true).Succeeded);
            Assert.True(sealer.HasSealedKeyForMode(AuthMode.WindowsHello));
            Assert.True(sealer.HasSealedKeyForMode(AuthMode.CustomPin));

            var helloRes = sealer.UnsealWithWindowsHello(allowDpapiFallback: true);
            Assert.Equal(UnsealStatus.Success, helloRes.Status);
            helloRes.KeyBuffer?.Dispose();

            var pinRes = sealer.UnsealWithPin("5678".AsSpan());
            Assert.Equal(UnsealStatus.Success, pinRes.Status);
            pinRes.KeyBuffer?.Dispose();

            // Coordinator switching from CustomPin -> WindowsHello while unlocked auto-seals Windows Hello
            coord.SwitchToDemoVault();
            Assert.True(coord.TryEnrollPin("demo"u8, "4321", out string err), err);
            Assert.True(coord.IsUnlocked);
            Assert.True(coord.KeySealer.HasSealedKeyForMode(AuthMode.CustomPin));

            Assert.True(coord.TrySwitchAuthMode(AuthMode.WindowsHello, out string switchMsg), switchMsg);
            Assert.Equal(AuthMode.WindowsHello, coord.Config.AuthMode);
            Assert.True(coord.KeySealer.HasSealedKeyForMode(AuthMode.WindowsHello));
            Assert.True(coord.KeySealer.HasSealedKeyForMode(AuthMode.CustomPin));
        }
        finally
        {
            sealer.ClearSealedKey();
            coord.KeySealer.ClearSealedKey();
        }
    }

    [Fact]
    public void ProtectedTransientSecret_And_FlyoutResumeGrace_Respect_Expiry_And_SystemLock()
    {
        byte[] pwdBytes = "Pending2FaMasterPwd!"u8.ToArray();
        using (var transient = new ProtectedTransientSecret(pwdBytes))
        {
            using var extracted = transient.ExtractToSecretBuffer();
            Assert.True(CryptographicOperations.FixedTimeEquals(pwdBytes, extracted.AsReadOnlySpan()));
        }

        DateTimeOffset now = new(2026, 12, 13, 19, 0, 0, TimeSpan.Zero);
        using var coord = new VaultCoordinator(_tempDir, () => now);
        Assert.Equal(60, coord.Config.UiResumeGraceSeconds); // 1 minute default

        var sampleState = new FlyoutResumeState(
            MainFlyoutTab.Vault,
            GeneratorSubTab.Password,
            ShowSignInForm: true,
            LoginServerPreset.BitwardenUs,
            string.Empty,
            "user@example.com",
            ShowTwoFactorInput: true,
            TwoFactorProvider: -1,
            LoginError: "Check your email",
            VaultFilterMode.All,
            SelectedFolderId: null,
            SelectedFolderLabel: "All folders",
            AllItemsCollapsed: false,
            ScrollOffset: 0,
            SelectedCardIdx: 0,
            SearchQuery: string.Empty,
            SettingsScrollOffset: 0);

        // 1. Within 60s grace period: state + pending password restore cleanly
        coord.SaveFlyoutResumeState(sampleState, pwdBytes);
        Assert.InRange(coord.RemainingUiGraceSeconds, 59, 60);
        now = now.AddSeconds(30);
        Assert.True(coord.TryConsumeFlyoutResumeState(out var restored, out var restoredPwd));
        Assert.NotNull(restored);
        Assert.True(restored!.ShowTwoFactorInput);
        Assert.Equal(-1, restored.TwoFactorProvider);
        Assert.NotNull(restoredPwd);
        using (restoredPwd!)
        {
            Assert.True(CryptographicOperations.FixedTimeEquals(pwdBytes, restoredPwd.AsReadOnlySpan()));
        }

        // 2. After 60s grace expires: state + password are wiped
        coord.SaveFlyoutResumeState(sampleState, pwdBytes);
        now = now.AddSeconds(61);
        Assert.Equal(0, coord.RemainingUiGraceSeconds);
        Assert.False(coord.TryConsumeFlyoutResumeState(out var expired, out var expiredPwd));
        Assert.Null(expired);
        Assert.Null(expiredPwd);

        // 3. System lock/suspend immediately wipes saved grace state
        coord.SaveFlyoutResumeState(sampleState, pwdBytes);
        coord.OnSystemLockOrSuspend();
        Assert.False(coord.TryConsumeFlyoutResumeState(out _, out _));
    }
}
