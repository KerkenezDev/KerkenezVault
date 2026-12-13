using KerkenezVault.Core.Config;
using KerkenezVault.Core.Providers;
using KerkenezVault.Core.Providers.KeePass;
using KerkenezVault.Core.Security;
using KerkenezVault.Tray;
using Xunit;

namespace KerkenezVault.Tests;

public sealed class MultiVaultProfileTests : IDisposable
{
    private readonly string _tempDir;

    public MultiVaultProfileTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "KerkenezVault_MultiVaultTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public async Task MultiVault_Switching_Strictly_Zeros_Previous_Key_And_Isolates_Profiles()
    {
        string kdbxPath = Path.Combine(_tempDir, "offline_local.kdbx");
        byte[] kpPwd = "OfflineVaultPass!"u8.ToArray();

        // Pre-create a lightweight KDBX 4.x vault so TryCreateLocalKeePassVault or unlock is fast
        using (var seedCreator = new KeePassVaultProvider(() => kdbxPath))
        using (var k64 = seedCreator.CreateNewDatabase(
            kdbxPath,
            kpPwd,
            keyFilePath: null,
            databaseName: "Offline Local",
            options: new KdbxCreationOptions(KdbxKdfKind.Argon2id, KdbxCipherKind.Aes256Cbc, 64, 1, 1)))
        {
            using var item = new VaultItemDraft
            {
                Name = "Offline Router",
                Username = "admin",
                PasswordChars = SecretBuffer.FromChars("RouterSecret!")
            };
            Assert.True((await seedCreator.CreateItemAsync(item, k64.AsReadOnlySpan().ToArray())).Succeeded);
        }

        using var coord = new VaultCoordinator(_tempDir);

        // Configure 3 named profiles matching KT-111 requirements
        var personalBw = coord.GetActiveProfile();
        coord.UpdateConfig(c =>
        {
            var p = c.GetActiveProfile();
            p.Name = "Personal";
            p.ProviderKind = VaultProviderKind.Mock; // Simulates Personal vault unlocked via coordinator
            c.ActiveProvider = VaultProviderKind.Mock;
        });

        var workBw = coord.AddProfile("Work", VaultProviderKind.Bitwarden, bitwardenServerUrl: "https://vault.work.local", switchToNew: false);
        var offlineKp = coord.AddProfile("Offline Local", VaultProviderKind.KeePass, kdbxPath: kdbxPath, switchToNew: false);

        // Verify all 3 profiles persist in config.json
        var storeReload = new VaultConfigStore(_tempDir).LoadOrCreate();
        Assert.Equal(3, storeReload.Profiles.Count);
        Assert.Contains(storeReload.Profiles, p => p.Name == "Personal" && p.ProviderKind == VaultProviderKind.Mock);
        Assert.Contains(storeReload.Profiles, p => p.Name == "Work" && p.BitwardenServerUrl == "https://vault.work.local");
        Assert.Contains(storeReload.Profiles, p => p.Name == "Offline Local" && p.ProviderKind == VaultProviderKind.KeePass);

        // Unlock Personal profile & enroll its own PIN
        Assert.True(coord.TryEnrollPin("demo"u8, "1234", out string enrollErr), enrollErr);
        Assert.True(coord.IsUnlocked);
        Assert.NotNull(coord.GetMetadataSnapshot());
        Assert.True(coord.KeySealer.HasSealedKey);

        // Switch to Offline Local (.kdbx) -> MUST strictly lock & zero previous unmanaged key + metadata!
        Assert.True(coord.SwitchProfile(offlineKp.Id));
        Assert.False(coord.IsUnlocked);
        Assert.Null(coord.GetMetadataSnapshot());
        Assert.False(coord.VaultMemory.TryUseKey(k => k.Length, out _));
        Assert.Equal(VaultProviderKind.KeePass, coord.ActiveProvider.Kind);
        Assert.Equal("Offline Local (KDBX)", coord.ActiveProfileDisplayName);

        // Per-profile KeySealer isolation: Offline Local has no sealed key yet even though Personal enrolled a PIN
        Assert.False(coord.KeySealer.HasSealedKey);

        // Unlock Offline Local (.kdbx) with its Master Password and verify item access
        Assert.True(coord.TryUnlockWithMasterPassword(kpPwd, enrollIntoActiveMode: false, out string kpUnlockMsg), kpUnlockMsg);
        Assert.True(coord.IsUnlocked);
        var kpSnap = coord.GetMetadataSnapshot();
        Assert.NotNull(kpSnap);
        Assert.Single(kpSnap!.Items);
        Assert.Equal("Offline Router", kpSnap.Items[0].Name);

        // Switch to Work (Bitwarden) -> MUST lock & zero KeePass key + KeePass in-memory DB!
        Assert.True(coord.SwitchProfile(workBw.Id));
        Assert.False(coord.IsUnlocked);
        Assert.Null(coord.GetMetadataSnapshot());
        Assert.False(coord.VaultMemory.TryUseKey(k => k.Length, out _));
        Assert.Equal(VaultProviderKind.Bitwarden, coord.ActiveProvider.Kind);
        Assert.Equal("Work (Bitwarden)", coord.ActiveProfileDisplayName);

        // Switch back to Personal -> its independent sealed PIN still exists!
        Assert.True(coord.SwitchProfile(personalBw.Id));
        Assert.True(coord.KeySealer.HasSealedKey);
        var pinUnlock = coord.TryUnlockWithPin("1234");
        Assert.Equal(UnsealStatus.Success, pinUnlock.Status);
        Assert.True(coord.IsUnlocked);
    }
}
