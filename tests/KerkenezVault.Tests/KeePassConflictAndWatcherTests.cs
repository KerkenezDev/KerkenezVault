using KerkenezVault.Core.Providers;
using KerkenezVault.Core.Providers.KeePass;
using KerkenezVault.Core.Security;
using Xunit;

namespace KerkenezVault.Tests;

public sealed class KeePassConflictAndWatcherTests : IDisposable
{
    private readonly string _tempDir;

    public KeePassConflictAndWatcherTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "KerkenezVault_KpConflictTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private static byte[] CreateVaultWithItem(string dbPath, byte[] pwd, string itemName)
    {
        var opts = new KdbxCreationOptions(KdbxKdfKind.Argon2id, KdbxCipherKind.Aes256Cbc, 64, 1, 1);
        using var p = new KeePassVaultProvider(() => dbPath);
        using var k64 = p.CreateNewDatabase(dbPath, pwd, null, "Sync Test DB", opts);
        using var draft = new VaultItemDraft
        {
            Name = itemName,
            Username = "syncuser",
            PasswordChars = SecretBuffer.FromChars("SyncPass1")
        };
        var res = p.CreateItemAsync(draft, k64.AsReadOnlySpan().ToArray()).GetAwaiter().GetResult();
        Assert.True(res.Succeeded, res.Message);
        return k64.AsReadOnlySpan().ToArray();
    }

    [Fact]
    public async Task AtomicSave_Creates_RollingBackup_And_Leaves_No_TempFiles()
    {
        string dbPath = Path.Combine(_tempDir, "atomic.kdbx");
        byte[] pwd = "AtomicPassword!"u8.ToArray();
        byte[] key64 = CreateVaultWithItem(dbPath, pwd, "Initial Item");

        using var provider = new KeePassVaultProvider(() => dbPath, createBackupProvider: () => true);
        _ = provider.LoadMetadata(key64);

        using var draft2 = new VaultItemDraft { Name = "Second Item", PasswordChars = SecretBuffer.FromChars("Pass2") };
        var res = await provider.CreateItemAsync(draft2, key64);
        Assert.True(res.Succeeded, res.Message);

        Assert.True(File.Exists(dbPath));
        Assert.True(File.Exists(dbPath + ".bak"));
        Assert.Empty(Directory.GetFiles(_tempDir, "*.tmp.*"));
    }

    [Fact]
    public async Task ExternalModification_Between_Load_And_Save_Aborts_Overwrite_And_Supports_All_Three_Resolutions()
    {
        string dbPath = Path.Combine(_tempDir, "shared_sync.kdbx");
        byte[] pwd = "SharedSyncPassword!"u8.ToArray();
        byte[] key64 = CreateVaultWithItem(dbPath, pwd, "Shared Base");

        // Device A loads the database
        using var deviceA = new KeePassVaultProvider(() => dbPath);
        var snapA = deviceA.LoadMetadata(key64);
        Assert.Single(snapA.Items);

        // Device B (e.g., Syncthing / Nextcloud) updates the on-disk file externally
        using (var deviceB = new KeePassVaultProvider(() => dbPath))
        {
            _ = deviceB.LoadMetadata(key64);
            using var bDraft = new VaultItemDraft { Name = "Remote Device B Item", PasswordChars = SecretBuffer.FromChars("RemotePassB") };
            Assert.True((await deviceB.CreateItemAsync(bDraft, key64)).Succeeded);
        }

        // Device A attempts to save a local edit -> MUST abort blind overwrite!
        using var aDraft = new VaultItemDraft { Name = "Local Device A Item", PasswordChars = SecretBuffer.FromChars("LocalPassA") };
        var conflictRes = await deviceA.CreateItemAsync(aDraft, key64);
        Assert.False(conflictRes.Succeeded);
        Assert.True(conflictRes.ConflictDetected);
        Assert.True(deviceA.HasPendingSaveConflict);

        // Verify on-disk file was NOT overwritten by Device A
        using (var verifyDisk = new KeePassVaultProvider(() => dbPath))
        {
            var diskSnap = verifyDisk.LoadMetadata(key64);
            Assert.Contains(diskSnap.Items, i => i.Name == "Remote Device B Item");
            Assert.DoesNotContain(diskSnap.Items, i => i.Name == "Local Device A Item");
        }

        // Resolution 1: Save local copy as .conflict-*.kdbx
        Assert.True(deviceA.SaveLocalCopyAsConflictFile(key64, out string conflictFile, out string msg), msg);
        Assert.True(File.Exists(conflictFile));
        Assert.Contains(".conflict-", Path.GetFileName(conflictFile));
        Assert.False(deviceA.HasPendingSaveConflict);

        // Conflict file contains Device A's local edit
        using (var conflictReader = new KeePassVaultProvider(() => conflictFile))
        {
            var cSnap = conflictReader.LoadMetadata(key64);
            Assert.Contains(cSnap.Items, i => i.Name == "Local Device A Item");
        }

        // Device A now holds Device B's external changes after conflict-copy reload
        var reloadedSnap = deviceA.LoadMetadata(key64);
        Assert.Contains(reloadedSnap.Items, i => i.Name == "Remote Device B Item");

        // Trigger another conflict to test Resolution 2 (Reload) & Resolution 3 (ForceOverwrite)
        using (var deviceB2 = new KeePassVaultProvider(() => dbPath))
        {
            _ = deviceB2.LoadMetadata(key64);
            using var bDraft2 = new VaultItemDraft { Name = "Remote B2", PasswordChars = SecretBuffer.FromChars("PassB2") };
            Assert.True((await deviceB2.CreateItemAsync(bDraft2, key64)).Succeeded);
        }

        using var aDraft2 = new VaultItemDraft { Name = "Local A2", PasswordChars = SecretBuffer.FromChars("PassA2") };
        var conflictRes2 = await deviceA.CreateItemAsync(aDraft2, key64);
        Assert.False(conflictRes2.Succeeded);
        Assert.True(conflictRes2.ConflictDetected);

        var overwriteRes = deviceA.ForceOverwriteSave(key64);
        Assert.True(overwriteRes.Succeeded, overwriteRes.Message);
        Assert.False(deviceA.HasPendingSaveConflict);

        using (var verifyOverwrite = new KeePassVaultProvider(() => dbPath))
        {
            var oSnap = verifyOverwrite.LoadMetadata(key64);
            Assert.Contains(oSnap.Items, i => i.Name == "Local A2");
        }
    }

    [Fact]
    public async Task FileSystemWatcher_Detects_External_Modification_While_Open_And_Stops_After_Lock()
    {
        string dbPath = Path.Combine(_tempDir, "watched.kdbx");
        byte[] pwd = "WatcherPassword!"u8.ToArray();
        byte[] key64 = CreateVaultWithItem(dbPath, pwd, "Watched Base");

        using var watched = new KeePassVaultProvider(() => dbPath);
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int fireCount = 0;
        watched.ExternalFileChanged += () =>
        {
            Interlocked.Increment(ref fireCount);
            tcs.TrySetResult(true);
        };

        _ = watched.LoadMetadata(key64);

        // External write while loaded
        using (var externalWriter = new KeePassVaultProvider(() => dbPath))
        {
            _ = externalWriter.LoadMetadata(key64);
            using var extDraft = new VaultItemDraft { Name = "External Trigger", PasswordChars = SecretBuffer.FromChars("Ext1") };
            Assert.True((await externalWriter.CreateItemAsync(extDraft, key64)).Succeeded);
        }

        var completed = await Task.WhenAny(tcs.Task, Task.Delay(TimeSpan.FromSeconds(5)));
        Assert.Same(tcs.Task, completed);
        Assert.True(watched.HasExternalConflict);

        // LockAndClear stops the watcher and resets conflict state
        watched.LockAndClear();
        Assert.False(watched.HasExternalConflict);
        int countAtLock = Volatile.Read(ref fireCount);

        using (var externalWriter2 = new KeePassVaultProvider(() => dbPath))
        {
            _ = externalWriter2.LoadMetadata(key64);
            using var extDraft2 = new VaultItemDraft { Name = "After Lock Trigger", PasswordChars = SecretBuffer.FromChars("Ext2") };
            Assert.True((await externalWriter2.CreateItemAsync(extDraft2, key64)).Succeeded);
        }

        await Task.Delay(500);
        Assert.Equal(countAtLock, Volatile.Read(ref fireCount));
    }
}
