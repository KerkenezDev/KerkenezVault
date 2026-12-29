using System.Security.Cryptography;
using System.Text;
using KerkenezVault.Core.AutoType;
using KerkenezVault.Core.Config;
using KerkenezVault.Core.Generators;
using KerkenezVault.Core.Providers;
using KerkenezVault.Core.Providers.Bitwarden;
using KerkenezVault.Core.Providers.KeePass;
using KerkenezVault.Core.Search;
using KerkenezVault.Core.Security;
using KerkenezVault.Core.SystemIntegration;
using KerkenezVault.Ui;

namespace KerkenezVault.Tray;

public sealed record FlyoutResumeState(
    MainFlyoutTab ActiveTab,
    GeneratorSubTab GenTab,
    bool ShowSignInForm,
    LoginServerPreset ServerPreset,
    string CustomServerUrl,
    string PendingEmail,
    bool ShowTwoFactorInput,
    int TwoFactorProvider,
    string LoginError,
    VaultFilterMode FilterMode,
    string? SelectedFolderId,
    string SelectedFolderLabel,
    bool AllItemsCollapsed,
    int ScrollOffset,
    int SelectedCardIdx,
    string SearchQuery,
    int SettingsScrollOffset);

public enum VaultLockState
{
    Locked = 0,
    Unlocked = 1,
    Syncing = 2
}

/// <summary>
/// Single-process application coordinator owning multi-vault config, per-profile key sealing,
/// VirtualLock+CryptProtectMemory vault memory, hardened clipboard, active provider, and transient metadata snapshot.
/// </summary>
public sealed class VaultCoordinator : IDisposable
{
    private readonly VaultConfigStore _configStore;
    private readonly SecretVaultMemory _vaultMemory;
    private readonly HardenedClipboard _clipboard;
    private readonly MockVaultProvider _mockProvider;
    private readonly BitwardenVaultProvider _bitwardenProvider;
    private readonly KeePassVaultProvider _keePassProvider;
    private readonly Win32AutoTypePlatform _autoTypePlatform = new();
    private readonly AutoTypeEngine _autoTypeEngine;
    private readonly object _gate = new();
    private readonly Func<DateTimeOffset> _clock;

    private KeySealer _keySealer;
    private VaultConfig _config;
    private VaultMetadataSnapshot? _metadataSnapshot;
    private TargetWindowInfo? _capturedTarget;
    private FlyoutResumeState? _resumeState;
    private ProtectedTransientSecret? _resumePendingPassword;
    private DateTimeOffset _resumeExpiresUtc;
    private bool _isSyncing;
    private string _statusMessage = string.Empty;
    private string? _lastToastMessage;
    private DateTimeOffset _toastExpiresUtc;

    public VaultCoordinator(string? dataDirectory = null, Func<DateTimeOffset>? clock = null)
    {
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _configStore = new VaultConfigStore(dataDirectory);
        _config = _configStore.LoadOrCreate();
        _keySealer = CreateKeySealerForProfile(_config.ActiveProfileId);
        _vaultMemory = new SecretVaultMemory(_clock);
        _clipboard = new HardenedClipboard(_clock);
        _autoTypeEngine = new AutoTypeEngine(_autoTypePlatform);
        _mockProvider = new MockVaultProvider();
        _bitwardenProvider = new BitwardenVaultProvider(
            dataJsonPathProvider: ResolveBitwardenDataJsonPath,
            serverUrlProvider: () => Config.BitwardenServerUrl,
            nativeCachePathProvider: () => Path.Combine(GetActiveProfileDataDirectory(), "bw_cache.json"),
            nativeSessionPathProvider: () => Path.Combine(GetActiveProfileDataDirectory(), "bw_session.bin"),
            useBwCliFallbackProvider: () => Config.UseBwCliFallbackSync);
        _keePassProvider = new KeePassVaultProvider(
            databasePathProvider: ResolveKeePassDatabasePath,
            keyFilePathProvider: () => Config.KeePassKeyFilePath,
            includeRecycleBinProvider: () => Config.KeePassIncludeRecycleBin,
            createBackupProvider: () => Config.KeePassCreateBackupOnSave);
        _keePassProvider.ExternalFileChanged += OnKeePassExternalFileChanged;

        SyncTlsOptionsToProvider();

        _vaultMemory.Locked += () =>
        {
            WipeMetadata();
            _keePassProvider.LockAndClear();
            StateChanged?.Invoke();
        };
        _clipboard.StateChanged += () => StateChanged?.Invoke();
    }

    public event Action? StateChanged;
    public event Action? HotkeyChanged;
    public event Action? ThemeChanged;
    public event Action? RequestExit;
    public event Action<string, bool>? AutoTypeAlert;

    public VaultConfig Config
    {
        get { lock (_gate) return _config.Clone(); }
    }

    public IKeySealer KeySealer
    {
        get { lock (_gate) return _keySealer; }
    }

    public ISecretVaultMemory VaultMemory => _vaultMemory;
    public HardenedClipboard Clipboard => _clipboard;
    public string DataDirectory => _configStore.DataDirectory;
    public KeePassVaultProvider KeePassProvider => _keePassProvider;

    public bool HasExternalVaultConflict =>
        Config.ActiveProvider == VaultProviderKind.KeePass && _keePassProvider.HasExternalConflict;

    public bool HasPendingSaveConflict =>
        Config.ActiveProvider == VaultProviderKind.KeePass && _keePassProvider.HasPendingSaveConflict;

    public string ActiveProfileDisplayName
    {
        get
        {
            var prof = GetActiveProfile();
            string badge = FormatProviderBadge(prof.ProviderKind);
            return $"{prof.Name} ({badge})";
        }
    }

    public static string FormatProviderBadge(VaultProviderKind kind) => kind switch
    {
        VaultProviderKind.KeePass => "KDBX",
        VaultProviderKind.Mock => "Demo",
        _ => "Bitwarden"
    };

    public IReadOnlyList<VaultProfile> GetProfiles()
    {
        lock (_gate)
        {
            _config.EnsureProfilesInitialized();
            return _config.Profiles.Select(p => p.Clone()).ToList();
        }
    }

    public VaultProfile GetActiveProfile()
    {
        lock (_gate)
        {
            return _config.GetActiveProfile().Clone();
        }
    }

    public string GetActiveProfileDataDirectory()
    {
        lock (_gate)
        {
            return VaultPaths.GetProfileDataDirectory(_configStore.DataDirectory, _config.ActiveProfileId);
        }
    }

    public string ResolveKeePassDatabasePath()
    {
        lock (_gate)
        {
            if (!string.IsNullOrWhiteSpace(_config.KeePassDatabasePath))
            {
                return _config.KeePassDatabasePath;
            }
            string profDir = VaultPaths.GetProfileDataDirectory(_configStore.DataDirectory, _config.ActiveProfileId);
            return Path.Combine(profDir, "local.kdbx");
        }
    }

    private string ResolveBitwardenDataJsonPath()
    {
        lock (_gate)
        {
            if (!string.IsNullOrWhiteSpace(_config.CustomBitwardenDataJsonPath))
            {
                return _config.CustomBitwardenDataJsonPath!;
            }
            if (string.Equals(_config.ActiveProfileId, "default", StringComparison.OrdinalIgnoreCase))
            {
                return ResolveDefaultBwDataPath();
            }
            string profDir = VaultPaths.GetProfileDataDirectory(_configStore.DataDirectory, _config.ActiveProfileId);
            return Path.Combine(profDir, "data.json");
        }
    }

    private KeySealer CreateKeySealerForProfile(string profileId)
    {
        string profDir = VaultPaths.GetProfileDataDirectory(_configStore.DataDirectory, profileId);
        ProcessHardening.EnsureUserOnlyDirectory(profDir);
        string? suffix = string.Equals(profileId, "default", StringComparison.OrdinalIgnoreCase)
            ? null
            : SanitizeProfileKeySuffix(profileId);
        return new KeySealer(profDir, keyNameSuffix: suffix);
    }

    private static string SanitizeProfileKeySuffix(string profileId)
    {
        var sb = new StringBuilder(profileId.Length);
        foreach (char ch in profileId)
        {
            if (char.IsLetterOrDigit(ch) || ch == '-' || ch == '_') sb.Append(ch);
        }
        return sb.Length > 0 ? sb.ToString() : "profile";
    }

    public bool SwitchProfile(string profileId)
    {
        // Strictly lock and zero prior unmanaged key buffer, metadata index, and KeePass state before switching
        ClearFlyoutResumeState();
        _vaultMemory.LockNow();
        WipeMetadata();
        _keePassProvider.LockAndClear();

        VaultProfile? target;
        lock (_gate)
        {
            _config.EnsureProfilesInitialized();
            target = _config.Profiles.FirstOrDefault(p => string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase));
            if (target is null)
            {
                return false;
            }

            _config.SyncTopLevelToActiveProfile();
            _config.ActiveProfileId = target.Id;
            _config.SyncActiveProfileToTopLevel();
            _configStore.Save(_config);

            _keySealer = CreateKeySealerForProfile(_config.ActiveProfileId);
            _bitwardenProvider.ResetCache();
        }

        SyncTlsOptionsToProvider();
        SetToast($"Switched to {target.Name}");
        StateChanged?.Invoke();
        return true;
    }

    public VaultProfile AddProfile(
        string name,
        VaultProviderKind kind,
        string? kdbxPath = null,
        string? keyFilePath = null,
        string? bitwardenServerUrl = null,
        bool switchToNew = true)
    {
        string id = $"{kind.ToString().ToLowerInvariant()}_{Guid.NewGuid().ToString("N")[..8]}";
        string profDir = VaultPaths.GetProfileDataDirectory(_configStore.DataDirectory, id);
        ProcessHardening.EnsureUserOnlyDirectory(profDir);

        string resolvedKdbx = kind == VaultProviderKind.KeePass
            ? (string.IsNullOrWhiteSpace(kdbxPath) ? Path.Combine(profDir, "local.kdbx") : kdbxPath.Trim())
            : string.Empty;

        var profile = new VaultProfile
        {
            Id = id,
            Name = string.IsNullOrWhiteSpace(name) ? FormatProviderBadge(kind) : name.Trim(),
            ProviderKind = kind,
            AuthMode = AuthMode.CustomPin,
            BitwardenServerUrl = string.IsNullOrWhiteSpace(bitwardenServerUrl) ? "https://vault.bitwarden.com" : bitwardenServerUrl.Trim(),
            KeePassDatabasePath = resolvedKdbx,
            KeePassKeyFilePath = string.IsNullOrWhiteSpace(keyFilePath) ? null : keyFilePath.Trim(),
            KeePassCreateBackupOnSave = true
        };

        lock (_gate)
        {
            _config.EnsureProfilesInitialized();
            _config.SyncTopLevelToActiveProfile();
            _config.Profiles.Add(profile);
            _configStore.Save(_config);
        }

        if (switchToNew)
        {
            _ = SwitchProfile(profile.Id);
        }
        else
        {
            StateChanged?.Invoke();
        }

        return profile.Clone();
    }

    public bool RemoveProfile(string profileId)
    {
        bool switched = false;
        string? nextActiveId = null;

        lock (_gate)
        {
            _config.EnsureProfilesInitialized();
            if (_config.Profiles.Count <= 1)
            {
                return false;
            }
            int idx = _config.Profiles.FindIndex(p => string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                return false;
            }

            bool removingActive = string.Equals(_config.ActiveProfileId, _config.Profiles[idx].Id, StringComparison.OrdinalIgnoreCase);
            _config.Profiles.RemoveAt(idx);
            if (removingActive)
            {
                nextActiveId = _config.Profiles[0].Id;
                switched = true;
            }
            else
            {
                _configStore.Save(_config);
            }
        }

        if (switched && nextActiveId is not null)
        {
            _ = SwitchProfile(nextActiveId);
        }
        else
        {
            StateChanged?.Invoke();
        }

        return true;
    }

    public bool TryCreateLocalKeePassVault(
        string kdbxPath,
        ReadOnlySpan<byte> masterPasswordUtf8,
        string? keyFilePath,
        bool enrollIntoActiveMode,
        out string message)
    {
        if (masterPasswordUtf8.IsEmpty && string.IsNullOrWhiteSpace(keyFilePath))
        {
            message = "Enter a Master Password or select a Key File.";
            return false;
        }

        string targetPath = string.IsNullOrWhiteSpace(kdbxPath) ? ResolveKeePassDatabasePath() : kdbxPath.Trim();
        try
        {
            string profName = GetActiveProfile().Name;
            using var keyBuf = _keePassProvider.CreateNewDatabase(
                targetPath,
                masterPasswordUtf8,
                string.IsNullOrWhiteSpace(keyFilePath) ? null : keyFilePath.Trim(),
                databaseName: string.IsNullOrWhiteSpace(profName) ? "Local Vault" : profName);

            UpdateConfig(c =>
            {
                c.ActiveProvider = VaultProviderKind.KeePass;
                c.KeePassDatabasePath = targetPath;
                c.KeePassKeyFilePath = string.IsNullOrWhiteSpace(keyFilePath) ? null : keyFilePath.Trim();
                c.LastSyncedUtc = DateTimeOffset.UtcNow;
            });

            VaultConfig cfg = Config;
            if (enrollIntoActiveMode)
            {
                EnrollKeyIntoActiveMode(keyBuf.AsReadOnlySpan(), cfg);
            }

            StoreKeyAndLoadMetadata(keyBuf.AsReadOnlySpan(), cfg);
            message = $"Created {Path.GetFileName(targetPath)}";
            SetToast(message);
            return true;
        }
        catch (Exception ex)
        {
            message = $"Failed to create .kdbx: {ex.Message}";
            return false;
        }
    }

    public bool ResolveConflictReload(out string message)
    {
        if (!_vaultMemory.TryUseKey(key => _keePassProvider.ReloadFromDisk(key), out bool ok) || !ok)
        {
            message = "Vault locked or reload failed.";
            return false;
        }
        RefreshMetadataIfUnlocked();
        message = "Reloaded external .kdbx changes.";
        SetToast(message);
        StateChanged?.Invoke();
        return true;
    }

    public bool ResolveConflictSaveCopy(out string conflictPath, out string message)
    {
        string pathOut = string.Empty;
        string msgOut = string.Empty;
        bool ok = _vaultMemory.TryUseKey(key => _keePassProvider.SaveLocalCopyAsConflictFile(key, out pathOut, out msgOut), out bool saved) && saved;
        conflictPath = pathOut;
        message = string.IsNullOrEmpty(msgOut) ? "Could not save conflict copy." : msgOut;
        if (ok)
        {
            RefreshMetadataIfUnlocked();
            SetToast(message);
            StateChanged?.Invoke();
        }
        return ok;
    }

    public VaultMutationResult ResolveConflictOverwrite()
    {
        if (!_vaultMemory.TryUseKey(key => _keePassProvider.ForceOverwriteSave(key), out var res) || res is null)
        {
            return new VaultMutationResult(false, null, "Vault locked.");
        }
        if (res.Succeeded)
        {
            RefreshMetadataIfUnlocked();
        }
        SetToast(res.Message);
        StateChanged?.Invoke();
        return res;
    }

    private void OnKeePassExternalFileChanged()
    {
        SetToast("External .kdbx change detected!");
        StateChanged?.Invoke();
    }

    private void EnrollKeyIntoActiveMode(ReadOnlySpan<byte> key64, VaultConfig cfg)
    {
        switch (cfg.AuthMode)
        {
            case AuthMode.WindowsHello:
                _ = _keySealer.SealWithWindowsHello(key64, cfg.AllowWindowsHelloDpapiFallback);
                break;
            case AuthMode.ZeroPromptUnsafe:
                _ = _keySealer.SealZeroPromptUnsafe(key64);
                break;
            case AuthMode.MasterPassword:
                _keySealer.ClearSealedKey();
                break;
        }
    }

    public TargetWindowInfo? CapturedAutoTypeTarget
    {
        get { lock (_gate) return _capturedTarget; }
    }

    public void CaptureAutoTypeTarget()
    {
        var target = _autoTypePlatform.CaptureForegroundTarget();
        lock (_gate)
        {
            _capturedTarget = target;
        }
    }

    public AutoTypeResult ExecuteAutoType(string itemId, bool passwordOnly)
    {
        VaultConfig cfg = Config;
        TargetWindowInfo? target = CapturedAutoTypeTarget;
        var provider = ActiveProvider;
        string sequence = passwordOnly ? AutoTypeSequenceParser.PasswordEnterSequence : cfg.AutoTypeSequence;

        var res = _autoTypeEngine.Execute(
            target,
            sequence,
            cfg.AutoTypeInjectionMode,
            field =>
            {
                if (_vaultMemory.TryUseKey(key => provider.DecryptSecretField(itemId, field, key, DateTimeOffset.UtcNow), out var read) && read is not null)
                {
                    return read;
                }
                return new SecretReadResult(false, null, 0, 0, "Vault locked.");
            },
            fallbackChars =>
            {
                var clearSpan = TimeSpan.FromSeconds(Math.Clamp(cfg.ClipboardAutoClearSeconds, 5, 300));
                _ = _clipboard.CopySecret(fallbackChars, clearSpan);
            });

        SetToast(res.Message);
        if (res.Outcome is AutoTypeOutcome.FallbackClipboardElevated or AutoTypeOutcome.AbortedFocusChanged or AutoTypeOutcome.AbortedNoTarget)
        {
            AutoTypeAlert?.Invoke(res.Message, res.Outcome != AutoTypeOutcome.FallbackClipboardElevated);
        }
        return res;
    }

    public async Task<VaultMutationResult> CreateItemAsync(VaultItemDraft draft, CancellationToken ct = default)
    {
        if (ActiveProvider is not IVaultWritableProvider writable)
        {
            return new VaultMutationResult(false, null, "Active provider is read-only.");
        }

        byte[]? keyCopy = CloneActiveKeyTemporarily();
        if (keyCopy is null) return new VaultMutationResult(false, null, "Vault locked.");
        try
        {
            var res = await writable.CreateItemAsync(draft, keyCopy, ct).ConfigureAwait(false);
            if (res.Succeeded) RefreshMetadataIfUnlocked();
            SetToast(res.Message);
            return res;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
    }

    public async Task<VaultMutationResult> UpdateItemAsync(VaultItemDraft draft, CancellationToken ct = default)
    {
        if (ActiveProvider is not IVaultWritableProvider writable)
        {
            return new VaultMutationResult(false, null, "Active provider is read-only.");
        }

        byte[]? keyCopy = CloneActiveKeyTemporarily();
        if (keyCopy is null) return new VaultMutationResult(false, null, "Vault locked.");
        try
        {
            var res = await writable.UpdateItemAsync(draft, keyCopy, ct).ConfigureAwait(false);
            if (res.Succeeded) RefreshMetadataIfUnlocked();
            SetToast(res.Message);
            return res;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
    }

    public async Task<VaultMutationResult> SoftDeleteItemAsync(string itemId, CancellationToken ct = default)
    {
        if (ActiveProvider is not IVaultWritableProvider writable)
        {
            return new VaultMutationResult(false, null, "Active provider is read-only.");
        }
        var res = await writable.SoftDeleteItemAsync(itemId, ct).ConfigureAwait(false);
        if (res.Succeeded) RefreshMetadataIfUnlocked();
        SetToast(res.Message);
        return res;
    }

    public async Task<VaultMutationResult> CreateFolderAsync(string folderName, CancellationToken ct = default)
    {
        if (ActiveProvider is not IVaultWritableProvider writable)
        {
            return new VaultMutationResult(false, null, "Active provider is read-only.");
        }

        byte[]? keyCopy = CloneActiveKeyTemporarily();
        if (keyCopy is null) return new VaultMutationResult(false, null, "Vault locked.");
        try
        {
            var res = await writable.CreateFolderAsync(folderName, keyCopy, ct).ConfigureAwait(false);
            if (res.Succeeded) RefreshMetadataIfUnlocked();
            SetToast(res.Message);
            return res;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
    }

    public async Task<VaultMutationResult> RenameFolderAsync(string folderId, string newName, CancellationToken ct = default)
    {
        if (ActiveProvider is not IVaultWritableProvider writable)
        {
            return new VaultMutationResult(false, null, "Active provider is read-only.");
        }

        byte[]? keyCopy = CloneActiveKeyTemporarily();
        if (keyCopy is null) return new VaultMutationResult(false, null, "Vault locked.");
        try
        {
            var res = await writable.RenameFolderAsync(folderId, newName, keyCopy, ct).ConfigureAwait(false);
            if (res.Succeeded) RefreshMetadataIfUnlocked();
            SetToast(res.Message);
            return res;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }
    }

    public SecretReadResult ReadItemFieldForEditor(string itemId, SecretFieldKind field)
    {
        var provider = ActiveProvider;
        if (_vaultMemory.TryUseKey(key => provider.DecryptSecretField(itemId, field, key, DateTimeOffset.UtcNow), out var res) && res is not null)
        {
            return res;
        }
        return new SecretReadResult(false, null, 0, 0, "Vault locked.");
    }

    private byte[]? CloneActiveKeyTemporarily()
    {
        if (_vaultMemory.TryUseKey(key => key.ToArray(), out var copy))
        {
            return copy;
        }
        return null;
    }

    private void SyncTlsOptionsToProvider()
    {
        VaultConfig c = Config;
        _bitwardenProvider.ApiClient.UpdateTlsOptions(new BitwardenTlsOptions(c.TlsPinnedCertSha256, c.TrustSelfSignedLanCert));
    }

    public IVaultProvider ActiveProvider
    {
        get
        {
            lock (_gate)
            {
                return _config.ActiveProvider switch
                {
                    VaultProviderKind.Mock => _mockProvider,
                    VaultProviderKind.KeePass => _keePassProvider,
                    _ => _bitwardenProvider
                };
            }
        }
    }

    public VaultLockState LockState
    {
        get
        {
            if (_isSyncing) return VaultLockState.Syncing;
            return _vaultMemory.IsUnlocked ? VaultLockState.Unlocked : VaultLockState.Locked;
        }
    }

    public bool IsUnlocked => _vaultMemory.IsUnlocked;
    public bool IsSyncing => _isSyncing;

    public string CurrentToast
    {
        get
        {
            lock (_gate)
            {
                if (string.IsNullOrEmpty(_lastToastMessage) || DateTimeOffset.UtcNow > _toastExpiresUtc)
                {
                    return string.Empty;
                }
                return _lastToastMessage;
            }
        }
    }

    public string LastStatusMessage
    {
        get { lock (_gate) return _statusMessage; }
    }

    public VaultProviderStatus InspectActiveProvider()
    {
        lock (_gate)
        {
            return ActiveProvider.InspectStatus(_config.IncludeSecureNotes);
        }
    }

    public IReadOnlyList<VaultItemSummary> GetPinnedFavoritesForMenu()
    {
        if (!_vaultMemory.IsUnlocked) return Array.Empty<VaultItemSummary>();

        lock (_gate)
        {
            if (_metadataSnapshot is null) return Array.Empty<VaultItemSummary>();
            var favs = new List<VaultItemSummary>(3);
            foreach (var item in _metadataSnapshot.Items)
            {
                if (item.Favorite)
                {
                    favs.Add(item);
                    if (favs.Count >= 3) break;
                }
            }
            return favs;
        }
    }

    public VaultMetadataSnapshot? GetMetadataSnapshot()
    {
        if (!_vaultMemory.IsUnlocked) return null;
        lock (_gate) return _metadataSnapshot;
    }

    public void RefreshMetadataIfUnlocked()
    {
        if (!_vaultMemory.IsUnlocked) return;
        bool includeNotes = Config.IncludeSecureNotes;
        var provider = ActiveProvider;
        if (_vaultMemory.TryUseKey(key => provider.LoadMetadata(key, includeNotes), out var snap) && snap is not null)
        {
            lock (_gate)
            {
                _metadataSnapshot?.Wipe();
                _metadataSnapshot = snap;
            }
        }
    }

    public bool TryUnlockWithMasterPassword(ReadOnlySpan<byte> masterPasswordUtf8, bool enrollIntoActiveMode, out string message)
    {
        var provider = ActiveProvider;
        if (!provider.TryDeriveAndUnwrapUserKey(masterPasswordUtf8, out var keyBuf, out string err) || keyBuf is null)
        {
            message = err;
            return false;
        }

        using (keyBuf)
        {
            VaultConfig cfg = Config;
            if (enrollIntoActiveMode)
            {
                switch (cfg.AuthMode)
                {
                    case AuthMode.WindowsHello:
                        var helloRes = _keySealer.SealWithWindowsHello(keyBuf.AsReadOnlySpan(), cfg.AllowWindowsHelloDpapiFallback);
                        if (!helloRes.Succeeded)
                        {
                            message = helloRes.Message;
                            return false;
                        }
                        break;
                    case AuthMode.ZeroPromptUnsafe:
                        var unsafeRes = _keySealer.SealZeroPromptUnsafe(keyBuf.AsReadOnlySpan());
                        if (!unsafeRes.Succeeded)
                        {
                            message = unsafeRes.Message;
                            return false;
                        }
                        break;
                    case AuthMode.MasterPassword:
                        _keySealer.ClearSealedKey();
                        break;
                    case AuthMode.CustomPin:
                        break;
                }
            }

            StoreKeyAndLoadMetadata(keyBuf.AsReadOnlySpan(), cfg);
            message = "Vault unlocked.";
            return true;
        }
    }

    public async Task<(BitwardenLoginStatus Status, IReadOnlyList<int> TwoFactorProviders, string Message)> LoginBitwardenAsync(
        string serverUrl,
        string email,
        byte[] masterPasswordUtf8,
        string? twoFactorCode = null,
        int twoFactorProvider = 0,
        bool enrollIntoActiveMode = true)
    {
        VaultConfig cfg = Config;
        string deviceId = string.IsNullOrWhiteSpace(cfg.DeviceIdentifier) ? Guid.NewGuid().ToString("D") : cfg.DeviceIdentifier;

        var res = await _bitwardenProvider.LoginAndSyncAsync(
            serverUrl,
            email,
            masterPasswordUtf8,
            deviceId,
            twoFactorCode,
            twoFactorProvider).ConfigureAwait(false);

        if (res.Status != BitwardenLoginStatus.Success || res.UserKey64 is null)
        {
            return (res.Status, res.TwoFactorProviders, res.Message);
        }

        using (res.UserKey64)
        {
            UpdateConfig(c =>
            {
                c.ActiveProvider = VaultProviderKind.Bitwarden;
                c.BitwardenServerUrl = serverUrl.Trim();
                c.BitwardenEmail = email.Trim().ToLowerInvariant();
                c.DeviceIdentifier = deviceId;
                c.LastSyncedUtc = DateTimeOffset.UtcNow;
            });

            cfg = Config;
            if (enrollIntoActiveMode)
            {
                EnrollKeyIntoActiveMode(res.UserKey64.AsReadOnlySpan(), cfg);
            }

            StoreKeyAndLoadMetadata(res.UserKey64.AsReadOnlySpan(), cfg);
            ClearFlyoutResumeState();
        }

        SetToast("Signed in & synced!");
        return (BitwardenLoginStatus.Success, Array.Empty<int>(), "Signed in & synced.");
    }

    public void LogoutBitwarden()
    {
        ClearFlyoutResumeState();
        LockNow();
        _keySealer.ClearSealedKey();
        _bitwardenProvider.Logout();
        UpdateConfig(c => c.BitwardenEmail = string.Empty);
        SetToast("Signed out.");
    }

    public void SwitchToDemoVault()
    {
        UpdateConfig(c => c.ActiveProvider = VaultProviderKind.Mock, providerChanged: true);
    }

    private static string ResolveDefaultBwDataPath()
    {
        if (File.Exists(VaultPaths.DefaultBitwardenDataJsonPath)) return VaultPaths.DefaultBitwardenDataJsonPath;
        if (File.Exists(VaultPaths.DefaultBitwardenDesktopDataJsonPath)) return VaultPaths.DefaultBitwardenDesktopDataJsonPath;
        return VaultPaths.DefaultBitwardenDataJsonPath;
    }

    public bool TryEnrollPin(ReadOnlySpan<byte> masterPasswordUtf8, ReadOnlySpan<char> newPinChars, out string message)
    {
        var provider = ActiveProvider;
        if (!provider.TryDeriveAndUnwrapUserKey(masterPasswordUtf8, out var keyBuf, out string err) || keyBuf is null)
        {
            message = err;
            return false;
        }

        using (keyBuf)
        {
            var res = _keySealer.SealWithPin(keyBuf.AsReadOnlySpan(), newPinChars);
            if (!res.Succeeded)
            {
                message = res.Message;
                return false;
            }

            UpdateConfig(c => c.AuthMode = AuthMode.CustomPin);
            StoreKeyAndLoadMetadata(keyBuf.AsReadOnlySpan(), Config);
            message = res.Message;
            return true;
        }
    }

    public bool TrySwitchAuthMode(AuthMode newMode, out string message)
    {
        UpdateConfig(c => c.AuthMode = newMode);
        VaultConfig cfg = Config;

        if (IsUnlocked)
        {
            if (newMode == AuthMode.WindowsHello && !_keySealer.HasSealedKeyForMode(AuthMode.WindowsHello))
            {
                SealResult? sealRes = null;
                if (_vaultMemory.TryUseKey(key => _keySealer.SealWithWindowsHello(key, cfg.AllowWindowsHelloDpapiFallback), out sealRes) && sealRes is not null)
                {
                    message = sealRes.Message;
                    SetToast(sealRes.Succeeded ? "Windows Hello enabled." : sealRes.Message);
                    StateChanged?.Invoke();
                    return sealRes.Succeeded;
                }
            }
            else if (newMode == AuthMode.ZeroPromptUnsafe && !_keySealer.HasSealedKeyForMode(AuthMode.ZeroPromptUnsafe))
            {
                SealResult? sealRes = null;
                if (_vaultMemory.TryUseKey(key => _keySealer.SealZeroPromptUnsafe(key), out sealRes) && sealRes is not null)
                {
                    message = sealRes.Message;
                    SetToast(sealRes.Message);
                    StateChanged?.Invoke();
                    return sealRes.Succeeded;
                }
            }
        }

        message = $"Auth mode: {newMode}";
        return true;
    }

    public UnsealResult TryUnlockWithPin(ReadOnlySpan<char> pinChars)
    {
        var res = _keySealer.UnsealWithPin(pinChars);
        if (res.Status == UnsealStatus.Success && res.KeyBuffer is not null)
        {
            using (res.KeyBuffer)
            {
                StoreKeyAndLoadMetadata(res.KeyBuffer.AsReadOnlySpan(), Config);
            }
            return res with { KeyBuffer = null };
        }
        return res;
    }

    public UnsealResult TryUnlockWithWindowsHello(nint ownerHwnd)
    {
        VaultConfig cfg = Config;
        var res = _keySealer.UnsealWithWindowsHello(ownerHwnd, cfg.AllowWindowsHelloDpapiFallback);
        if (res.Status == UnsealStatus.Success && res.KeyBuffer is not null)
        {
            using (res.KeyBuffer)
            {
                StoreKeyAndLoadMetadata(res.KeyBuffer.AsReadOnlySpan(), cfg);
            }
            return res with { KeyBuffer = null };
        }
        return res;
    }

    public bool TryAutoUnlockZeroPrompt()
    {
        VaultConfig cfg = Config;
        if (cfg.AuthMode != AuthMode.ZeroPromptUnsafe || !_keySealer.HasSealedKeyForMode(AuthMode.ZeroPromptUnsafe))
        {
            return false;
        }
        var res = _keySealer.UnsealZeroPromptUnsafe();
        if (res.Status == UnsealStatus.Success && res.KeyBuffer is not null)
        {
            using (res.KeyBuffer)
            {
                StoreKeyAndLoadMetadata(res.KeyBuffer.AsReadOnlySpan(), cfg);
            }
            return true;
        }
        return false;
    }

    private void StoreKeyAndLoadMetadata(ReadOnlySpan<byte> key64, VaultConfig cfg)
    {
        _vaultMemory.StoreKey(key64, cfg.RamRetentionPolicy, TimeSpan.FromMinutes(Math.Max(1, cfg.SessionTimeoutMinutes)));
        RefreshMetadataIfUnlocked();
        StateChanged?.Invoke();
    }

    public bool TryCopyItemField(string itemId, SecretFieldKind field, out string feedbackMessage)
    {
        VaultConfig cfg = Config;
        var provider = ActiveProvider;
        SecretReadResult? readResult = null;

        bool ok = _vaultMemory.TryUseKey(
            key => provider.DecryptSecretField(itemId, field, key, DateTimeOffset.UtcNow),
            out readResult);

        if (!ok || readResult is null)
        {
            feedbackMessage = "Vault locked. Unlock to copy secret.";
            return false;
        }

        if (!readResult.Succeeded || readResult.ValueChars is null)
        {
            feedbackMessage = string.IsNullOrEmpty(readResult.ErrorMessage) ? "Field unavailable." : readResult.ErrorMessage;
            return false;
        }

        using (readResult.ValueChars)
        {
            var clearSpan = TimeSpan.FromSeconds(Math.Clamp(cfg.ClipboardAutoClearSeconds, 5, 300));
            if (!_clipboard.CopySecret(readResult.ValueChars.AsReadOnlyCharSpan(), clearSpan))
            {
                feedbackMessage = "Clipboard busy; try again.";
                return false;
            }
        }

        string label = field switch
        {
            SecretFieldKind.Username => "Username",
            SecretFieldKind.Password => "Password",
            SecretFieldKind.TotpCode => $"TOTP ({readResult.TotpRemainingSeconds}s)",
            _ => "Secret"
        };
        feedbackMessage = $"{label} copied ({cfg.ClipboardAutoClearSeconds}s auto-clear)";
        SetToast(feedbackMessage);
        return true;
    }

    public bool TryQuickGeneratePassword(out string feedbackMessage)
    {
        VaultConfig cfg = Config;
        var opts = new PasswordOptions(
            cfg.GenPasswordLength,
            cfg.GenIncludeUpper,
            cfg.GenIncludeLower,
            cfg.GenIncludeDigits,
            cfg.GenIncludeSymbols,
            cfg.GenExcludeAmbiguous);

        using var pwd = PasswordGenerator.Generate(opts);
        var clearSpan = TimeSpan.FromSeconds(Math.Clamp(cfg.ClipboardAutoClearSeconds, 5, 300));
        if (!_clipboard.CopySecret(pwd.AsReadOnlyCharSpan(), clearSpan))
        {
            feedbackMessage = "Clipboard busy.";
            return false;
        }

        feedbackMessage = $"Generated {opts.Length}-char password copied ({cfg.ClipboardAutoClearSeconds}s)";
        SetToast(feedbackMessage);
        return true;
    }

    public bool CopySecretBuffer(SecretBuffer buffer, string label, out string feedbackMessage)
    {
        VaultConfig cfg = Config;
        var clearSpan = TimeSpan.FromSeconds(Math.Clamp(cfg.ClipboardAutoClearSeconds, 5, 300));
        if (!_clipboard.CopySecret(buffer.AsReadOnlyCharSpan(), clearSpan))
        {
            feedbackMessage = "Clipboard busy.";
            return false;
        }
        feedbackMessage = $"{label} copied ({cfg.ClipboardAutoClearSeconds}s)";
        SetToast(feedbackMessage);
        return true;
    }

    public async Task<SyncResult> TriggerSyncAsync(bool isAutoUnlock = false)
    {
        lock (_gate)
        {
            if (_isSyncing)
            {
                return new SyncResult(false, false, DateTimeOffset.UtcNow, "Sync already running.");
            }
            _isSyncing = true;
        }
        StateChanged?.Invoke();

        try
        {
            SyncResult res;
            if (isAutoUnlock && ActiveProvider is BitwardenVaultProvider bw)
            {
                res = await bw.TryAutoSyncOnUnlockAsync().ConfigureAwait(false);
            }
            else
            {
                res = await ActiveProvider.SyncAsync().ConfigureAwait(false);
            }

            lock (_gate)
            {
                _statusMessage = res.Message;
                if (res.Succeeded)
                {
                    _config.LastSyncedUtc = res.TimestampUtc;
                    _configStore.Save(_config);
                }
            }

            if (res.Succeeded)
            {
                RefreshMetadataIfUnlocked();
                SetToast(res.Message);
            }
            else
            {
                SetToast(res.Message);
            }
            return res;
        }
        catch (Exception ex)
        {
            string errMsg = $"Sync failed: {ex.Message}";
            lock (_gate)
            {
                _statusMessage = errMsg;
            }
            SetToast(errMsg);
            return new SyncResult(false, false, DateTimeOffset.UtcNow, ex.Message);
        }
        finally
        {
            lock (_gate) _isSyncing = false;
            StateChanged?.Invoke();
        }
    }

    public void CycleAutoLockPolicy()
    {
        UpdateConfig(c =>
        {
            (c.RamRetentionPolicy, c.SessionTimeoutMinutes) = (c.RamRetentionPolicy, c.SessionTimeoutMinutes) switch
            {
                (RamRetentionPolicy.LockOnFlyoutClose, _) => (RamRetentionPolicy.SessionTimeout, 1),
                (RamRetentionPolicy.SessionTimeout, 1) => (RamRetentionPolicy.SessionTimeout, 5),
                (RamRetentionPolicy.SessionTimeout, 5) => (RamRetentionPolicy.SessionTimeout, 15),
                (RamRetentionPolicy.SessionTimeout, _) => (RamRetentionPolicy.PerAction, 5),
                _ => (RamRetentionPolicy.LockOnFlyoutClose, 5)
            };
            _vaultMemory.UpdatePolicy(c.RamRetentionPolicy, TimeSpan.FromMinutes(c.SessionTimeoutMinutes));
        });
    }

    public string FormatRetentionShortLabel()
    {
        VaultConfig c = Config;
        return c.RamRetentionPolicy switch
        {
            RamRetentionPolicy.LockOnFlyoutClose => "On Close",
            RamRetentionPolicy.SessionTimeout => $"{c.SessionTimeoutMinutes}m",
            RamRetentionPolicy.PerAction => "Per-Action",
            RamRetentionPolicy.ManualOnly => "Manual",
            _ => "On Close"
        };
    }

    public string FormatUiGraceLabel()
    {
        int sec = Config.UiResumeGraceSeconds;
        if (sec <= 0) return "Off";
        if (sec < 60) return $"{sec}s";
        return $"{sec / 60}m";
    }

    public int RemainingUiGraceSeconds
    {
        get
        {
            lock (_gate)
            {
                if (_resumeState is null) return 0;
                double rem = (_resumeExpiresUtc - _clock()).TotalSeconds;
                return rem <= 0 ? 0 : (int)Math.Ceiling(rem);
            }
        }
    }

    public void SaveFlyoutResumeState(FlyoutResumeState state, ReadOnlySpan<byte> pendingLoginPasswordUtf8 = default)
    {
        int graceSec = Config.UiResumeGraceSeconds;
        lock (_gate)
        {
            _resumePendingPassword?.Dispose();
            _resumePendingPassword = null;

            if (graceSec <= 0)
            {
                _resumeState = null;
                _resumeExpiresUtc = default;
                return;
            }

            _resumeState = state;
            _resumeExpiresUtc = _clock().AddSeconds(graceSec);
            if (state.ShowSignInForm && state.ShowTwoFactorInput && !pendingLoginPasswordUtf8.IsEmpty)
            {
                _resumePendingPassword = new ProtectedTransientSecret(pendingLoginPasswordUtf8);
            }
        }
    }

    public bool TryConsumeFlyoutResumeState(out FlyoutResumeState? state, out SecretBuffer? pendingLoginPasswordUtf8)
    {
        state = null;
        pendingLoginPasswordUtf8 = null;

        lock (_gate)
        {
            if (_resumeState is null)
            {
                return false;
            }

            if (_clock() >= _resumeExpiresUtc)
            {
                ClearFlyoutResumeStateLocked();
                return false;
            }

            state = _resumeState;
            if (_resumePendingPassword is not null)
            {
                try
                {
                    pendingLoginPasswordUtf8 = _resumePendingPassword.ExtractToSecretBuffer();
                }
                catch
                {
                    pendingLoginPasswordUtf8 = null;
                }
            }
            ClearFlyoutResumeStateLocked();
            return true;
        }
    }

    public void ClearFlyoutResumeState()
    {
        lock (_gate)
        {
            ClearFlyoutResumeStateLocked();
        }
    }

    private void ClearFlyoutResumeStateLocked()
    {
        _resumePendingPassword?.Dispose();
        _resumePendingPassword = null;
        _resumeState = null;
        _resumeExpiresUtc = default;
    }

    public string FormatLastSyncedRelative()
    {
        DateTimeOffset? ts = Config.LastSyncedUtc ?? InspectActiveProvider().LastSyncedUtc;
        if (ts is null || ts.Value <= DateTimeOffset.MinValue) return "Never synced";
        TimeSpan diff = DateTimeOffset.UtcNow - ts.Value;
        if (diff.TotalSeconds < 45) return "Synced just now";
        if (diff.TotalMinutes < 60) return $"Synced {(int)diff.TotalMinutes}m ago";
        if (diff.TotalHours < 24) return $"Synced {(int)diff.TotalHours}h ago";
        return $"Synced {(int)diff.TotalDays}d ago";
    }

    public void UpdateConfig(Action<VaultConfig> mutator, bool hotkeyChanged = false, bool themeChanged = false, bool providerChanged = false)
    {
        bool startWithWinChanged = false;
        bool startWithWinVal = false;
        lock (_gate)
        {
            bool prevStart = _config.StartWithWindows;
            mutator(_config);
            _configStore.Save(_config);
            _vaultMemory.UpdatePolicy(_config.RamRetentionPolicy, TimeSpan.FromMinutes(Math.Max(1, _config.SessionTimeoutMinutes)));
            if (prevStart != _config.StartWithWindows)
            {
                startWithWinChanged = true;
                startWithWinVal = _config.StartWithWindows;
            }
        }

        if (startWithWinChanged)
        {
            VaultConfigStore.SetStartWithWindows(startWithWinVal);
        }
        SyncTlsOptionsToProvider();

        if (providerChanged)
        {
            _vaultMemory.LockNow();
            _keePassProvider.LockAndClear();
            _keySealer.ClearSealedKey();
        }

        if (hotkeyChanged) HotkeyChanged?.Invoke();
        if (themeChanged) ThemeChanged?.Invoke();
        StateChanged?.Invoke();
    }

    public void LockNow()
    {
        _vaultMemory.LockNow();
        WipeMetadata();
        _keePassProvider.LockAndClear();
        lock (_gate)
        {
            if (_resumeState is { ShowSignInForm: false })
            {
                _resumeState = _resumeState with { SearchQuery = string.Empty };
            }
        }
        StateChanged?.Invoke();
    }

    public void OnFlyoutDismissed()
    {
        _vaultMemory.OnFlyoutClosed();
        if (!_vaultMemory.IsUnlocked)
        {
            WipeMetadata();
            _keePassProvider.LockAndClear();
        }
    }

    public void OnSystemLockOrSuspend()
    {
        ClearFlyoutResumeState();
        _vaultMemory.OnSystemLockOrSuspend();
        WipeMetadata();
        _keePassProvider.LockAndClear();
        _clipboard.ClearIfStillOwned();
        StateChanged?.Invoke();
    }

    public void OnHeartbeatTick()
    {
        _ = _vaultMemory.CheckTimeoutExpired();
        _ = _clipboard.ClearIfExpired();
        lock (_gate)
        {
            if (_resumeState is not null && _clock() >= _resumeExpiresUtc)
            {
                ClearFlyoutResumeStateLocked();
            }
        }
    }

    public ShortcutStatus GetShortcutStatus() => AppIntegrationService.GetShortcutStatus();

    public bool TryCreateStartMenuAndDesktopShortcuts(out string message)
    {
        var before = AppIntegrationService.GetShortcutStatus();
        var (startOk, deskOk) = AppIntegrationService.CreateStartMenuAndDesktopShortcuts();
        if (startOk && deskOk)
        {
            message = (before.StartMenuExists && before.DesktopExists)
                ? "Shortcuts refreshed."
                : "Start Menu & Desktop shortcuts added.";
            SetToast(message);
            return true;
        }

        if (startOk || deskOk)
        {
            message = startOk
                ? "Start Menu added; Desktop shortcut failed."
                : "Desktop added; Start Menu shortcut failed.";
            SetToast(message);
            return true;
        }

        message = "Could not create shortcuts.";
        SetToast(message);
        return false;
    }

    public void OpenConfigFolderInExplorer()
    {
        try
        {
            ProcessHardening.EnsureUserOnlyDirectory(_configStore.DataDirectory);
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"\"{_configStore.DataDirectory}\"",
                UseShellExecute = true
            });
        }
        catch
        {
            // Ignore shell launch failures
        }
    }

    public void RequestCleanExit()
    {
        _vaultMemory.LockNow();
        WipeMetadata();
        _keePassProvider.LockAndClear();
        _clipboard.ClearIfStillOwned();
        RequestExit?.Invoke();
    }

    public void SetToast(string message)
    {
        lock (_gate)
        {
            _lastToastMessage = message;
            _toastExpiresUtc = DateTimeOffset.UtcNow.AddSeconds(3);
        }
        StateChanged?.Invoke();
    }

    private void WipeMetadata()
    {
        lock (_gate)
        {
            _metadataSnapshot?.Wipe();
            _metadataSnapshot = null;
        }
    }

    public void Dispose()
    {
        _keePassProvider.ExternalFileChanged -= OnKeePassExternalFileChanged;
        ClearFlyoutResumeState();
        WipeMetadata();
        _keePassProvider.Dispose();
        _vaultMemory.Dispose();
        _clipboard.ClearIfStillOwned();
    }
}
