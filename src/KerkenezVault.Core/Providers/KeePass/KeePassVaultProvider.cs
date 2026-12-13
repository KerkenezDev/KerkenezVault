using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using KerkenezVault.Core.Generators;
using KerkenezVault.Core.Security;

namespace KerkenezVault.Core.Providers.KeePass;

/// <summary>
/// Standalone local KeePass (.kdbx 4.x) provider implementing IVaultWritableProvider with
/// memory-safe Protected Value handling, atomic verified saves, and debounced FileSystemWatcher
/// conflict protection for Syncthing / Nextcloud / SMB workflows.
/// </summary>
public sealed class KeePassVaultProvider : IVaultWritableProvider, IDisposable
{
    private readonly Func<string> _databasePathProvider;
    private readonly Func<string?> _keyFilePathProvider;
    private readonly Func<bool> _includeRecycleBinProvider;
    private readonly Func<bool> _createBackupProvider;
    private readonly object _gate = new();

    private KdbxDatabase? _loadedDb;
    private string _loadedPath = string.Empty;
    private byte[] _loadedFileSha256 = Array.Empty<byte>();
    private byte[] _loadedKdfSerialized = Array.Empty<byte>();
    private DateTimeOffset _loadedLastWriteUtc;
    private ProtectedTransientSecret? _sessionCompositeKey32;
    private ProtectedTransientSecret? _sessionTransformedKey32;

    private FileSystemWatcher? _watcher;
    private Timer? _debounceTimer;
    private bool _savingInProgress;
    private long _ignoreWatcherUntilTick;
    private bool _externalChangeDetected;
    private bool _pendingSaveConflict;
    private bool _disposed;

    public KeePassVaultProvider(
        Func<string> databasePathProvider,
        Func<string?>? keyFilePathProvider = null,
        Func<bool>? includeRecycleBinProvider = null,
        Func<bool>? createBackupProvider = null)
    {
        _databasePathProvider = databasePathProvider ?? throw new ArgumentNullException(nameof(databasePathProvider));
        _keyFilePathProvider = keyFilePathProvider ?? (() => null);
        _includeRecycleBinProvider = includeRecycleBinProvider ?? (() => false);
        _createBackupProvider = createBackupProvider ?? (() => true);
    }

    public event Action? ExternalFileChanged;

    public VaultProviderKind Kind => VaultProviderKind.KeePass;
    public string DisplayName => "KeePass (.kdbx)";

    public bool HasExternalConflict
    {
        get { lock (_gate) return _externalChangeDetected; }
    }

    public bool HasPendingSaveConflict
    {
        get { lock (_gate) return _pendingSaveConflict; }
    }

    public byte[] LoadedFileSha256
    {
        get { lock (_gate) return _loadedFileSha256.ToArray(); }
    }

    public DateTimeOffset LoadedLastWriteUtc
    {
        get { lock (_gate) return _loadedLastWriteUtc; }
    }

    public VaultProviderStatus InspectStatus(bool includeSecureNotes = false)
    {
        string dbPath = _databasePathProvider();
        if (string.IsNullOrWhiteSpace(dbPath) || !File.Exists(dbPath))
        {
            return new VaultProviderStatus(
                Kind,
                DisplayName,
                false,
                string.IsNullOrWhiteSpace(dbPath) ? "No .kdbx file" : Path.GetFileName(dbPath),
                "Local .kdbx 4.x vault not created yet.",
                null,
                null,
                dbPath);
        }

        try
        {
            byte[] fileBytes = File.ReadAllBytes(dbPath);
            var (header, _) = Kdbx4Codec.ParseOuterHeader(fileBytes);
            int memMb = header.KdfParams.TryGetUInt64("M", out ulong mBytes) ? Math.Max(1, (int)(mBytes / (1024UL * 1024UL))) : 64;
            int iters = header.KdfParams.TryGetUInt64("I", out ulong iVal) ? (int)Math.Min(iVal, int.MaxValue) : 3;
            int par = header.KdfParams.TryGetUInt32("P", out uint pVal) ? (int)pVal : 2;
            string kdfName = IsArgon2d(header.KdfParams) ? "Argon2d" : "Argon2id";
            string cipherName = header.CipherKind == KdbxCipherKind.ChaCha20 ? "ChaCha20" : "AES-256";
            DateTimeOffset mtime = File.GetLastWriteTimeUtc(dbPath);

            return new VaultProviderStatus(
                Kind,
                DisplayName,
                true,
                Path.GetFileName(dbPath),
                $"KDBX 4.{header.VersionMinor} · {kdfName} + {cipherName}",
                new KdfParameters(BitwardenKdfType.Argon2id, iters, memMb, par),
                mtime,
                dbPath);
        }
        catch (Exception ex)
        {
            return new VaultProviderStatus(
                Kind,
                DisplayName,
                false,
                Path.GetFileName(dbPath),
                $"Invalid .kdbx: {ex.Message}",
                null,
                null,
                dbPath);
        }
    }

    public bool TryDeriveAndUnwrapUserKey(
        ReadOnlySpan<byte> masterPasswordUtf8,
        out SecretBuffer? userSymmetricKey64,
        out string errorMessage)
    {
        userSymmetricKey64 = null;
        string dbPath = _databasePathProvider();
        if (string.IsNullOrWhiteSpace(dbPath) || !File.Exists(dbPath))
        {
            errorMessage = "KeePass .kdbx file not found.";
            return false;
        }

        try
        {
            string? keyFilePath = _keyFilePathProvider();
            using var composite32 = KdbxKeyFileParser.ComputeCompositeKey(masterPasswordUtf8, keyFilePath);
            byte[] fileBytes = File.ReadAllBytes(dbPath);
            var (header, _) = Kdbx4Codec.ParseOuterHeader(fileBytes);
            using var transformed32 = Kdbx4Codec.DeriveTransformedKey(composite32.AsReadOnlySpan(), header.KdfParams);

            if (!Kdbx4Codec.VerifyFileIntegrity(fileBytes, transformed32.AsReadOnlySpan(), out string verifyErr))
            {
                errorMessage = verifyErr.Contains("HMAC", StringComparison.OrdinalIgnoreCase)
                    ? "Incorrect Master Password or Key File (or tampered .kdbx)."
                    : verifyErr;
                return false;
            }

            var key64 = new SecretBuffer(64, pinInRam: true);
            composite32.AsReadOnlySpan().CopyTo(key64.AsSpan()[..32]);
            transformed32.AsReadOnlySpan().CopyTo(key64.AsSpan().Slice(32, 32));
            userSymmetricKey64 = key64;
            errorMessage = string.Empty;
            return true;
        }
        catch (FileNotFoundException ex)
        {
            errorMessage = $"Key file not found: {ex.FileName}";
            return false;
        }
        catch (Exception ex)
        {
            errorMessage = ex.Message;
            return false;
        }
    }

    public bool TryVerifyMasterPassword(ReadOnlySpan<byte> masterPasswordUtf8, out string errorMessage)
    {
        if (TryDeriveAndUnwrapUserKey(masterPasswordUtf8, out var key, out errorMessage))
        {
            key?.Dispose();
            return true;
        }
        return false;
    }

    public SecretBuffer CreateNewDatabase(
        string targetPath,
        ReadOnlySpan<byte> masterPasswordUtf8,
        string? keyFilePath = null,
        string databaseName = "Local Vault",
        KdbxCreationOptions? options = null)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            throw new ArgumentException("Target .kdbx path is required.", nameof(targetPath));
        }

        using var db = Kdbx4Codec.CreateEmptyDatabase(databaseName, options);
        using var composite32 = KdbxKeyFileParser.ComputeCompositeKey(masterPasswordUtf8, keyFilePath);
        using var transformed32 = Kdbx4Codec.DeriveTransformedKey(composite32.AsReadOnlySpan(), db.OuterHeader.KdfParams);

        byte[] serialized = Kdbx4Codec.SerializeDatabase(db, transformed32.AsReadOnlySpan());
        var writeRes = KdbxAtomicFileWriter.WriteAndVerifyAtomic(
            targetPath,
            serialized,
            transformed32.AsReadOnlySpan(),
            createBackup: false,
            expectedOnDiskSha256: ReadOnlySpan<byte>.Empty,
            KdbxSaveConflictMode.ForceOverwrite);

        if (!writeRes.Succeeded)
        {
            throw new IOException(writeRes.Message);
        }

        var key64 = new SecretBuffer(64, pinInRam: true);
        composite32.AsReadOnlySpan().CopyTo(key64.AsSpan()[..32]);
        transformed32.AsReadOnlySpan().CopyTo(key64.AsSpan().Slice(32, 32));
        return key64;
    }

    public VaultMetadataSnapshot LoadMetadata(ReadOnlySpan<byte> userSymmetricKey64, bool includeSecureNotes = false)
    {
        if (userSymmetricKey64.Length != 64)
        {
            throw new ArgumentException("Invalid 64-byte vault key.", nameof(userSymmetricKey64));
        }

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var db = EnsureLoadedLocked(userSymmetricKey64);
            if (db is null)
            {
                return new VaultMetadataSnapshot(Array.Empty<VaultFolder>(), Array.Empty<VaultItemSummary>());
            }

            return BuildMetadataSnapshot(db, includeSecureNotes, _includeRecycleBinProvider());
        }
    }

    public SecretReadResult DecryptSecretField(
        string itemId,
        SecretFieldKind field,
        ReadOnlySpan<byte> userSymmetricKey64,
        DateTimeOffset? utcNow = null)
    {
        if (userSymmetricKey64.Length != 64)
        {
            return new SecretReadResult(false, null, 0, 0, "Invalid 64-byte vault key.");
        }

        lock (_gate)
        {
            if (_disposed) return new SecretReadResult(false, null, 0, 0, "Provider disposed.");
            var db = EnsureLoadedLocked(userSymmetricKey64);
            if (db is null) return new SecretReadResult(false, null, 0, 0, "KeePass database not loaded.");

            XElement? entry = FindEntryByUuid(db, itemId);
            if (entry is null)
            {
                return new SecretReadResult(false, null, 0, 0, "Entry not found.");
            }

            switch (field)
            {
                case SecretFieldKind.Username:
                    return ReadEntryFieldAsChars(db, entry, "UserName");
                case SecretFieldKind.Password:
                    return ReadEntryFieldAsChars(db, entry, "Password");
                case SecretFieldKind.Notes:
                    return ReadEntryFieldAsChars(db, entry, "Notes");
                case SecretFieldKind.TotpSeed:
                    return ReadTotpSeedAsChars(db, entry);
                case SecretFieldKind.TotpCode:
                    return ComputeEntryTotpCode(db, entry, utcNow ?? DateTimeOffset.UtcNow);
                default:
                    return new SecretReadResult(false, null, 0, 0, "Unsupported secret field.");
            }
        }
    }

    public Task<SyncResult> SyncAsync(CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            string path = _databasePathProvider();
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                return Task.FromResult(new SyncResult(false, false, DateTimeOffset.UtcNow, "Local .kdbx file not found."));
            }

            byte[] diskHash = KdbxAtomicFileWriter.ComputeFileSha256(path);
            bool changed = _loadedFileSha256.Length == 32 && !CryptographicOperations.FixedTimeEquals(diskHash, _loadedFileSha256);

            if (changed && _sessionCompositeKey32 is not null && _sessionTransformedKey32 is not null && !_pendingSaveConflict)
            {
                using var c32 = _sessionCompositeKey32.ExtractToSecretBuffer();
                using var t32 = _sessionTransformedKey32.ExtractToSecretBuffer();
                Span<byte> key64 = stackalloc byte[64];
                c32.AsReadOnlySpan().CopyTo(key64[..32]);
                t32.AsReadOnlySpan().CopyTo(key64.Slice(32, 32));
                try
                {
                    ReloadFromDiskLocked(key64);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(key64);
                }
                return Task.FromResult(new SyncResult(true, true, DateTimeOffset.UtcNow, "Reloaded updated .kdbx from disk."));
            }

            if (changed && _pendingSaveConflict)
            {
                return Task.FromResult(new SyncResult(false, true, DateTimeOffset.UtcNow, "External .kdbx conflict requires resolution."));
            }

            return Task.FromResult(new SyncResult(true, false, DateTimeOffset.UtcNow, "Local .kdbx is up to date."));
        }
    }

    public Task<VaultMutationResult> CreateItemAsync(
        VaultItemDraft draft,
        byte[] userSymmetricKey64,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(draft.Name))
        {
            return Task.FromResult(new VaultMutationResult(false, null, "Item name is required."));
        }

        lock (_gate)
        {
            var db = EnsureLoadedLocked(userSymmetricKey64);
            if (db is null) return Task.FromResult(new VaultMutationResult(false, null, "KeePass database not loaded."));

            XElement rootGroup = GetRootGroup(db) ?? throw new InvalidOperationException("KDBX Root/Group missing.");
            XElement targetGroup = (!string.IsNullOrWhiteSpace(draft.FolderId) ? FindGroupByUuid(db, draft.FolderId) : null) ?? rootGroup;

            string uuid = Kdbx4Codec.EncodeUuid(Guid.NewGuid());
            string nowB64 = Kdbx4Codec.EncodeKdbx4Time(DateTimeOffset.UtcNow);

            var entry = new XElement("Entry",
                new XElement("UUID", uuid),
                new XElement("IconID", "0"),
                new XElement("Tags", draft.Favorite ? "Favorite" : string.Empty),
                Kdbx4Codec.CreateTimesElement(nowB64));

            SetPlainStringElement(entry, "Title", draft.Name.Trim());
            SetPlainStringElement(entry, "UserName", draft.Username);
            SetPlainStringElement(entry, "URL", draft.PrimaryUri);
            SetProtectedCharBufferElement(db, entry, "Password", draft.PasswordChars);
            SetPlainCharBufferElement(entry, "Notes", draft.NotesChars);

            if (draft.TotpChars is not null && draft.TotpChars.CharLength > 0)
            {
                SetProtectedCharBufferElement(db, entry, "otp", draft.TotpChars);
            }

            SetCustomDataFlag(entry, "KerkenezVault.Favorite", draft.Favorite);
            SetCustomDataFlag(entry, "KerkenezVault.Reprompt", draft.Reprompt);

            targetGroup.Add(entry);

            var saveRes = SaveLocked(KdbxSaveConflictMode.AbortOnConflict);
            if (!saveRes.Succeeded)
            {
                return Task.FromResult(new VaultMutationResult(false, uuid, saveRes.Message, saveRes.ConflictDetected));
            }
            return Task.FromResult(new VaultMutationResult(true, uuid, "Entry saved to .kdbx."));
        }
    }

    public Task<VaultMutationResult> UpdateItemAsync(
        VaultItemDraft draft,
        byte[] userSymmetricKey64,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(draft.Id))
        {
            return Task.FromResult(new VaultMutationResult(false, null, "Item ID is required."));
        }

        lock (_gate)
        {
            var db = EnsureLoadedLocked(userSymmetricKey64);
            if (db is null) return Task.FromResult(new VaultMutationResult(false, null, "KeePass database not loaded."));

            XElement? entry = FindEntryByUuid(db, draft.Id);
            if (entry is null)
            {
                return Task.FromResult(new VaultMutationResult(false, null, "Entry not found in .kdbx."));
            }

            SnapshotEntryToHistory(db, entry);

            SetPlainStringElement(entry, "Title", draft.Name.Trim());
            SetPlainStringElement(entry, "UserName", draft.Username);
            SetPlainStringElement(entry, "URL", draft.PrimaryUri);
            SetProtectedCharBufferElement(db, entry, "Password", draft.PasswordChars);
            SetPlainCharBufferElement(entry, "Notes", draft.NotesChars);

            if (draft.TotpChars is not null && draft.TotpChars.CharLength > 0)
            {
                // Preserve KeePass 2.x TimeOtp-Secret-Base32 only if removing, otherwise standardize onto KeePassXC otp when edited
                RemoveEntryString(db, entry, "TimeOtp-Secret-Base32");
                RemoveEntryString(db, entry, "TimeOtp-Secret");
                SetProtectedCharBufferElement(db, entry, "otp", draft.TotpChars);
            }
            else
            {
                RemoveEntryString(db, entry, "otp");
                RemoveEntryString(db, entry, "TimeOtp-Secret-Base32");
                RemoveEntryString(db, entry, "TimeOtp-Secret");
            }

            UpdateFavoriteTag(entry, draft.Favorite);
            SetCustomDataFlag(entry, "KerkenezVault.Favorite", draft.Favorite);
            SetCustomDataFlag(entry, "KerkenezVault.Reprompt", draft.Reprompt);

            TouchModificationTime(entry);

            // Move folder if changed
            XElement rootGroup = GetRootGroup(db) ?? throw new InvalidOperationException("KDBX Root/Group missing.");
            XElement desiredParent = (!string.IsNullOrWhiteSpace(draft.FolderId) ? FindGroupByUuid(db, draft.FolderId) : null) ?? rootGroup;
            if (entry.Parent != desiredParent)
            {
                entry.Remove();
                desiredParent.Add(entry);
                TouchLocationChangedTime(entry);
            }

            var saveRes = SaveLocked(KdbxSaveConflictMode.AbortOnConflict);
            if (!saveRes.Succeeded)
            {
                return Task.FromResult(new VaultMutationResult(false, draft.Id, saveRes.Message, saveRes.ConflictDetected));
            }
            return Task.FromResult(new VaultMutationResult(true, draft.Id, "Entry updated in .kdbx."));
        }
    }

    public Task<VaultMutationResult> SoftDeleteItemAsync(string itemId, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            if (_loadedDb is null)
            {
                return Task.FromResult(new VaultMutationResult(false, null, "KeePass database not loaded."));
            }

            XElement? entry = FindEntryByUuid(_loadedDb, itemId);
            if (entry is null)
            {
                return Task.FromResult(new VaultMutationResult(false, null, "Entry not found."));
            }

            XElement? recycleGroup = GetOrCreateRecycleBinGroup(_loadedDb);
            if (recycleGroup is not null && entry.Parent != recycleGroup)
            {
                entry.Remove();
                recycleGroup.Add(entry);
                TouchLocationChangedTime(entry);
            }
            else
            {
                _loadedDb.RemoveProtectedValuesInSubtree(entry);
                entry.Remove();
            }

            var saveRes = SaveLocked(KdbxSaveConflictMode.AbortOnConflict);
            if (!saveRes.Succeeded)
            {
                return Task.FromResult(new VaultMutationResult(false, itemId, saveRes.Message, saveRes.ConflictDetected));
            }
            return Task.FromResult(new VaultMutationResult(true, itemId, "Entry moved to Recycle Bin."));
        }
    }

    public Task<VaultMutationResult> CreateFolderAsync(
        string folderName,
        byte[] userSymmetricKey64,
        CancellationToken cancellationToken = default)
    {
        string trimmed = folderName.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return Task.FromResult(new VaultMutationResult(false, null, "Folder name is required."));
        }

        lock (_gate)
        {
            var db = EnsureLoadedLocked(userSymmetricKey64);
            if (db is null) return Task.FromResult(new VaultMutationResult(false, null, "KeePass database not loaded."));

            XElement rootGroup = GetRootGroup(db) ?? throw new InvalidOperationException("KDBX Root/Group missing.");
            string uuid = Kdbx4Codec.EncodeUuid(Guid.NewGuid());
            string nowB64 = Kdbx4Codec.EncodeKdbx4Time(DateTimeOffset.UtcNow);

            var newGroup = new XElement("Group",
                new XElement("UUID", uuid),
                new XElement("Name", trimmed),
                new XElement("Notes", string.Empty),
                new XElement("IconID", "48"),
                Kdbx4Codec.CreateTimesElement(nowB64),
                new XElement("IsExpanded", "True"));

            rootGroup.Add(newGroup);

            var saveRes = SaveLocked(KdbxSaveConflictMode.AbortOnConflict);
            if (!saveRes.Succeeded)
            {
                return Task.FromResult(new VaultMutationResult(false, uuid, saveRes.Message, saveRes.ConflictDetected));
            }
            return Task.FromResult(new VaultMutationResult(true, uuid, $"Folder '{trimmed}' created."));
        }
    }

    public Task<VaultMutationResult> RenameFolderAsync(
        string folderId,
        string newName,
        byte[] userSymmetricKey64,
        CancellationToken cancellationToken = default)
    {
        string trimmed = newName.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return Task.FromResult(new VaultMutationResult(false, null, "Folder name is required."));
        }

        lock (_gate)
        {
            var db = EnsureLoadedLocked(userSymmetricKey64);
            if (db is null) return Task.FromResult(new VaultMutationResult(false, null, "KeePass database not loaded."));

            XElement? grp = FindGroupByUuid(db, folderId);
            if (grp is null)
            {
                return Task.FromResult(new VaultMutationResult(false, null, "Folder not found."));
            }

            SetElementText(grp, "Name", trimmed);
            TouchModificationTime(grp);

            var saveRes = SaveLocked(KdbxSaveConflictMode.AbortOnConflict);
            if (!saveRes.Succeeded)
            {
                return Task.FromResult(new VaultMutationResult(false, folderId, saveRes.Message, saveRes.ConflictDetected));
            }
            return Task.FromResult(new VaultMutationResult(true, folderId, $"Folder renamed to '{trimmed}'."));
        }
    }

    public bool ReloadFromDisk(ReadOnlySpan<byte> userSymmetricKey64)
    {
        lock (_gate)
        {
            return ReloadFromDiskLocked(userSymmetricKey64);
        }
    }

    public bool SaveLocalCopyAsConflictFile(ReadOnlySpan<byte> userSymmetricKey64, out string conflictPath, out string message)
    {
        lock (_gate)
        {
            conflictPath = string.Empty;
            if (_loadedDb is null)
            {
                message = "No loaded database in memory.";
                return false;
            }

            using var tKey = ResolveTransformedKeyLocked(userSymmetricKey64, _loadedDb.OuterHeader);
            string basePath = string.IsNullOrEmpty(_loadedPath) ? _databasePathProvider() : _loadedPath;
            conflictPath = KdbxAtomicFileWriter.BuildConflictFilePath(basePath, DateTimeOffset.UtcNow);
            byte[] bytes = Kdbx4Codec.SerializeDatabase(_loadedDb, tKey.AsReadOnlySpan());
            var writeRes = KdbxAtomicFileWriter.WriteAndVerifyAtomic(
                conflictPath,
                bytes,
                tKey.AsReadOnlySpan(),
                createBackup: false,
                expectedOnDiskSha256: ReadOnlySpan<byte>.Empty,
                KdbxSaveConflictMode.ForceOverwrite);

            if (!writeRes.Succeeded)
            {
                message = writeRes.Message;
                return false;
            }

            // Reload the external on-disk file as the active state now that local edits are preserved safely
            _ = ReloadFromDiskLocked(userSymmetricKey64);
            message = $"Saved conflict copy: {Path.GetFileName(conflictPath)}";
            return true;
        }
    }

    public VaultMutationResult ForceOverwriteSave(ReadOnlySpan<byte> userSymmetricKey64)
    {
        lock (_gate)
        {
            if (_loadedDb is null)
            {
                return new VaultMutationResult(false, null, "No loaded database in memory.");
            }
            UpdateSessionKeysLocked(userSymmetricKey64, _loadedDb.OuterHeader);
            var res = SaveLocked(KdbxSaveConflictMode.ForceOverwrite);
            return new VaultMutationResult(res.Succeeded, null, res.Message, res.ConflictDetected);
        }
    }

    public void LockAndClear()
    {
        lock (_gate)
        {
            StopWatcherLocked();
            _loadedDb?.Dispose();
            _loadedDb = null;
            _loadedPath = string.Empty;
            _loadedFileSha256 = Array.Empty<byte>();
            _loadedKdfSerialized = Array.Empty<byte>();
            _loadedLastWriteUtc = default;
            _sessionCompositeKey32?.Dispose();
            _sessionCompositeKey32 = null;
            _sessionTransformedKey32?.Dispose();
            _sessionTransformedKey32 = null;
            _externalChangeDetected = false;
            _pendingSaveConflict = false;
        }
    }

    private KdbxDatabase? EnsureLoadedLocked(ReadOnlySpan<byte> userSymmetricKey64)
    {
        string dbPath = _databasePathProvider();
        if (string.IsNullOrWhiteSpace(dbPath) || !File.Exists(dbPath))
        {
            return null;
        }

        if (_loadedDb is not null && string.Equals(_loadedPath, dbPath, StringComparison.OrdinalIgnoreCase))
        {
            UpdateSessionKeysLocked(userSymmetricKey64, _loadedDb.OuterHeader);
            return _loadedDb;
        }

        ReloadFromDiskLocked(userSymmetricKey64);
        return _loadedDb;
    }

    private bool ReloadFromDiskLocked(ReadOnlySpan<byte> userSymmetricKey64)
    {
        string dbPath = _databasePathProvider();
        if (string.IsNullOrWhiteSpace(dbPath) || !File.Exists(dbPath))
        {
            return false;
        }

        byte[] fileBytes = File.ReadAllBytes(dbPath);
        var (header, _) = Kdbx4Codec.ParseOuterHeader(fileBytes);
        byte[] kdfBytes = header.KdfParams.Serialize();

        using var tKey = ResolveTransformedKeyForHeader(userSymmetricKey64, header, kdfBytes);
        var newDb = Kdbx4Codec.ReadDatabase(fileBytes, tKey.AsReadOnlySpan());

        _loadedDb?.Dispose();
        _loadedDb = newDb;
        _loadedPath = dbPath;
        _loadedFileSha256 = SHA256.HashData(fileBytes);
        _loadedKdfSerialized = kdfBytes;
        _loadedLastWriteUtc = File.GetLastWriteTimeUtc(dbPath);
        _externalChangeDetected = false;
        _pendingSaveConflict = false;

        _sessionCompositeKey32?.Dispose();
        _sessionCompositeKey32 = new ProtectedTransientSecret(userSymmetricKey64[..32]);
        _sessionTransformedKey32?.Dispose();
        _sessionTransformedKey32 = new ProtectedTransientSecret(tKey.AsReadOnlySpan());

        StartWatcherLocked(dbPath);
        return true;
    }

    private void UpdateSessionKeysLocked(ReadOnlySpan<byte> userSymmetricKey64, KdbxOuterHeader header)
    {
        byte[] kdfBytes = header.KdfParams.Serialize();
        if (_sessionTransformedKey32 is null || !_loadedKdfSerialized.AsSpan().SequenceEqual(kdfBytes))
        {
            using var tKey = ResolveTransformedKeyForHeader(userSymmetricKey64, header, kdfBytes);
            _loadedKdfSerialized = kdfBytes;
            _sessionCompositeKey32?.Dispose();
            _sessionCompositeKey32 = new ProtectedTransientSecret(userSymmetricKey64[..32]);
            _sessionTransformedKey32?.Dispose();
            _sessionTransformedKey32 = new ProtectedTransientSecret(tKey.AsReadOnlySpan());
        }
    }

    private SecretBuffer ResolveTransformedKeyLocked(ReadOnlySpan<byte> userSymmetricKey64, KdbxOuterHeader header)
    {
        byte[] kdfBytes = header.KdfParams.Serialize();
        return ResolveTransformedKeyForHeader(userSymmetricKey64, header, kdfBytes);
    }

    private SecretBuffer ResolveTransformedKeyForHeader(ReadOnlySpan<byte> userSymmetricKey64, KdbxOuterHeader header, byte[] kdfBytes)
    {
        if (_loadedKdfSerialized.Length > 0 && _loadedKdfSerialized.AsSpan().SequenceEqual(kdfBytes))
        {
            return SecretBuffer.FromBytes(userSymmetricKey64.Slice(32, 32), pinInRam: true);
        }
        return Kdbx4Codec.DeriveTransformedKey(userSymmetricKey64[..32], header.KdfParams);
    }

    private KdbxAtomicWriteResult SaveLocked(KdbxSaveConflictMode conflictMode)
    {
        if (_loadedDb is null || _sessionTransformedKey32 is null)
        {
            return new KdbxAtomicWriteResult(false, false, Array.Empty<byte>(), default, "Database not loaded.");
        }

        string path = string.IsNullOrEmpty(_loadedPath) ? _databasePathProvider() : _loadedPath;
        using var tKey = _sessionTransformedKey32.ExtractToSecretBuffer();
        byte[] serialized = Kdbx4Codec.SerializeDatabase(_loadedDb, tKey.AsReadOnlySpan());

        _savingInProgress = true;
        _ignoreWatcherUntilTick = Environment.TickCount64 + 600;
        try
        {
            var res = KdbxAtomicFileWriter.WriteAndVerifyAtomic(
                path,
                serialized,
                tKey.AsReadOnlySpan(),
                _createBackupProvider(),
                _loadedFileSha256,
                conflictMode);

            if (res.ConflictDetected)
            {
                _externalChangeDetected = true;
                _pendingSaveConflict = true;
                ExternalFileChanged?.Invoke();
            }
            else if (res.Succeeded)
            {
                _loadedFileSha256 = res.NewFileSha256;
                _loadedLastWriteUtc = res.NewLastWriteUtc;
                _externalChangeDetected = false;
                _pendingSaveConflict = false;
            }
            return res;
        }
        finally
        {
            _ignoreWatcherUntilTick = Environment.TickCount64 + 600;
            _savingInProgress = false;
        }
    }

    private void StartWatcherLocked(string dbPath)
    {
        StopWatcherLocked();
        string? dir = Path.GetDirectoryName(dbPath);
        string fileName = Path.GetFileName(dbPath);
        if (string.IsNullOrEmpty(dir) || string.IsNullOrEmpty(fileName) || !Directory.Exists(dir))
        {
            return;
        }

        try
        {
            _debounceTimer = new Timer(_ => CheckExternalModificationDebounced(), null, Timeout.Infinite, Timeout.Infinite);
            var watcher = new FileSystemWatcher(dir, fileName)
            {
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.CreationTime,
                IncludeSubdirectories = false,
                EnableRaisingEvents = true
            };
            watcher.Changed += OnWatcherEvent;
            watcher.Created += OnWatcherEvent;
            watcher.Renamed += OnWatcherEvent;
            _watcher = watcher;
        }
        catch
        {
            StopWatcherLocked();
        }
    }

    private void StopWatcherLocked()
    {
        if (_watcher is not null)
        {
            _watcher.EnableRaisingEvents = false;
            _watcher.Changed -= OnWatcherEvent;
            _watcher.Created -= OnWatcherEvent;
            _watcher.Renamed -= OnWatcherEvent;
            _watcher.Dispose();
            _watcher = null;
        }
        _debounceTimer?.Dispose();
        _debounceTimer = null;
    }

    private void OnWatcherEvent(object sender, FileSystemEventArgs e)
    {
        lock (_gate)
        {
            if (_disposed || _loadedDb is null || _savingInProgress) return;
            if (Environment.TickCount64 < _ignoreWatcherUntilTick) return;
            try
            {
                _debounceTimer?.Change(300, Timeout.Infinite);
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private void CheckExternalModificationDebounced()
    {
        bool changed = false;
        lock (_gate)
        {
            if (_disposed || _loadedDb is null || _savingInProgress || string.IsNullOrEmpty(_loadedPath)) return;
            if (!File.Exists(_loadedPath)) return;

            try
            {
                byte[] diskHash = KdbxAtomicFileWriter.ComputeFileSha256(_loadedPath);
                if (_loadedFileSha256.Length == 32 && !CryptographicOperations.FixedTimeEquals(diskHash, _loadedFileSha256))
                {
                    _externalChangeDetected = true;
                    changed = true;
                }
            }
            catch
            {
                // File may still be mid-sync; next event will re-check
            }
        }

        if (changed)
        {
            ExternalFileChanged?.Invoke();
        }
    }

    private static VaultMetadataSnapshot BuildMetadataSnapshot(KdbxDatabase db, bool includeSecureNotes, bool includeRecycleBin)
    {
        var folders = new List<VaultFolder>();
        var items = new List<VaultItemSummary>();

        XElement? rootGroup = GetRootGroup(db);
        if (rootGroup is null)
        {
            return new VaultMetadataSnapshot(folders, items);
        }

        string? recycleUuid = null;
        var meta = db.XmlDoc.Root?.Element("Meta");
        bool recycleEnabled = !string.Equals(meta?.Element("RecycleBinEnabled")?.Value?.Trim(), "False", StringComparison.OrdinalIgnoreCase);
        if (recycleEnabled)
        {
            recycleUuid = meta?.Element("RecycleBinUUID")?.Value?.Trim();
            if (string.IsNullOrEmpty(recycleUuid) || IsZeroUuid(recycleUuid))
            {
                recycleUuid = null;
            }
        }

        void WalkGroup(XElement group, string parentPath, bool isRootLevel, bool insideRecycle)
        {
            string grpUuid = group.Element("UUID")?.Value?.Trim() ?? string.Empty;
            string grpName = group.Element("Name")?.Value?.Trim() ?? "Group";
            bool isRecycle = insideRecycle || (recycleUuid is not null && string.Equals(grpUuid, recycleUuid, StringComparison.Ordinal));
            if (isRecycle && !includeRecycleBin)
            {
                return;
            }

            string currentPath = isRootLevel
                ? string.Empty
                : (string.IsNullOrEmpty(parentPath) ? grpName : $"{parentPath} / {grpName}");

            if (!isRootLevel && !string.IsNullOrEmpty(grpUuid))
            {
                folders.Add(new VaultFolder(grpUuid, currentPath));
            }

            foreach (var entry in group.Elements("Entry"))
            {
                var summary = MapEntryToSummary(db, entry, isRootLevel ? null : grpUuid, includeSecureNotes);
                if (summary is not null)
                {
                    items.Add(summary);
                }
            }

            foreach (var childGroup in group.Elements("Group"))
            {
                WalkGroup(childGroup, currentPath, isRootLevel: false, insideRecycle: isRecycle);
            }
        }

        WalkGroup(rootGroup, string.Empty, isRootLevel: true, insideRecycle: false);
        return new VaultMetadataSnapshot(folders, items);
    }

    private static VaultItemSummary? MapEntryToSummary(KdbxDatabase db, XElement entry, string? folderId, bool includeSecureNotes)
    {
        string id = entry.Element("UUID")?.Value?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(id)) return null;

        string title = GetPlainEntryString(entry, "Title");
        string username = GetPlainEntryString(entry, "UserName");
        string url = GetPlainEntryString(entry, "URL");
        bool hasNotes = HasNonEmptyEntryField(db, entry, "Notes");
        bool hasPassword = HasNonEmptyEntryField(db, entry, "Password");
        bool hasTotp = HasNonEmptyEntryField(db, entry, "otp") ||
                       HasNonEmptyEntryField(db, entry, "TimeOtp-Secret-Base32") ||
                       HasNonEmptyEntryField(db, entry, "TimeOtp-Secret");

        bool isSecureNote = string.IsNullOrEmpty(username) && !hasPassword && string.IsNullOrEmpty(url) && hasNotes;
        if (isSecureNote && !includeSecureNotes)
        {
            return null;
        }

        string tags = entry.Element("Tags")?.Value ?? string.Empty;
        bool favorite = HasTag(tags, "Favorite") || GetCustomDataFlag(entry, "KerkenezVault.Favorite");
        bool reprompt = GetCustomDataFlag(entry, "KerkenezVault.Reprompt");

        IReadOnlyList<string> uris = string.IsNullOrWhiteSpace(url) ? Array.Empty<string>() : [url];

        return new VaultItemSummary
        {
            Id = id,
            FolderId = folderId,
            Name = string.IsNullOrWhiteSpace(title) ? "(Untitled)" : title,
            Username = username,
            PrimaryUri = url,
            Uris = uris,
            HasPassword = hasPassword,
            HasTotp = hasTotp,
            Favorite = favorite,
            Reprompt = reprompt,
            IsSecureNote = isSecureNote,
            OrgKeyMissing = false
        };
    }

    private static SecretReadResult ReadEntryFieldAsChars(KdbxDatabase db, XElement entry, string keyName)
    {
        using var utf8 = TryExtractEntryFieldUtf8(db, entry, keyName);
        if (utf8 is null || utf8.ByteLength == 0)
        {
            return new SecretReadResult(false, null, 0, 0, $"{keyName} is empty.");
        }

        var chars = Utf8BufferToCharBuffer(utf8);
        return new SecretReadResult(true, chars, 0, 0, string.Empty);
    }

    private static SecretReadResult ReadTotpSeedAsChars(KdbxDatabase db, XElement entry)
    {
        using var otp = TryExtractEntryFieldUtf8(db, entry, "otp");
        if (otp is not null && otp.ByteLength > 0)
        {
            return new SecretReadResult(true, Utf8BufferToCharBuffer(otp), 0, 0, string.Empty);
        }

        using var timeOtp = TryExtractEntryFieldUtf8(db, entry, "TimeOtp-Secret-Base32");
        if (timeOtp is not null && timeOtp.ByteLength > 0)
        {
            return new SecretReadResult(true, Utf8BufferToCharBuffer(timeOtp), 0, 0, string.Empty);
        }

        return new SecretReadResult(false, null, 0, 0, "No TOTP secret on this entry.");
    }

    private static SecretReadResult ComputeEntryTotpCode(KdbxDatabase db, XElement entry, DateTimeOffset utcNow)
    {
        // 1. KeePassXC 'otp' attribute (otpauth://totp/... or raw Base32)
        using var otpUtf8 = TryExtractEntryFieldUtf8(db, entry, "otp");
        if (otpUtf8 is not null && otpUtf8.ByteLength > 0)
        {
            using var otpChars = Utf8BufferToCharBuffer(otpUtf8);
            if (TotpGenerator.TryParseInput(otpChars.AsReadOnlyCharSpan(), out var rawSeed, out var parsedParams, out string err) && rawSeed is not null)
            {
                using (rawSeed)
                {
                    return ComputeCodeBuffer(rawSeed.AsReadOnlySpan(), parsedParams, utcNow);
                }
            }
            return new SecretReadResult(false, null, 0, 0, err);
        }

        // 2. KeePass 2.x TimeOtp-Secret-Base32 + TimeOtp-Length + TimeOtp-Period + TimeOtp-Algorithm
        using var b32Utf8 = TryExtractEntryFieldUtf8(db, entry, "TimeOtp-Secret-Base32");
        if (b32Utf8 is not null && b32Utf8.ByteLength > 0)
        {
            using var b32Chars = Utf8BufferToCharBuffer(b32Utf8);
            if (!TotpGenerator.TryDecodeBase32(b32Chars.AsReadOnlyCharSpan(), out var rawSeed) || rawSeed is null)
            {
                return new SecretReadResult(false, null, 0, 0, "Invalid TimeOtp-Secret-Base32 value.");
            }

            using (rawSeed)
            {
                int digits = int.TryParse(GetPlainOrProtectedString(db, entry, "TimeOtp-Length"), out int d) && d is >= 6 and <= 8 ? d : 6;
                int period = int.TryParse(GetPlainOrProtectedString(db, entry, "TimeOtp-Period"), out int p) && p > 0 && p <= 300 ? p : 30;
                string algText = GetPlainOrProtectedString(db, entry, "TimeOtp-Algorithm");
                var alg = algText.Contains("256", StringComparison.OrdinalIgnoreCase)
                    ? TotpAlgorithm.Sha256
                    : (algText.Contains("512", StringComparison.OrdinalIgnoreCase) ? TotpAlgorithm.Sha512 : TotpAlgorithm.Sha1);

                return ComputeCodeBuffer(rawSeed.AsReadOnlySpan(), new TotpParameters(digits, period, alg), utcNow);
            }
        }

        // 3. KeePass 2.x TimeOtp-Secret (UTF-8 / raw)
        using var rawOtpUtf8 = TryExtractEntryFieldUtf8(db, entry, "TimeOtp-Secret");
        if (rawOtpUtf8 is not null && rawOtpUtf8.ByteLength > 0)
        {
            return ComputeCodeBuffer(rawOtpUtf8.AsReadOnlySpan(), new TotpParameters(), utcNow);
        }

        return new SecretReadResult(false, null, 0, 0, "No TOTP configured for this entry.");
    }

    private static SecretReadResult ComputeCodeBuffer(ReadOnlySpan<byte> rawSecret, TotpParameters parameters, DateTimeOffset utcNow)
    {
        Span<char> code = stackalloc char[8];
        try
        {
            int len = TotpGenerator.ComputeCode(rawSecret, parameters, utcNow, code, out int rem, out double prog);
            var outBuf = SecretBuffer.FromChars(code[..len], pinInRam: true);
            return new SecretReadResult(true, outBuf, rem, prog, string.Empty);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(code));
        }
    }

    private static SecretBuffer? TryExtractEntryFieldUtf8(KdbxDatabase db, XElement entry, string keyName)
    {
        var valEl = FindEntryStringValueElement(entry, keyName);
        if (valEl is null) return null;
        if (KdbxDatabase.IsProtectedElement(valEl))
        {
            return db.ExtractProtectedValue(valEl);
        }
        string text = valEl.Value;
        if (string.IsNullOrEmpty(text)) return null;
        return SecretBuffer.FromBytes(Encoding.UTF8.GetBytes(text), pinInRam: true);
    }

    private static string GetPlainOrProtectedString(KdbxDatabase db, XElement entry, string keyName)
    {
        using var buf = TryExtractEntryFieldUtf8(db, entry, keyName);
        return buf is null || buf.ByteLength == 0 ? string.Empty : Encoding.UTF8.GetString(buf.AsReadOnlySpan());
    }

    private static SecretBuffer Utf8BufferToCharBuffer(SecretBuffer utf8)
    {
        int charCount = Encoding.UTF8.GetCharCount(utf8.AsReadOnlySpan());
        var charBuf = new SecretBuffer(charCount * sizeof(char), pinInRam: true);
        Encoding.UTF8.GetChars(utf8.AsReadOnlySpan(), charBuf.AsCharSpan());
        return charBuf;
    }

    private static string GetPlainEntryString(XElement entry, string keyName)
    {
        var valEl = FindEntryStringValueElement(entry, keyName);
        if (valEl is null || KdbxDatabase.IsProtectedElement(valEl)) return string.Empty;
        return valEl.Value;
    }

    private static bool HasNonEmptyEntryField(KdbxDatabase db, XElement entry, string keyName)
    {
        var valEl = FindEntryStringValueElement(entry, keyName);
        if (valEl is null) return false;
        if (KdbxDatabase.IsProtectedElement(valEl))
        {
            using var buf = db.ExtractProtectedValue(valEl);
            return buf is not null && buf.ByteLength > 0;
        }
        return !string.IsNullOrEmpty(valEl.Value);
    }

    private static XElement? FindEntryStringValueElement(XElement entry, string keyName)
    {
        foreach (var str in entry.Elements("String"))
        {
            if (string.Equals(str.Element("Key")?.Value, keyName, StringComparison.Ordinal))
            {
                return str.Element("Value");
            }
        }
        return null;
    }

    private static void SetPlainStringElement(XElement entry, string keyName, string value)
    {
        foreach (var str in entry.Elements("String"))
        {
            if (string.Equals(str.Element("Key")?.Value, keyName, StringComparison.Ordinal))
            {
                var v = str.Element("Value");
                if (v is null)
                {
                    str.Add(new XElement("Value", value));
                }
                else
                {
                    v.Attribute("Protected")?.Remove();
                    v.Value = value;
                }
                return;
            }
        }

        entry.Add(new XElement("String",
            new XElement("Key", keyName),
            new XElement("Value", value)));
    }

    private static void SetPlainCharBufferElement(XElement entry, string keyName, SecretBuffer? chars)
    {
        string val = chars is not null && chars.CharLength > 0 ? new string(chars.AsReadOnlyCharSpan()) : string.Empty;
        SetPlainStringElement(entry, keyName, val);
    }

    private static void SetProtectedCharBufferElement(KdbxDatabase db, XElement entry, string keyName, SecretBuffer? chars)
    {
        XElement? valEl = FindEntryStringValueElement(entry, keyName);
        if (valEl is null)
        {
            valEl = new XElement("Value", new XAttribute("Protected", "True"));
            entry.Add(new XElement("String", new XElement("Key", keyName), valEl));
        }

        if (chars is null || chars.CharLength == 0)
        {
            db.SetProtectedValue(valEl, ReadOnlySpan<byte>.Empty);
            return;
        }

        ReadOnlySpan<char> charSpan = chars.AsReadOnlyCharSpan();
        int maxUtf8 = Encoding.UTF8.GetMaxByteCount(charSpan.Length);
        using var utf8 = new SecretBuffer(maxUtf8, pinInRam: true);
        int written = Encoding.UTF8.GetBytes(charSpan, utf8.AsSpan());
        db.SetProtectedValue(valEl, utf8.AsReadOnlySpan()[..written]);
    }

    private static void RemoveEntryString(KdbxDatabase db, XElement entry, string keyName)
    {
        var str = entry.Elements("String").FirstOrDefault(s => string.Equals(s.Element("Key")?.Value, keyName, StringComparison.Ordinal));
        if (str is not null)
        {
            db.RemoveProtectedValuesInSubtree(str);
            str.Remove();
        }
    }

    private static void SnapshotEntryToHistory(KdbxDatabase db, XElement entry)
    {
        var historyEl = entry.Element("History");
        if (historyEl is null)
        {
            historyEl = new XElement("History");
            entry.Add(historyEl);
        }

        var snapshot = new XElement(entry);
        snapshot.Element("History")?.Remove();
        db.CloneProtectedValuesForElements(entry, snapshot);
        historyEl.Add(snapshot);

        // Enforce Meta/HistoryMaxItems (default 10)
        int maxItems = int.TryParse(db.XmlDoc.Root?.Element("Meta")?.Element("HistoryMaxItems")?.Value, out int m) && m > 0 ? m : 10;
        var histEntries = historyEl.Elements("Entry").ToList();
        while (histEntries.Count > maxItems)
        {
            var oldest = histEntries[0];
            db.RemoveProtectedValuesInSubtree(oldest);
            oldest.Remove();
            histEntries.RemoveAt(0);
        }
    }

    private static void TouchModificationTime(XElement element)
    {
        var times = element.Element("Times");
        if (times is null)
        {
            times = Kdbx4Codec.CreateTimesElement(Kdbx4Codec.EncodeKdbx4Time(DateTimeOffset.UtcNow));
            element.Add(times);
            return;
        }
        string nowB64 = Kdbx4Codec.EncodeKdbx4Time(DateTimeOffset.UtcNow);
        SetElementText(times, "LastModificationTime", nowB64);
        SetElementText(times, "LastAccessTime", nowB64);
    }

    private static void TouchLocationChangedTime(XElement element)
    {
        var times = element.Element("Times");
        if (times is not null)
        {
            SetElementText(times, "LocationChanged", Kdbx4Codec.EncodeKdbx4Time(DateTimeOffset.UtcNow));
        }
    }

    private static void SetElementText(XElement parent, string name, string value)
    {
        var el = parent.Element(name);
        if (el is null) parent.Add(new XElement(name, value));
        else el.Value = value;
    }

    private static bool HasTag(string tagsText, string tag)
    {
        if (string.IsNullOrWhiteSpace(tagsText)) return false;
        foreach (string part in tagsText.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (string.Equals(part, tag, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private static void UpdateFavoriteTag(XElement entry, bool favorite)
    {
        var tagsEl = entry.Element("Tags");
        var list = (tagsEl?.Value ?? string.Empty)
            .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(t => !string.Equals(t, "Favorite", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (favorite) list.Add("Favorite");
        SetElementText(entry, "Tags", string.Join(", ", list));
    }

    private static bool GetCustomDataFlag(XElement entry, string key)
    {
        var cd = entry.Element("CustomData");
        if (cd is null) return false;
        foreach (var item in cd.Elements("Item"))
        {
            if (string.Equals(item.Element("Key")?.Value, key, StringComparison.Ordinal))
            {
                return string.Equals(item.Element("Value")?.Value, "true", StringComparison.OrdinalIgnoreCase);
            }
        }
        return false;
    }

    private static void SetCustomDataFlag(XElement entry, string key, bool value)
    {
        var cd = entry.Element("CustomData");
        if (!value)
        {
            cd?.Elements("Item")
                .Where(i => string.Equals(i.Element("Key")?.Value, key, StringComparison.Ordinal))
                .Remove();
            return;
        }

        if (cd is null)
        {
            cd = new XElement("CustomData");
            entry.Add(cd);
        }

        var existing = cd.Elements("Item").FirstOrDefault(i => string.Equals(i.Element("Key")?.Value, key, StringComparison.Ordinal));
        if (existing is null)
        {
            cd.Add(new XElement("Item", new XElement("Key", key), new XElement("Value", "true")));
        }
        else
        {
            SetElementText(existing, "Value", "true");
        }
    }

    private static XElement? GetRootGroup(KdbxDatabase db) => db.XmlDoc.Root?.Element("Root")?.Element("Group");

    private static XElement? FindGroupByUuid(KdbxDatabase db, string uuid) =>
        db.XmlDoc.Root?.Element("Root")?
            .Descendants("Group")
            .FirstOrDefault(g => string.Equals(g.Element("UUID")?.Value?.Trim(), uuid, StringComparison.Ordinal));

    private static XElement? FindEntryByUuid(KdbxDatabase db, string uuid) =>
        db.XmlDoc.Root?.Element("Root")?
            .Descendants("Group")
            .SelectMany(g => g.Elements("Entry"))
            .FirstOrDefault(e => string.Equals(e.Element("UUID")?.Value?.Trim(), uuid, StringComparison.Ordinal));

    private static XElement? GetOrCreateRecycleBinGroup(KdbxDatabase db)
    {
        var meta = db.XmlDoc.Root?.Element("Meta");
        if (meta is null) return null;
        if (string.Equals(meta.Element("RecycleBinEnabled")?.Value?.Trim(), "False", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string? recycleUuid = meta.Element("RecycleBinUUID")?.Value?.Trim();
        if (!string.IsNullOrEmpty(recycleUuid) && !IsZeroUuid(recycleUuid))
        {
            var existing = FindGroupByUuid(db, recycleUuid);
            if (existing is not null) return existing;
        }

        var rootGroup = GetRootGroup(db);
        if (rootGroup is null) return null;

        string newUuid = Kdbx4Codec.EncodeUuid(Guid.NewGuid());
        string nowB64 = Kdbx4Codec.EncodeKdbx4Time(DateTimeOffset.UtcNow);
        var recycleGroup = new XElement("Group",
            new XElement("UUID", newUuid),
            new XElement("Name", "Recycle Bin"),
            new XElement("Notes", string.Empty),
            new XElement("IconID", "43"),
            Kdbx4Codec.CreateTimesElement(nowB64),
            new XElement("IsExpanded", "False"),
            new XElement("EnableAutoType", "False"),
            new XElement("EnableSearching", "False"));
        rootGroup.Add(recycleGroup);

        SetElementText(meta, "RecycleBinEnabled", "True");
        SetElementText(meta, "RecycleBinUUID", newUuid);
        SetElementText(meta, "RecycleBinChanged", nowB64);
        return recycleGroup;
    }

    private static bool IsZeroUuid(string b64)
    {
        try
        {
            byte[] raw = Convert.FromBase64String(b64);
            return raw.All(b => b == 0);
        }
        catch
        {
            return false;
        }
    }

    private static bool IsArgon2d(KdbxVariantDictionary kdf)
    {
        if (kdf.TryGetBytes("$UUID", out byte[] uuid) && uuid.Length == 16)
        {
            return uuid[0] == 0xEF && uuid[1] == 0x63;
        }
        return false;
    }

    public void Dispose()
    {
        LockAndClear();
        lock (_gate)
        {
            _disposed = true;
        }
    }
}
