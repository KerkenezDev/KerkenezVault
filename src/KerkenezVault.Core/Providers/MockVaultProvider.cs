using System.Security.Cryptography;
using KerkenezVault.Core.Generators;
using KerkenezVault.Core.Security;

namespace KerkenezVault.Core.Providers;

/// <summary>
/// Deterministic in-memory mock provider supporting full CRUD + folder mutations for Phase 1–3 UI &amp; tests.
/// </summary>
public sealed class MockVaultProvider : IVaultWritableProvider
{
    private const string SampleTotpSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    private readonly byte[] _expectedKey64;
    private readonly object _gate = new();
    private readonly List<VaultFolder> _folders =
    [
        new("f-work", "Work & Infra"),
        new("f-dev", "Developer"),
        new("f-finance", "Personal")
    ];
    private readonly List<MockEntry> _entries;
    private DateTimeOffset? _lastSyncedUtc;

    private sealed class MockEntry
    {
        public required string Id { get; init; }
        public string? FolderId { get; set; }
        public required string Name { get; set; }
        public string Username { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
        public string Totp { get; set; } = string.Empty;
        public string PrimaryUri { get; set; } = string.Empty;
        public string Notes { get; set; } = string.Empty;
        public bool Favorite { get; set; }
        public bool Reprompt { get; set; }
        public bool IsSecureNote { get; init; }
    }

    public MockVaultProvider()
    {
        _expectedKey64 = new byte[64];
        for (int i = 0; i < 64; i++)
        {
            _expectedKey64[i] = (byte)(i + 1);
        }

        _entries =
        [
            new MockEntry { Id = "mock-1", FolderId = "f-dev", Name = "GitHub", Username = "ismail@kerkenez.dev", Password = "Mock-Gh!94xLp#2026", Totp = SampleTotpSeed, PrimaryUri = "https://github.com", Favorite = true },
            new MockEntry { Id = "mock-2", FolderId = "f-work", Name = "Proxmox Homelab", Username = "root@pam", Password = "Mock-Pve$82zQw!99", Totp = SampleTotpSeed, PrimaryUri = "https://10.0.0.10:8006", Favorite = true },
            new MockEntry { Id = "mock-3", FolderId = "f-work", Name = "Vaultwarden Admin", Username = "admin@vault.local", Password = "Mock-Admin!Reprompt#77", PrimaryUri = "https://vault.local/admin", Reprompt = true },
            new MockEntry { Id = "mock-4", FolderId = "f-finance", Name = "Steam Desktop", Username = "kerkenez_user", Password = "Mock-Steam!55kM", Totp = SampleTotpSeed, PrimaryUri = "steam://store" },
            new MockEntry { Id = "mock-5", FolderId = null, Name = "Router SSH", Username = "admin", Password = "Mock-Router#Ssh42", PrimaryUri = "ssh://192.168.1.1" },
            new MockEntry { Id = "mock-note-1", FolderId = "f-finance", Name = "Recovery Backup Codes", Notes = "Mock recovery note", IsSecureNote = true }
        ];
    }

    public VaultProviderKind Kind => VaultProviderKind.Mock;
    public string DisplayName => "Demo Vault";

    public VaultProviderStatus InspectStatus(bool includeSecureNotes = false) => new(
        Kind,
        DisplayName,
        IsConfigured: true,
        AccountLabel: "demo@kerkenez.local",
        StatusMessage: "Mock provider ready (demo password: 'demo').",
        KdfParameters: new KdfParameters(BitwardenKdfType.Pbkdf2Sha256, 1000),
        LastSyncedUtc: _lastSyncedUtc,
        DataSourcePath: "in-memory://mock");

    public bool TryDeriveAndUnwrapUserKey(
        ReadOnlySpan<byte> masterPasswordUtf8,
        out SecretBuffer? userSymmetricKey64,
        out string errorMessage)
    {
        if (!TryVerifyMasterPassword(masterPasswordUtf8, out errorMessage))
        {
            userSymmetricKey64 = null;
            return false;
        }
        userSymmetricKey64 = SecretBuffer.FromBytes(_expectedKey64, pinInRam: true);
        return true;
    }

    public bool TryVerifyMasterPassword(ReadOnlySpan<byte> masterPasswordUtf8, out string errorMessage)
    {
        if (CryptographicOperations.FixedTimeEquals(masterPasswordUtf8, "demo"u8))
        {
            errorMessage = string.Empty;
            return true;
        }
        errorMessage = "Invalid demo master password (use 'demo').";
        return false;
    }

    public VaultMetadataSnapshot LoadMetadata(ReadOnlySpan<byte> userSymmetricKey64, bool includeSecureNotes = false)
    {
        if (userSymmetricKey64.Length != 64)
        {
            throw new ArgumentException("Invalid user symmetric key length.", nameof(userSymmetricKey64));
        }

        lock (_gate)
        {
            var folders = _folders.ToArray();
            var items = new List<VaultItemSummary>(_entries.Count);
            foreach (var e in _entries)
            {
                if (e.IsSecureNote && !includeSecureNotes) continue;
                items.Add(new VaultItemSummary
                {
                    Id = e.Id,
                    FolderId = e.FolderId,
                    Name = e.Name,
                    Username = e.Username,
                    PrimaryUri = e.PrimaryUri,
                    Uris = string.IsNullOrEmpty(e.PrimaryUri) ? Array.Empty<string>() : [e.PrimaryUri],
                    HasPassword = !string.IsNullOrEmpty(e.Password),
                    HasTotp = !string.IsNullOrEmpty(e.Totp),
                    Favorite = e.Favorite,
                    Reprompt = e.Reprompt,
                    IsSecureNote = e.IsSecureNote
                });
            }
            return new VaultMetadataSnapshot(folders, items);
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
            return new SecretReadResult(false, null, 0, 0, "Invalid symmetric key.");
        }

        MockEntry? entry;
        lock (_gate)
        {
            entry = _entries.Find(e => string.Equals(e.Id, itemId, StringComparison.Ordinal));
        }
        if (entry is null)
        {
            return new SecretReadResult(false, null, 0, 0, "Item not found.");
        }

        switch (field)
        {
            case SecretFieldKind.Username:
                return string.IsNullOrEmpty(entry.Username)
                    ? new SecretReadResult(false, null, 0, 0, "Username not found.")
                    : new SecretReadResult(true, SecretBuffer.FromChars(entry.Username), 0, 0, string.Empty);

            case SecretFieldKind.Password:
                return string.IsNullOrEmpty(entry.Password)
                    ? new SecretReadResult(false, null, 0, 0, "Password not found.")
                    : new SecretReadResult(true, SecretBuffer.FromChars(entry.Password), 0, 0, string.Empty);

            case SecretFieldKind.TotpSeed:
                return string.IsNullOrEmpty(entry.Totp)
                    ? new SecretReadResult(false, null, 0, 0, "TOTP not configured for item.")
                    : new SecretReadResult(true, SecretBuffer.FromChars(entry.Totp), 0, 0, string.Empty);

            case SecretFieldKind.TotpCode:
                if (string.IsNullOrEmpty(entry.Totp))
                {
                    return new SecretReadResult(false, null, 0, 0, "TOTP not configured for item.");
                }
                if (!TotpGenerator.TryParseInput(entry.Totp, out var seedBytes, out var totpParams, out string err) || seedBytes is null)
                {
                    return new SecretReadResult(false, null, 0, 0, err);
                }
                using (seedBytes)
                {
                    Span<char> codeBuf = stackalloc char[8];
                    int len = TotpGenerator.ComputeCode(
                        seedBytes.AsReadOnlySpan(),
                        totpParams,
                        utcNow ?? DateTimeOffset.UtcNow,
                        codeBuf,
                        out int rem,
                        out double prog);
                    var secret = SecretBuffer.FromChars(codeBuf[..len]);
                    CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(codeBuf));
                    return new SecretReadResult(true, secret, rem, prog, string.Empty);
                }

            case SecretFieldKind.Notes:
                return new SecretReadResult(true, SecretBuffer.FromChars(entry.Notes), 0, 0, string.Empty);

            default:
                return new SecretReadResult(false, null, 0, 0, "Unsupported secret field.");
        }
    }

    public Task<SyncResult> SyncAsync(CancellationToken cancellationToken = default)
    {
        _lastSyncedUtc = DateTimeOffset.UtcNow;
        return Task.FromResult(new SyncResult(true, false, _lastSyncedUtc.Value, "Demo vault synced."));
    }

    public Task<VaultMutationResult> CreateItemAsync(VaultItemDraft draft, byte[] userSymmetricKey64, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(draft.Name))
        {
            return Task.FromResult(new VaultMutationResult(false, null, "Item name is required."));
        }
        string id = "mock-" + Guid.NewGuid().ToString("N")[..8];
        lock (_gate)
        {
            _entries.Add(new MockEntry
            {
                Id = id,
                FolderId = draft.FolderId,
                Name = draft.Name.Trim(),
                Username = draft.Username,
                Password = draft.PasswordChars is not null ? new string(draft.PasswordChars.AsReadOnlyCharSpan()) : string.Empty,
                Totp = draft.TotpChars is not null ? new string(draft.TotpChars.AsReadOnlyCharSpan()) : string.Empty,
                PrimaryUri = draft.PrimaryUri,
                Notes = draft.NotesChars is not null ? new string(draft.NotesChars.AsReadOnlyCharSpan()) : string.Empty,
                Favorite = draft.Favorite,
                Reprompt = draft.Reprompt
            });
        }
        return Task.FromResult(new VaultMutationResult(true, id, "Item created."));
    }

    public Task<VaultMutationResult> UpdateItemAsync(VaultItemDraft draft, byte[] userSymmetricKey64, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(draft.Id) || string.IsNullOrWhiteSpace(draft.Name))
        {
            return Task.FromResult(new VaultMutationResult(false, null, "Item ID and name are required."));
        }
        lock (_gate)
        {
            var e = _entries.Find(x => string.Equals(x.Id, draft.Id, StringComparison.Ordinal));
            if (e is null) return Task.FromResult(new VaultMutationResult(false, null, "Item not found."));
            e.Name = draft.Name.Trim();
            e.FolderId = draft.FolderId;
            e.Username = draft.Username;
            e.PrimaryUri = draft.PrimaryUri;
            e.Favorite = draft.Favorite;
            e.Reprompt = draft.Reprompt;
            if (draft.PasswordChars is not null) e.Password = new string(draft.PasswordChars.AsReadOnlyCharSpan());
            if (draft.TotpChars is not null) e.Totp = new string(draft.TotpChars.AsReadOnlyCharSpan());
            if (draft.NotesChars is not null) e.Notes = new string(draft.NotesChars.AsReadOnlyCharSpan());
        }
        return Task.FromResult(new VaultMutationResult(true, draft.Id, "Item updated."));
    }

    public Task<VaultMutationResult> SoftDeleteItemAsync(string itemId, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            int removed = _entries.RemoveAll(x => string.Equals(x.Id, itemId, StringComparison.Ordinal));
            return Task.FromResult(removed > 0
                ? new VaultMutationResult(true, itemId, "Item deleted.")
                : new VaultMutationResult(false, null, "Item not found."));
        }
    }

    public Task<VaultMutationResult> CreateFolderAsync(string folderName, byte[] userSymmetricKey64, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(folderName))
        {
            return Task.FromResult(new VaultMutationResult(false, null, "Folder name is required."));
        }
        string id = "f-" + Guid.NewGuid().ToString("N")[..8];
        lock (_gate)
        {
            _folders.Add(new VaultFolder(id, folderName.Trim()));
        }
        return Task.FromResult(new VaultMutationResult(true, id, "Folder created."));
    }

    public Task<VaultMutationResult> RenameFolderAsync(string folderId, string newName, byte[] userSymmetricKey64, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(newName))
        {
            return Task.FromResult(new VaultMutationResult(false, null, "Folder name is required."));
        }
        lock (_gate)
        {
            int idx = _folders.FindIndex(f => string.Equals(f.Id, folderId, StringComparison.Ordinal));
            if (idx < 0) return Task.FromResult(new VaultMutationResult(false, null, "Folder not found."));
            _folders[idx] = new VaultFolder(folderId, newName.Trim());
        }
        return Task.FromResult(new VaultMutationResult(true, folderId, "Folder renamed."));
    }
}
