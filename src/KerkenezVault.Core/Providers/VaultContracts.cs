using KerkenezVault.Core.Security;

namespace KerkenezVault.Core.Providers;

public enum VaultProviderKind
{
    Mock = 0,
    Bitwarden = 1,
    KeePass = 2
}

public enum BitwardenKdfType
{
    Pbkdf2Sha256 = 0,
    Argon2id = 1
}

public sealed record KdfParameters(
    BitwardenKdfType Type,
    int Iterations,
    int MemoryMB = 64,
    int Parallelism = 4);

public sealed record VaultProviderStatus(
    VaultProviderKind Kind,
    string DisplayName,
    bool IsConfigured,
    string AccountLabel,
    string StatusMessage,
    KdfParameters? KdfParameters,
    DateTimeOffset? LastSyncedUtc,
    string? DataSourcePath);

public sealed record VaultFolder(
    string Id,
    string Name);

public sealed class VaultItemSummary
{
    public required string Id { get; init; }
    public string? FolderId { get; init; }
    public required string Name { get; set; }
    public string Username { get; set; } = string.Empty;
    public string PrimaryUri { get; set; } = string.Empty;
    public IReadOnlyList<string> Uris { get; set; } = Array.Empty<string>();
    public bool HasPassword { get; init; }
    public bool HasTotp { get; init; }
    public bool Favorite { get; init; }
    public bool Reprompt { get; init; }
    public bool IsSecureNote { get; init; }
    public bool OrgKeyMissing { get; init; }

    public void Wipe()
    {
        Name = string.Empty;
        Username = string.Empty;
        PrimaryUri = string.Empty;
        Uris = Array.Empty<string>();
    }
}

public sealed class VaultMetadataSnapshot
{
    public IReadOnlyList<VaultFolder> Folders { get; private set; }
    public IReadOnlyList<VaultItemSummary> Items { get; private set; }

    public VaultMetadataSnapshot(IReadOnlyList<VaultFolder> folders, IReadOnlyList<VaultItemSummary> items)
    {
        Folders = folders;
        Items = items;
    }

    public void Wipe()
    {
        foreach (var item in Items)
        {
            item.Wipe();
        }
        Folders = Array.Empty<VaultFolder>();
        Items = Array.Empty<VaultItemSummary>();
    }
}

public enum SecretFieldKind
{
    Username = 0,
    Password = 1,
    TotpSeed = 2,
    TotpCode = 3,
    Notes = 4
}

public sealed record SyncResult(
    bool Succeeded,
    bool Changed,
    DateTimeOffset TimestampUtc,
    string Message);

public sealed record SecretReadResult(
    bool Succeeded,
    SecretBuffer? ValueChars,
    int TotpRemainingSeconds,
    double TotpProgress,
    string ErrorMessage);

public interface IVaultProvider
{
    VaultProviderKind Kind { get; }
    string DisplayName { get; }

    VaultProviderStatus InspectStatus(bool includeSecureNotes = false);

    bool TryDeriveAndUnwrapUserKey(
        ReadOnlySpan<byte> masterPasswordUtf8,
        out SecretBuffer? userSymmetricKey64,
        out string errorMessage);

    bool TryVerifyMasterPassword(ReadOnlySpan<byte> masterPasswordUtf8, out string errorMessage);

    VaultMetadataSnapshot LoadMetadata(ReadOnlySpan<byte> userSymmetricKey64, bool includeSecureNotes = false);

    SecretReadResult DecryptSecretField(
        string itemId,
        SecretFieldKind field,
        ReadOnlySpan<byte> userSymmetricKey64,
        DateTimeOffset? utcNow = null);

    Task<SyncResult> SyncAsync(CancellationToken cancellationToken = default);
}

public sealed class VaultItemDraft : IDisposable
{
    public string? Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string? FolderId { get; set; }
    public string Username { get; set; } = string.Empty;
    public string PrimaryUri { get; set; } = string.Empty;
    public bool Favorite { get; set; }
    public bool Reprompt { get; set; }
    public SecretBuffer? PasswordChars { get; set; }
    public SecretBuffer? TotpChars { get; set; }
    public SecretBuffer? NotesChars { get; set; }

    public void Dispose()
    {
        PasswordChars?.Dispose();
        PasswordChars = null;
        TotpChars?.Dispose();
        TotpChars = null;
        NotesChars?.Dispose();
        NotesChars = null;
    }
}

public sealed record VaultMutationResult(
    bool Succeeded,
    string? EntityId,
    string Message,
    bool ConflictDetected = false);

public interface IVaultWritableProvider : IVaultProvider
{
    Task<VaultMutationResult> CreateItemAsync(
        VaultItemDraft draft,
        byte[] userSymmetricKey64,
        CancellationToken cancellationToken = default);

    Task<VaultMutationResult> UpdateItemAsync(
        VaultItemDraft draft,
        byte[] userSymmetricKey64,
        CancellationToken cancellationToken = default);

    Task<VaultMutationResult> SoftDeleteItemAsync(
        string itemId,
        CancellationToken cancellationToken = default);

    Task<VaultMutationResult> CreateFolderAsync(
        string folderName,
        byte[] userSymmetricKey64,
        CancellationToken cancellationToken = default);

    Task<VaultMutationResult> RenameFolderAsync(
        string folderId,
        string newName,
        byte[] userSymmetricKey64,
        CancellationToken cancellationToken = default);
}
