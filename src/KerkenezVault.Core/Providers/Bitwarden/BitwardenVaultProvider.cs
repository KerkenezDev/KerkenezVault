using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using KerkenezVault.Core.Config;
using KerkenezVault.Core.Generators;
using KerkenezVault.Core.Security;

namespace KerkenezVault.Core.Providers.Bitwarden;

/// <summary>
/// Bitwarden / Vaultwarden IVaultProvider supporting:
/// - Native direct login (Email + Master Password + Server URL + 2FA) & refresh-token /sync cache
/// - Local Bitwarden CLI / Desktop data.json fallback
/// - Two-Tier Decryption (metadata-only index on unlock; per-field secret decryption on demand).
/// </summary>
public sealed class BitwardenVaultProvider : IVaultWritableProvider
{
    private readonly Func<string> _dataJsonPathProvider;
    private readonly Func<string> _nativeCachePathProvider;
    private readonly Func<string> _nativeSessionPathProvider;
    private readonly Func<string> _serverUrlProvider;
    private readonly Func<bool> _useBwCliFallbackProvider;
    private readonly BwSyncRunner _syncRunner;
    private readonly BitwardenApiClient _apiClient;
    private readonly object _docGate = new();
    private BitwardenVaultDocument? _cachedDoc;
    private string _cachedPath = string.Empty;
    private DateTimeOffset _cachedWriteUtc;
    private DateTimeOffset? _lastSyncedUtc;

    public BitwardenVaultProvider(
        Func<string>? dataJsonPathProvider = null,
        BwSyncRunner? syncRunner = null,
        BitwardenApiClient? apiClient = null,
        Func<string>? nativeCachePathProvider = null,
        Func<string>? nativeSessionPathProvider = null,
        Func<string>? serverUrlProvider = null,
        Func<bool>? useBwCliFallbackProvider = null)
    {
        _dataJsonPathProvider = dataJsonPathProvider ?? ResolveFallbackDataJsonPath;
        _nativeCachePathProvider = nativeCachePathProvider ?? (() => VaultPaths.NativeBitwardenCachePath);
        _nativeSessionPathProvider = nativeSessionPathProvider ?? (() => VaultPaths.NativeBitwardenSessionPath);
        _serverUrlProvider = serverUrlProvider ?? (() => BitwardenApiClient.DefaultUsServerUrl);
        _useBwCliFallbackProvider = useBwCliFallbackProvider ?? (() => false);
        _syncRunner = syncRunner ?? new BwSyncRunner();
        _apiClient = apiClient ?? new BitwardenApiClient();
    }

    public BitwardenApiClient ApiClient => _apiClient;

    public VaultProviderKind Kind => VaultProviderKind.Bitwarden;
    public string DisplayName => "Bitwarden";

    public bool HasNativeSession => File.Exists(_nativeSessionPathProvider()) && File.Exists(_nativeCachePathProvider());

    private string ResolveActiveSourcePath()
    {
        string nativeCache = _nativeCachePathProvider();
        if (File.Exists(nativeCache))
        {
            return nativeCache;
        }
        return _dataJsonPathProvider();
    }

    private static string ResolveFallbackDataJsonPath()
    {
        string cli = VaultPaths.DefaultBitwardenDataJsonPath;
        if (File.Exists(cli)) return cli;
        string desktop = VaultPaths.DefaultBitwardenDesktopDataJsonPath;
        if (File.Exists(desktop)) return desktop;
        return cli;
    }

    public VaultProviderStatus InspectStatus(bool includeSecureNotes = false)
    {
        string path = ResolveActiveSourcePath();
        var doc = GetOrReloadDocument(path);
        return new VaultProviderStatus(
            Kind,
            DisplayName,
            doc.HasActiveAccount,
            doc.Email,
            doc.StatusMessage,
            doc.HasActiveAccount ? doc.Kdf : null,
            _lastSyncedUtc ?? (doc.LastWriteUtc > DateTimeOffset.MinValue ? doc.LastWriteUtc : null),
            path);
    }

    public async Task<(BitwardenLoginStatus Status, IReadOnlyList<int> TwoFactorProviders, SecretBuffer? UserKey64, string Message)> LoginAndSyncAsync(
        string serverUrl,
        string email,
        byte[] masterPasswordUtf8,
        string deviceIdentifier,
        string? twoFactorCode = null,
        int twoFactorProvider = 0,
        CancellationToken ct = default)
    {
        var loginRes = await _apiClient.LoginAsync(
            serverUrl,
            email,
            masterPasswordUtf8,
            deviceIdentifier,
            twoFactorCode,
            twoFactorProvider,
            ct).ConfigureAwait(false);

        if (loginRes.Status != BitwardenLoginStatus.Success || string.IsNullOrEmpty(loginRes.AccessToken))
        {
            return (loginRes.Status, loginRes.TwoFactorProviders, null, loginRes.Message);
        }

        var syncRes = await _apiClient.FetchSyncJsonAsync(serverUrl, loginRes.AccessToken, ct).ConfigureAwait(false);
        if (!syncRes.Ok)
        {
            return (BitwardenLoginStatus.ServerError, Array.Empty<int>(), null, syncRes.Error);
        }

        string cachePath = _nativeCachePathProvider();
        string cacheDir = Path.GetDirectoryName(cachePath) ?? VaultPaths.DefaultDataDirectory;
        ProcessHardening.EnsureUserOnlyDirectory(cacheDir);

        var kdf = loginRes.Kdf ?? new KdfParameters(BitwardenKdfType.Pbkdf2Sha256, 600_000);
        WriteNativeCacheEnvelope(cachePath, serverUrl, email.Trim().ToLowerInvariant(), kdf, syncRes.RawSyncJson);

        if (!string.IsNullOrEmpty(loginRes.RefreshToken))
        {
            WriteSealedRefreshToken(_nativeSessionPathProvider(), loginRes.RefreshToken);
        }

        lock (_docGate)
        {
            _cachedDoc = null;
        }
        _lastSyncedUtc = DateTimeOffset.UtcNow;

        if (!TryDeriveAndUnwrapUserKey(masterPasswordUtf8, out var userKey64, out string err) || userKey64 is null)
        {
            return (BitwardenLoginStatus.ServerError, Array.Empty<int>(), null, err);
        }

        return (BitwardenLoginStatus.Success, Array.Empty<int>(), userKey64, "Signed in & synced.");
    }

    public void ResetCache()
    {
        lock (_docGate)
        {
            _cachedDoc = null;
            _cachedPath = string.Empty;
            _cachedWriteUtc = default;
        }
        _lastSyncedUtc = null;
    }

    public void Logout()
    {
        SecureDelete(_nativeCachePathProvider());
        SecureDelete(_nativeSessionPathProvider());
        lock (_docGate)
        {
            _cachedDoc = null;
        }
        _lastSyncedUtc = null;
    }

    public bool TryDeriveAndUnwrapUserKey(
        ReadOnlySpan<byte> masterPasswordUtf8,
        out SecretBuffer? userSymmetricKey64,
        out string errorMessage)
    {
        userSymmetricKey64 = null;
        string path = ResolveActiveSourcePath();
        var doc = GetOrReloadDocument(path);
        if (!doc.HasActiveAccount)
        {
            errorMessage = doc.StatusMessage;
            return false;
        }

        try
        {
            using var masterKey = BitwardenCrypto.DeriveMasterKey(masterPasswordUtf8, doc.Email, doc.Kdf);
            using var stretched = BitwardenCrypto.StretchMasterKey(masterKey.AsReadOnlySpan());
            userSymmetricKey64 = BitwardenCrypto.UnwrapUserSymmetricKey(doc.EncKey, stretched.AsReadOnlySpan());
            errorMessage = string.Empty;
            return true;
        }
        catch (CryptographicException)
        {
            errorMessage = "Incorrect Master Password.";
            return false;
        }
        catch (Exception ex)
        {
            errorMessage = $"Key derivation failed: {ex.Message}";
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

    public VaultMetadataSnapshot LoadMetadata(ReadOnlySpan<byte> userSymmetricKey64, bool includeSecureNotes = false)
    {
        if (userSymmetricKey64.Length != 64)
        {
            throw new ArgumentException("Invalid user symmetric key.", nameof(userSymmetricKey64));
        }

        string path = ResolveActiveSourcePath();
        var doc = GetOrReloadDocument(path);
        if (!doc.HasActiveAccount)
        {
            return new VaultMetadataSnapshot(Array.Empty<VaultFolder>(), Array.Empty<VaultItemSummary>());
        }

        Dictionary<string, SecretBuffer>? orgKeys = null;
        try
        {
            orgKeys = UnwrapAvailableOrgKeys(doc, userSymmetricKey64);

            var folders = new List<VaultFolder>(doc.Folders.Count);
            foreach (var f in doc.Folders)
            {
                try
                {
                    string name = BitwardenCrypto.DecryptDisplayText(f.EncryptedName, userSymmetricKey64);
                    folders.Add(new VaultFolder(f.Id, name));
                }
                catch
                {
                    folders.Add(new VaultFolder(f.Id, "[Encrypted Folder]"));
                }
            }

            var items = new List<VaultItemSummary>(doc.Ciphers.Count);
            foreach (var c in doc.Ciphers)
            {
                if (c.Type == 2 && !includeSecureNotes) continue;

                bool orgMissing = false;
                ReadOnlySpan<byte> baseKey = userSymmetricKey64;
                if (!string.IsNullOrEmpty(c.OrganizationId))
                {
                    if (orgKeys is not null && orgKeys.TryGetValue(c.OrganizationId, out var ok))
                    {
                        baseKey = ok.AsReadOnlySpan();
                    }
                    else
                    {
                        orgMissing = true;
                    }
                }

                SecretBuffer? perItemKey = null;
                try
                {
                    ReadOnlySpan<byte> itemKey = baseKey;
                    if (!orgMissing && !string.IsNullOrEmpty(c.EncryptedKey))
                    {
                        perItemKey = BitwardenCrypto.UnwrapPerCipherKey(c.EncryptedKey, baseKey);
                        itemKey = perItemKey.AsReadOnlySpan();
                    }

                    string name;
                    string username = string.Empty;
                    var uris = new List<string>(c.EncryptedUris.Count);

                    if (orgMissing)
                    {
                        name = "[Shared Item — Org Key Unavailable]";
                    }
                    else
                    {
                        name = TryDecryptDisplay(c.EncryptedName, itemKey, "[Decrypt Error]");
                        if (!string.IsNullOrEmpty(c.EncryptedUsername))
                        {
                            username = TryDecryptDisplay(c.EncryptedUsername, itemKey, string.Empty);
                        }
                        foreach (string encUri in c.EncryptedUris)
                        {
                            string u = TryDecryptDisplay(encUri, itemKey, string.Empty);
                            if (!string.IsNullOrEmpty(u)) uris.Add(u);
                        }
                    }

                    items.Add(new VaultItemSummary
                    {
                        Id = c.Id,
                        FolderId = c.FolderId,
                        Name = name,
                        Username = username,
                        PrimaryUri = uris.Count > 0 ? uris[0] : string.Empty,
                        Uris = uris,
                        HasPassword = !string.IsNullOrEmpty(c.EncryptedPassword),
                        HasTotp = !string.IsNullOrEmpty(c.EncryptedTotp),
                        Favorite = c.Favorite,
                        Reprompt = c.Reprompt,
                        IsSecureNote = c.Type == 2,
                        OrgKeyMissing = orgMissing
                    });
                }
                catch
                {
                    items.Add(new VaultItemSummary
                    {
                        Id = c.Id,
                        FolderId = c.FolderId,
                        Name = "[Encrypted Item]",
                        Favorite = c.Favorite,
                        Reprompt = c.Reprompt,
                        IsSecureNote = c.Type == 2,
                        OrgKeyMissing = orgMissing
                    });
                }
                finally
                {
                    perItemKey?.Dispose();
                }
            }

            return new VaultMetadataSnapshot(folders, items);
        }
        finally
        {
            if (orgKeys is not null)
            {
                foreach (var buf in orgKeys.Values)
                {
                    buf.Dispose();
                }
            }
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
            return new SecretReadResult(false, null, 0, 0, "Invalid user symmetric key.");
        }

        string path = ResolveActiveSourcePath();
        var doc = GetOrReloadDocument(path);
        BitwardenCipherRecord? cipher = null;
        foreach (var c in doc.Ciphers)
        {
            if (string.Equals(c.Id, itemId, StringComparison.Ordinal))
            {
                cipher = c;
                break;
            }
        }

        if (cipher is null)
        {
            return new SecretReadResult(false, null, 0, 0, "Item not found.");
        }

        SecretBuffer? orgKey = null;
        SecretBuffer? itemKeyBuf = null;

        try
        {
            ReadOnlySpan<byte> baseKey = userSymmetricKey64;
            if (!string.IsNullOrEmpty(cipher.OrganizationId))
            {
                if (!TryUnwrapSingleOrgKey(doc, cipher.OrganizationId, userSymmetricKey64, out orgKey) || orgKey is null)
                {
                    return new SecretReadResult(false, null, 0, 0, "Organization key unavailable.");
                }
                baseKey = orgKey.AsReadOnlySpan();
            }

            ReadOnlySpan<byte> itemKey = baseKey;
            if (!string.IsNullOrEmpty(cipher.EncryptedKey))
            {
                itemKeyBuf = BitwardenCrypto.UnwrapPerCipherKey(cipher.EncryptedKey, baseKey);
                itemKey = itemKeyBuf.AsReadOnlySpan();
            }

            string? targetEnc = field switch
            {
                SecretFieldKind.Username => cipher.EncryptedUsername,
                SecretFieldKind.Password => cipher.EncryptedPassword,
                SecretFieldKind.TotpSeed or SecretFieldKind.TotpCode => cipher.EncryptedTotp,
                SecretFieldKind.Notes => cipher.EncryptedNotes,
                _ => null
            };

            if (string.IsNullOrEmpty(targetEnc))
            {
                return new SecretReadResult(false, null, 0, 0, $"Item has no {field} field.");
            }

            if (field == SecretFieldKind.TotpCode)
            {
                using var seedChars = BitwardenCrypto.DecryptEncStringToUtf16(targetEnc, itemKey);
                if (!TotpGenerator.TryParseInput(seedChars.AsReadOnlyCharSpan(), out var rawSeed, out var totpParams, out string parseErr) ||
                    rawSeed is null)
                {
                    return new SecretReadResult(false, null, 0, 0, parseErr);
                }

                using (rawSeed)
                {
                    Span<char> codeBuf = stackalloc char[8];
                    try
                    {
                        int len = TotpGenerator.ComputeCode(
                            rawSeed.AsReadOnlySpan(),
                            totpParams,
                            utcNow ?? DateTimeOffset.UtcNow,
                            codeBuf,
                            out int rem,
                            out double prog);
                        var codeSecret = SecretBuffer.FromChars(codeBuf[..len]);
                        return new SecretReadResult(true, codeSecret, rem, prog, string.Empty);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(codeBuf));
                    }
                }
            }

            var valueChars = BitwardenCrypto.DecryptEncStringToUtf16(targetEnc, itemKey);
            return new SecretReadResult(true, valueChars, 0, 0, string.Empty);
        }
        catch (Exception ex)
        {
            return new SecretReadResult(false, null, 0, 0, $"Decryption failed: {ex.Message}");
        }
        finally
        {
            itemKeyBuf?.Dispose();
            orgKey?.Dispose();
        }
    }

    public async Task<SyncResult> SyncAsync(CancellationToken cancellationToken = default)
    {
        if (!_useBwCliFallbackProvider() && HasNativeSession)
        {
            return await SyncNativeApiAsync(cancellationToken).ConfigureAwait(false);
        }

        string path = _dataJsonPathProvider();
        var res = await _syncRunner.SyncNowAsync(path, isAutoUnlockTrigger: false, cancellationToken).ConfigureAwait(false);
        if (res.Succeeded)
        {
            _lastSyncedUtc = res.TimestampUtc;
            lock (_docGate) _cachedDoc = null;
        }
        return res;
    }

    public Task<SyncResult> TryAutoSyncOnUnlockAsync(CancellationToken cancellationToken = default)
    {
        if (!_useBwCliFallbackProvider() && HasNativeSession)
        {
            return SyncNativeApiAsync(cancellationToken);
        }
        return _syncRunner.SyncNowAsync(_dataJsonPathProvider(), isAutoUnlockTrigger: true, cancellationToken);
    }

    public async Task<VaultMutationResult> CreateItemAsync(
        VaultItemDraft draft,
        byte[] userSymmetricKey64,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(draft.Name))
        {
            return new VaultMutationResult(false, null, "Item name is required.");
        }
        if (userSymmetricKey64.Length != 64)
        {
            return new VaultMutationResult(false, null, "Invalid symmetric key.");
        }

        var session = await AcquireNativeWriteTokenAsync(cancellationToken).ConfigureAwait(false);
        if (!session.Ok) return new VaultMutationResult(false, null, session.Error);

        // Encrypt fields with fresh per-cipher key wrapped by User Symmetric Key
        byte[] perCipherKey = RandomNumberGenerator.GetBytes(64);
        try
        {
            string encPerCipherKey = BitwardenCrypto.EncryptType2(perCipherKey, userSymmetricKey64);
            var payload = EncryptDraftToPayload(draft, perCipherKey, encPerCipherKey, organizationId: null);
            var res = await _apiClient.CreateCipherAsync(session.ServerUrl, session.AccessToken, payload, cancellationToken).ConfigureAwait(false);
            if (res.Succeeded)
            {
                _ = await RefreshCacheWithTokenAsync(session.ServerUrl, session.AccessToken, cancellationToken).ConfigureAwait(false);
            }
            return res;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(perCipherKey);
        }
    }

    public async Task<VaultMutationResult> UpdateItemAsync(
        VaultItemDraft draft,
        byte[] userSymmetricKey64,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(draft.Id) || string.IsNullOrWhiteSpace(draft.Name))
        {
            return new VaultMutationResult(false, null, "Item ID and name are required.");
        }
        if (userSymmetricKey64.Length != 64)
        {
            return new VaultMutationResult(false, null, "Invalid symmetric key.");
        }

        string path = ResolveActiveSourcePath();
        var doc = GetOrReloadDocument(path);
        BitwardenCipherRecord? existing = null;
        foreach (var c in doc.Ciphers)
        {
            if (string.Equals(c.Id, draft.Id, StringComparison.Ordinal))
            {
                existing = c;
                break;
            }
        }
        if (existing is null)
        {
            return new VaultMutationResult(false, null, "Item not found.");
        }

        var session = await AcquireNativeWriteTokenAsync(cancellationToken).ConfigureAwait(false);
        if (!session.Ok) return new VaultMutationResult(false, null, session.Error);

        SecretBuffer? orgKey = null;
        SecretBuffer? perCipherKey = null;
        try
        {
            ReadOnlySpan<byte> baseKey = userSymmetricKey64;
            if (!string.IsNullOrEmpty(existing.OrganizationId))
            {
                if (!TryUnwrapSingleOrgKey(doc, existing.OrganizationId, userSymmetricKey64, out orgKey) || orgKey is null)
                {
                    return new VaultMutationResult(false, null, "Organization key unavailable.");
                }
                baseKey = orgKey.AsReadOnlySpan();
            }

            ReadOnlySpan<byte> itemKey = baseKey;
            if (!string.IsNullOrEmpty(existing.EncryptedKey))
            {
                perCipherKey = BitwardenCrypto.UnwrapPerCipherKey(existing.EncryptedKey, baseKey);
                itemKey = perCipherKey.AsReadOnlySpan();
            }

            var payload = EncryptDraftToPayload(draft, itemKey, existing.EncryptedKey, existing.OrganizationId);
            var res = await _apiClient.UpdateCipherAsync(session.ServerUrl, session.AccessToken, draft.Id!, payload, cancellationToken).ConfigureAwait(false);
            if (res.Succeeded)
            {
                _ = await RefreshCacheWithTokenAsync(session.ServerUrl, session.AccessToken, cancellationToken).ConfigureAwait(false);
            }
            return res;
        }
        finally
        {
            perCipherKey?.Dispose();
            orgKey?.Dispose();
        }
    }

    public async Task<VaultMutationResult> SoftDeleteItemAsync(string itemId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(itemId))
        {
            return new VaultMutationResult(false, null, "Item ID is required.");
        }

        var session = await AcquireNativeWriteTokenAsync(cancellationToken).ConfigureAwait(false);
        if (!session.Ok) return new VaultMutationResult(false, null, session.Error);

        var res = await _apiClient.SoftDeleteCipherAsync(session.ServerUrl, session.AccessToken, itemId, cancellationToken).ConfigureAwait(false);
        if (res.Succeeded)
        {
            _ = await RefreshCacheWithTokenAsync(session.ServerUrl, session.AccessToken, cancellationToken).ConfigureAwait(false);
        }
        return res;
    }

    public async Task<VaultMutationResult> CreateFolderAsync(string folderName, byte[] userSymmetricKey64, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(folderName))
        {
            return new VaultMutationResult(false, null, "Folder name is required.");
        }

        var session = await AcquireNativeWriteTokenAsync(cancellationToken).ConfigureAwait(false);
        if (!session.Ok) return new VaultMutationResult(false, null, session.Error);

        string encName = BitwardenCrypto.EncryptUtf16Type2(folderName.Trim().AsSpan(), userSymmetricKey64);
        var res = await _apiClient.CreateFolderAsync(session.ServerUrl, session.AccessToken, encName, cancellationToken).ConfigureAwait(false);
        if (res.Succeeded)
        {
            _ = await RefreshCacheWithTokenAsync(session.ServerUrl, session.AccessToken, cancellationToken).ConfigureAwait(false);
        }
        return res;
    }

    public async Task<VaultMutationResult> RenameFolderAsync(string folderId, string newName, byte[] userSymmetricKey64, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(folderId) || string.IsNullOrWhiteSpace(newName))
        {
            return new VaultMutationResult(false, null, "Folder ID and name are required.");
        }

        var session = await AcquireNativeWriteTokenAsync(cancellationToken).ConfigureAwait(false);
        if (!session.Ok) return new VaultMutationResult(false, null, session.Error);

        string encName = BitwardenCrypto.EncryptUtf16Type2(newName.Trim().AsSpan(), userSymmetricKey64);
        var res = await _apiClient.RenameFolderAsync(session.ServerUrl, session.AccessToken, folderId, encName, cancellationToken).ConfigureAwait(false);
        if (res.Succeeded)
        {
            _ = await RefreshCacheWithTokenAsync(session.ServerUrl, session.AccessToken, cancellationToken).ConfigureAwait(false);
        }
        return res;
    }

    private static EncryptedCipherPayload EncryptDraftToPayload(
        VaultItemDraft draft,
        ReadOnlySpan<byte> itemKey64,
        string? encryptedKey,
        string? organizationId)
    {
        string encName = BitwardenCrypto.EncryptUtf16Type2(draft.Name.Trim().AsSpan(), itemKey64);
        string? encUser = string.IsNullOrEmpty(draft.Username) ? null : BitwardenCrypto.EncryptUtf16Type2(draft.Username.AsSpan(), itemKey64);
        string? encPass = draft.PasswordChars is null || draft.PasswordChars.CharLength == 0
            ? null
            : BitwardenCrypto.EncryptUtf16Type2(draft.PasswordChars.AsReadOnlyCharSpan(), itemKey64);
        string? encTotp = draft.TotpChars is null || draft.TotpChars.CharLength == 0
            ? null
            : BitwardenCrypto.EncryptUtf16Type2(draft.TotpChars.AsReadOnlyCharSpan(), itemKey64);
        string? encNotes = draft.NotesChars is null || draft.NotesChars.CharLength == 0
            ? null
            : BitwardenCrypto.EncryptUtf16Type2(draft.NotesChars.AsReadOnlyCharSpan(), itemKey64);
        IReadOnlyList<string> encUris = string.IsNullOrWhiteSpace(draft.PrimaryUri)
            ? Array.Empty<string>()
            : [BitwardenCrypto.EncryptUtf16Type2(draft.PrimaryUri.Trim().AsSpan(), itemKey64)];

        return new EncryptedCipherPayload(
            Type: 1,
            FolderId: string.IsNullOrWhiteSpace(draft.FolderId) ? null : draft.FolderId,
            OrganizationId: organizationId,
            Favorite: draft.Favorite,
            Reprompt: draft.Reprompt ? 1 : 0,
            EncryptedKey: encryptedKey,
            EncryptedName: encName,
            EncryptedUsername: encUser,
            EncryptedPassword: encPass,
            EncryptedTotp: encTotp,
            EncryptedNotes: encNotes,
            EncryptedUris: encUris);
    }

    private async Task<(bool Ok, string ServerUrl, string AccessToken, string Error)> AcquireNativeWriteTokenAsync(CancellationToken ct)
    {
        string sessionPath = _nativeSessionPathProvider();
        string cachePath = _nativeCachePathProvider();
        if (!File.Exists(sessionPath) || !File.Exists(cachePath))
        {
            return (false, string.Empty, string.Empty, "Sign in with Bitwarden/Vaultwarden API first to enable writes.");
        }

        string? refreshToken = TryReadSealedRefreshToken(sessionPath);
        if (string.IsNullOrEmpty(refreshToken))
        {
            return (false, string.Empty, string.Empty, "Session token unavailable; sign in again.");
        }

        string serverUrl = ReadServerUrlFromCache(cachePath) ?? _serverUrlProvider();
        var refRes = await _apiClient.RefreshAccessTokenAsync(serverUrl, refreshToken, ct).ConfigureAwait(false);
        if (!refRes.Ok || string.IsNullOrEmpty(refRes.AccessToken))
        {
            return (false, serverUrl, string.Empty, refRes.Error);
        }

        if (!string.IsNullOrEmpty(refRes.RefreshToken) && refRes.RefreshToken != refreshToken)
        {
            WriteSealedRefreshToken(sessionPath, refRes.RefreshToken);
        }

        return (true, serverUrl, refRes.AccessToken, string.Empty);
    }

    private async Task<bool> RefreshCacheWithTokenAsync(string serverUrl, string accessToken, CancellationToken ct)
    {
        string cachePath = _nativeCachePathProvider();
        if (!File.Exists(cachePath)) return false;
        var existingDoc = GetOrReloadDocument(cachePath);
        if (!existingDoc.HasActiveAccount) return false;

        var syncRes = await _apiClient.FetchSyncJsonAsync(serverUrl, accessToken, ct).ConfigureAwait(false);
        if (!syncRes.Ok) return false;

        WriteNativeCacheEnvelope(cachePath, serverUrl, existingDoc.Email, existingDoc.Kdf, syncRes.RawSyncJson);
        lock (_docGate) _cachedDoc = null;
        _ = GetOrReloadDocument(cachePath);
        _lastSyncedUtc = DateTimeOffset.UtcNow;
        return true;
    }

    private async Task<SyncResult> SyncNativeApiAsync(CancellationToken ct)
    {
        string sessionPath = _nativeSessionPathProvider();
        string cachePath = _nativeCachePathProvider();
        if (!File.Exists(sessionPath) || !File.Exists(cachePath))
        {
            return new SyncResult(false, false, DateTimeOffset.UtcNow, "No active session; sign in again.");
        }

        var existingDoc = GetOrReloadDocument(cachePath);
        if (!existingDoc.HasActiveAccount)
        {
            return new SyncResult(false, false, DateTimeOffset.UtcNow, "Cached account missing; sign in again.");
        }

        string? refreshToken = TryReadSealedRefreshToken(sessionPath);
        if (string.IsNullOrEmpty(refreshToken))
        {
            return new SyncResult(false, false, DateTimeOffset.UtcNow, "Session token unavailable; sign in again.");
        }

        string serverUrl = ReadServerUrlFromCache(cachePath) ?? _serverUrlProvider();
        var refRes = await _apiClient.RefreshAccessTokenAsync(serverUrl, refreshToken, ct).ConfigureAwait(false);
        if (!refRes.Ok || string.IsNullOrEmpty(refRes.AccessToken))
        {
            return new SyncResult(false, false, DateTimeOffset.UtcNow, refRes.Error);
        }

        if (!string.IsNullOrEmpty(refRes.RefreshToken) && refRes.RefreshToken != refreshToken)
        {
            WriteSealedRefreshToken(sessionPath, refRes.RefreshToken);
        }

        var syncRes = await _apiClient.FetchSyncJsonAsync(serverUrl, refRes.AccessToken, ct).ConfigureAwait(false);
        if (!syncRes.Ok)
        {
            return new SyncResult(false, false, DateTimeOffset.UtcNow, syncRes.Error);
        }

        string prevSha = existingDoc.FileSha256Hex;
        WriteNativeCacheEnvelope(cachePath, serverUrl, existingDoc.Email, existingDoc.Kdf, syncRes.RawSyncJson);
        lock (_docGate) _cachedDoc = null;
        var nextDoc = GetOrReloadDocument(cachePath);
        _lastSyncedUtc = DateTimeOffset.UtcNow;
        bool changed = !string.Equals(prevSha, nextDoc.FileSha256Hex, StringComparison.Ordinal);
        return new SyncResult(true, changed, _lastSyncedUtc.Value, changed ? "Vault synced (updated)." : "Vault synced (up to date).");
    }

    private static void WriteNativeCacheEnvelope(string cachePath, string serverUrl, string email, KdfParameters kdf, string rawSyncJson)
    {
        using var syncDoc = JsonDocument.Parse(rawSyncJson);
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms))
        {
            writer.WriteStartObject();
            writer.WriteString("schema", "kerkenez-bw-sync-v1");
            writer.WriteString("serverUrl", serverUrl);
            writer.WriteString("email", email);
            writer.WritePropertyName("kdf");
            writer.WriteStartObject();
            writer.WriteNumber("kdf", (int)kdf.Type);
            writer.WriteNumber("kdfIterations", kdf.Iterations);
            writer.WriteNumber("kdfMemory", kdf.MemoryMB);
            writer.WriteNumber("kdfParallelism", kdf.Parallelism);
            writer.WriteEndObject();
            writer.WritePropertyName("sync");
            syncDoc.RootElement.WriteTo(writer);
            writer.WriteEndObject();
        }

        string tmp = cachePath + ".tmp";
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            byte[] data = ms.ToArray();
            fs.Write(data, 0, data.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, cachePath, overwrite: true);
        ProcessHardening.ApplyUserOnlyFileAcl(cachePath);
    }

    private static string? ReadServerUrlFromCache(string cachePath)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllBytes(cachePath));
            if (doc.RootElement.TryGetProperty("serverUrl", out var el) && el.ValueKind == JsonValueKind.String)
            {
                return el.GetString();
            }
        }
        catch { }
        return null;
    }

    private static void WriteSealedRefreshToken(string sessionPath, string refreshToken)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(refreshToken);
        byte[] sealedBytes = NativeSecurityApi.DpapiProtect(bytes, "KerkenezVault.BwSession.v1"u8);
        CryptographicOperations.ZeroMemory(bytes);
        string tmp = sessionPath + ".tmp";
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(sealedBytes, 0, sealedBytes.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, sessionPath, overwrite: true);
        ProcessHardening.ApplyUserOnlyFileAcl(sessionPath);
    }

    private static string? TryReadSealedRefreshToken(string sessionPath)
    {
        try
        {
            byte[] sealedBytes = File.ReadAllBytes(sessionPath);
            if (NativeSecurityApi.TryDpapiUnprotect(sealedBytes, "KerkenezVault.BwSession.v1"u8, out var plain) && plain is not null)
            {
                using (plain)
                {
                    return Encoding.UTF8.GetString(plain.AsReadOnlySpan());
                }
            }
        }
        catch { }
        return null;
    }

    private static void SecureDelete(string path)
    {
        if (!File.Exists(path)) return;
        try
        {
            long len = new FileInfo(path).Length;
            if (len > 0 && len <= 2 * 1024 * 1024)
            {
                byte[] zeros = new byte[len];
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
                fs.Write(zeros, 0, zeros.Length);
                fs.Flush(flushToDisk: true);
            }
        }
        catch { }
        File.Delete(path);
    }

    private BitwardenVaultDocument GetOrReloadDocument(string path)
    {
        lock (_docGate)
        {
            if (_cachedDoc is not null && string.Equals(_cachedPath, path, StringComparison.OrdinalIgnoreCase))
            {
                if (File.Exists(path))
                {
                    DateTimeOffset wt = File.GetLastWriteTimeUtc(path);
                    if (wt == _cachedWriteUtc)
                    {
                        return _cachedDoc;
                    }
                }
                else if (!_cachedDoc.HasActiveAccount)
                {
                    return _cachedDoc;
                }
            }

            var parsed = BitwardenDataParser.ParseFile(path);
            _cachedDoc = parsed;
            _cachedPath = path;
            _cachedWriteUtc = parsed.LastWriteUtc;
            return parsed;
        }
    }

    private static string TryDecryptDisplay(string encString, ReadOnlySpan<byte> key, string fallback)
    {
        try
        {
            return BitwardenCrypto.DecryptDisplayText(encString, key);
        }
        catch
        {
            return fallback;
        }
    }

    private static Dictionary<string, SecretBuffer>? UnwrapAvailableOrgKeys(
        BitwardenVaultDocument doc,
        ReadOnlySpan<byte> userSymKey64)
    {
        if (doc.EncOrganizationKeys.Count == 0 || string.IsNullOrEmpty(doc.EncPrivateKey))
        {
            return null;
        }

        using var privKeyDer = BitwardenCrypto.DecryptEncStringToBytes(doc.EncPrivateKey, userSymKey64);
        var dict = new Dictionary<string, SecretBuffer>(doc.EncOrganizationKeys.Count, StringComparer.Ordinal);
        foreach (var kv in doc.EncOrganizationKeys)
        {
            try
            {
                dict[kv.Key] = BitwardenCrypto.UnwrapOrganizationKey(kv.Value, privKeyDer.AsReadOnlySpan());
            }
            catch { }
        }
        return dict;
    }

    private static bool TryUnwrapSingleOrgKey(
        BitwardenVaultDocument doc,
        string orgId,
        ReadOnlySpan<byte> userSymKey64,
        out SecretBuffer? orgKey)
    {
        orgKey = null;
        if (string.IsNullOrEmpty(doc.EncPrivateKey) ||
            !doc.EncOrganizationKeys.TryGetValue(orgId, out string? encOrgKey))
        {
            return false;
        }

        try
        {
            using var privKeyDer = BitwardenCrypto.DecryptEncStringToBytes(doc.EncPrivateKey, userSymKey64);
            orgKey = BitwardenCrypto.UnwrapOrganizationKey(encOrgKey, privKeyDer.AsReadOnlySpan());
            return true;
        }
        catch
        {
            return false;
        }
    }
}
