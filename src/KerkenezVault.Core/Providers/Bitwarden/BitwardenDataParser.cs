using System.Security.Cryptography;
using System.Text.Json;

namespace KerkenezVault.Core.Providers.Bitwarden;

public sealed record BitwardenFolderRecord(string Id, string EncryptedName);

public sealed record BitwardenCipherRecord(
    string Id,
    int Type,
    string? FolderId,
    string? OrganizationId,
    bool Favorite,
    bool Reprompt,
    string? EncryptedKey,
    string EncryptedName,
    string? EncryptedUsername,
    string? EncryptedPassword,
    string? EncryptedTotp,
    string? EncryptedNotes,
    IReadOnlyList<string> EncryptedUris);

public sealed class BitwardenVaultDocument
{
    public required bool HasActiveAccount { get; init; }
    public required string Email { get; init; }
    public required KdfParameters Kdf { get; init; }
    public required string EncKey { get; init; }
    public string? EncPrivateKey { get; init; }
    public required IReadOnlyDictionary<string, string> EncOrganizationKeys { get; init; }
    public required IReadOnlyList<BitwardenFolderRecord> Folders { get; init; }
    public required IReadOnlyList<BitwardenCipherRecord> Ciphers { get; init; }
    public required DateTimeOffset LastWriteUtc { get; init; }
    public required string FileSha256Hex { get; init; }
    public required string StatusMessage { get; init; }
}

/// <summary>
/// AOT-safe (zero reflection) Bitwarden CLI data.json parser supporting legacy flat, account-GUID nested,
/// and modern @bitwarden/cli stateProvider (`user_&lt;guid&gt;_*`) layouts.
/// </summary>
public static class BitwardenDataParser
{
    public static BitwardenVaultDocument ParseFile(string path)
    {
        if (!File.Exists(path))
        {
            return EmptyDoc($"Bitwarden data.json not found at '{path}'. Run 'bw login' and 'bw sync' first.");
        }

        var fi = new FileInfo(path);
        byte[] raw = File.ReadAllBytes(path);
        string shaHex = Convert.ToHexString(SHA256.HashData(raw));

        try
        {
            using var doc = JsonDocument.Parse(raw);
            return ParseRoot(doc.RootElement, fi.LastWriteTimeUtc, shaHex);
        }
        catch (JsonException ex)
        {
            return EmptyDoc($"Failed to parse Bitwarden data.json: {ex.Message}", fi.LastWriteTimeUtc, shaHex);
        }
    }

    public static BitwardenVaultDocument ParseJsonString(string json)
    {
        byte[] raw = System.Text.Encoding.UTF8.GetBytes(json);
        string shaHex = Convert.ToHexString(SHA256.HashData(raw));
        using var doc = JsonDocument.Parse(raw);
        return ParseRoot(doc.RootElement, DateTimeOffset.UtcNow, shaHex);
    }

    private static BitwardenVaultDocument ParseRoot(JsonElement root, DateTimeOffset lastWriteUtc, string shaHex)
    {
        if (root.ValueKind != JsonValueKind.Object)
        {
            return EmptyDoc("Invalid Bitwarden data.json root element.", lastWriteUtc, shaHex);
        }

        // 0. Native KerkenezVault /sync cache envelope (`schema: "kerkenez-bw-sync-v1"`)
        if (TryGetString(root, "schema", out string? schema) &&
            string.Equals(schema, "kerkenez-bw-sync-v1", StringComparison.Ordinal))
        {
            return ParseNativeSyncEnvelope(root, lastWriteUtc, shaHex);
        }

        // 1. Modern @bitwarden/cli stateProvider format: global_account_activeAccountId + user_<guid>_*
        if (TryGetString(root, "global_account_activeAccountId", out string? modernActiveId) &&
            !string.IsNullOrWhiteSpace(modernActiveId))
        {
            return ParseModernStateProvider(root, modernActiveId!, lastWriteUtc, shaHex);
        }

        // 2. Account-GUID nested schema: activeUserId -> <uid> object
        if (TryGetString(root, "activeUserId", out string? activeUserId) &&
            !string.IsNullOrWhiteSpace(activeUserId) &&
            root.TryGetProperty(activeUserId!, out JsonElement userObj) &&
            userObj.ValueKind == JsonValueKind.Object)
        {
            return ParseNestedUserObject(userObj, lastWriteUtc, shaHex);
        }

        // 3. Legacy flat schema: userEmail, kdf, encKey, folders, ciphers at root
        if (root.TryGetProperty("encKey", out _) || root.TryGetProperty("userEmail", out _))
        {
            return ParseLegacyFlat(root, lastWriteUtc, shaHex);
        }

        return EmptyDoc("No logged-in Bitwarden account found in data.json. Run 'bw login' first.", lastWriteUtc, shaHex);
    }

    private static BitwardenVaultDocument ParseNativeSyncEnvelope(
        JsonElement root,
        DateTimeOffset lastWriteUtc,
        string shaHex)
    {
        TryGetStringCI(root, "email", out string? email);
        var kdf = root.TryGetProperty("kdf", out JsonElement kdfEl) && kdfEl.ValueKind == JsonValueKind.Object
            ? ParseKdfObject(kdfEl)
            : new KdfParameters(BitwardenKdfType.Pbkdf2Sha256, 600_000);

        if (!TryGetPropertyCI(root, "sync", out JsonElement syncEl) || syncEl.ValueKind != JsonValueKind.Object)
        {
            return EmptyDoc("Cached Bitwarden sync payload is incomplete. Please log in again.", lastWriteUtc, shaHex);
        }

        string encKey = string.Empty;
        string? encPrivateKey = null;
        var orgKeys = new Dictionary<string, string>(StringComparer.Ordinal);

        if (TryGetPropertyCI(syncEl, "profile", out JsonElement profileEl) && profileEl.ValueKind == JsonValueKind.Object)
        {
            if (string.IsNullOrWhiteSpace(email))
            {
                TryGetStringCI(profileEl, "email", out email);
            }
            if (TryGetStringCI(profileEl, "key", out string? k) && !string.IsNullOrEmpty(k))
            {
                encKey = k;
            }
            if (TryGetStringCI(profileEl, "privateKey", out string? pk) && !string.IsNullOrEmpty(pk))
            {
                encPrivateKey = pk;
            }
            if (TryGetPropertyCI(profileEl, "organizations", out JsonElement orgsEl) && orgsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement org in orgsEl.EnumerateArray())
                {
                    if (org.ValueKind == JsonValueKind.Object &&
                        TryGetStringCI(org, "id", out string? oid) && !string.IsNullOrEmpty(oid) &&
                        TryGetStringCI(org, "key", out string? okey) && !string.IsNullOrEmpty(okey))
                    {
                        orgKeys[oid!] = okey!;
                    }
                }
            }
        }

        var folders = new List<BitwardenFolderRecord>();
        if (TryGetPropertyCI(syncEl, "folders", out JsonElement foldersEl) && foldersEl.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement f in foldersEl.EnumerateArray())
            {
                if (f.ValueKind == JsonValueKind.Object &&
                    TryGetStringCI(f, "id", out string? fid) && !string.IsNullOrEmpty(fid) &&
                    TryGetStringCI(f, "name", out string? fname) && !string.IsNullOrEmpty(fname))
                {
                    folders.Add(new BitwardenFolderRecord(fid!, fname!));
                }
            }
        }

        var ciphers = new List<BitwardenCipherRecord>();
        if (TryGetPropertyCI(syncEl, "ciphers", out JsonElement ciphersEl) && ciphersEl.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement c in ciphersEl.EnumerateArray())
            {
                if (c.ValueKind == JsonValueKind.Object)
                {
                    TryAddCipherObjectCI(c, ciphers);
                }
            }
        }

        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(encKey))
        {
            return EmptyDoc("Cached Bitwarden account is incomplete. Please sign in.", lastWriteUtc, shaHex);
        }

        return new BitwardenVaultDocument
        {
            HasActiveAccount = true,
            Email = email!,
            Kdf = kdf,
            EncKey = encKey,
            EncPrivateKey = encPrivateKey,
            EncOrganizationKeys = orgKeys,
            Folders = folders,
            Ciphers = ciphers,
            LastWriteUtc = lastWriteUtc,
            FileSha256Hex = shaHex,
            StatusMessage = $"Synced {ciphers.Count} items for {email}."
        };
    }

    private static void TryAddCipherObjectCI(JsonElement obj, List<BitwardenCipherRecord> dest)
    {
        if (TryGetPropertyCI(obj, "deletedDate", out JsonElement del) &&
            del.ValueKind == JsonValueKind.String &&
            !string.IsNullOrWhiteSpace(del.GetString()))
        {
            return;
        }

        if (!TryGetStringCI(obj, "id", out string? id) || string.IsNullOrWhiteSpace(id)) return;
        int type = TryGetPropertyCI(obj, "type", out JsonElement tEl) && tEl.ValueKind == JsonValueKind.Number ? tEl.GetInt32() : 1;
        if (type is not 1 and not 2) return;
        if (!TryGetStringCI(obj, "name", out string? encName) || string.IsNullOrWhiteSpace(encName)) return;

        TryGetStringCI(obj, "folderId", out string? folderId);
        TryGetStringCI(obj, "organizationId", out string? orgId);
        TryGetStringCI(obj, "key", out string? encKey);
        TryGetStringCI(obj, "notes", out string? encNotes);

        bool favorite = TryGetPropertyCI(obj, "favorite", out JsonElement favEl) && favEl.ValueKind == JsonValueKind.True;
        bool reprompt = TryGetPropertyCI(obj, "reprompt", out JsonElement repEl) &&
                        ((repEl.ValueKind == JsonValueKind.Number && repEl.GetInt32() == 1) ||
                         repEl.ValueKind == JsonValueKind.True);

        string? encUser = null, encPass = null, encTotp = null;
        var uris = new List<string>();
        if (TryGetPropertyCI(obj, "login", out JsonElement loginEl) && loginEl.ValueKind == JsonValueKind.Object)
        {
            TryGetStringCI(loginEl, "username", out encUser);
            TryGetStringCI(loginEl, "password", out encPass);
            TryGetStringCI(loginEl, "totp", out encTotp);
            if (TryGetPropertyCI(loginEl, "uris", out JsonElement urisEl) && urisEl.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement uObj in urisEl.EnumerateArray())
                {
                    if (uObj.ValueKind == JsonValueKind.Object &&
                        TryGetStringCI(uObj, "uri", out string? encUri) &&
                        !string.IsNullOrWhiteSpace(encUri))
                    {
                        uris.Add(encUri!);
                    }
                }
            }
        }

        dest.Add(new BitwardenCipherRecord(
            id!, type,
            string.IsNullOrWhiteSpace(folderId) ? null : folderId,
            string.IsNullOrWhiteSpace(orgId) ? null : orgId,
            favorite, reprompt,
            string.IsNullOrWhiteSpace(encKey) ? null : encKey,
            encName!,
            string.IsNullOrWhiteSpace(encUser) ? null : encUser,
            string.IsNullOrWhiteSpace(encPass) ? null : encPass,
            string.IsNullOrWhiteSpace(encTotp) ? null : encTotp,
            string.IsNullOrWhiteSpace(encNotes) ? null : encNotes,
            uris));
    }

    private static bool TryGetPropertyCI(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.ValueKind == JsonValueKind.Object)
        {
            if (obj.TryGetProperty(name, out value)) return true;
            foreach (JsonProperty prop in obj.EnumerateObject())
            {
                if (prop.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                {
                    value = prop.Value;
                    return true;
                }
            }
        }
        value = default;
        return false;
    }

    private static bool TryGetStringCI(JsonElement obj, string name, out string? value)
    {
        value = null;
        if (TryGetPropertyCI(obj, name, out JsonElement el) && el.ValueKind == JsonValueKind.String)
        {
            value = el.GetString();
            return true;
        }
        return false;
    }

    private static BitwardenVaultDocument ParseModernStateProvider(
        JsonElement root,
        string userId,
        DateTimeOffset lastWriteUtc,
        string shaHex)
    {
        string prefix = $"user_{userId}_";

        string email = string.Empty;
        if (root.TryGetProperty("global_account_accounts", out JsonElement accountsObj) &&
            accountsObj.ValueKind == JsonValueKind.Object &&
            accountsObj.TryGetProperty(userId, out JsonElement acctObj) &&
            acctObj.ValueKind == JsonValueKind.Object)
        {
            TryGetString(acctObj, "email", out email!);
        }

        if (string.IsNullOrWhiteSpace(email) &&
            root.TryGetProperty(prefix + "profile_profile", out JsonElement profObj) &&
            profObj.ValueKind == JsonValueKind.Object)
        {
            TryGetString(profObj, "email", out email!);
        }

        var kdf = new KdfParameters(BitwardenKdfType.Pbkdf2Sha256, 600_000);
        if (root.TryGetProperty(prefix + "kdfConfig_kdfConfig", out JsonElement kdfObj) &&
            kdfObj.ValueKind == JsonValueKind.Object)
        {
            kdf = ParseKdfObject(kdfObj);
        }

        string encKey = string.Empty;
        if (TryGetNestedUserKey(root, prefix, out string? foundKey))
        {
            encKey = foundKey!;
        }

        string? encPrivateKey = null;
        if (TryGetStringOrEncryptedWrapper(root, prefix + "crypto_privateKey", out string? priv) ||
            TryGetStringOrEncryptedWrapper(root, prefix + "keyDefinition_privateKey", out priv))
        {
            encPrivateKey = priv;
        }

        var orgKeys = new Dictionary<string, string>(StringComparer.Ordinal);
        if (root.TryGetProperty(prefix + "crypto_organizationKeys", out JsonElement orgObj) ||
            root.TryGetProperty(prefix + "keyDefinition_organizationKeys", out orgObj))
        {
            ParseOrgKeysObject(orgObj, orgKeys);
        }

        var folders = new List<BitwardenFolderRecord>();
        if (root.TryGetProperty(prefix + "folder_folders", out JsonElement foldersEl))
        {
            ParseFoldersElement(foldersEl, folders);
        }

        var ciphers = new List<BitwardenCipherRecord>();
        if (root.TryGetProperty(prefix + "ciphers_ciphers", out JsonElement ciphersEl))
        {
            ParseCiphersElement(ciphersEl, ciphers);
        }

        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(encKey))
        {
            return EmptyDoc("Bitwarden CLI account state is incomplete; run 'bw login' and 'bw sync'.", lastWriteUtc, shaHex);
        }

        return new BitwardenVaultDocument
        {
            HasActiveAccount = true,
            Email = email,
            Kdf = kdf,
            EncKey = encKey,
            EncPrivateKey = encPrivateKey,
            EncOrganizationKeys = orgKeys,
            Folders = folders,
            Ciphers = ciphers,
            LastWriteUtc = lastWriteUtc,
            FileSha256Hex = shaHex,
            StatusMessage = $"Loaded {ciphers.Count} items for {email}."
        };
    }

    private static bool TryGetNestedUserKey(JsonElement root, string prefix, out string? encKey)
    {
        encKey = null;
        string[] candidateKeys =
        [
            prefix + "crypto_masterKeyEncryptedUserKey",
            prefix + "keyDefinition_masterKeyEncryptedUserKey",
            prefix + "crypto_userKey",
            prefix + "keyDefinition_userKey",
            prefix + "crypto_key"
        ];

        foreach (string k in candidateKeys)
        {
            if (TryGetStringOrEncryptedWrapper(root, k, out encKey) && !string.IsNullOrWhiteSpace(encKey))
            {
                return true;
            }
        }
        return false;
    }

    private static bool TryGetStringOrEncryptedWrapper(JsonElement parent, string propName, out string? value)
    {
        value = null;
        if (!parent.TryGetProperty(propName, out JsonElement el))
        {
            return false;
        }
        if (el.ValueKind == JsonValueKind.String)
        {
            value = el.GetString();
            return !string.IsNullOrWhiteSpace(value);
        }
        if (el.ValueKind == JsonValueKind.Object)
        {
            if (TryGetString(el, "encryptedString", out value) ||
                TryGetString(el, "key", out value))
            {
                return !string.IsNullOrWhiteSpace(value);
            }
        }
        return false;
    }

    private static BitwardenVaultDocument ParseNestedUserObject(
        JsonElement userObj,
        DateTimeOffset lastWriteUtc,
        string shaHex)
    {
        string email = string.Empty;
        var kdf = new KdfParameters(BitwardenKdfType.Pbkdf2Sha256, 600_000);
        string encKey = string.Empty;
        string? encPrivateKey = null;
        var orgKeys = new Dictionary<string, string>(StringComparer.Ordinal);
        var folders = new List<BitwardenFolderRecord>();
        var ciphers = new List<BitwardenCipherRecord>();

        if (userObj.TryGetProperty("profile", out JsonElement profile) && profile.ValueKind == JsonValueKind.Object)
        {
            TryGetString(profile, "email", out email!);
            if (profile.TryGetProperty("kdfType", out _) || profile.TryGetProperty("kdf", out _))
            {
                kdf = ParseKdfObject(profile);
            }
        }

        if (userObj.TryGetProperty("keys", out JsonElement keys) && keys.ValueKind == JsonValueKind.Object)
        {
            if (TryGetStringOrEncryptedWrapper(keys, "masterKeyEncryptedUserKey", out string? mk) ||
                TryGetStringOrEncryptedWrapper(keys, "cryptoSymmetricKey", out mk) ||
                TryGetStringOrEncryptedWrapper(keys, "encKey", out mk))
            {
                encKey = mk ?? string.Empty;
            }

            if (TryGetStringOrEncryptedWrapper(keys, "privateKey", out string? pk) ||
                TryGetStringOrEncryptedWrapper(keys, "encPrivateKey", out pk))
            {
                encPrivateKey = pk;
            }

            if (keys.TryGetProperty("organizationKeys", out JsonElement orgObj))
            {
                ParseOrgKeysObject(orgObj, orgKeys);
            }
        }

        if (userObj.TryGetProperty("data", out JsonElement dataObj) && dataObj.ValueKind == JsonValueKind.Object)
        {
            if (dataObj.TryGetProperty("folders", out JsonElement fObj))
            {
                ParseFoldersElement(fObj, folders);
            }
            if (dataObj.TryGetProperty("ciphers", out JsonElement cObj))
            {
                ParseCiphersElement(cObj, ciphers);
            }
        }

        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(encKey))
        {
            return EmptyDoc("Nested Bitwarden user state is incomplete; run 'bw login' and 'bw sync'.", lastWriteUtc, shaHex);
        }

        return new BitwardenVaultDocument
        {
            HasActiveAccount = true,
            Email = email,
            Kdf = kdf,
            EncKey = encKey,
            EncPrivateKey = encPrivateKey,
            EncOrganizationKeys = orgKeys,
            Folders = folders,
            Ciphers = ciphers,
            LastWriteUtc = lastWriteUtc,
            FileSha256Hex = shaHex,
            StatusMessage = $"Loaded {ciphers.Count} items for {email}."
        };
    }

    private static BitwardenVaultDocument ParseLegacyFlat(
        JsonElement root,
        DateTimeOffset lastWriteUtc,
        string shaHex)
    {
        TryGetString(root, "userEmail", out string? email);
        TryGetString(root, "encKey", out string? encKey);
        TryGetString(root, "encPrivateKey", out string? encPrivateKey);
        var kdf = ParseKdfObject(root);

        var orgKeys = new Dictionary<string, string>(StringComparer.Ordinal);
        if (root.TryGetProperty("encOrgKeys", out JsonElement orgObj))
        {
            ParseOrgKeysObject(orgObj, orgKeys);
        }

        var folders = new List<BitwardenFolderRecord>();
        if (root.TryGetProperty("folders", out JsonElement fEl))
        {
            ParseFoldersElement(fEl, folders);
        }

        var ciphers = new List<BitwardenCipherRecord>();
        if (root.TryGetProperty("ciphers", out JsonElement cEl))
        {
            ParseCiphersElement(cEl, ciphers);
        }

        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(encKey))
        {
            return EmptyDoc("Legacy Bitwarden data.json is missing userEmail or encKey.", lastWriteUtc, shaHex);
        }

        return new BitwardenVaultDocument
        {
            HasActiveAccount = true,
            Email = email!,
            Kdf = kdf,
            EncKey = encKey!,
            EncPrivateKey = encPrivateKey,
            EncOrganizationKeys = orgKeys,
            Folders = folders,
            Ciphers = ciphers,
            LastWriteUtc = lastWriteUtc,
            FileSha256Hex = shaHex,
            StatusMessage = $"Loaded {ciphers.Count} items for {email}."
        };
    }

    private static KdfParameters ParseKdfObject(JsonElement obj)
    {
        int kdfTypeInt = 0;
        if (obj.TryGetProperty("kdfType", out JsonElement kt) && kt.ValueKind == JsonValueKind.Number)
        {
            kdfTypeInt = kt.GetInt32();
        }
        else if (obj.TryGetProperty("kdf", out JsonElement k) && k.ValueKind == JsonValueKind.Number)
        {
            kdfTypeInt = k.GetInt32();
        }

        int iters = 600_000;
        if (obj.TryGetProperty("iterations", out JsonElement itEl) && itEl.ValueKind == JsonValueKind.Number)
        {
            iters = itEl.GetInt32();
        }
        else if (obj.TryGetProperty("kdfIterations", out JsonElement kitEl) && kitEl.ValueKind == JsonValueKind.Number)
        {
            iters = kitEl.GetInt32();
        }

        int mem = 64;
        if (obj.TryGetProperty("memory", out JsonElement mEl) && mEl.ValueKind == JsonValueKind.Number)
        {
            mem = mEl.GetInt32();
        }
        else if (obj.TryGetProperty("kdfMemory", out JsonElement kmEl) && kmEl.ValueKind == JsonValueKind.Number)
        {
            mem = kmEl.GetInt32();
        }

        int par = 4;
        if (obj.TryGetProperty("parallelism", out JsonElement pEl) && pEl.ValueKind == JsonValueKind.Number)
        {
            par = pEl.GetInt32();
        }
        else if (obj.TryGetProperty("kdfParallelism", out JsonElement kpEl) && kpEl.ValueKind == JsonValueKind.Number)
        {
            par = kpEl.GetInt32();
        }

        return new KdfParameters(
            kdfTypeInt == 1 ? BitwardenKdfType.Argon2id : BitwardenKdfType.Pbkdf2Sha256,
            Math.Max(1, iters),
            Math.Max(16, mem),
            Math.Max(1, par));
    }

    private static void ParseOrgKeysObject(JsonElement orgObj, Dictionary<string, string> dest)
    {
        if (orgObj.ValueKind != JsonValueKind.Object) return;
        foreach (JsonProperty prop in orgObj.EnumerateObject())
        {
            if (prop.Value.ValueKind == JsonValueKind.String)
            {
                string? s = prop.Value.GetString();
                if (!string.IsNullOrWhiteSpace(s))
                {
                    dest[prop.Name] = s;
                }
            }
            else if (prop.Value.ValueKind == JsonValueKind.Object &&
                     TryGetString(prop.Value, "key", out string? nestedKey) &&
                     !string.IsNullOrWhiteSpace(nestedKey))
            {
                dest[prop.Name] = nestedKey!;
            }
        }
    }

    private static void ParseFoldersElement(JsonElement el, List<BitwardenFolderRecord> dest)
    {
        if (el.ValueKind == JsonValueKind.Object)
        {
            // Often nested under "encrypted": { id: { id, name } } or direct { id: { id, name } }
            if (el.TryGetProperty("encrypted", out JsonElement enc) && enc.ValueKind == JsonValueKind.Object)
            {
                el = enc;
            }
            foreach (JsonProperty prop in el.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.Object)
                {
                    AddFolderObject(prop.Value, prop.Name, dest);
                }
            }
        }
        else if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in el.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object)
                {
                    AddFolderObject(item, null, dest);
                }
            }
        }
    }

    private static void AddFolderObject(JsonElement obj, string? fallbackId, List<BitwardenFolderRecord> dest)
    {
        TryGetString(obj, "id", out string? id);
        id ??= fallbackId;
        if (string.IsNullOrWhiteSpace(id)) return;
        if (!TryGetString(obj, "name", out string? name) || string.IsNullOrWhiteSpace(name)) return;
        dest.Add(new BitwardenFolderRecord(id!, name!));
    }

    private static void ParseCiphersElement(JsonElement el, List<BitwardenCipherRecord> dest)
    {
        if (el.ValueKind == JsonValueKind.Object)
        {
            if (el.TryGetProperty("encrypted", out JsonElement enc) && enc.ValueKind == JsonValueKind.Object)
            {
                el = enc;
            }
            foreach (JsonProperty prop in el.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.Object)
                {
                    TryAddCipherObject(prop.Value, prop.Name, dest);
                }
            }
        }
        else if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in el.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object)
                {
                    TryAddCipherObject(item, null, dest);
                }
            }
        }
    }

    private static void TryAddCipherObject(JsonElement obj, string? fallbackId, List<BitwardenCipherRecord> dest)
    {
        // Skip soft-deleted ciphers
        if (obj.TryGetProperty("deletedDate", out JsonElement del) &&
            del.ValueKind == JsonValueKind.String &&
            !string.IsNullOrWhiteSpace(del.GetString()))
        {
            return;
        }

        TryGetString(obj, "id", out string? id);
        id ??= fallbackId;
        if (string.IsNullOrWhiteSpace(id)) return;

        int type = 1;
        if (obj.TryGetProperty("type", out JsonElement tEl) && tEl.ValueKind == JsonValueKind.Number)
        {
            type = tEl.GetInt32();
        }
        if (type is not 1 and not 2) return; // Login (1) or Secure Note (2)

        TryGetString(obj, "name", out string? encName);
        if (string.IsNullOrWhiteSpace(encName)) return;

        TryGetString(obj, "folderId", out string? folderId);
        TryGetString(obj, "organizationId", out string? orgId);
        TryGetString(obj, "key", out string? encKey);
        TryGetString(obj, "notes", out string? encNotes);

        bool favorite = obj.TryGetProperty("favorite", out JsonElement favEl) && favEl.ValueKind == JsonValueKind.True;
        bool reprompt = obj.TryGetProperty("reprompt", out JsonElement repEl) &&
                        ((repEl.ValueKind == JsonValueKind.Number && repEl.GetInt32() == 1) ||
                         repEl.ValueKind == JsonValueKind.True);

        string? encUser = null;
        string? encPass = null;
        string? encTotp = null;
        var uris = new List<string>();

        if (obj.TryGetProperty("login", out JsonElement loginEl) && loginEl.ValueKind == JsonValueKind.Object)
        {
            TryGetString(loginEl, "username", out encUser);
            TryGetString(loginEl, "password", out encPass);
            TryGetString(loginEl, "totp", out encTotp);

            if (loginEl.TryGetProperty("uris", out JsonElement urisEl) && urisEl.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement uObj in urisEl.EnumerateArray())
                {
                    if (uObj.ValueKind == JsonValueKind.Object &&
                        TryGetString(uObj, "uri", out string? encUri) &&
                        !string.IsNullOrWhiteSpace(encUri))
                    {
                        uris.Add(encUri!);
                    }
                }
            }
        }

        dest.Add(new BitwardenCipherRecord(
            id!,
            type,
            string.IsNullOrWhiteSpace(folderId) ? null : folderId,
            string.IsNullOrWhiteSpace(orgId) ? null : orgId,
            favorite,
            reprompt,
            string.IsNullOrWhiteSpace(encKey) ? null : encKey,
            encName!,
            string.IsNullOrWhiteSpace(encUser) ? null : encUser,
            string.IsNullOrWhiteSpace(encPass) ? null : encPass,
            string.IsNullOrWhiteSpace(encTotp) ? null : encTotp,
            string.IsNullOrWhiteSpace(encNotes) ? null : encNotes,
            uris));
    }

    private static bool TryGetString(JsonElement obj, string name, out string? value)
    {
        value = null;
        if (obj.TryGetProperty(name, out JsonElement el) && el.ValueKind == JsonValueKind.String)
        {
            value = el.GetString();
            return true;
        }
        return false;
    }

    private static BitwardenVaultDocument EmptyDoc(
        string message,
        DateTimeOffset? lastWrite = null,
        string? shaHex = null) => new()
    {
        HasActiveAccount = false,
        Email = string.Empty,
        Kdf = new KdfParameters(BitwardenKdfType.Pbkdf2Sha256, 600_000),
        EncKey = string.Empty,
        EncOrganizationKeys = new Dictionary<string, string>(),
        Folders = Array.Empty<BitwardenFolderRecord>(),
        Ciphers = Array.Empty<BitwardenCipherRecord>(),
        LastWriteUtc = lastWrite ?? DateTimeOffset.MinValue,
        FileSha256Hex = shaHex ?? string.Empty,
        StatusMessage = message
    };
}
