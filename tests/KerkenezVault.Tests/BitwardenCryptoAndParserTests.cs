using System.Net;
using System.Security.Cryptography;
using System.Text;
using KerkenezVault.Core.Providers;
using KerkenezVault.Core.Providers.Bitwarden;
using KerkenezVault.Core.Search;
using Xunit;

namespace KerkenezVault.Tests;

public sealed class BitwardenCryptoAndParserTests : IDisposable
{
    private readonly string _tempDir;

    public BitwardenCryptoAndParserTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "KerkenezVault_BwTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void Pbkdf2_And_Argon2id_MasterKey_Stretch_And_Type2_RoundTrip()
    {
        const string email = "  User@Example.COM ";
        byte[] pwd = "correct-horse-battery-staple"u8.ToArray();

        // PBKDF2-SHA256 + HKDF-Expand
        using var mk0 = BitwardenCrypto.DeriveMasterKey(pwd, email, new KdfParameters(BitwardenKdfType.Pbkdf2Sha256, 1000));
        Assert.Equal(32, mk0.ByteLength);
        using var stretched0 = BitwardenCrypto.StretchMasterKey(mk0.AsReadOnlySpan());
        Assert.Equal(64, stretched0.ByteLength);

        // Verify lowercase/trimmed normalization
        using var mk0Norm = BitwardenCrypto.DeriveMasterKey(pwd, "user@example.com", new KdfParameters(BitwardenKdfType.Pbkdf2Sha256, 1000));
        Assert.True(CryptographicOperations.FixedTimeEquals(mk0.AsReadOnlySpan(), mk0Norm.AsReadOnlySpan()));

        // Argon2id + HKDF-Expand
        using var mk1 = BitwardenCrypto.DeriveMasterKey(pwd, email, new KdfParameters(BitwardenKdfType.Argon2id, 2, 16, 1));
        Assert.Equal(32, mk1.ByteLength);
        using var stretched1 = BitwardenCrypto.StretchMasterKey(mk1.AsReadOnlySpan());
        Assert.Equal(64, stretched1.ByteLength);

        // Wrap and unwrap 64-byte User Symmetric Key
        byte[] userSymKey = RandomNumberGenerator.GetBytes(64);
        string encKey = BitwardenCrypto.EncryptType2ForTesting(userSymKey, stretched1.AsReadOnlySpan());
        using var unwrapped = BitwardenCrypto.UnwrapUserSymmetricKey(encKey, stretched1.AsReadOnlySpan());
        Assert.True(CryptographicOperations.FixedTimeEquals(userSymKey, unwrapped.AsReadOnlySpan()));
    }

    [Fact]
    public void Type2_EncString_Rejects_Tampered_Mac_Iv_Or_Ciphertext()
    {
        byte[] symKey = RandomNumberGenerator.GetBytes(64);
        string enc = BitwardenCrypto.EncryptType2ForTesting("MySecretPassword"u8, symKey);

        string[] parts = enc["2.".Length..].Split('|');
        Assert.Equal(3, parts.Length);

        // Flip 1 bit in MAC
        byte[] macBytes = Convert.FromBase64String(parts[2]);
        macBytes[0] ^= 0x01;
        string tamperedMac = $"2.{parts[0]}|{parts[1]}|{Convert.ToBase64String(macBytes)}";
        Assert.Throws<CryptographicException>(() => BitwardenCrypto.DecryptEncStringToBytes(tamperedMac, symKey));

        // Flip 1 bit in ciphertext (MAC unchanged -> must fail MAC check before AES)
        byte[] ctBytes = Convert.FromBase64String(parts[1]);
        ctBytes[0] ^= 0x80;
        string tamperedCt = $"2.{parts[0]}|{Convert.ToBase64String(ctBytes)}|{parts[2]}";
        Assert.Throws<CryptographicException>(() => BitwardenCrypto.DecryptEncStringToBytes(tamperedCt, symKey));

        // Flip 1 bit in IV
        byte[] ivBytes = Convert.FromBase64String(parts[0]);
        ivBytes[0] ^= 0x40;
        string tamperedIv = $"2.{Convert.ToBase64String(ivBytes)}|{parts[1]}|{parts[2]}";
        Assert.Throws<CryptographicException>(() => BitwardenCrypto.DecryptEncStringToBytes(tamperedIv, symKey));
    }

    [Fact]
    public void PerCipherKey_And_RsaOaep_OrgKeys_Type4_And_Type6_Decrypt_Cleanly()
    {
        byte[] userSymKey = RandomNumberGenerator.GetBytes(64);
        byte[] orgKey = RandomNumberGenerator.GetBytes(64);
        byte[] perItemKey = RandomNumberGenerator.GetBytes(64);

        using var rsa = RSA.Create(2048);
        byte[] pkcs8 = rsa.ExportPkcs8PrivateKey();

        // Type 4: RSA-OAEP-SHA1; Type 6: RSA-OAEP-SHA256
        string orgEnc4 = "4." + Convert.ToBase64String(rsa.Encrypt(orgKey, RSAEncryptionPadding.OaepSHA1));
        string orgEnc6 = "6." + Convert.ToBase64String(rsa.Encrypt(orgKey, RSAEncryptionPadding.OaepSHA256));

        using var unwrappedOrg4 = BitwardenCrypto.UnwrapOrganizationKey(orgEnc4, pkcs8);
        using var unwrappedOrg6 = BitwardenCrypto.UnwrapOrganizationKey(orgEnc6, pkcs8);
        Assert.True(CryptographicOperations.FixedTimeEquals(orgKey, unwrappedOrg4.AsReadOnlySpan()));
        Assert.True(CryptographicOperations.FixedTimeEquals(orgKey, unwrappedOrg6.AsReadOnlySpan()));

        // Per-cipher key wrapped with orgKey, protecting field
        string cipherKeyEnc = BitwardenCrypto.EncryptType2ForTesting(perItemKey, orgKey);
        using var unwrappedItemKey = BitwardenCrypto.UnwrapPerCipherKey(cipherKeyEnc, unwrappedOrg6.AsReadOnlySpan());
        string encSecret = BitwardenCrypto.EncryptType2ForTesting("OrgSharedPass!99"u8, unwrappedItemKey.AsReadOnlySpan());

        using var dec = BitwardenCrypto.DecryptEncStringToUtf16(encSecret, unwrappedItemKey.AsReadOnlySpan());
        Assert.Equal("OrgSharedPass!99", new string(dec.AsReadOnlyCharSpan()));
    }

    [Fact]
    public void DataJsonParser_Supports_Legacy_And_Modern_Schemas_With_TwoTier_And_Reprompt()
    {
        const string email = "tester@kerkenez.dev";
        byte[] pwd = "VaultMasterPassword!"u8.ToArray();
        var kdf = new KdfParameters(BitwardenKdfType.Pbkdf2Sha256, 1000);

        using var mk = BitwardenCrypto.DeriveMasterKey(pwd, email, kdf);
        using var stretched = BitwardenCrypto.StretchMasterKey(mk.AsReadOnlySpan());

        byte[] userKey = RandomNumberGenerator.GetBytes(64);
        string encKey = BitwardenCrypto.EncryptType2ForTesting(userKey, stretched.AsReadOnlySpan());

        byte[] itemKey = RandomNumberGenerator.GetBytes(64);
        string encItemKey = BitwardenCrypto.EncryptType2ForTesting(itemKey, userKey);

        string encFolderName = BitwardenCrypto.EncryptType2ForTesting("Work"u8, userKey);
        string encName = BitwardenCrypto.EncryptType2ForTesting("Production SSH"u8, itemKey);
        string encUser = BitwardenCrypto.EncryptType2ForTesting("ops@prod"u8, itemKey);
        // Deliberately put invalid EncString in password to prove LoadMetadata NEVER decrypts passwords (Two-Tier)!
        string encBadPassOnlyForTwoTierTest = "2.INVALID|NOT_EVEN_DECRYPTED|ON_METADATA_LOAD";
        string encRealPass = BitwardenCrypto.EncryptType2ForTesting("RealProdPass#123"u8, itemKey);
        string encTotp = BitwardenCrypto.EncryptType2ForTesting("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"u8, itemKey);
        string encUri = BitwardenCrypto.EncryptType2ForTesting("https://prod.example.com"u8, itemKey);

        // 1. Modern @bitwarden/cli schema (`user_<guid>_*`)
        string userId = "11111111-2222-3333-4444-555555555555";
        string modernJson = $$"""
        {
          "global_account_activeAccountId": "{{userId}}",
          "global_account_accounts": {
            "{{userId}}": { "email": "{{email}}", "name": "Tester" }
          },
          "user_{{userId}}_kdfConfig_kdfConfig": { "kdfType": 0, "iterations": 1000 },
          "user_{{userId}}_crypto_masterKeyEncryptedUserKey": "{{encKey}}",
          "user_{{userId}}_folder_folders": {
            "f1": { "id": "f1", "name": "{{encFolderName}}" }
          },
          "user_{{userId}}_ciphers_ciphers": {
            "c1": {
              "id": "c1",
              "type": 1,
              "folderId": "f1",
              "favorite": true,
              "reprompt": 1,
              "key": "{{encItemKey}}",
              "name": "{{encName}}",
              "login": {
                "username": "{{encUser}}",
                "password": "{{encBadPassOnlyForTwoTierTest}}",
                "totp": "{{encTotp}}",
                "uris": [ { "uri": "{{encUri}}" } ]
              }
            }
          }
        }
        """;

        string modernPath = Path.Combine(_tempDir, "modern_data.json");
        File.WriteAllText(modernPath, modernJson);

        var provider = new BitwardenVaultProvider(
            dataJsonPathProvider: () => modernPath,
            nativeCachePathProvider: () => Path.Combine(_tempDir, "no_native_cache.json"),
            nativeSessionPathProvider: () => Path.Combine(_tempDir, "no_native_session.bin"));
        var status = provider.InspectStatus();
        Assert.True(status.IsConfigured);
        Assert.Equal(email, status.AccountLabel);

        Assert.True(provider.TryDeriveAndUnwrapUserKey(pwd, out var unwrappedKey, out _));
        Assert.NotNull(unwrappedKey);
        using (unwrappedKey!)
        {
            var snap = provider.LoadMetadata(unwrappedKey.AsReadOnlySpan());
            Assert.Single(snap.Folders);
            Assert.Equal("Work", snap.Folders[0].Name);
            Assert.Single(snap.Items);
            Assert.Equal("Production SSH", snap.Items[0].Name);
            Assert.Equal("ops@prod", snap.Items[0].Username);
            Assert.True(snap.Items[0].Favorite);
            Assert.True(snap.Items[0].Reprompt);
            Assert.True(snap.Items[0].HasTotp);

            // Search engine check
            var rows = VaultSearchEngine.BuildRows(snap, "prod.example", new HashSet<string>());
            Assert.Single(rows);
            Assert.Equal("c1", rows[0].Item!.Id);

            // Now replace password with valid encrypted password and test on-demand decryption + TOTP
            string updatedJson = modernJson.Replace(encBadPassOnlyForTwoTierTest, encRealPass);
            File.WriteAllText(modernPath, updatedJson);
            File.SetLastWriteTimeUtc(modernPath, DateTime.UtcNow.AddSeconds(2));

            var pwdRes = provider.DecryptSecretField("c1", SecretFieldKind.Password, unwrappedKey.AsReadOnlySpan());
            Assert.True(pwdRes.Succeeded);
            Assert.NotNull(pwdRes.ValueChars);
            using (pwdRes.ValueChars!)
            {
                Assert.Equal("RealProdPass#123", new string(pwdRes.ValueChars.AsReadOnlyCharSpan()));
            }

            var totpRes = provider.DecryptSecretField("c1", SecretFieldKind.TotpCode, unwrappedKey.AsReadOnlySpan(), DateTimeOffset.FromUnixTimeSeconds(59));
            Assert.True(totpRes.Succeeded);
            Assert.NotNull(totpRes.ValueChars);
            using (totpRes.ValueChars!)
            {
                Assert.Equal("287082", new string(totpRes.ValueChars.AsReadOnlyCharSpan()));
            }

            snap.Wipe();
            Assert.Empty(snap.Items);
        }

        // 2. Legacy flat schema check
        string legacyJson = $$"""
        {
          "userEmail": "{{email}}",
          "kdf": 0,
          "kdfIterations": 1000,
          "encKey": "{{encKey}}",
          "folders": [ { "id": "f1", "name": "{{encFolderName}}" } ],
          "ciphers": [ { "id": "c1", "type": 1, "reprompt": 1, "key": "{{encItemKey}}", "name": "{{encName}}", "login": { "username": "{{encUser}}", "password": "{{encRealPass}}" } } ]
        }
        """;
        var legacyDoc = BitwardenDataParser.ParseJsonString(legacyJson);
        Assert.True(legacyDoc.HasActiveAccount);
        Assert.Single(legacyDoc.Folders);
        Assert.Single(legacyDoc.Ciphers);
        Assert.True(legacyDoc.Ciphers[0].Reprompt);
    }

    [Fact]
    public void ResolveEndpoints_And_ComputeMasterPasswordHash_Work_Correctly()
    {
        var us = BitwardenApiClient.ResolveEndpoints("https://vault.bitwarden.com");
        Assert.Equal("https://identity.bitwarden.com", us.IdentityBaseUrl);
        Assert.Equal("https://api.bitwarden.com", us.ApiBaseUrl);

        var eu = BitwardenApiClient.ResolveEndpoints("vault.bitwarden.eu/");
        Assert.Equal("https://identity.bitwarden.eu", eu.IdentityBaseUrl);
        Assert.Equal("https://api.bitwarden.eu", eu.ApiBaseUrl);

        var self = BitwardenApiClient.ResolveEndpoints("https://vault.example.org/");
        Assert.Equal("https://vault.example.org/identity", self.IdentityBaseUrl);
        Assert.Equal("https://vault.example.org/api", self.ApiBaseUrl);

        byte[] mk = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        byte[] pwd = "MyMasterPassword!"u8.ToArray();
        string hash1 = BitwardenCrypto.ComputeMasterPasswordHash(mk, pwd);
        string hash2 = BitwardenCrypto.ComputeMasterPasswordHash(mk, pwd);
        Assert.Equal(hash1, hash2);
        Assert.Equal(32, Convert.FromBase64String(hash1).Length);
    }

    [Fact]
    public async Task BitwardenApiClient_Prelogin_2FA_Login_Sync_And_Envelope_Parse_Work()
    {
        byte[] pwd = "DemoApiPassword!"u8.ToArray();
        const string email = "api@kerkenez.dev";
        var kdf = new KdfParameters(BitwardenKdfType.Pbkdf2Sha256, 1000);
        using var mk = BitwardenCrypto.DeriveMasterKey(pwd, email, kdf);
        using var stretched = BitwardenCrypto.StretchMasterKey(mk.AsReadOnlySpan());
        byte[] userKey = RandomNumberGenerator.GetBytes(64);
        string encKey = BitwardenCrypto.EncryptType2ForTesting(userKey, stretched.AsReadOnlySpan());
        string encFolderName = BitwardenCrypto.EncryptType2ForTesting("Cloud"u8, userKey);
        string encItemName = BitwardenCrypto.EncryptType2ForTesting("Vaultwarden"u8, userKey);

        var handler = new MockBwHttpHandler(email, encKey, encFolderName, encItemName);
        using var client = new BitwardenApiClient(handler);

        // First login without 2FA triggers TwoFactorRequired
        var res1 = await client.LoginAsync("https://vault.bitwarden.com", email, pwd, "dev-1");
        Assert.Equal(BitwardenLoginStatus.TwoFactorRequired, res1.Status);
        Assert.Contains(0, res1.TwoFactorProviders);

        // Second login with 2FA code succeeds
        var res2 = await client.LoginAsync("https://vault.bitwarden.com", email, pwd, "dev-1", twoFactorCode: "123456", twoFactorProvider: 0);
        Assert.Equal(BitwardenLoginStatus.Success, res2.Status);
        Assert.Equal("tok_abc", res2.AccessToken);

        var syncRes = await client.FetchSyncJsonAsync("https://vault.bitwarden.com", res2.AccessToken!);
        Assert.True(syncRes.Ok);

        string envelope = $$"""
        {
          "schema": "kerkenez-bw-sync-v1",
          "serverUrl": "https://vault.bitwarden.com",
          "email": "{{email}}",
          "kdf": { "kdf": 0, "kdfIterations": 1000 },
          "sync": {{syncRes.RawSyncJson}}
        }
        """;
        var doc = BitwardenDataParser.ParseJsonString(envelope);
        Assert.True(doc.HasActiveAccount);
        Assert.Single(doc.Folders);
        Assert.Single(doc.Ciphers);

        // Folder filtering & counts
        var snap = new VaultMetadataSnapshot(
            [new VaultFolder("f1", "Work"), new VaultFolder("f2", "Personal")],
            [
                new VaultItemSummary { Id = "1", FolderId = "f1", Name = "AWS", Favorite = true, HasTotp = true },
                new VaultItemSummary { Id = "2", FolderId = "f2", Name = "Steam", Favorite = false, HasTotp = true },
                new VaultItemSummary { Id = "3", FolderId = null, Name = "Router", Favorite = false, HasTotp = false }
            ]);
        var opts = VaultSearchEngine.BuildFolderOptions(snap);
        Assert.Equal(5, opts.Count); // All folders, Favorites, Personal, Work, No Folder
        Assert.Single(VaultSearchEngine.BuildFilteredItems(snap, null, "f1", VaultFilterMode.All));
        Assert.Equal(2, VaultSearchEngine.BuildFilteredItems(snap, null, null, VaultFilterMode.HasTotp).Count);
        Assert.Single(VaultSearchEngine.BuildFilteredItems(snap, null, "__nofolder__", VaultFilterMode.All));
        // Self-hosted legacy Vaultwarden fallback (identity prelogin returns 404 -> api prelogin returns 200) + newDeviceOtp challenge
        var legacyHandler = new MockBwHttpHandler(email, encKey, encFolderName, encItemName, requireLegacyPreloginFallback: true, useNewDeviceOtp: true);
        using var legacyClient = new BitwardenApiClient(legacyHandler);
        var nd1 = await legacyClient.LoginAsync("https://vw.example.org", email, pwd, "dev-2");
        Assert.Equal(BitwardenLoginStatus.TwoFactorRequired, nd1.Status);
        Assert.Contains(-1, nd1.TwoFactorProviders);

        var nd2 = await legacyClient.LoginAsync("https://vw.example.org", email, pwd, "dev-2", twoFactorCode: "654321", twoFactorProvider: -1);
        Assert.Equal(BitwardenLoginStatus.Success, nd2.Status);
        Assert.Equal("tok_abc", nd2.AccessToken);
    }

    private sealed class MockBwHttpHandler(
        string email,
        string encKey,
        string encFolderName,
        string encItemName,
        bool requireLegacyPreloginFallback = false,
        bool useNewDeviceOtp = false) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string url = request.RequestUri!.ToString();
            if (url.EndsWith("/accounts/prelogin", StringComparison.Ordinal))
            {
                if (requireLegacyPreloginFallback && url.Contains("/identity/", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                }
                if (!requireLegacyPreloginFallback && url.Contains("api.bitwarden.com", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                }
                return JsonResp(HttpStatusCode.OK, """{"kdf":0,"kdfIterations":1000}""");
            }
            if (url.EndsWith("/connect/token", StringComparison.Ordinal))
            {
                string form = await request.Content!.ReadAsStringAsync(cancellationToken);
                if (useNewDeviceOtp)
                {
                    if (!form.Contains("newDeviceOtp=654321", StringComparison.Ordinal))
                    {
                        return JsonResp(HttpStatusCode.BadRequest, """{"error":"invalid_grant","error_description":"New device verification required","ErrorModel":{"Object":"error","Message":"New device verification required"}}""");
                    }
                }
                else if (!form.Contains("twoFactorToken=123456", StringComparison.Ordinal))
                {
                    return JsonResp(HttpStatusCode.BadRequest, """{"TwoFactorProviders":[0,1]}""");
                }
                return JsonResp(HttpStatusCode.OK, $$"""{"access_token":"tok_abc","refresh_token":"ref_xyz","Key":"{{encKey}}","Kdf":0,"KdfIterations":1000}""");
            }
            if (url.Contains("/sync", StringComparison.Ordinal))
            {
                return JsonResp(HttpStatusCode.OK, $$"""
                {
                  "Profile": { "Email": "{{email}}", "Key": "{{encKey}}" },
                  "Folders": [ { "Id": "f1", "Name": "{{encFolderName}}" } ],
                  "Ciphers": [ { "Id": "c1", "Type": 1, "FolderId": "f1", "Name": "{{encItemName}}", "Login": {} } ]
                }
                """);
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        private static HttpResponseMessage JsonResp(HttpStatusCode code, string json) =>
            new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
