using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using KerkenezVault.Core.Providers;
using KerkenezVault.Core.Providers.Bitwarden;
using KerkenezVault.Core.Security;
using Xunit;

namespace KerkenezVault.Tests;

public sealed class BitwardenWriteAndSyncTests
{
    private sealed class RecordingHttpHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, string?, HttpResponseMessage> _responder;

        public List<(HttpMethod Method, string Url, string? Body, string? Auth)> Requests { get; } = new();

        public RecordingHttpHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> responder)
        {
            _responder = responder;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string? body = request.Content is null
                ? null
                : await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            Requests.Add((request.Method, request.RequestUri?.ToString() ?? string.Empty, body, request.Headers.Authorization?.ToString()));
            return _responder(request, body);
        }
    }

    [Fact]
    public void EncryptType2_RoundTrips_With_Fresh_IV_And_Detects_Tamper()
    {
        byte[] key = RandomNumberGenerator.GetBytes(64);
        string e1 = BitwardenCrypto.EncryptUtf16Type2("Hunter2!§".AsSpan(), key);
        string e2 = BitwardenCrypto.EncryptUtf16Type2("Hunter2!§".AsSpan(), key);

        Assert.StartsWith("2.", e1, StringComparison.Ordinal);
        Assert.StartsWith("2.", e2, StringComparison.Ordinal);
        Assert.NotEqual(e1, e2); // Fresh CSPRNG 16-byte IV per call

        using var dec1 = BitwardenCrypto.DecryptEncStringToBytes(e1, key);
        Assert.Equal("Hunter2!§", Encoding.UTF8.GetString(dec1.AsReadOnlySpan()));

        // Tamper MAC suffix and verify MAC check rejects
        string tampered = e1[..^2] + (e1.EndsWith("AA", StringComparison.Ordinal) ? "BB" : "AA");
        Assert.Throws<CryptographicException>(() => BitwardenCrypto.DecryptEncStringToBytes(tampered, key));
    }

    [Fact]
    public void ValidateServerCertificate_Enforces_Pinning_And_LanOnly_SelfSigned_Rules()
    {
        byte[] actualHash = RandomNumberGenerator.GetBytes(32);
        string actualHex = Convert.ToHexString(actualHash);
        string wrongHex = new string('A', 64);

        Assert.True(BitwardenApiClient.ValidateServerCertificate(actualHash, SslPolicyErrors.None, "vault.bitwarden.com", new()));
        Assert.False(BitwardenApiClient.ValidateServerCertificate(actualHash, SslPolicyErrors.RemoteCertificateChainErrors, "example.com", new()));

        // SHA-256 pinning overrides chain when pinned hash matches, rejects when mismatched
        Assert.True(BitwardenApiClient.ValidateServerCertificate(actualHash, SslPolicyErrors.RemoteCertificateChainErrors, "192.168.1.50", new BitwardenTlsOptions(actualHex, false)));
        Assert.False(BitwardenApiClient.ValidateServerCertificate(actualHash, SslPolicyErrors.None, "vault.bitwarden.com", new BitwardenTlsOptions(wrongHex, false)));

        // Opt-in LAN self-signed trust allows RFC1918 / loopback / .local, rejects public hosts
        var lanOpts = new BitwardenTlsOptions(null, TrustSelfSignedLanCert: true);
        Assert.True(BitwardenApiClient.ValidateServerCertificate(actualHash, SslPolicyErrors.RemoteCertificateChainErrors, "localhost", lanOpts));
        Assert.True(BitwardenApiClient.ValidateServerCertificate(actualHash, SslPolicyErrors.RemoteCertificateChainErrors, "192.168.1.25", lanOpts));
        Assert.True(BitwardenApiClient.ValidateServerCertificate(actualHash, SslPolicyErrors.RemoteCertificateChainErrors, "vaultwarden.local", lanOpts));
        Assert.False(BitwardenApiClient.ValidateServerCertificate(actualHash, SslPolicyErrors.RemoteCertificateChainErrors, "evil-public.com", lanOpts));
    }

    [Fact]
    public void ResolveEndpoints_Supports_Split_Custom_Identity_And_Api_Urls()
    {
        var split = BitwardenApiClient.ResolveEndpoints(
            "https://vault.example.com",
            "https://identity.example.com/idp",
            "https://api.example.com/bw/");
        Assert.Equal("https://identity.example.com/idp", split.IdentityBaseUrl);
        Assert.Equal("https://api.example.com/bw", split.ApiBaseUrl);

        var us = BitwardenApiClient.ResolveEndpoints("https://vault.bitwarden.com");
        Assert.Equal("https://identity.bitwarden.com", us.IdentityBaseUrl);
        Assert.Equal("https://api.bitwarden.com", us.ApiBaseUrl);
    }

    [Fact]
    public async Task ApiKey_Login_And_Cipher_Folder_Write_Endpoints_Send_Encrypted_Payloads()
    {
        using var handler = new RecordingHttpHandler((req, body) =>
        {
            string url = req.RequestUri!.ToString();
            if (url.EndsWith("/connect/token", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"access_token":"tok_123","refresh_token":"ref_456","Key":"2.dummy","PrivateKey":"2.priv"}""", Encoding.UTF8, "application/json")
                };
            }
            if (url.Contains("/folders", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"id":"fld_new"}""", Encoding.UTF8, "application/json") };
            }
            if (url.Contains("/ciphers", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"id":"cip_new"}""", Encoding.UTF8, "application/json") };
            }
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var api = new BitwardenApiClient(handler);

        var login = await api.LoginWithApiKeyAsync("https://vault.example.com", "user.abc", "sec_xyz", "dev-1");
        Assert.Equal(BitwardenLoginStatus.Success, login.Status);
        Assert.Equal("tok_123", login.AccessToken);
        Assert.Contains("grant_type=client_credentials", handler.Requests[0].Body!, StringComparison.Ordinal);
        Assert.Contains("client_id=user.abc", handler.Requests[0].Body!, StringComparison.Ordinal);

        var payload = new EncryptedCipherPayload(1, "fld_1", null, true, 0, null, "2.iv|ct|mac", "2.iv|u|m", "2.iv|p|m", null, null, ["2.iv|uri|m"]);
        var createRes = await api.CreateCipherAsync("https://vault.example.com", "tok_123", payload);
        Assert.True(createRes.Succeeded);
        Assert.Equal("cip_new", createRes.EntityId);
        Assert.Equal("Bearer tok_123", handler.Requests[1].Auth);
        Assert.EndsWith("/api/ciphers", handler.Requests[1].Url, StringComparison.Ordinal);

        var updRes = await api.UpdateCipherAsync("https://vault.example.com", "tok_123", "cip_new", payload);
        Assert.True(updRes.Succeeded);
        Assert.Equal(HttpMethod.Put, handler.Requests[2].Method);

        var delRes = await api.SoftDeleteCipherAsync("https://vault.example.com", "tok_123", "cip_new");
        Assert.True(delRes.Succeeded);
        Assert.Equal(HttpMethod.Put, handler.Requests[3].Method);
        Assert.EndsWith("/api/ciphers/cip_new/delete", handler.Requests[3].Url, StringComparison.Ordinal);

        var fldRes = await api.CreateFolderAsync("https://vault.example.com", "tok_123", "2.iv|folder|m");
        Assert.True(fldRes.Succeeded);
        Assert.Equal("fld_new", fldRes.EntityId);

        var renRes = await api.RenameFolderAsync("https://vault.example.com", "tok_123", "fld_new", "2.iv|renamed|m");
        Assert.True(renRes.Succeeded);
        Assert.Equal(HttpMethod.Put, handler.Requests[5].Method);
    }

    [Fact]
    public async Task BitwardenVaultProvider_UpdateItem_Preserves_PerCipherKey_And_Never_Writes_Plaintext()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"kv-bw-write-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string cachePath = Path.Combine(tempDir, "bw-sync.json");
        string sessionPath = Path.Combine(tempDir, "bw-session.dpapi");

        try
        {
            byte[] userKey = RandomNumberGenerator.GetBytes(64);
            byte[] itemKey = RandomNumberGenerator.GetBytes(64);
            string wrappedItemKey = BitwardenCrypto.EncryptType2(itemKey, userKey);
            string encOrigName = BitwardenCrypto.EncryptUtf16Type2("Original Name".AsSpan(), itemKey);
            string encOrigUser = BitwardenCrypto.EncryptUtf16Type2("bob".AsSpan(), itemKey);
            string encOrigPass = BitwardenCrypto.EncryptUtf16Type2("old-pass".AsSpan(), itemKey);

            string syncJson = JsonSerializer.Serialize(new
            {
                profile = new { email = "bob@example.com", key = BitwardenCrypto.EncryptType2(userKey, userKey) },
                folders = new[] { new { id = "fld_work", name = BitwardenCrypto.EncryptUtf16Type2("Work".AsSpan(), userKey) } },
                ciphers = new[]
                {
                    new
                    {
                        id = "cip_1",
                        type = 1,
                        folderId = "fld_work",
                        name = encOrigName,
                        key = wrappedItemKey,
                        favorite = false,
                        reprompt = 0,
                        login = new
                        {
                            username = encOrigUser,
                            password = encOrigPass,
                            uris = new[] { new { uri = BitwardenCrypto.EncryptUtf16Type2("https://example.com".AsSpan(), itemKey) } }
                        }
                    }
                }
            });

            // Write initial native cache envelope & DPAPI-sealed refresh token
            using (var doc = JsonDocument.Parse(syncJson))
            {
                using var ms = new MemoryStream();
                using (var w = new Utf8JsonWriter(ms))
                {
                    w.WriteStartObject();
                    w.WriteString("schema", "kerkenez-bw-sync-v1");
                    w.WriteString("serverUrl", "https://vault.example.com");
                    w.WriteString("email", "bob@example.com");
                    w.WritePropertyName("kdf");
                    w.WriteStartObject();
                    w.WriteNumber("kdf", 0);
                    w.WriteNumber("kdfIterations", 600000);
                    w.WriteEndObject();
                    w.WritePropertyName("sync");
                    doc.RootElement.WriteTo(w);
                    w.WriteEndObject();
                }
                File.WriteAllBytes(cachePath, ms.ToArray());
            }

            byte[] sealedRefresh = NativeSecurityApi.DpapiProtect("refresh_tok_1"u8, "KerkenezVault.BwSession.v1"u8);
            File.WriteAllBytes(sessionPath, sealedRefresh);

            using var handler = new RecordingHttpHandler((req, _) =>
            {
                string url = req.RequestUri!.ToString();
                if (url.EndsWith("/connect/token", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent("""{"access_token":"access_live","refresh_token":"refresh_tok_2"}""", Encoding.UTF8, "application/json")
                    };
                }
                if (url.EndsWith("/api/ciphers/cip_1", StringComparison.Ordinal) && req.Method == HttpMethod.Put)
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent("""{"id":"cip_1"}""", Encoding.UTF8, "application/json")
                    };
                }
                if (url.Contains("/api/sync", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(syncJson, Encoding.UTF8, "application/json")
                    };
                }
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            using var api = new BitwardenApiClient(handler);
            var provider = new BitwardenVaultProvider(
                dataJsonPathProvider: () => Path.Combine(tempDir, "missing.json"),
                apiClient: api,
                nativeCachePathProvider: () => cachePath,
                nativeSessionPathProvider: () => sessionPath,
                serverUrlProvider: () => "https://vault.example.com");

            using var draft = new VaultItemDraft
            {
                Id = "cip_1",
                Name = "Updated SuperTitle",
                FolderId = "fld_work",
                Username = "bob_new",
                PrimaryUri = "https://updated.example.com",
                Favorite = true,
                PasswordChars = SecretBuffer.FromChars("UltraSecretUpdated99!"),
                TotpChars = SecretBuffer.FromChars("JBSWY3DPEHPK3PXP")
            };

            var res = await provider.UpdateItemAsync(draft, userKey);
            Assert.True(res.Succeeded);

            var putReq = handler.Requests.Single(r => r.Method == HttpMethod.Put && r.Url.EndsWith("/api/ciphers/cip_1", StringComparison.Ordinal));
            Assert.DoesNotContain("Updated SuperTitle", putReq.Body!, StringComparison.Ordinal);
            Assert.DoesNotContain("UltraSecretUpdated99!", putReq.Body!, StringComparison.Ordinal);

            using var sentDoc = JsonDocument.Parse(putReq.Body!);
            Assert.Equal(wrappedItemKey, sentDoc.RootElement.GetProperty("key").GetString());
            string sentEncName = sentDoc.RootElement.GetProperty("name").GetString()!;
            using var decSentName = BitwardenCrypto.DecryptEncStringToBytes(sentEncName, itemKey);
            Assert.Equal("Updated SuperTitle", Encoding.UTF8.GetString(decSentName.AsReadOnlySpan()));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task MockVaultProvider_Supports_Create_Update_Delete_And_Folder_Mutations()
    {
        var mock = new MockVaultProvider();
        Assert.True(mock.TryDeriveAndUnwrapUserKey("demo"u8, out var keyBuf, out _));
        using (keyBuf)
        {
            byte[] key = keyBuf!.AsReadOnlySpan().ToArray();

            var folderRes = await mock.CreateFolderAsync("Finance", key);
            Assert.True(folderRes.Succeeded);
            Assert.NotNull(folderRes.EntityId);

            var renRes = await mock.RenameFolderAsync(folderRes.EntityId!, "Banking", key);
            Assert.True(renRes.Succeeded);

            using var draft = new VaultItemDraft
            {
                Name = "New Bank",
                FolderId = folderRes.EntityId,
                Username = "ismail",
                PrimaryUri = "https://bank.example.com",
                Favorite = true,
                PasswordChars = SecretBuffer.FromChars("BankPass!123")
            };
            var createRes = await mock.CreateItemAsync(draft, key);
            Assert.True(createRes.Succeeded);
            Assert.NotNull(createRes.EntityId);

            var snap1 = mock.LoadMetadata(key);
            Assert.Contains(snap1.Folders, f => f.Id == folderRes.EntityId && f.Name == "Banking");
            Assert.Contains(snap1.Items, i => i.Id == createRes.EntityId && i.Name == "New Bank");

            draft.Id = createRes.EntityId;
            draft.Name = "Updated Bank";
            var updRes = await mock.UpdateItemAsync(draft, key);
            Assert.True(updRes.Succeeded);

            var snap2 = mock.LoadMetadata(key);
            Assert.Contains(snap2.Items, i => i.Id == createRes.EntityId && i.Name == "Updated Bank");

            var delRes = await mock.SoftDeleteItemAsync(createRes.EntityId!);
            Assert.True(delRes.Succeeded);

            var snap3 = mock.LoadMetadata(key);
            Assert.DoesNotContain(snap3.Items, i => i.Id == createRes.EntityId);
        }
    }
}
