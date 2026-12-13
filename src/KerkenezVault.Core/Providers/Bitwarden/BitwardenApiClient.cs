using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace KerkenezVault.Core.Providers.Bitwarden;

public enum BitwardenServerRegion
{
    BitwardenUs = 0,
    BitwardenEu = 1,
    SelfHosted = 2
}

public sealed record BitwardenEndpoints(string IdentityBaseUrl, string ApiBaseUrl);

public enum BitwardenLoginStatus
{
    Success = 0,
    TwoFactorRequired = 1,
    InvalidCredentials = 2,
    NetworkError = 3,
    ServerError = 4
}

public sealed record BitwardenLoginResult(
    BitwardenLoginStatus Status,
    string Message,
    IReadOnlyList<int> TwoFactorProviders,
    string? AccessToken,
    string? RefreshToken,
    string? EncKey,
    string? EncPrivateKey,
    KdfParameters? Kdf);

public sealed record BitwardenTlsOptions(
    string? PinnedCertSha256Hex = null,
    bool TrustSelfSignedLanCert = false);

public sealed record EncryptedCipherPayload(
    int Type,
    string? FolderId,
    string? OrganizationId,
    bool Favorite,
    int Reprompt,
    string? EncryptedKey,
    string EncryptedName,
    string? EncryptedUsername,
    string? EncryptedPassword,
    string? EncryptedTotp,
    string? EncryptedNotes,
    IReadOnlyList<string> EncryptedUris);

/// <summary>
/// AOT-safe (zero reflection) Bitwarden / Vaultwarden HTTP API client supporting prelogin, password+2FA &amp; API-key login,
/// refresh tokens, TLS pinning / opt-in LAN self-signed trust, /sync?excludeDomains=true, and cipher/folder writes.
/// </summary>
public sealed class BitwardenApiClient : IDisposable
{
    public const string DefaultUsServerUrl = "https://vault.bitwarden.com";
    public const string DefaultEuServerUrl = "https://vault.bitwarden.eu";

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private BitwardenTlsOptions _tlsOptions = new();

    public BitwardenApiClient(HttpMessageHandler? handler = null, Func<BitwardenTlsOptions>? tlsOptionsProvider = null)
    {
        if (handler is not null)
        {
            _http = new HttpClient(handler, disposeHandler: false);
            _ownsHttp = true;
        }
        else
        {
            var sockets = new SocketsHttpHandler
            {
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                SslOptions = new SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = (sender, cert, chain, errors) =>
                    {
                        var opts = tlsOptionsProvider?.Invoke() ?? _tlsOptions;
                        if (cert is null) return false;
                        byte[] hash = cert.GetCertHash(HashAlgorithmName.SHA256);
                        string host = sender is SslStream ssl ? ssl.TargetHostName : string.Empty;
                        return ValidateServerCertificate(hash, errors, host, opts);
                    }
                }
            };
            _http = new HttpClient(sockets, disposeHandler: true);
            _ownsHttp = true;
        }
        _http.Timeout = TimeSpan.FromSeconds(30);
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("KerkenezVault/1.0");
    }

    public void UpdateTlsOptions(BitwardenTlsOptions options) => _tlsOptions = options;

    public static bool ValidateServerCertificate(
        byte[] certSha256Hash,
        SslPolicyErrors sslPolicyErrors,
        string host,
        BitwardenTlsOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.PinnedCertSha256Hex))
        {
            string cleanHex = options.PinnedCertSha256Hex.Replace(":", "", StringComparison.Ordinal).Replace(" ", "", StringComparison.Ordinal).Trim();
            try
            {
                byte[] expected = Convert.FromHexString(cleanHex);
                return expected.Length == 32 &&
                       certSha256Hash.Length == 32 &&
                       CryptographicOperations.FixedTimeEquals(expected, certSha256Hash);
            }
            catch
            {
                return false;
            }
        }

        if (sslPolicyErrors == SslPolicyErrors.None)
        {
            return true;
        }

        if (options.TrustSelfSignedLanCert &&
            sslPolicyErrors == SslPolicyErrors.RemoteCertificateChainErrors &&
            IsLanOrLocalHost(host))
        {
            return true;
        }

        return false;
    }

    private static bool IsLanOrLocalHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        string h = host.Trim().ToLowerInvariant();
        if (h == "localhost" || h.EndsWith(".local", StringComparison.Ordinal) || h.EndsWith(".lan", StringComparison.Ordinal))
        {
            return true;
        }
        if (IPAddress.TryParse(h, out var ip))
        {
            if (IPAddress.IsLoopback(ip)) return true;
            byte[] b = ip.GetAddressBytes();
            if (b.Length == 4)
            {
                return b[0] == 10 ||
                       (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                       (b[0] == 192 && b[1] == 168);
            }
        }
        return false;
    }

    public static BitwardenEndpoints ResolveEndpoints(string? serverUrl, string? customIdentityUrl = null, string? customApiUrl = null)
    {
        if (!string.IsNullOrWhiteSpace(customIdentityUrl) && !string.IsNullOrWhiteSpace(customApiUrl))
        {
            return new BitwardenEndpoints(customIdentityUrl.Trim().TrimEnd('/'), customApiUrl.Trim().TrimEnd('/'));
        }

        string raw = string.IsNullOrWhiteSpace(serverUrl) ? DefaultUsServerUrl : serverUrl.Trim();
        if (!raw.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !raw.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            raw = "https://" + raw;
        }

        raw = raw.TrimEnd('/');
        if (Uri.TryCreate(raw, UriKind.Absolute, out var uri))
        {
            string host = uri.Host.ToLowerInvariant();
            if (host is "vault.bitwarden.com" or "bitwarden.com" or "api.bitwarden.com" or "identity.bitwarden.com")
            {
                return new BitwardenEndpoints("https://identity.bitwarden.com", "https://api.bitwarden.com");
            }
            if (host is "vault.bitwarden.eu" or "bitwarden.eu" or "api.bitwarden.eu" or "identity.bitwarden.eu")
            {
                return new BitwardenEndpoints("https://identity.bitwarden.eu", "https://api.bitwarden.eu");
            }
        }

        return new BitwardenEndpoints($"{raw}/identity", $"{raw}/api");
    }

    public async Task<(bool Ok, KdfParameters Kdf, string Error)> PreloginAsync(
        string serverUrl,
        string email,
        CancellationToken ct = default)
    {
        var endpoints = ResolveEndpoints(serverUrl);
        string normalizedEmail = email.Trim().ToLowerInvariant();

        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms))
        {
            writer.WriteStartObject();
            writer.WriteString("email", normalizedEmail);
            writer.WriteEndObject();
        }

        byte[] payloadBytes = ms.ToArray();

        try
        {
            HttpResponseMessage resp = await PostJsonAsync($"{endpoints.IdentityBaseUrl}/accounts/prelogin", payloadBytes, ct).ConfigureAwait(false);
            if (resp.StatusCode == HttpStatusCode.NotFound)
            {
                resp.Dispose();
                resp = await PostJsonAsync($"{endpoints.ApiBaseUrl}/accounts/prelogin", payloadBytes, ct).ConfigureAwait(false);
            }

            using (resp)
            {
                string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    return (false, new KdfParameters(BitwardenKdfType.Pbkdf2Sha256, 600_000),
                        ExtractErrorMessage(body, $"Prelogin failed (HTTP {(int)resp.StatusCode})."));
                }

                using var doc = JsonDocument.Parse(body);
                var root = doc.RootElement;
                int kdfType = TryGetInt(root, "kdf", 0);
                int iters = TryGetInt(root, "kdfIterations", 600_000);
                int mem = TryGetInt(root, "kdfMemory", 64);
                int par = TryGetInt(root, "kdfParallelism", 4);

                var kdf = new KdfParameters(
                    kdfType == 1 ? BitwardenKdfType.Argon2id : BitwardenKdfType.Pbkdf2Sha256,
                    Math.Max(1, iters),
                    Math.Max(16, mem),
                    Math.Max(1, par));
                return (true, kdf, string.Empty);
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return (false, new KdfParameters(BitwardenKdfType.Pbkdf2Sha256, 600_000), $"Connection error: {ex.Message}");
        }
    }

    private async Task<HttpResponseMessage> PostJsonAsync(string url, byte[] payloadBytes, CancellationToken ct)
    {
        using var content = new ByteArrayContent(payloadBytes);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        return await _http.PostAsync(url, content, ct).ConfigureAwait(false);
    }

    public async Task<BitwardenLoginResult> LoginAsync(
        string serverUrl,
        string email,
        byte[] masterPasswordUtf8,
        string deviceIdentifier,
        string? twoFactorCode = null,
        int twoFactorProvider = 0,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(email))
        {
            return new BitwardenLoginResult(BitwardenLoginStatus.InvalidCredentials, "Email address is required.", Array.Empty<int>(), null, null, null, null, null);
        }

        var prelogin = await PreloginAsync(serverUrl, email, ct).ConfigureAwait(false);
        if (!prelogin.Ok)
        {
            return new BitwardenLoginResult(BitwardenLoginStatus.NetworkError, prelogin.Error, Array.Empty<int>(), null, null, null, null, null);
        }

        string passwordHash;
        using (var masterKey = BitwardenCrypto.DeriveMasterKey(masterPasswordUtf8, email, prelogin.Kdf))
        {
            passwordHash = BitwardenCrypto.ComputeMasterPasswordHash(masterKey.AsReadOnlySpan(), masterPasswordUtf8);
        }

        var endpoints = ResolveEndpoints(serverUrl);
        string normalizedEmail = email.Trim().ToLowerInvariant();
        string authEmailB64Url = BitwardenCrypto.Base64UrlEncodeUtf8(normalizedEmail);

        var formPairs = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "password"),
            new("username", normalizedEmail),
            new("password", passwordHash),
            new("scope", "api offline_access"),
            new("client_id", "desktop"),
            new("deviceType", "8"),
            new("deviceIdentifier", string.IsNullOrWhiteSpace(deviceIdentifier) ? Guid.NewGuid().ToString() : deviceIdentifier),
            new("deviceName", "KerkenezVault")
        };

        if (!string.IsNullOrWhiteSpace(twoFactorCode))
        {
            if (twoFactorProvider == -1)
            {
                formPairs.Add(new("newDeviceOtp", twoFactorCode.Trim()));
            }
            else
            {
                formPairs.Add(new("twoFactorToken", twoFactorCode.Trim()));
                formPairs.Add(new("twoFactorProvider", twoFactorProvider.ToString()));
                formPairs.Add(new("twoFactorRemember", "1"));
            }
        }

        using var req = new HttpRequestMessage(HttpMethod.Post, $"{endpoints.IdentityBaseUrl}/connect/token")
        {
            Content = new FormUrlEncodedContent(formPairs)
        };
        req.Headers.TryAddWithoutValidation("Auth-Email", authEmailB64Url);
        req.Headers.TryAddWithoutValidation("Bitwarden-Client-Name", "desktop");
        req.Headers.TryAddWithoutValidation("Bitwarden-Client-Version", "2026.1.0");
        req.Headers.TryAddWithoutValidation("Device-Type", "8");

        try
        {
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

            if (resp.IsSuccessStatusCode)
            {
                using var doc = JsonDocument.Parse(body);
                var root = doc.RootElement;
                string? access = TryGetStringCI(root, "access_token");
                string? refresh = TryGetStringCI(root, "refresh_token");
                string? encKey = TryGetStringCI(root, "Key");
                string? encPriv = TryGetStringCI(root, "PrivateKey");
                int kdfType = TryGetInt(root, "Kdf", (int)prelogin.Kdf.Type);
                int kdfIters = TryGetInt(root, "KdfIterations", prelogin.Kdf.Iterations);
                int kdfMem = TryGetInt(root, "KdfMemory", prelogin.Kdf.MemoryMB);
                int kdfPar = TryGetInt(root, "KdfParallelism", prelogin.Kdf.Parallelism);

                var resolvedKdf = new KdfParameters(
                    kdfType == 1 ? BitwardenKdfType.Argon2id : BitwardenKdfType.Pbkdf2Sha256,
                    Math.Max(1, kdfIters),
                    Math.Max(16, kdfMem),
                    Math.Max(1, kdfPar));

                if (string.IsNullOrEmpty(access))
                {
                    return new BitwardenLoginResult(BitwardenLoginStatus.ServerError, "Server did not return an access token.", Array.Empty<int>(), null, null, null, null, null);
                }

                return new BitwardenLoginResult(
                    BitwardenLoginStatus.Success,
                    "Authenticated.",
                    Array.Empty<int>(),
                    access,
                    refresh,
                    encKey,
                    encPriv,
                    resolvedKdf);
            }

            // Check for TwoFactorRequired on 400
            if (resp.StatusCode == HttpStatusCode.BadRequest && !string.IsNullOrWhiteSpace(body))
            {
                try
                {
                    using var errDoc = JsonDocument.Parse(body);
                    var root = errDoc.RootElement;
                    var providers = ParseTwoFactorProviders(root);
                    if (providers.Count > 0)
                    {
                        return new BitwardenLoginResult(
                            BitwardenLoginStatus.TwoFactorRequired,
                            "Two-factor authentication code required.",
                            providers,
                            null, null, null, null, prelogin.Kdf);
                    }

                    if (IsNewDeviceVerificationChallenge(root, body))
                    {
                        return new BitwardenLoginResult(
                            BitwardenLoginStatus.TwoFactorRequired,
                            "Check your email for the New Device Verification code.",
                            [-1],
                            null, null, null, null, prelogin.Kdf);
                    }

                    string msg = ExtractErrorMessage(body, "Invalid email or master password.");
                    return new BitwardenLoginResult(BitwardenLoginStatus.InvalidCredentials, msg, Array.Empty<int>(), null, null, null, null, null);
                }
                catch (JsonException)
                {
                    // Fall through
                }
            }

            return new BitwardenLoginResult(
                resp.StatusCode == HttpStatusCode.BadRequest || resp.StatusCode == HttpStatusCode.Unauthorized
                    ? BitwardenLoginStatus.InvalidCredentials
                    : BitwardenLoginStatus.ServerError,
                ExtractErrorMessage(body, $"Login failed (HTTP {(int)resp.StatusCode})."),
                Array.Empty<int>(),
                null, null, null, null, null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new BitwardenLoginResult(BitwardenLoginStatus.NetworkError, $"Connection error: {ex.Message}", Array.Empty<int>(), null, null, null, null, null);
        }
    }

    public async Task<(bool Ok, string? AccessToken, string? RefreshToken, string Error)> RefreshAccessTokenAsync(
        string serverUrl,
        string refreshToken,
        CancellationToken ct = default)
    {
        var endpoints = ResolveEndpoints(serverUrl);
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{endpoints.IdentityBaseUrl}/connect/token")
        {
            Content = new FormUrlEncodedContent(
            [
                new("grant_type", "refresh_token"),
                new("client_id", "desktop"),
                new("refresh_token", refreshToken)
            ])
        };

        try
        {
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return (false, null, null, ExtractErrorMessage(body, $"Session refresh failed (HTTP {(int)resp.StatusCode})."));
            }

            using var doc = JsonDocument.Parse(body);
            string? access = TryGetStringCI(doc.RootElement, "access_token");
            string? nextRefresh = TryGetStringCI(doc.RootElement, "refresh_token") ?? refreshToken;
            if (string.IsNullOrEmpty(access))
            {
                return (false, null, null, "Refresh response missing access_token.");
            }
            return (true, access, nextRefresh, string.Empty);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return (false, null, null, $"Network error: {ex.Message}");
        }
    }

    public async Task<(bool Ok, string RawSyncJson, string Error)> FetchSyncJsonAsync(
        string serverUrl,
        string accessToken,
        CancellationToken ct = default)
    {
        var endpoints = ResolveEndpoints(serverUrl);
        using var req = new HttpRequestMessage(HttpMethod.Get, $"{endpoints.ApiBaseUrl}/sync?excludeDomains=true");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        try
        {
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return (false, string.Empty, ExtractErrorMessage(body, $"Sync failed (HTTP {(int)resp.StatusCode})."));
            }
            return (true, body, string.Empty);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return (false, string.Empty, $"Network error during sync: {ex.Message}");
        }
    }

    public async Task<BitwardenLoginResult> LoginWithApiKeyAsync(
        string serverUrl,
        string clientId,
        string clientSecret,
        string deviceIdentifier,
        CancellationToken ct = default)
    {
        var endpoints = ResolveEndpoints(serverUrl);
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{endpoints.IdentityBaseUrl}/connect/token")
        {
            Content = new FormUrlEncodedContent(
            [
                new("grant_type", "client_credentials"),
                new("scope", "api"),
                new("client_id", clientId.Trim()),
                new("client_secret", clientSecret.Trim()),
                new("deviceType", "8"),
                new("deviceIdentifier", string.IsNullOrWhiteSpace(deviceIdentifier) ? Guid.NewGuid().ToString() : deviceIdentifier),
                new("deviceName", "KerkenezVault")
            ])
        };

        try
        {
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return new BitwardenLoginResult(BitwardenLoginStatus.InvalidCredentials,
                    ExtractErrorMessage(body, $"API key login failed (HTTP {(int)resp.StatusCode})."),
                    Array.Empty<int>(), null, null, null, null, null);
            }

            using var doc = JsonDocument.Parse(body);
            string? access = TryGetStringCI(doc.RootElement, "access_token");
            string? refresh = TryGetStringCI(doc.RootElement, "refresh_token");
            string? encKey = TryGetStringCI(doc.RootElement, "Key");
            string? encPriv = TryGetStringCI(doc.RootElement, "PrivateKey");
            if (string.IsNullOrEmpty(access))
            {
                return new BitwardenLoginResult(BitwardenLoginStatus.ServerError, "API key login missing access_token.", Array.Empty<int>(), null, null, null, null, null);
            }
            return new BitwardenLoginResult(BitwardenLoginStatus.Success, "Authenticated with API key.", Array.Empty<int>(), access, refresh, encKey, encPriv, null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new BitwardenLoginResult(BitwardenLoginStatus.NetworkError, $"Connection error: {ex.Message}", Array.Empty<int>(), null, null, null, null, null);
        }
    }

    public async Task<VaultMutationResult> CreateCipherAsync(
        string serverUrl,
        string accessToken,
        EncryptedCipherPayload payload,
        CancellationToken ct = default)
    {
        var endpoints = ResolveEndpoints(serverUrl);
        byte[] bodyBytes = SerializeCipherPayload(payload);
        return await SendJsonMutationAsync(HttpMethod.Post, $"{endpoints.ApiBaseUrl}/ciphers", accessToken, bodyBytes, "Item created.", ct).ConfigureAwait(false);
    }

    public async Task<VaultMutationResult> UpdateCipherAsync(
        string serverUrl,
        string accessToken,
        string cipherId,
        EncryptedCipherPayload payload,
        CancellationToken ct = default)
    {
        var endpoints = ResolveEndpoints(serverUrl);
        byte[] bodyBytes = SerializeCipherPayload(payload);
        return await SendJsonMutationAsync(HttpMethod.Put, $"{endpoints.ApiBaseUrl}/ciphers/{Uri.EscapeDataString(cipherId)}", accessToken, bodyBytes, "Item updated.", ct).ConfigureAwait(false);
    }

    public async Task<VaultMutationResult> SoftDeleteCipherAsync(
        string serverUrl,
        string accessToken,
        string cipherId,
        CancellationToken ct = default)
    {
        var endpoints = ResolveEndpoints(serverUrl);
        string url = $"{endpoints.ApiBaseUrl}/ciphers/{Uri.EscapeDataString(cipherId)}/delete";
        var res = await SendJsonMutationAsync(HttpMethod.Put, url, accessToken, null, "Item moved to trash.", ct).ConfigureAwait(false);
        if (!res.Succeeded && res.Message.Contains("405", StringComparison.Ordinal))
        {
            res = await SendJsonMutationAsync(HttpMethod.Delete, url, accessToken, null, "Item moved to trash.", ct).ConfigureAwait(false);
        }
        return res;
    }

    public async Task<VaultMutationResult> CreateFolderAsync(
        string serverUrl,
        string accessToken,
        string encryptedName,
        CancellationToken ct = default)
    {
        var endpoints = ResolveEndpoints(serverUrl);
        byte[] bodyBytes = SerializeFolderPayload(encryptedName);
        return await SendJsonMutationAsync(HttpMethod.Post, $"{endpoints.ApiBaseUrl}/folders", accessToken, bodyBytes, "Folder created.", ct).ConfigureAwait(false);
    }

    public async Task<VaultMutationResult> RenameFolderAsync(
        string serverUrl,
        string accessToken,
        string folderId,
        string encryptedName,
        CancellationToken ct = default)
    {
        var endpoints = ResolveEndpoints(serverUrl);
        byte[] bodyBytes = SerializeFolderPayload(encryptedName);
        return await SendJsonMutationAsync(HttpMethod.Put, $"{endpoints.ApiBaseUrl}/folders/{Uri.EscapeDataString(folderId)}", accessToken, bodyBytes, "Folder renamed.", ct).ConfigureAwait(false);
    }

    private async Task<VaultMutationResult> SendJsonMutationAsync(
        HttpMethod method,
        string url,
        string accessToken,
        byte[]? bodyBytes,
        string successMessage,
        CancellationToken ct)
    {
        using var req = new HttpRequestMessage(method, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        if (bodyBytes is not null)
        {
            req.Content = new ByteArrayContent(bodyBytes);
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }

        try
        {
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            string body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return new VaultMutationResult(false, null, ExtractErrorMessage(body, $"Server returned HTTP {(int)resp.StatusCode}."));
            }

            string? id = null;
            if (!string.IsNullOrWhiteSpace(body))
            {
                try
                {
                    using var doc = JsonDocument.Parse(body);
                    id = TryGetStringCI(doc.RootElement, "id");
                }
                catch { }
            }
            return new VaultMutationResult(true, id, successMessage);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return new VaultMutationResult(false, null, $"Network error: {ex.Message}");
        }
    }

    private static byte[] SerializeCipherPayload(EncryptedCipherPayload p)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteNumber("type", p.Type);
            if (!string.IsNullOrWhiteSpace(p.FolderId)) w.WriteString("folderId", p.FolderId);
            else w.WriteNull("folderId");
            if (!string.IsNullOrWhiteSpace(p.OrganizationId)) w.WriteString("organizationId", p.OrganizationId);
            if (!string.IsNullOrWhiteSpace(p.EncryptedKey)) w.WriteString("key", p.EncryptedKey);
            w.WriteString("name", p.EncryptedName);
            if (!string.IsNullOrEmpty(p.EncryptedNotes)) w.WriteString("notes", p.EncryptedNotes);
            w.WriteBoolean("favorite", p.Favorite);
            w.WriteNumber("reprompt", p.Reprompt);

            if (p.Type == 1)
            {
                w.WritePropertyName("login");
                w.WriteStartObject();
                if (!string.IsNullOrEmpty(p.EncryptedUsername)) w.WriteString("username", p.EncryptedUsername);
                if (!string.IsNullOrEmpty(p.EncryptedPassword)) w.WriteString("password", p.EncryptedPassword);
                if (!string.IsNullOrEmpty(p.EncryptedTotp)) w.WriteString("totp", p.EncryptedTotp);
                w.WritePropertyName("uris");
                w.WriteStartArray();
                foreach (string u in p.EncryptedUris)
                {
                    w.WriteStartObject();
                    w.WriteString("uri", u);
                    w.WriteNumber("match", 0);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteEndObject();
            }

            w.WriteEndObject();
        }
        return ms.ToArray();
    }

    private static byte[] SerializeFolderPayload(string encryptedName)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("name", encryptedName);
            w.WriteEndObject();
        }
        return ms.ToArray();
    }

    private static List<int> ParseTwoFactorProviders(JsonElement root)
    {
        var result = new List<int>();
        foreach (var prop in root.EnumerateObject())
        {
            if (prop.Name.Equals("TwoFactorProviders", StringComparison.OrdinalIgnoreCase) &&
                prop.Value.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in prop.Value.EnumerateArray())
                {
                    if (el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out int p))
                    {
                        result.Add(p);
                    }
                    else if (el.ValueKind == JsonValueKind.String && int.TryParse(el.GetString(), out int ps))
                    {
                        result.Add(ps);
                    }
                }
            }
            else if (prop.Name.Equals("TwoFactorProviders2", StringComparison.OrdinalIgnoreCase) &&
                     prop.Value.ValueKind == JsonValueKind.Object)
            {
                foreach (var p2 in prop.Value.EnumerateObject())
                {
                    if (int.TryParse(p2.Name, out int pid) && !result.Contains(pid))
                    {
                        result.Add(pid);
                    }
                }
            }
        }
        return result;
    }

    private static bool IsNewDeviceVerificationChallenge(JsonElement root, string body)
    {
        static bool Matches(string? s) =>
            !string.IsNullOrEmpty(s) &&
            (s.Contains("new device verification", StringComparison.OrdinalIgnoreCase) ||
             s.Contains("new_device_verification", StringComparison.OrdinalIgnoreCase));

        if (Matches(TryGetStringCI(root, "error_description")))
        {
            return true;
        }
        foreach (var prop in root.EnumerateObject())
        {
            if (prop.Name.Equals("ErrorModel", StringComparison.OrdinalIgnoreCase) &&
                prop.Value.ValueKind == JsonValueKind.Object &&
                Matches(TryGetStringCI(prop.Value, "Message")))
            {
                return true;
            }
        }
        return Matches(body);
    }

    private static string ExtractErrorMessage(string body, string fallback)
    {
        if (string.IsNullOrWhiteSpace(body)) return fallback;
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            foreach (var prop in root.EnumerateObject())
            {
                if (prop.Name.Equals("ErrorModel", StringComparison.OrdinalIgnoreCase) &&
                    prop.Value.ValueKind == JsonValueKind.Object &&
                    TryGetStringCI(prop.Value, "Message") is { Length: > 0 } em)
                {
                    return em;
                }
            }
            if (TryGetStringCI(root, "error_description") is { Length: > 0 } desc) return desc;
            if (TryGetStringCI(root, "message") is { Length: > 0 } msg) return msg;
            if (TryGetStringCI(root, "error") is { Length: > 0 } err) return err;
        }
        catch
        {
            // Not JSON
        }
        return fallback;
    }

    private static string? TryGetStringCI(JsonElement obj, string name)
    {
        if (obj.ValueKind != JsonValueKind.Object) return null;
        foreach (var prop in obj.EnumerateObject())
        {
            if (prop.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
                prop.Value.ValueKind == JsonValueKind.String)
            {
                return prop.Value.GetString();
            }
        }
        return null;
    }

    private static int TryGetInt(JsonElement obj, string name, int fallback)
    {
        if (obj.ValueKind != JsonValueKind.Object) return fallback;
        foreach (var prop in obj.EnumerateObject())
        {
            if (prop.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
                prop.Value.ValueKind == JsonValueKind.Number &&
                prop.Value.TryGetInt32(out int v))
            {
                return v;
            }
        }
        return fallback;
    }

    public void Dispose()
    {
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }
}
