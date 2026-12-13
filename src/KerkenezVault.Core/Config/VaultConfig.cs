using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using KerkenezVault.Core.AutoType;
using KerkenezVault.Core.Providers;
using KerkenezVault.Core.Security;
using Microsoft.Win32;

namespace KerkenezVault.Core.Config;

public enum ThemePreference
{
    DarkTintedGlass = 0,
    System = 1,
    Light = 2
}

public sealed class VaultProfile
{
    public string Id { get; set; } = "default";
    public string Name { get; set; } = "Primary Vault";
    public VaultProviderKind ProviderKind { get; set; } = VaultProviderKind.Bitwarden;
    public AuthMode AuthMode { get; set; } = AuthMode.CustomPin;
    public bool AllowWindowsHelloDpapiFallback { get; set; } = true;
    public string? CustomBitwardenDataJsonPath { get; set; }
    public string BitwardenServerUrl { get; set; } = "https://vault.bitwarden.com";
    public string? CustomIdentityUrl { get; set; }
    public string? CustomApiUrl { get; set; }
    public string BitwardenEmail { get; set; } = string.Empty;
    public bool UseBwCliFallbackSync { get; set; } = false;
    public string? TlsPinnedCertSha256 { get; set; }
    public bool TrustSelfSignedLanCert { get; set; } = false;
    public string KeePassDatabasePath { get; set; } = string.Empty;
    public string? KeePassKeyFilePath { get; set; }
    public bool KeePassCreateBackupOnSave { get; set; } = true;
    public bool KeePassIncludeRecycleBin { get; set; } = false;
    public DateTimeOffset? LastSyncedUtc { get; set; }

    public VaultProfile Clone() => new()
    {
        Id = Id,
        Name = Name,
        ProviderKind = ProviderKind,
        AuthMode = AuthMode,
        AllowWindowsHelloDpapiFallback = AllowWindowsHelloDpapiFallback,
        CustomBitwardenDataJsonPath = CustomBitwardenDataJsonPath,
        BitwardenServerUrl = BitwardenServerUrl,
        CustomIdentityUrl = CustomIdentityUrl,
        CustomApiUrl = CustomApiUrl,
        BitwardenEmail = BitwardenEmail,
        UseBwCliFallbackSync = UseBwCliFallbackSync,
        TlsPinnedCertSha256 = TlsPinnedCertSha256,
        TrustSelfSignedLanCert = TrustSelfSignedLanCert,
        KeePassDatabasePath = KeePassDatabasePath,
        KeePassKeyFilePath = KeePassKeyFilePath,
        KeePassCreateBackupOnSave = KeePassCreateBackupOnSave,
        KeePassIncludeRecycleBin = KeePassIncludeRecycleBin,
        LastSyncedUtc = LastSyncedUtc
    };
}

public sealed class VaultConfig
{
    public int Version { get; set; } = 2;
    public string ActiveProfileId { get; set; } = "default";
    public List<VaultProfile> Profiles { get; set; } = new();

    public VaultProviderKind ActiveProvider { get; set; } = VaultProviderKind.Bitwarden;
    public AuthMode AuthMode { get; set; } = AuthMode.CustomPin;
    public bool AllowWindowsHelloDpapiFallback { get; set; } = true;
    public RamRetentionPolicy RamRetentionPolicy { get; set; } = RamRetentionPolicy.LockOnFlyoutClose;
    public int SessionTimeoutMinutes { get; set; } = 5;
    public int ClipboardAutoClearSeconds { get; set; } = 25;
    public int UiResumeGraceSeconds { get; set; } = 60;
    public string GlobalHotkey { get; set; } = "Ctrl+Alt+V";
    public ThemePreference Theme { get; set; } = ThemePreference.DarkTintedGlass;
    public bool StartWithWindows { get; set; } = false;
    public bool IncludeSecureNotes { get; set; } = false;
    public string? CustomBitwardenDataJsonPath { get; set; }
    public string BitwardenServerUrl { get; set; } = "https://vault.bitwarden.com";
    public string? CustomIdentityUrl { get; set; }
    public string? CustomApiUrl { get; set; }
    public string BitwardenEmail { get; set; } = string.Empty;
    public string DeviceIdentifier { get; set; } = Guid.NewGuid().ToString("D");
    public bool UseBwCliFallbackSync { get; set; } = false;
    public string? TlsPinnedCertSha256 { get; set; }
    public bool TrustSelfSignedLanCert { get; set; } = false;
    public string KeePassDatabasePath { get; set; } = string.Empty;
    public string? KeePassKeyFilePath { get; set; }
    public bool KeePassCreateBackupOnSave { get; set; } = true;
    public bool KeePassIncludeRecycleBin { get; set; } = false;
    public string AutoTypeSequence { get; set; } = AutoTypeSequenceParser.DefaultSequence;
    public AutoTypeInjectionMode AutoTypeInjectionMode { get; set; } = AutoTypeInjectionMode.Unicode;
    public int AutoSyncIntervalMinutes { get; set; } = 0; // 0 = disabled (zero idle wakeups)
    public DateTimeOffset? LastSyncedUtc { get; set; }

    // Generator preferences
    public int GenPasswordLength { get; set; } = 20;
    public bool GenIncludeUpper { get; set; } = true;
    public bool GenIncludeLower { get; set; } = true;
    public bool GenIncludeDigits { get; set; } = true;
    public bool GenIncludeSymbols { get; set; } = true;
    public bool GenExcludeAmbiguous { get; set; } = false;
    public int GenPassphraseWords { get; set; } = 5;
    public char GenPassphraseSeparator { get; set; } = '-';
    public bool GenPassphraseCapitalize { get; set; } = true;
    public bool GenPassphraseIncludeNumber { get; set; } = true;

    public void EnsureProfilesInitialized()
    {
        if (Profiles.Count == 0)
        {
            string defaultName = ActiveProvider switch
            {
                VaultProviderKind.KeePass => "Offline Local (.kdbx)",
                VaultProviderKind.Mock => "Demo Vault",
                _ => string.IsNullOrWhiteSpace(BitwardenEmail) ? "Primary (Bitwarden)" : $"{BitwardenEmail} (Bitwarden)"
            };
            Profiles.Add(new VaultProfile
            {
                Id = string.IsNullOrWhiteSpace(ActiveProfileId) ? "default" : ActiveProfileId,
                Name = defaultName,
                ProviderKind = ActiveProvider,
                AuthMode = AuthMode,
                AllowWindowsHelloDpapiFallback = AllowWindowsHelloDpapiFallback,
                CustomBitwardenDataJsonPath = CustomBitwardenDataJsonPath,
                BitwardenServerUrl = BitwardenServerUrl,
                CustomIdentityUrl = CustomIdentityUrl,
                CustomApiUrl = CustomApiUrl,
                BitwardenEmail = BitwardenEmail,
                UseBwCliFallbackSync = UseBwCliFallbackSync,
                TlsPinnedCertSha256 = TlsPinnedCertSha256,
                TrustSelfSignedLanCert = TrustSelfSignedLanCert,
                KeePassDatabasePath = KeePassDatabasePath,
                KeePassKeyFilePath = KeePassKeyFilePath,
                KeePassCreateBackupOnSave = KeePassCreateBackupOnSave,
                KeePassIncludeRecycleBin = KeePassIncludeRecycleBin,
                LastSyncedUtc = LastSyncedUtc
            });
        }

        if (!Profiles.Any(p => string.Equals(p.Id, ActiveProfileId, StringComparison.OrdinalIgnoreCase)))
        {
            ActiveProfileId = Profiles[0].Id;
        }
    }

    public VaultProfile GetActiveProfile()
    {
        EnsureProfilesInitialized();
        return Profiles.First(p => string.Equals(p.Id, ActiveProfileId, StringComparison.OrdinalIgnoreCase));
    }

    public void SyncTopLevelToActiveProfile()
    {
        var p = GetActiveProfile();
        p.ProviderKind = ActiveProvider;
        p.AuthMode = AuthMode;
        p.AllowWindowsHelloDpapiFallback = AllowWindowsHelloDpapiFallback;
        p.CustomBitwardenDataJsonPath = CustomBitwardenDataJsonPath;
        p.BitwardenServerUrl = BitwardenServerUrl;
        p.CustomIdentityUrl = CustomIdentityUrl;
        p.CustomApiUrl = CustomApiUrl;
        p.BitwardenEmail = BitwardenEmail;
        p.UseBwCliFallbackSync = UseBwCliFallbackSync;
        p.TlsPinnedCertSha256 = TlsPinnedCertSha256;
        p.TrustSelfSignedLanCert = TrustSelfSignedLanCert;
        p.KeePassDatabasePath = KeePassDatabasePath;
        p.KeePassKeyFilePath = KeePassKeyFilePath;
        p.KeePassCreateBackupOnSave = KeePassCreateBackupOnSave;
        p.KeePassIncludeRecycleBin = KeePassIncludeRecycleBin;
        p.LastSyncedUtc = LastSyncedUtc;
    }

    public void SyncActiveProfileToTopLevel()
    {
        var p = GetActiveProfile();
        ActiveProvider = p.ProviderKind;
        AuthMode = p.AuthMode;
        AllowWindowsHelloDpapiFallback = p.AllowWindowsHelloDpapiFallback;
        CustomBitwardenDataJsonPath = p.CustomBitwardenDataJsonPath;
        BitwardenServerUrl = p.BitwardenServerUrl;
        CustomIdentityUrl = p.CustomIdentityUrl;
        CustomApiUrl = p.CustomApiUrl;
        BitwardenEmail = p.BitwardenEmail;
        UseBwCliFallbackSync = p.UseBwCliFallbackSync;
        TlsPinnedCertSha256 = p.TlsPinnedCertSha256;
        TrustSelfSignedLanCert = p.TrustSelfSignedLanCert;
        KeePassDatabasePath = p.KeePassDatabasePath;
        KeePassKeyFilePath = p.KeePassKeyFilePath;
        KeePassCreateBackupOnSave = p.KeePassCreateBackupOnSave;
        KeePassIncludeRecycleBin = p.KeePassIncludeRecycleBin;
        LastSyncedUtc = p.LastSyncedUtc;
    }

    public VaultConfig Clone()
    {
        var copy = new VaultConfig
        {
            Version = Version,
            ActiveProfileId = ActiveProfileId,
            Profiles = Profiles.Select(p => p.Clone()).ToList(),
            ActiveProvider = ActiveProvider,
            AuthMode = AuthMode,
            AllowWindowsHelloDpapiFallback = AllowWindowsHelloDpapiFallback,
            RamRetentionPolicy = RamRetentionPolicy,
            SessionTimeoutMinutes = SessionTimeoutMinutes,
            ClipboardAutoClearSeconds = ClipboardAutoClearSeconds,
            UiResumeGraceSeconds = UiResumeGraceSeconds,
            GlobalHotkey = GlobalHotkey,
            Theme = Theme,
            StartWithWindows = StartWithWindows,
            IncludeSecureNotes = IncludeSecureNotes,
            CustomBitwardenDataJsonPath = CustomBitwardenDataJsonPath,
            BitwardenServerUrl = BitwardenServerUrl,
            CustomIdentityUrl = CustomIdentityUrl,
            CustomApiUrl = CustomApiUrl,
            BitwardenEmail = BitwardenEmail,
            DeviceIdentifier = DeviceIdentifier,
            UseBwCliFallbackSync = UseBwCliFallbackSync,
            TlsPinnedCertSha256 = TlsPinnedCertSha256,
            TrustSelfSignedLanCert = TrustSelfSignedLanCert,
            KeePassDatabasePath = KeePassDatabasePath,
            KeePassKeyFilePath = KeePassKeyFilePath,
            KeePassCreateBackupOnSave = KeePassCreateBackupOnSave,
            KeePassIncludeRecycleBin = KeePassIncludeRecycleBin,
            AutoTypeSequence = AutoTypeSequence,
            AutoTypeInjectionMode = AutoTypeInjectionMode,
            AutoSyncIntervalMinutes = AutoSyncIntervalMinutes,
            LastSyncedUtc = LastSyncedUtc,
            GenPasswordLength = GenPasswordLength,
            GenIncludeUpper = GenIncludeUpper,
            GenIncludeLower = GenIncludeLower,
            GenIncludeDigits = GenIncludeDigits,
            GenIncludeSymbols = GenIncludeSymbols,
            GenExcludeAmbiguous = GenExcludeAmbiguous,
            GenPassphraseWords = GenPassphraseWords,
            GenPassphraseSeparator = GenPassphraseSeparator,
            GenPassphraseCapitalize = GenPassphraseCapitalize,
            GenPassphraseIncludeNumber = GenPassphraseIncludeNumber
        };
        copy.EnsureProfilesInitialized();
        return copy;
    }
}

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(VaultConfig))]
[JsonSerializable(typeof(VaultProfile))]
[JsonSerializable(typeof(List<VaultProfile>))]
internal partial class VaultConfigJsonContext : JsonSerializerContext
{
}

public static class VaultPaths
{
    public static string DefaultDataDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Kerkenez", "vault");

    public static string DefaultBitwardenDataJsonPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Bitwarden CLI", "data.json");

    public static string DefaultBitwardenDesktopDataJsonPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Bitwarden", "data.json");

    public static string NativeBitwardenCachePath =>
        Path.Combine(DefaultDataDirectory, "bw_cache.json");

    public static string NativeBitwardenSessionPath =>
        Path.Combine(DefaultDataDirectory, "bw_session.bin");

    public static string DefaultLocalKeePassPath =>
        Path.Combine(DefaultDataDirectory, "local.kdbx");

    public static string GetProfileDataDirectory(string baseDataDir, string? profileId)
    {
        if (string.IsNullOrWhiteSpace(profileId) || string.Equals(profileId, "default", StringComparison.OrdinalIgnoreCase))
        {
            return baseDataDir;
        }

        var sb = new StringBuilder(profileId.Length);
        foreach (char ch in profileId)
        {
            if (char.IsLetterOrDigit(ch) || ch == '-' || ch == '_')
            {
                sb.Append(char.ToLowerInvariant(ch));
            }
        }
        string safe = sb.Length > 0 ? sb.ToString() : "profile";
        return Path.Combine(baseDataDir, "profiles", safe);
    }
}

public sealed class VaultConfigStore
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunValueName = "KerkenezVault";

    public string DataDirectory { get; }
    public string ConfigPath { get; }

    public VaultConfigStore(string? dataDirectory = null)
    {
        DataDirectory = string.IsNullOrWhiteSpace(dataDirectory) ? VaultPaths.DefaultDataDirectory : dataDirectory;
        ConfigPath = Path.Combine(DataDirectory, "config.json");
    }

    public VaultConfig LoadOrCreate()
    {
        ProcessHardening.EnsureUserOnlyDirectory(DataDirectory);
        if (!File.Exists(ConfigPath))
        {
            var cfg = new VaultConfig();
            cfg.EnsureProfilesInitialized();
            Save(cfg);
            return cfg;
        }

        try
        {
            byte[] bytes = File.ReadAllBytes(ConfigPath);
            var loaded = JsonSerializer.Deserialize(bytes, VaultConfigJsonContext.Default.VaultConfig) ?? new VaultConfig();
            loaded.EnsureProfilesInitialized();
            loaded.SyncActiveProfileToTopLevel();
            return loaded;
        }
        catch
        {
            var fallback = new VaultConfig();
            fallback.EnsureProfilesInitialized();
            return fallback;
        }
    }

    public void Save(VaultConfig config)
    {
        config.EnsureProfilesInitialized();
        config.SyncTopLevelToActiveProfile();
        ProcessHardening.EnsureUserOnlyDirectory(DataDirectory);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(config, VaultConfigJsonContext.Default.VaultConfig);
        string tmp = ConfigPath + ".tmp";
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            fs.Write(json, 0, json.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tmp, ConfigPath, overwrite: true);
        ProcessHardening.ApplyUserOnlyFileAcl(ConfigPath);
    }

    public static void SetStartWithWindows(bool enable, string? executablePath = null)
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true);
        if (key is null) return;

        if (enable)
        {
            string exe = executablePath ?? Environment.ProcessPath ?? string.Empty;
            if (!string.IsNullOrWhiteSpace(exe))
            {
                key.SetValue(RunValueName, $"\"{exe}\"");
            }
        }
        else
        {
            key.DeleteValue(RunValueName, throwOnMissingValue: false);
        }
    }
}
