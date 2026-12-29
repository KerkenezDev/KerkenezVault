using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace KerkenezVault.Core.SystemIntegration;

public readonly record struct ShortcutTargetInfo(
    string TargetPath,
    string WorkingDirectory,
    string IconPath,
    int IconIndex);

public readonly record struct ShortcutStatus(
    bool StartMenuExists,
    bool DesktopExists);

/// <summary>
/// NativeAOT-safe Windows Uninstall registry registration, Run-key healing,
/// and Start Menu / Desktop .lnk shortcut management via direct unmanaged COM vtables.
/// Zero reflection, zero dynamic, zero BuiltInComInteropSupport required.
/// </summary>
public static class AppIntegrationService
{
    public const string UninstallKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\KerkenezVault";
    public const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string RunValueName = "KerkenezVault";
    public const string DisplayName = "Kerkenez Vault";
    public const string Publisher = "KerkenezDev";
    public const string UrlInfoAbout = "https://github.com/KerkenezDev/KerkenezVault";
    public const string ShortcutFileName = "Kerkenez Vault.lnk";
    public const string ShortcutDescription = "Kerkenez Vault - Lightweight native Windows system-tray password vault";

    public static string StartMenuKerkenezFolder =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "Kerkenez");

    public static string StartMenuShortcutPath =>
        Path.Combine(StartMenuKerkenezFolder, ShortcutFileName);

    public static string LegacyStartMenuShortcutPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), ShortcutFileName);

    public static string DesktopShortcutPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), ShortcutFileName);

    public static string GetCurrentVersion(Assembly? assembly = null)
    {
        var target = assembly ?? Assembly.GetEntryAssembly() ?? typeof(AppIntegrationService).Assembly;
        try
        {
            string? infoVer = target.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            if (!string.IsNullOrWhiteSpace(infoVer))
            {
                int plusIdx = infoVer.IndexOf('+');
                string clean = (plusIdx > 0 ? infoVer[..plusIdx] : infoVer).Trim();
                if (!string.IsNullOrEmpty(clean))
                {
                    return clean;
                }
            }
        }
        catch
        {
        }

        try
        {
            Version? ver = target.GetName().Version;
            if (ver is not null)
            {
                return $"{ver.Major}.{ver.Minor}.{Math.Max(0, ver.Build)}";
            }
        }
        catch
        {
        }

        return "0.0.0";
    }

    public static string? ResolveExecutablePath()
    {
        string? exe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe))
        {
            string fallback = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "KerkenezVault.exe");
            exe = File.Exists(fallback) ? fallback : null;
        }
        return exe;
    }

    public static void PerformStartupRegistrationAndHealing(Assembly? entryAssembly = null)
    {
        string? exePath = ResolveExecutablePath();
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return;
        }

        string version = GetCurrentVersion(entryAssembly);

        try
        {
            _ = RegisterOrHealUninstallKey(UninstallKeyPath, exePath, version);
        }
        catch
        {
        }

        try
        {
            _ = HealRunKeyIfPresent(RunKeyPath, RunValueName, exePath);
        }
        catch
        {
        }

        try
        {
            _ = HealShortcutIfExists(StartMenuShortcutPath, exePath);
        }
        catch
        {
        }

        try
        {
            _ = HealShortcutIfExists(DesktopShortcutPath, exePath);
        }
        catch
        {
        }
    }

    internal static bool RegisterOrHealUninstallKey(string keyPath, string exePath, string version)
    {
        string fullExe = Path.GetFullPath(exePath);
        string installDir = Path.GetDirectoryName(fullExe) ?? string.Empty;
        string displayIcon = $"{fullExe},0";
        string uninstallCmd = $"\"{fullExe}\" --uninstall";
        string quietUninstallCmd = $"\"{fullExe}\" --uninstall --quiet";
        string cleanVersion = version.Trim().TrimStart('v', 'V');

        using RegistryKey? key = Registry.CurrentUser.CreateSubKey(keyPath, writable: true);
        if (key is null)
        {
            return false;
        }

        string? curName = key.GetValue("DisplayName") as string;
        string? curVer = key.GetValue("DisplayVersion") as string;
        string? curPub = key.GetValue("Publisher") as string;
        string? curLoc = key.GetValue("InstallLocation") as string;
        string? curIcon = key.GetValue("DisplayIcon") as string;
        string? curUninst = key.GetValue("UninstallString") as string;
        string? curQuiet = key.GetValue("QuietUninstallString") as string;
        string? curUrl = key.GetValue("URLInfoAbout") as string;
        object? curInstallDate = key.GetValue("InstallDate");

        bool needsHeal =
            !string.Equals(curName, DisplayName, StringComparison.Ordinal) ||
            !string.Equals(curVer?.TrimStart('v', 'V'), cleanVersion, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(curPub, Publisher, StringComparison.Ordinal) ||
            !string.Equals(curLoc, installDir, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(curIcon, displayIcon, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(curUninst, uninstallCmd, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(curQuiet, quietUninstallCmd, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(curUrl, UrlInfoAbout, StringComparison.OrdinalIgnoreCase) ||
            curInstallDate is null;

        if (!needsHeal)
        {
            return false;
        }

        key.SetValue("DisplayName", DisplayName, RegistryValueKind.String);
        key.SetValue("DisplayVersion", cleanVersion, RegistryValueKind.String);
        key.SetValue("Publisher", Publisher, RegistryValueKind.String);
        key.SetValue("InstallLocation", installDir, RegistryValueKind.String);
        key.SetValue("DisplayIcon", displayIcon, RegistryValueKind.String);
        key.SetValue("UninstallString", uninstallCmd, RegistryValueKind.String);
        key.SetValue("QuietUninstallString", quietUninstallCmd, RegistryValueKind.String);
        key.SetValue("URLInfoAbout", UrlInfoAbout, RegistryValueKind.String);
        key.SetValue("HelpLink", UrlInfoAbout, RegistryValueKind.String);
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);

        string baseSemVer = cleanVersion.Split('-', '+')[0];
        if (Version.TryParse(baseSemVer, out Version? parsed))
        {
            key.SetValue("MajorVersion", parsed.Major, RegistryValueKind.DWord);
            key.SetValue("MinorVersion", parsed.Minor, RegistryValueKind.DWord);
        }

        if (curInstallDate is null)
        {
            key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"), RegistryValueKind.String);
        }

        try
        {
            if (File.Exists(fullExe))
            {
                long sizeKb = new FileInfo(fullExe).Length / 1024;
                key.SetValue("EstimatedSize", (int)Math.Clamp(sizeKb, 1, int.MaxValue), RegistryValueKind.DWord);
            }
        }
        catch
        {
        }

        return true;
    }

    internal static bool HealRunKeyIfPresent(string runKeyPath, string valueName, string exePath)
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(runKeyPath, writable: true);
        if (key is null)
        {
            return false;
        }

        string? existing = key.GetValue(valueName) as string;
        if (existing is null)
        {
            return false;
        }

        string expected = $"\"{Path.GetFullPath(exePath)}\"";
        if (string.Equals(existing, expected, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        key.SetValue(valueName, expected, RegistryValueKind.String);
        return true;
    }

    public static ShortcutStatus GetShortcutStatus() =>
        new(File.Exists(StartMenuShortcutPath), File.Exists(DesktopShortcutPath));

    public static (bool StartMenuOk, bool DesktopOk) CreateStartMenuAndDesktopShortcuts(string? exePath = null)
    {
        string? resolved = string.IsNullOrWhiteSpace(exePath) ? ResolveExecutablePath() : exePath;
        if (string.IsNullOrWhiteSpace(resolved))
        {
            return (false, false);
        }

        string fullExe = Path.GetFullPath(resolved);
        string workDir = Path.GetDirectoryName(fullExe) ?? string.Empty;

        bool startOk = TryCreateOrUpdateShortcut(
            StartMenuShortcutPath, fullExe, workDir, ShortcutDescription, fullExe, 0);
        bool deskOk = TryCreateOrUpdateShortcut(
            DesktopShortcutPath, fullExe, workDir, ShortcutDescription, fullExe, 0);

        return (startOk, deskOk);
    }

    public static bool HealShortcutIfExists(string lnkPath, string exePath)
    {
        if (!File.Exists(lnkPath))
        {
            return false;
        }

        string fullExe = Path.GetFullPath(exePath);
        string expectedWorkDir = Path.GetDirectoryName(fullExe) ?? string.Empty;

        if (TryReadShortcut(lnkPath, out ShortcutTargetInfo current))
        {
            bool targetMatches = string.Equals(current.TargetPath, fullExe, StringComparison.OrdinalIgnoreCase);
            bool workDirMatches = string.Equals(current.WorkingDirectory, expectedWorkDir, StringComparison.OrdinalIgnoreCase);
            bool iconMatches = string.Equals(current.IconPath, fullExe, StringComparison.OrdinalIgnoreCase) && current.IconIndex == 0;

            if (targetMatches && workDirMatches && iconMatches)
            {
                return false;
            }
        }

        return TryCreateOrUpdateShortcut(lnkPath, fullExe, expectedWorkDir, ShortcutDescription, fullExe, 0);
    }

    public static void RemoveShortcutsAndRegistrations() =>
        RemoveShortcutsAndRegistrations(
            UninstallKeyPath,
            RunKeyPath,
            RunValueName,
            StartMenuShortcutPath,
            LegacyStartMenuShortcutPath,
            DesktopShortcutPath);

    internal static void RemoveShortcutsAndRegistrations(
        string uninstallKeyPath,
        string runKeyPath,
        string runValueName,
        string startMenuShortcutPath,
        string legacyStartMenuShortcutPath,
        string desktopShortcutPath)
    {
        try
        {
            using RegistryKey? runKey = Registry.CurrentUser.OpenSubKey(runKeyPath, writable: true);
            runKey?.DeleteValue(runValueName, throwOnMissingValue: false);
        }
        catch
        {
        }

        TryDeleteFile(desktopShortcutPath);
        TryDeleteFile(legacyStartMenuShortcutPath);
        TryDeleteFile(startMenuShortcutPath);

        try
        {
            string? kerkenezDir = Path.GetDirectoryName(startMenuShortcutPath);
            if (!string.IsNullOrEmpty(kerkenezDir) && Directory.Exists(kerkenezDir))
            {
                using var entries = Directory.EnumerateFileSystemEntries(kerkenezDir).GetEnumerator();
                if (!entries.MoveNext())
                {
                    Directory.Delete(kerkenezDir, recursive: false);
                }
            }
        }
        catch
        {
        }

        try
        {
            Registry.CurrentUser.DeleteSubKeyTree(uninstallKeyPath, throwOnMissingSubKey: false);
        }
        catch
        {
        }
    }

    internal static bool TryCreateOrUpdateShortcut(
        string lnkPath,
        string targetExePath,
        string workingDirectory,
        string description,
        string iconPath,
        int iconIndex = 0)
    {
        try
        {
            string? dir = Path.GetDirectoryName(lnkPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            return ShellLinkInterop.TryCreateOrUpdate(
                lnkPath, targetExePath, workingDirectory, description, iconPath, iconIndex);
        }
        catch
        {
            return false;
        }
    }

    internal static bool TryReadShortcut(string lnkPath, out ShortcutTargetInfo info)
    {
        try
        {
            return ShellLinkInterop.TryRead(lnkPath, out info);
        }
        catch
        {
            info = default;
            return false;
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
        }
    }

    private static unsafe class ShellLinkInterop
    {
        private const uint COINIT_APARTMENTTHREADED = 0x2;
        private const uint CLSCTX_INPROC_SERVER = 0x1;
        private const uint STGM_READ = 0x0;
        private const uint SLGP_RAWPATH = 0x4;
        private const int S_OK = 0;
        private const int S_FALSE = 1;
        private const int RPC_E_CHANGED_MODE = unchecked((int)0x80010106);

        private static readonly Guid CLSID_ShellLink = new("00021401-0000-0000-C000-000000000046");
        private static readonly Guid IID_IShellLinkW = new("000214F9-0000-0000-C000-000000000046");
        private static readonly Guid IID_IPersistFile = new("0000010b-0000-0000-C000-000000000046");

        [DllImport("ole32.dll")]
        private static extern int CoInitializeEx(nint pvReserved, uint dwCoInit);

        [DllImport("ole32.dll")]
        private static extern void CoUninitialize();

        [DllImport("ole32.dll")]
        private static extern int CoCreateInstance(
            Guid* rclsid,
            nint pUnkOuter,
            uint dwClsContext,
            Guid* riid,
            void** ppv);

        private static void** GetVtbl(void* comPtr) => *(void***)comPtr;

        private static int QueryInterface(void* comPtr, Guid* iid, void** ppv)
        {
            var qi = (delegate* unmanaged[Stdcall]<void*, Guid*, void**, int>)GetVtbl(comPtr)[0];
            return qi(comPtr, iid, ppv);
        }

        private static uint Release(void* comPtr)
        {
            var rel = (delegate* unmanaged[Stdcall]<void*, uint>)GetVtbl(comPtr)[2];
            return rel(comPtr);
        }

        public static bool TryCreateOrUpdate(
            string lnkPath,
            string targetExePath,
            string workingDirectory,
            string description,
            string iconPath,
            int iconIndex)
        {
            int initHr = CoInitializeEx(0, COINIT_APARTMENTTHREADED);
            bool needUninit = initHr is S_OK or S_FALSE;
            if (!needUninit && initHr != RPC_E_CHANGED_MODE)
            {
                return false;
            }

            void* pShellLink = null;
            void* pPersistFile = null;
            try
            {
                Guid clsid = CLSID_ShellLink;
                Guid iidLink = IID_IShellLinkW;
                int hr = CoCreateInstance(&clsid, 0, CLSCTX_INPROC_SERVER, &iidLink, &pShellLink);
                if (hr < 0 || pShellLink is null)
                {
                    return false;
                }

                void** linkVtbl = GetVtbl(pShellLink);
                var setPath = (delegate* unmanaged[Stdcall]<void*, char*, int>)linkVtbl[20];
                var setWorkDir = (delegate* unmanaged[Stdcall]<void*, char*, int>)linkVtbl[9];
                var setDesc = (delegate* unmanaged[Stdcall]<void*, char*, int>)linkVtbl[7];
                var setIcon = (delegate* unmanaged[Stdcall]<void*, char*, int, int>)linkVtbl[17];

                fixed (char* pTarget = targetExePath)
                fixed (char* pWorkDir = workingDirectory)
                fixed (char* pDesc = description)
                fixed (char* pIcon = iconPath)
                {
                    if (setPath(pShellLink, pTarget) < 0) return false;
                    if (setWorkDir(pShellLink, pWorkDir) < 0) return false;
                    if (setDesc(pShellLink, pDesc) < 0) return false;
                    if (setIcon(pShellLink, pIcon, iconIndex) < 0) return false;
                }

                Guid iidPersist = IID_IPersistFile;
                hr = QueryInterface(pShellLink, &iidPersist, &pPersistFile);
                if (hr < 0 || pPersistFile is null)
                {
                    return false;
                }

                void** persistVtbl = GetVtbl(pPersistFile);
                var save = (delegate* unmanaged[Stdcall]<void*, char*, int, int>)persistVtbl[6];
                fixed (char* pLnk = lnkPath)
                {
                    return save(pPersistFile, pLnk, 1) >= 0;
                }
            }
            finally
            {
                if (pPersistFile is not null) _ = Release(pPersistFile);
                if (pShellLink is not null) _ = Release(pShellLink);
                if (needUninit) CoUninitialize();
            }
        }

        public static bool TryRead(string lnkPath, out ShortcutTargetInfo info)
        {
            info = default;
            int initHr = CoInitializeEx(0, COINIT_APARTMENTTHREADED);
            bool needUninit = initHr is S_OK or S_FALSE;
            if (!needUninit && initHr != RPC_E_CHANGED_MODE)
            {
                return false;
            }

            void* pShellLink = null;
            void* pPersistFile = null;
            try
            {
                Guid clsid = CLSID_ShellLink;
                Guid iidLink = IID_IShellLinkW;
                int hr = CoCreateInstance(&clsid, 0, CLSCTX_INPROC_SERVER, &iidLink, &pShellLink);
                if (hr < 0 || pShellLink is null)
                {
                    return false;
                }

                Guid iidPersist = IID_IPersistFile;
                hr = QueryInterface(pShellLink, &iidPersist, &pPersistFile);
                if (hr < 0 || pPersistFile is null)
                {
                    return false;
                }

                void** persistVtbl = GetVtbl(pPersistFile);
                var load = (delegate* unmanaged[Stdcall]<void*, char*, uint, int>)persistVtbl[5];
                fixed (char* pLnk = lnkPath)
                {
                    if (load(pPersistFile, pLnk, STGM_READ) < 0)
                    {
                        return false;
                    }
                }

                const int BufLen = 1024;
                char* targetBuf = stackalloc char[BufLen];
                char* workBuf = stackalloc char[BufLen];
                char* iconBuf = stackalloc char[BufLen];
                targetBuf[0] = '\0';
                workBuf[0] = '\0';
                iconBuf[0] = '\0';
                int iconIndex = 0;

                void** linkVtbl = GetVtbl(pShellLink);
                var getPath = (delegate* unmanaged[Stdcall]<void*, char*, int, void*, uint, int>)linkVtbl[3];
                var getWorkDir = (delegate* unmanaged[Stdcall]<void*, char*, int, int>)linkVtbl[8];
                var getIcon = (delegate* unmanaged[Stdcall]<void*, char*, int, int*, int>)linkVtbl[16];

                if (getPath(pShellLink, targetBuf, BufLen, null, 0) < 0)
                {
                    return false;
                }
                string targetPath = new string(targetBuf);
                if (string.IsNullOrEmpty(targetPath))
                {
                    targetBuf[0] = '\0';
                    if (getPath(pShellLink, targetBuf, BufLen, null, SLGP_RAWPATH) >= 0)
                    {
                        targetPath = new string(targetBuf);
                    }
                }

                _ = getWorkDir(pShellLink, workBuf, BufLen);
                _ = getIcon(pShellLink, iconBuf, BufLen, &iconIndex);

                info = new ShortcutTargetInfo(
                    targetPath,
                    new string(workBuf),
                    new string(iconBuf),
                    iconIndex);
                return true;
            }
            finally
            {
                if (pPersistFile is not null) _ = Release(pPersistFile);
                if (pShellLink is not null) _ = Release(pShellLink);
                if (needUninit) CoUninitialize();
            }
        }
    }
}
