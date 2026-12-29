using KerkenezVault.Core.SystemIntegration;
using Microsoft.Win32;
using Xunit;

namespace KerkenezVault.Tests;

public sealed class AppIntegrationAndShortcutTests
{
    [Fact]
    public void GetCurrentVersion_Reads_DirectoryBuildProps_Version_Without_Metadata()
    {
        string ver = AppIntegrationService.GetCurrentVersion(typeof(Program).Assembly);
        Assert.Equal("0.1.1", ver);
        Assert.DoesNotContain("+", ver);
    }

    [Fact]
    public void RegisterOrHealUninstallKey_Creates_Heals_And_Preserves_InstallDate()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "KV_RegTest_" + Guid.NewGuid().ToString("N"));
        string testKey = @"Software\KerkenezVault_Test_" + Guid.NewGuid().ToString("N");
        try
        {
            Directory.CreateDirectory(tempDir);
            string exePath = Path.Combine(tempDir, "KerkenezVault.exe");
            File.WriteAllBytes(exePath, new byte[4096]);

            bool firstWrite = AppIntegrationService.RegisterOrHealUninstallKey(testKey, exePath, "0.1.1");
            Assert.True(firstWrite);

            string installDate;
            using (RegistryKey? key = Registry.CurrentUser.OpenSubKey(testKey, writable: true))
            {
                Assert.NotNull(key);
                Assert.Equal(AppIntegrationService.DisplayName, key.GetValue("DisplayName"));
                Assert.Equal("0.1.1", key.GetValue("DisplayVersion"));
                Assert.Equal(AppIntegrationService.Publisher, key.GetValue("Publisher"));
                Assert.Equal(tempDir, key.GetValue("InstallLocation"));
                Assert.Equal($"{exePath},0", key.GetValue("DisplayIcon"));
                Assert.Equal($"\"{exePath}\" --uninstall", key.GetValue("UninstallString"));
                Assert.Equal($"\"{exePath}\" --uninstall --quiet", key.GetValue("QuietUninstallString"));
                Assert.Equal(AppIntegrationService.UrlInfoAbout, key.GetValue("URLInfoAbout"));
                Assert.Equal(1, key.GetValue("NoModify"));
                Assert.Equal(1, key.GetValue("NoRepair"));
                Assert.Equal(0, key.GetValue("MajorVersion"));
                Assert.Equal(1, key.GetValue("MinorVersion"));
                Assert.Equal(4, key.GetValue("EstimatedSize"));
                installDate = Assert.IsType<string>(key.GetValue("InstallDate"));
                Assert.Equal(8, installDate.Length);

                // Second call with identical data should be a no-op
                Assert.False(AppIntegrationService.RegisterOrHealUninstallKey(testKey, exePath, "0.1.1"));

                // Corrupt values and simulate an older InstallDate to verify healing preserves InstallDate
                key.SetValue("InstallDate", "20260101");
                key.SetValue("DisplayName", "Old Name");
                key.SetValue("DisplayVersion", "0.0.1");
                key.SetValue("InstallLocation", @"C:\MovedFrom\OldDir");
                key.SetValue("DisplayIcon", @"C:\MovedFrom\OldDir\KerkenezVault.exe,0");
                key.SetValue("UninstallString", "\"C:\\MovedFrom\\OldDir\\KerkenezVault.exe\" --uninstall");
            }

            string movedExe = Path.Combine(tempDir, "Moved", "KerkenezVault.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(movedExe)!);
            File.WriteAllBytes(movedExe, new byte[8192]);

            bool healed = AppIntegrationService.RegisterOrHealUninstallKey(testKey, movedExe, "0.1.1");
            Assert.True(healed);

            using (RegistryKey? key = Registry.CurrentUser.OpenSubKey(testKey, writable: false))
            {
                Assert.NotNull(key);
                Assert.Equal(AppIntegrationService.DisplayName, key.GetValue("DisplayName"));
                Assert.Equal("0.1.1", key.GetValue("DisplayVersion"));
                Assert.Equal(Path.GetDirectoryName(movedExe), key.GetValue("InstallLocation"));
                Assert.Equal($"{movedExe},0", key.GetValue("DisplayIcon"));
                Assert.Equal($"\"{movedExe}\" --uninstall", key.GetValue("UninstallString"));
                Assert.Equal("20260101", key.GetValue("InstallDate"));
                Assert.Equal(8, key.GetValue("EstimatedSize"));
            }
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(testKey, throwOnMissingSubKey: false);
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void HealRunKeyIfPresent_Only_Heals_When_Already_Exists()
    {
        string testRunKey = @"Software\KerkenezVault_RunTest_" + Guid.NewGuid().ToString("N");
        try
        {
            using (Registry.CurrentUser.CreateSubKey(testRunKey, writable: true))
            {
            }

            string exeA = @"C:\Apps\Old\KerkenezVault.exe";
            string exeB = @"C:\Apps\New\KerkenezVault.exe";

            // Absent value must NOT be created
            Assert.False(AppIntegrationService.HealRunKeyIfPresent(testRunKey, "KerkenezVault", exeB));
            using (RegistryKey? key = Registry.CurrentUser.OpenSubKey(testRunKey, writable: true))
            {
                Assert.NotNull(key);
                Assert.Null(key.GetValue("KerkenezVault"));

                // Seed stale value
                key.SetValue("KerkenezVault", $"\"{exeA}\"");
            }

            // Should heal stale value
            Assert.True(AppIntegrationService.HealRunKeyIfPresent(testRunKey, "KerkenezVault", exeB));
            using (RegistryKey? key = Registry.CurrentUser.OpenSubKey(testRunKey, writable: false))
            {
                Assert.NotNull(key);
                Assert.Equal($"\"{exeB}\"", key.GetValue("KerkenezVault"));
            }

            // Already matching -> no-op
            Assert.False(AppIntegrationService.HealRunKeyIfPresent(testRunKey, "KerkenezVault", exeB));
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(testRunKey, throwOnMissingSubKey: false);
        }
    }

    [Fact]
    public void Shortcut_Create_Read_Heal_Respects_Existence_And_Updates_Moved_Target()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "KV_LnkTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            string oldDir = Path.Combine(tempDir, "Old");
            string newDir = Path.Combine(tempDir, "New");
            string lnkDir = Path.Combine(tempDir, "StartMenu", "Kerkenez");
            Directory.CreateDirectory(oldDir);
            Directory.CreateDirectory(newDir);

            string oldExe = Path.Combine(oldDir, "KerkenezVault.exe");
            string newExe = Path.Combine(newDir, "KerkenezVault.exe");
            File.WriteAllBytes(oldExe, [0x4D, 0x5A]);
            File.WriteAllBytes(newExe, [0x4D, 0x5A]);

            string lnkPath = Path.Combine(lnkDir, "Kerkenez Vault.lnk");

            // Missing shortcut must NOT be created by HealShortcutIfExists
            Assert.False(AppIntegrationService.HealShortcutIfExists(lnkPath, newExe));
            Assert.False(File.Exists(lnkPath));

            // Create shortcut pointing to oldExe
            bool created = AppIntegrationService.TryCreateOrUpdateShortcut(
                lnkPath, oldExe, oldDir, AppIntegrationService.ShortcutDescription, oldExe, 0);
            Assert.True(created);
            Assert.True(File.Exists(lnkPath));

            Assert.True(AppIntegrationService.TryReadShortcut(lnkPath, out ShortcutTargetInfo readBefore));
            Assert.Equal(oldExe, readBefore.TargetPath, ignoreCase: true);
            Assert.Equal(oldDir, readBefore.WorkingDirectory, ignoreCase: true);
            Assert.Equal(oldExe, readBefore.IconPath, ignoreCase: true);
            Assert.Equal(0, readBefore.IconIndex);

            // Healing with same target is a no-op
            Assert.False(AppIntegrationService.HealShortcutIfExists(lnkPath, oldExe));

            // Healing with moved target updates TargetPath, WorkingDirectory, and IconPath
            Assert.True(AppIntegrationService.HealShortcutIfExists(lnkPath, newExe));
            Assert.True(AppIntegrationService.TryReadShortcut(lnkPath, out ShortcutTargetInfo readAfter));
            Assert.Equal(newExe, readAfter.TargetPath, ignoreCase: true);
            Assert.Equal(newDir, readAfter.WorkingDirectory, ignoreCase: true);
            Assert.Equal(newExe, readAfter.IconPath, ignoreCase: true);
            Assert.Equal(0, readAfter.IconIndex);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void RemoveShortcutsAndRegistrations_Cleans_All_Artifacts_And_Empty_Folder_Only()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "KV_UninstTest_" + Guid.NewGuid().ToString("N"));
        string testUninstKey = @"Software\KerkenezVault_UninstTest_" + Guid.NewGuid().ToString("N");
        string testRunKey = @"Software\KerkenezVault_UninstRunTest_" + Guid.NewGuid().ToString("N");
        try
        {
            string exeDir = Path.Combine(tempDir, "App");
            string startDir = Path.Combine(tempDir, "Programs", "Kerkenez");
            string legacyDir = Path.Combine(tempDir, "Programs");
            string desktopDir = Path.Combine(tempDir, "Desktop");
            Directory.CreateDirectory(exeDir);
            Directory.CreateDirectory(startDir);
            Directory.CreateDirectory(desktopDir);

            string exePath = Path.Combine(exeDir, "KerkenezVault.exe");
            File.WriteAllBytes(exePath, [0x4D, 0x5A]);

            string startLnk = Path.Combine(startDir, "Kerkenez Vault.lnk");
            string legacyLnk = Path.Combine(legacyDir, "Kerkenez Vault.lnk");
            string desktopLnk = Path.Combine(desktopDir, "Kerkenez Vault.lnk");

            Assert.True(AppIntegrationService.TryCreateOrUpdateShortcut(startLnk, exePath, exeDir, "Test", exePath, 0));
            Assert.True(AppIntegrationService.TryCreateOrUpdateShortcut(legacyLnk, exePath, exeDir, "Test", exePath, 0));
            Assert.True(AppIntegrationService.TryCreateOrUpdateShortcut(desktopLnk, exePath, exeDir, "Test", exePath, 0));

            AppIntegrationService.RegisterOrHealUninstallKey(testUninstKey, exePath, "0.1.1");
            using (RegistryKey? runKey = Registry.CurrentUser.CreateSubKey(testRunKey, writable: true))
            {
                runKey!.SetValue("KerkenezVault", $"\"{exePath}\"");
            }

            // Case 1: Empty Kerkenez folder should be removed
            AppIntegrationService.RemoveShortcutsAndRegistrations(
                testUninstKey, testRunKey, "KerkenezVault", startLnk, legacyLnk, desktopLnk);

            Assert.False(File.Exists(startLnk));
            Assert.False(File.Exists(legacyLnk));
            Assert.False(File.Exists(desktopLnk));
            Assert.False(Directory.Exists(startDir));
            Assert.True(File.Exists(exePath)); // Executable preserved
            Assert.Null(Registry.CurrentUser.OpenSubKey(testUninstKey));
            using (RegistryKey? runKey = Registry.CurrentUser.OpenSubKey(testRunKey))
            {
                Assert.NotNull(runKey);
                Assert.Null(runKey.GetValue("KerkenezVault"));
            }

            // Case 2: Non-empty Kerkenez folder (sibling app shortcut exists) must NOT be deleted
            Directory.CreateDirectory(startDir);
            string sibling = Path.Combine(startDir, "Kerkenez Mail.lnk");
            File.WriteAllBytes(sibling, [1, 2, 3]);
            Assert.True(AppIntegrationService.TryCreateOrUpdateShortcut(startLnk, exePath, exeDir, "Test", exePath, 0));

            AppIntegrationService.RemoveShortcutsAndRegistrations(
                testUninstKey, testRunKey, "KerkenezVault", startLnk, legacyLnk, desktopLnk);

            Assert.False(File.Exists(startLnk));
            Assert.True(Directory.Exists(startDir));
            Assert.True(File.Exists(sibling));
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(testUninstKey, throwOnMissingSubKey: false);
            Registry.CurrentUser.DeleteSubKeyTree(testRunKey, throwOnMissingSubKey: false);
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
