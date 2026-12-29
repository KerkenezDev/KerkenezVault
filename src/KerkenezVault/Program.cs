using System.Runtime.CompilerServices;
using KerkenezVault.Core.Security;
using KerkenezVault.Core.SystemIntegration;
using KerkenezVault.Native;
using KerkenezVault.Tray;

namespace KerkenezVault;

internal static class Program
{
    private const string SingleInstanceMutexName = @"Local\KerkenezVault_SingleInstance_v1";

    [STAThread]
    private static int Main(string[] args)
    {
        TaskScheduler.UnobservedTaskException += static (_, e) => e.SetObserved();
        LazyWin32.EnablePerMonitorDpiAwareness();
        var hardening = ProcessHardening.ApplyStartupMitigations();

        if (args.Length > 0 && string.Equals(args[0], "--self-check", StringComparison.OrdinalIgnoreCase))
        {
            using var mem = new SecretVaultMemory();
            bool acgExpected = !RuntimeFeature.IsDynamicCodeSupported;
            return (hardening.ExtensionPointDisabled && hardening.ImageLoadHardened &&
                    hardening.StrictHandleCheckEnabled &&
                    (!acgExpected || hardening.DynamicCodeAcgEnabled))
                ? 0
                : 2;
        }

        if (args.Length > 0 &&
            (string.Equals(args[0], "--uninstall", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(args[0], "/uninstall", StringComparison.OrdinalIgnoreCase)))
        {
            bool quiet = args.Skip(1).Any(a =>
                string.Equals(a, "--quiet", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a, "/quiet", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a, "-q", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a, "/S", StringComparison.OrdinalIgnoreCase));
            return HandleUninstall(quiet);
        }

        using var mutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out bool createdNew);
        if (!createdNew)
        {
            // Signal running instance to toggle its flyout
            uint msg = Win32Methods.RegisterWindowMessageW("KerkenezVault_ToggleFlyout");
            _ = Win32Methods.PostMessageW(new nint(0xFFFF) /* HWND_BROADCAST */, msg, 0, 0);
            return 0;
        }

        AppIntegrationService.PerformStartupRegistrationAndHealing(typeof(Program).Assembly);

        using var coordinator = new VaultCoordinator();
        using var trayHost = new TrayHost(coordinator);
        return trayHost.Run();
    }

    private static int HandleUninstall(bool quiet)
    {
        if (!quiet)
        {
            int choice = Win32Methods.MessageBoxW(
                0,
                "Remove Kerkenez Vault shortcuts, startup entry, and Windows Installed Apps registration?\n\nYour vault data in %APPDATA%\\Kerkenez\\vault and the executable file will be preserved.",
                "Uninstall Kerkenez Vault",
                Win32Methods.MB_YESNO | Win32Methods.MB_ICONQUESTION);
            if (choice != Win32Methods.IDYES)
            {
                return 0;
            }
        }

        uint exitMsg = Win32Methods.RegisterWindowMessageW("KerkenezVault_RequestExit");
        _ = Win32Methods.PostMessageW(new nint(0xFFFF) /* HWND_BROADCAST */, exitMsg, 0, 0);

        for (int i = 0; i < 30; i++)
        {
            try
            {
                using var probe = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out bool free);
                if (free)
                {
                    break;
                }
            }
            catch
            {
                break;
            }
            Thread.Sleep(100);
        }

        AppIntegrationService.RemoveShortcutsAndRegistrations();

        if (!quiet)
        {
            _ = Win32Methods.MessageBoxW(
                0,
                "Kerkenez Vault shortcuts, startup entry, and Windows registration have been removed.\n\nYour vault data and executable were left intact.",
                "Kerkenez Vault Uninstalled",
                Win32Methods.MB_OK | Win32Methods.MB_ICONINFORMATION);
        }

        return 0;
    }
}
