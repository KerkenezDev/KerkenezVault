using System.Runtime.CompilerServices;
using KerkenezVault.Core.Security;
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

        using var mutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out bool createdNew);
        if (!createdNew)
        {
            // Signal running instance to toggle its flyout
            uint msg = Win32Methods.RegisterWindowMessageW("KerkenezVault_ToggleFlyout");
            _ = Win32Methods.PostMessageW(new nint(0xFFFF) /* HWND_BROADCAST */, msg, 0, 0);
            return 0;
        }

        using var coordinator = new VaultCoordinator();
        using var trayHost = new TrayHost(coordinator);
        return trayHost.Run();
    }
}
