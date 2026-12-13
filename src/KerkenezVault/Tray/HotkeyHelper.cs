using KerkenezVault.Native;

namespace KerkenezVault.Tray;

internal sealed record HotkeyRegistrationResult(
    string Requested,
    string? Active,
    bool FellBack,
    string? Error);

internal static class HotkeyHelper
{
    private static readonly string[] Presets = ["Ctrl+Alt+V", "Ctrl+Shift+V", "Alt+Shift+V", "Ctrl+Alt+K"];

    public static bool TryParse(string spec, out uint modifiers, out uint vk)
    {
        modifiers = Win32Methods.MOD_NOREPEAT;
        vk = 0;
        if (string.IsNullOrWhiteSpace(spec)) return false;

        string[] parts = spec.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (string p in parts)
        {
            if (p.Equals("Ctrl", StringComparison.OrdinalIgnoreCase) || p.Equals("Control", StringComparison.OrdinalIgnoreCase))
            {
                modifiers |= Win32Methods.MOD_CONTROL;
            }
            else if (p.Equals("Alt", StringComparison.OrdinalIgnoreCase))
            {
                modifiers |= Win32Methods.MOD_ALT;
            }
            else if (p.Equals("Shift", StringComparison.OrdinalIgnoreCase))
            {
                modifiers |= Win32Methods.MOD_SHIFT;
            }
            else if (p.Equals("Win", StringComparison.OrdinalIgnoreCase))
            {
                modifiers |= Win32Methods.MOD_WIN;
            }
            else if (p.Length == 1 && char.IsAsciiLetterOrDigit(p[0]))
            {
                vk = char.ToUpperInvariant(p[0]);
            }
            else
            {
                return false;
            }
        }

        return vk != 0 && (modifiers & ~Win32Methods.MOD_NOREPEAT) != 0;
    }

    public static HotkeyRegistrationResult RegisterWithFallback(nint hwnd, int hotkeyId, string requested)
    {
        _ = Win32Methods.UnregisterHotKey(hwnd, hotkeyId);

        if (TryParse(requested, out uint mod, out uint vk) && Win32Methods.RegisterHotKey(hwnd, hotkeyId, mod, vk))
        {
            return new HotkeyRegistrationResult(requested, requested, false, null);
        }

        foreach (string preset in Presets)
        {
            if (string.Equals(preset, requested, StringComparison.OrdinalIgnoreCase)) continue;
            if (TryParse(preset, out uint pMod, out uint pVk) && Win32Methods.RegisterHotKey(hwnd, hotkeyId, pMod, pVk))
            {
                return new HotkeyRegistrationResult(requested, preset, true, $"'{requested}' is already in use.");
            }
        }

        return new HotkeyRegistrationResult(requested, null, false, "Could not register global hotkey.");
    }
}
