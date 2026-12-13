using System.Runtime.InteropServices;
using KerkenezVault.Native;
using KerkenezVault.Tray;

namespace KerkenezVault.Tray;

internal sealed unsafe class TrayIconSet : IDisposable
{
    private const int AppIconResourceId = 32512;

    public nint LockedIcon { get; }
    public nint UnlockedIcon { get; }
    public nint SyncingIcon { get; }

    private TrayIconSet(nint locked, nint unlocked, nint syncing)
    {
        LockedIcon = locked;
        UnlockedIcon = unlocked;
        SyncingIcon = syncing;
    }

    public static nint TryLoadAppIcon(bool small, bool shared)
    {
        nint hInst = Win32Methods.GetModuleHandleW(null);
        if (hInst == 0) return 0;

        int cx = Win32Methods.GetSystemMetrics(small ? Win32Methods.SM_CXSMICON : Win32Methods.SM_CXICON);
        int cy = Win32Methods.GetSystemMetrics(small ? Win32Methods.SM_CYSMICON : Win32Methods.SM_CYICON);
        if (cx <= 0) cx = small ? 16 : 32;
        if (cy <= 0) cy = small ? 16 : 32;

        uint flags = shared
            ? (Win32Methods.LR_DEFAULTCOLOR | Win32Methods.LR_SHARED)
            : Win32Methods.LR_DEFAULTCOLOR;

        return Win32Methods.LoadImageW(hInst, (nint)AppIconResourceId, Win32Methods.IMAGE_ICON, cx, cy, flags);
    }

    public static TrayIconSet Create()
    {
        nint appIcon = TryLoadAppIcon(small: true, shared: false);
        if (appIcon != 0)
        {
            return new TrayIconSet(appIcon, appIcon, appIcon);
        }

        return new(
            RenderShieldIcon(VaultLockState.Locked),
            RenderShieldIcon(VaultLockState.Unlocked),
            RenderShieldIcon(VaultLockState.Syncing));
    }

    public nint ForState(VaultLockState state) => state switch
    {
        VaultLockState.Unlocked => UnlockedIcon,
        VaultLockState.Syncing => SyncingIcon,
        _ => LockedIcon
    };

    private static nint RenderShieldIcon(VaultLockState state)
    {
        const int sz = 32;
        uint[] pixels = new uint[sz * sz];

        (byte r, byte g, byte b) = state switch
        {
            VaultLockState.Unlocked => ((byte)64, (byte)208, (byte)230),
            VaultLockState.Syncing => ((byte)255, (byte)192, (byte)48),
            _ => ((byte)184, (byte)196, (byte)216)
        };

        for (int y = 0; y < sz; y++)
        {
            for (int x = 0; x < sz; x++)
            {
                float nx = (x + 0.5f) / sz * 2f - 1f;
                float ny = (y + 0.5f) / sz * 2f - 1f;

                // Shield SDF approximation
                float ax = MathF.Abs(nx);
                bool insideShield = ny >= -0.78f && ny <= 0.82f &&
                    (ny < 0.1f ? ax <= 0.68f : ax <= 0.68f * (1f - (ny - 0.1f) / 0.80f));

                if (!insideShield) continue;

                // Inner dark cutout for lock body / keyhole
                bool lockBody = ax <= 0.28f && ny >= -0.05f && ny <= 0.42f;
                bool shackle = ax >= 0.10f && ax <= 0.22f && ny >= -0.34f && ny <= -0.05f;
                bool shackleTop = ax <= 0.22f && ny >= -0.38f && ny <= -0.26f;

                if (state == VaultLockState.Unlocked && ny >= -0.22f && ny <= -0.06f && nx > 0.08f)
                {
                    shackle = false; // Open shackle hint when unlocked
                }

                if (lockBody || shackle || shackleTop)
                {
                    pixels[y * sz + x] = 0xFF14161A;
                }
                else
                {
                    pixels[y * sz + x] = (0xFFu << 24) | ((uint)r << 16) | ((uint)g << 8) | b;
                }
            }
        }

        var bmi = new Win32Methods.BITMAPINFO
        {
            bmiHeader = new Win32Methods.BITMAPINFOHEADER
            {
                biSize = (uint)sizeof(Win32Methods.BITMAPINFOHEADER),
                biWidth = sz,
                biHeight = -sz,
                biPlanes = 1,
                biBitCount = 32,
                biCompression = Win32Methods.BI_RGB
            }
        };

        void* bits = null;
        nint screenDc = Win32Methods.GetDC(0);
        nint hColor = Win32Methods.CreateDIBSection(screenDc, &bmi, Win32Methods.DIB_RGB_COLORS, &bits, 0, 0);
        _ = Win32Methods.ReleaseDC(0, screenDc);

        if (hColor == 0 || bits is null) return 0;

        fixed (uint* src = pixels)
        {
            Buffer.MemoryCopy(src, bits, sz * sz * 4, sz * sz * 4);
        }

        nint hMask = Win32Methods.CreateBitmap(sz, sz, 1, 1, null);
        var info = new Win32Methods.ICONINFO
        {
            fIcon = 1,
            hbmColor = hColor,
            hbmMask = hMask
        };
        nint hIcon = Win32Methods.CreateIconIndirect(&info);
        if (hMask != 0) Win32Methods.DeleteObject(hMask);
        Win32Methods.DeleteObject(hColor);
        return hIcon;
    }

    public void Dispose()
    {
        if (LockedIcon != 0) Win32Methods.DestroyIcon(LockedIcon);
        if (UnlockedIcon != 0 && UnlockedIcon != LockedIcon) Win32Methods.DestroyIcon(UnlockedIcon);
        if (SyncingIcon != 0 && SyncingIcon != LockedIcon && SyncingIcon != UnlockedIcon) Win32Methods.DestroyIcon(SyncingIcon);
    }
}
