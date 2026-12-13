using System.Runtime.InteropServices;

namespace KerkenezVault.Native;

/// <summary>
/// Lazy-loaded Win32 DWM Acrylic backdrop, Per-Monitor DPI Awareness V2, and Zero-Before-Trim working set helpers
/// matching ..\KerkenezSpeech\src\lazy_win.rs.
/// </summary>
internal static unsafe class LazyWin32
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Margins
    {
        public int cxLeftWidth;
        public int cxRightWidth;
        public int cyTopHeight;
        public int cyBottomHeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AccentPolicy
    {
        public uint AccentState;
        public uint AccentFlags;
        public uint GradientColor;
        public uint AnimationId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WindowCompositionAttribData
    {
        public uint Attrib;
        public void* PvData;
        public nuint CbData;
    }

    private static nint GetExport(string dll, string proc)
    {
        if (!NativeLibrary.TryLoad(dll, out nint mod)) return 0;
        return NativeLibrary.TryGetExport(mod, proc, out nint addr) ? addr : 0;
    }

    private static readonly Lazy<nint> FnSetDpiContext = new(() => GetExport("user32.dll", "SetProcessDpiAwarenessContext"));
    private static readonly Lazy<nint> FnSetDpiAware = new(() => GetExport("user32.dll", "SetProcessDPIAware"));
    private static readonly Lazy<nint> FnSwca = new(() => GetExport("user32.dll", "SetWindowCompositionAttribute"));
    private static readonly Lazy<nint> FnDwmSetAttr = new(() => GetExport("dwmapi.dll", "DwmSetWindowAttribute"));
    private static readonly Lazy<nint> FnDwmExtend = new(() => GetExport("dwmapi.dll", "DwmExtendFrameIntoClientArea"));
    private static readonly Lazy<nint> FnGetProcessHeap = new(() => GetExport("kernel32.dll", "GetProcessHeap"));
    private static readonly Lazy<nint> FnHeapCompact = new(() => GetExport("kernel32.dll", "HeapCompact"));
    private static readonly Lazy<nint> FnSetWorkingSet = new(() => GetExport("kernel32.dll", "SetProcessWorkingSetSize"));
    private static readonly Lazy<nint> FnEmptyWorkingSet = new(() => GetExport("kernel32.dll", "K32EmptyWorkingSet"));
    private static readonly Lazy<nint> FnGetCurrentProcess = new(() => GetExport("kernel32.dll", "GetCurrentProcess"));
    private static readonly Lazy<nint> FnGetOpenFileNameW = new(() => GetExport("comdlg32.dll", "GetOpenFileNameW"));
    private static readonly Lazy<nint> FnGetSaveFileNameW = new(() => GetExport("comdlg32.dll", "GetSaveFileNameW"));

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct OPENFILENAMEW
    {
        public uint lStructSize;
        public nint hwndOwner;
        public nint hInstance;
        public char* lpstrFilter;
        public char* lpstrCustomFilter;
        public uint nMaxCustFilter;
        public uint nFilterIndex;
        public char* lpstrFile;
        public uint nMaxFile;
        public char* lpstrFileTitle;
        public uint nMaxFileTitle;
        public char* lpstrInitialDir;
        public char* lpstrTitle;
        public uint Flags;
        public ushort nFileOffset;
        public ushort nFileExtension;
        public char* lpstrDefExt;
        public nint lCustData;
        public nint lpfnHook;
        public char* lpTemplateName;
        public void* pvReserved;
        public uint dwReserved;
        public uint FlagsEx;
    }

    public static string? TryPickOpenFile(nint ownerHwnd, string title, string filter, string? initialDir = null)
    {
        if (FnGetOpenFileNameW.Value == 0) return null;
        return RunFileDialog(FnGetOpenFileNameW.Value, ownerHwnd, title, filter, null, null, initialDir, 0x0000_0800 | 0x0000_1000 | 0x0000_0008 /* PATHMUSTEXIST | FILEMUSTEXIST | NOCHANGEDIR */);
    }

    public static string? TryPickSaveFile(nint ownerHwnd, string title, string filter, string defaultExt, string defaultFileName, string? initialDir = null)
    {
        if (FnGetSaveFileNameW.Value == 0) return null;
        return RunFileDialog(FnGetSaveFileNameW.Value, ownerHwnd, title, filter, defaultExt, defaultFileName, initialDir, 0x0000_0800 | 0x0000_0002 | 0x0000_0008 /* PATHMUSTEXIST | OVERWRITEPROMPT | NOCHANGEDIR */);
    }

    private static string? RunFileDialog(
        nint fnPtr,
        nint ownerHwnd,
        string title,
        string filter,
        string? defaultExt,
        string? initialFileName,
        string? initialDir,
        uint flags)
    {
        const int MaxPathChars = 1024;
        char[] fileBuf = new char[MaxPathChars];
        if (!string.IsNullOrEmpty(initialFileName))
        {
            int copy = Math.Min(initialFileName.Length, MaxPathChars - 1);
            initialFileName.AsSpan(0, copy).CopyTo(fileBuf);
        }

        var fn = (delegate* unmanaged[Stdcall]<OPENFILENAMEW*, int>)fnPtr;
        fixed (char* pFile = fileBuf)
        fixed (char* pFilter = filter)
        fixed (char* pTitle = title)
        fixed (char* pDir = initialDir)
        fixed (char* pExt = defaultExt)
        {
            var ofn = new OPENFILENAMEW
            {
                lStructSize = (uint)sizeof(OPENFILENAMEW),
                hwndOwner = ownerHwnd,
                lpstrFilter = pFilter,
                nFilterIndex = 1,
                lpstrFile = pFile,
                nMaxFile = MaxPathChars,
                lpstrInitialDir = string.IsNullOrEmpty(initialDir) ? null : pDir,
                lpstrTitle = pTitle,
                Flags = flags,
                lpstrDefExt = string.IsNullOrEmpty(defaultExt) ? null : pExt
            };
            if (fn(&ofn) == 0)
            {
                return null;
            }
            int len = Array.IndexOf(fileBuf, '\0');
            return len < 0 ? new string(fileBuf) : new string(fileBuf, 0, len);
        }
    }

    public static void EnablePerMonitorDpiAwareness()
    {
        if (FnSetDpiContext.Value != 0)
        {
            var f = (delegate* unmanaged[Stdcall]<nint, int>)FnSetDpiContext.Value;
            if (f(new nint(-4)) != 0) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
            {
                return;
            }
        }

        if (FnSetDpiAware.Value != 0)
        {
            var f = (delegate* unmanaged[Stdcall]<int>)FnSetDpiAware.Value;
            _ = f();
        }
    }

    /// <summary>
    /// Applies rounded corners, dark/light immersive mode, subtle border, and Windhawk TintedGlass Acrylic
    /// (`SetWindowCompositionAttribute` ACCENT_ENABLE_ACRYLICBLURBEHIND=4).
    /// </summary>
    public static bool ApplyFrostedFrame(
        nint hwnd,
        bool isLight,
        bool enableTransparency,
        uint gradientAbgr,
        uint borderColorRef)
    {
        if (FnDwmSetAttr.Value == 0 || FnDwmExtend.Value == 0)
        {
            return false;
        }

        const uint DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
        const uint DWMWA_WINDOW_CORNER_PREFERENCE = 33;
        const uint DWMWA_BORDER_COLOR = 34;
        const uint DWMWA_SYSTEMBACKDROP_TYPE = 38;
        const int DWMWCP_ROUND = 2;
        const int DWMSBT_TRANSIENTWINDOW = 3;
        const uint WCA_ACCENT_POLICY = 19;
        const uint ACCENT_ENABLE_ACRYLICBLURBEHIND = 4;

        var setAttr = (delegate* unmanaged[Stdcall]<nint, uint, void*, uint, int>)FnDwmSetAttr.Value;
        var extend = (delegate* unmanaged[Stdcall]<nint, Margins*, int>)FnDwmExtend.Value;

        int dark = isLight ? 0 : 1;
        int round = DWMWCP_ROUND;
        _ = setAttr(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(int));
        _ = setAttr(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &round, sizeof(int));
        _ = setAttr(hwnd, DWMWA_BORDER_COLOR, &borderColorRef, sizeof(uint));

        if (!enableTransparency)
        {
            return false;
        }

        var margins = new Margins
        {
            cxLeftWidth = -1,
            cxRightWidth = -1,
            cyTopHeight = -1,
            cyBottomHeight = -1
        };
        int hrExt = extend(hwnd, &margins);

        if (FnSwca.Value != 0)
        {
            var swca = (delegate* unmanaged[Stdcall]<nint, WindowCompositionAttribData*, int>)FnSwca.Value;
            var policy = new AccentPolicy
            {
                AccentState = ACCENT_ENABLE_ACRYLICBLURBEHIND,
                AccentFlags = 0,
                GradientColor = gradientAbgr,
                AnimationId = 0
            };
            var data = new WindowCompositionAttribData
            {
                Attrib = WCA_ACCENT_POLICY,
                PvData = &policy,
                CbData = (nuint)sizeof(AccentPolicy)
            };
            if (swca(hwnd, &data) != 0)
            {
                return true;
            }
        }

        int backdrop = DWMSBT_TRANSIENTWINDOW;
        int hrBd = setAttr(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, &backdrop, sizeof(int));
        return hrExt >= 0 && hrBd >= 0;
    }

    public static void TrimWorkingSet()
    {
        if (FnGetProcessHeap.Value != 0 && FnHeapCompact.Value != 0)
        {
            var gh = (delegate* unmanaged[Stdcall]<nint>)FnGetProcessHeap.Value;
            var hc = (delegate* unmanaged[Stdcall]<nint, uint, nuint>)FnHeapCompact.Value;
            nint heap = gh();
            if (heap != 0)
            {
                _ = hc(heap, 0);
            }
        }

        nint hProc = new(-1);
        if (FnGetCurrentProcess.Value != 0)
        {
            var gp = (delegate* unmanaged[Stdcall]<nint>)FnGetCurrentProcess.Value;
            hProc = gp();
        }

        if (FnSetWorkingSet.Value != 0)
        {
            var setWs = (delegate* unmanaged[Stdcall]<nint, nuint, nuint, int>)FnSetWorkingSet.Value;
            _ = setWs(hProc, nuint.MaxValue, nuint.MaxValue);
        }

        if (FnEmptyWorkingSet.Value != 0)
        {
            var emptyWs = (delegate* unmanaged[Stdcall]<nint, int>)FnEmptyWorkingSet.Value;
            _ = emptyWs(hProc);
        }
    }
}
