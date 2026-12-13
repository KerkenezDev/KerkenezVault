using System.Runtime.InteropServices;

namespace KerkenezVault.Core.AutoType;

/// <summary>
/// Win32 implementation of foreground target capture, UIPI elevation check, focus verification,
/// modifier release, and KEYEVENTF_UNICODE / KEYEVENTF_SCANCODE SendInput injection.
/// </summary>
public sealed unsafe class Win32AutoTypePlatform : IAutoTypePlatform
{
    private const uint INPUT_KEYBOARD = 1;
    private const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
    private const uint KEYEVENTF_KEYUP = 0x0002;
    private const uint KEYEVENTF_UNICODE = 0x0004;
    private const uint KEYEVENTF_SCANCODE = 0x0008;

    private const int GWL_EXSTYLE = -20;
    private const uint WS_EX_TOOLWINDOW = 0x0000_0080;
    private const uint WS_EX_NOACTIVATE = 0x0800_0000;
    private const uint GW_HWNDNEXT = 2;
    private const uint SMTO_ABORTIFHUNG = 0x0002;
    private const uint ASFW_ANY = unchecked((uint)-1);
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TOKEN_QUERY = 0x0008;
    private const int TokenElevation = 20;

    private const ushort VK_SHIFT = 0x10;
    private const ushort VK_CONTROL = 0x11;
    private const ushort VK_MENU = 0x12;
    private const ushort VK_LSHIFT = 0xA0;
    private const ushort VK_RSHIFT = 0xA1;
    private const ushort VK_LCONTROL = 0xA2;
    private const ushort VK_RCONTROL = 0xA3;
    private const ushort VK_LMENU = 0xA4;
    private const ushort VK_RMENU = 0xA5;
    private const ushort VK_LWIN = 0x5B;
    private const ushort VK_RWIN = 0x5C;

    private static readonly Lazy<nint> FnDwmGetWindowAttribute = new(() =>
    {
        if (!NativeLibrary.TryLoad("dwmapi.dll", out nint mod)) return 0;
        return NativeLibrary.TryGetExport(mod, "DwmGetWindowAttribute", out nint addr) ? addr : 0;
    });

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left, Top, Right, Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KEYBDINPUT
    {
        public ushort wVk;
        public ushort wScan;
        public uint dwFlags;
        public uint time;
        public nuint dwExtraInfo;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct INPUT_UNION
    {
        [FieldOffset(0)] public KEYBDINPUT ki;
        [FieldOffset(0)] private fixed byte _pad[32];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct INPUT
    {
        public uint type;
        public INPUT_UNION u;
    }

    public TargetWindowInfo? CaptureForegroundTarget()
    {
        uint ownPid = (uint)Environment.ProcessId;
        nint fg = GetForegroundWindow();
        if (fg != 0 && IsValidTargetWindow(fg, ownPid))
        {
            return BuildTargetInfo(fg);
        }

        nint cur = GetTopWindow(0);
        for (int i = 0; i < 512 && cur != 0; i++)
        {
            nint candidate = cur;
            cur = GetWindow(cur, GW_HWNDNEXT);
            if (IsValidTargetWindow(candidate, ownPid))
            {
                return BuildTargetInfo(candidate);
            }
        }
        return null;
    }

    public bool IsCurrentProcessElevated()
    {
        nint hProc = GetCurrentProcess();
        return IsProcessHandleElevated(hProc);
    }

    public bool RestoreFocusAndVerify(nint targetHwnd, int settleDelayMs)
    {
        if (targetHwnd == 0 || !IsWindow(targetHwnd) || !IsWindowVisible(targetHwnd) || IsIconic(targetHwnd) || IsWindowCloaked(targetHwnd))
        {
            return false;
        }

        if (GetForegroundWindow() != targetHwnd)
        {
            nuint probeResult = 0;
            if (SendMessageTimeoutW(targetHwnd, 0 /* WM_NULL */, 0, 0, SMTO_ABORTIFHUNG, 50, &probeResult) == 0)
            {
                return false;
            }

            _ = AllowSetForegroundWindow(ASFW_ANY);
            _ = SetForegroundWindow(targetHwnd);

            int waitTotal = Math.Clamp(settleDelayMs, 20, 400);
            long deadline = Environment.TickCount64 + waitTotal;
            while (Environment.TickCount64 < deadline)
            {
                if (GetForegroundWindow() == targetHwnd)
                {
                    break;
                }
                Thread.Sleep(5);
            }
        }
        else if (settleDelayMs > 0)
        {
            Thread.Sleep(Math.Min(settleDelayMs, 60));
        }

        return IsForegroundStillTarget(targetHwnd);
    }

    public bool IsForegroundStillTarget(nint targetHwnd)
    {
        if (targetHwnd == 0) return false;
        return GetForegroundWindow() == targetHwnd &&
               IsWindow(targetHwnd) &&
               IsWindowVisible(targetHwnd) &&
               !IsIconic(targetHwnd) &&
               !IsWindowCloaked(targetHwnd);
    }

    public bool WaitForModifiersReleased(int timeoutMs)
    {
        ushort[] modKeys = [VK_CONTROL, VK_LCONTROL, VK_RCONTROL, VK_MENU, VK_LMENU, VK_RMENU, VK_SHIFT, VK_LSHIFT, VK_RSHIFT, VK_LWIN, VK_RWIN];
        long deadline = Environment.TickCount64 + Math.Clamp(timeoutMs, 0, 1000);

        while (true)
        {
            bool anyDown = false;
            foreach (ushort vk in modKeys)
            {
                if ((GetAsyncKeyState(vk) & 0x8000) != 0)
                {
                    anyDown = true;
                    break;
                }
            }
            if (!anyDown) return true;
            if (Environment.TickCount64 >= deadline) break;
            Thread.Sleep(10);
        }

        // Explicitly release any stuck modifier keys
        foreach (ushort vk in modKeys)
        {
            if ((GetAsyncKeyState(vk) & 0x8000) != 0)
            {
                SendKeyVk(vk, keyUp: true);
            }
        }
        return true;
    }

    public bool SendUnicodeChar(char ch)
    {
        INPUT* inputs = stackalloc INPUT[2];
        inputs[0] = new INPUT
        {
            type = INPUT_KEYBOARD,
            u = new INPUT_UNION
            {
                ki = new KEYBDINPUT { wVk = 0, wScan = ch, dwFlags = KEYEVENTF_UNICODE }
            }
        };
        inputs[1] = new INPUT
        {
            type = INPUT_KEYBOARD,
            u = new INPUT_UNION
            {
                ki = new KEYBDINPUT { wVk = 0, wScan = ch, dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP }
            }
        };
        return SendInput(2, inputs, sizeof(INPUT)) == 2;
    }

    public bool SendScanCodeChar(char ch)
    {
        short vkScan = VkKeyScanW(ch);
        if (vkScan == -1)
        {
            return SendUnicodeChar(ch);
        }

        byte vk = (byte)(vkScan & 0xFF);
        byte shiftState = (byte)((vkScan >> 8) & 0xFF);

        // If AltGr or Ctrl is needed, fall back to Unicode injection so layout state isn't corrupted
        if ((shiftState & 6) != 0)
        {
            return SendUnicodeChar(ch);
        }

        ushort scan = (ushort)MapVirtualKeyW(vk, 0 /* MAPVK_VK_TO_VSC */);
        if (scan == 0)
        {
            return SendUnicodeChar(ch);
        }

        bool needShift = (shiftState & 1) != 0;
        if (needShift && !SendKeyVk(VK_SHIFT, keyUp: false))
        {
            return false;
        }

        bool ok = SendScanCode(scan, extended: false, keyUp: false) &&
                  SendScanCode(scan, extended: false, keyUp: true);

        if (needShift)
        {
            _ = SendKeyVk(VK_SHIFT, keyUp: true);
        }
        return ok;
    }

    public bool SendSpecialKey(ushort vk)
    {
        ushort scan = (ushort)MapVirtualKeyW(vk, 0);
        if (scan != 0)
        {
            return SendScanCode(scan, extended: false, keyUp: false) &&
                   SendScanCode(scan, extended: false, keyUp: true);
        }
        return SendKeyVk(vk, keyUp: false) && SendKeyVk(vk, keyUp: true);
    }

    public void SleepMs(int delayMs)
    {
        if (delayMs > 0) Thread.Sleep(delayMs);
    }

    private static bool SendKeyVk(ushort vk, bool keyUp)
    {
        INPUT input = new()
        {
            type = INPUT_KEYBOARD,
            u = new INPUT_UNION
            {
                ki = new KEYBDINPUT
                {
                    wVk = vk,
                    wScan = (ushort)MapVirtualKeyW(vk, 0),
                    dwFlags = keyUp ? KEYEVENTF_KEYUP : 0u
                }
            }
        };
        return SendInput(1, &input, sizeof(INPUT)) == 1;
    }

    private static bool SendScanCode(ushort scanCode, bool extended, bool keyUp)
    {
        uint flags = KEYEVENTF_SCANCODE | (extended ? KEYEVENTF_EXTENDEDKEY : 0u) | (keyUp ? KEYEVENTF_KEYUP : 0u);
        INPUT input = new()
        {
            type = INPUT_KEYBOARD,
            u = new INPUT_UNION
            {
                ki = new KEYBDINPUT { wVk = 0, wScan = scanCode, dwFlags = flags }
            }
        };
        return SendInput(1, &input, sizeof(INPUT)) == 1;
    }

    private static TargetWindowInfo BuildTargetInfo(nint hwnd)
    {
        uint pid = 0;
        _ = GetWindowThreadProcessId(hwnd, &pid);
        string procName = QueryProcessName(pid, out bool isElevated);
        string title = ReadWindowTitle(hwnd);
        return new TargetWindowInfo(hwnd, pid, procName, title, isElevated);
    }

    private static string QueryProcessName(uint pid, out bool isElevated)
    {
        isElevated = false;
        if (pid == 0) return "unknown";

        nint hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == 0)
        {
            int err = Marshal.GetLastPInvokeError();
            if (err == 5 /* ERROR_ACCESS_DENIED */)
            {
                isElevated = true;
            }
            return "elevated";
        }

        try
        {
            isElevated = IsProcessHandleElevated(hProc);
            char* buf = stackalloc char[512];
            uint size = 512;
            if (QueryFullProcessImageNameW(hProc, 0, buf, &size) && size > 0)
            {
                string full = new(buf, 0, (int)size);
                return Path.GetFileName(full);
            }
            return $"pid:{pid}";
        }
        finally
        {
            _ = CloseHandle(hProc);
        }
    }

    private static bool IsProcessHandleElevated(nint hProc)
    {
        if (hProc == 0) return false;
        nint hToken = 0;
        if (!OpenProcessToken(hProc, TOKEN_QUERY, &hToken))
        {
            int err = Marshal.GetLastPInvokeError();
            return err == 5;
        }
        try
        {
            uint elevation = 0;
            uint retLen = 0;
            if (GetTokenInformation(hToken, TokenElevation, &elevation, sizeof(uint), &retLen))
            {
                return elevation != 0;
            }
            return false;
        }
        finally
        {
            _ = CloseHandle(hToken);
        }
    }

    private static string ReadWindowTitle(nint hwnd)
    {
        char* buf = stackalloc char[256];
        int len = GetWindowTextW(hwnd, buf, 256);
        return len > 0 ? new string(buf, 0, len) : string.Empty;
    }

    private static bool IsValidTargetWindow(nint hwnd, uint ownPid)
    {
        if (hwnd == 0 || !IsWindow(hwnd) || !IsWindowVisible(hwnd) || IsIconic(hwnd))
        {
            return false;
        }

        uint exStyle = unchecked((uint)GetWindowLongW(hwnd, GWL_EXSTYLE));
        if ((exStyle & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE)) != 0)
        {
            return false;
        }

        RECT rc;
        if (!GetWindowRect(hwnd, &rc) || rc.Right <= rc.Left || rc.Bottom <= rc.Top)
        {
            return false;
        }

        if (IsWindowCloaked(hwnd))
        {
            return false;
        }

        uint pid = 0;
        _ = GetWindowThreadProcessId(hwnd, &pid);
        if (pid == ownPid || pid == 0)
        {
            return false;
        }

        char* clsBuf = stackalloc char[256];
        int clsLen = GetClassNameW(hwnd, clsBuf, 256);
        if (clsLen <= 0) return false;

        ReadOnlySpan<char> cls = new(clsBuf, clsLen);
        return !cls.Equals("Shell_TrayWnd", StringComparison.Ordinal) &&
               !cls.Equals("Shell_SecondaryTrayWnd", StringComparison.Ordinal) &&
               !cls.Equals("NotifyIconOverflowWindow", StringComparison.Ordinal) &&
               !cls.Equals("TaskListThumbnailWnd", StringComparison.Ordinal) &&
               !cls.Equals("Windows.UI.Core.CoreWindow", StringComparison.Ordinal) &&
               !cls.Equals("Progman", StringComparison.Ordinal) &&
               !cls.Equals("WorkerW", StringComparison.Ordinal);
    }

    private static bool IsWindowCloaked(nint hwnd)
    {
        if (FnDwmGetWindowAttribute.Value == 0) return false;
        var fn = (delegate* unmanaged[Stdcall]<nint, uint, void*, uint, int>)FnDwmGetWindowAttribute.Value;
        uint cloaked = 0;
        int hr = fn(hwnd, 14 /* DWMWA_CLOAKED */, &cloaked, sizeof(uint));
        return hr == 0 && cloaked != 0;
    }

    [DllImport("user32.dll")] private static extern nint GetForegroundWindow();
    [DllImport("user32.dll")] private static extern nint GetTopWindow(nint hWnd);
    [DllImport("user32.dll")] private static extern nint GetWindow(nint hWnd, uint uCmd);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IsWindow(nint hWnd);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IsWindowVisible(nint hWnd);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IsIconic(nint hWnd);
    [DllImport("user32.dll")] private static extern int GetWindowLongW(nint hWnd, int nIndex);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetWindowRect(nint hWnd, RECT* lpRect);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(nint hWnd, uint* lpdwProcessId);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassNameW(nint hWnd, char* lpClassName, int nMaxCount);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowTextW(nint hWnd, char* lpString, int nMaxCount);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool AllowSetForegroundWindow(uint dwProcessId);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetForegroundWindow(nint hWnd);
    [DllImport("user32.dll")] private static extern nint SendMessageTimeoutW(nint hWnd, uint Msg, nuint wParam, nint lParam, uint fuFlags, uint uTimeout, nuint* lpdwResult);
    [DllImport("user32.dll")] private static extern short GetAsyncKeyState(int vKey);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern short VkKeyScanW(char ch);
    [DllImport("user32.dll")] private static extern uint MapVirtualKeyW(uint uCode, uint uMapType);
    [DllImport("user32.dll")] private static extern uint SendInput(uint cInputs, INPUT* pInputs, int cbSize);

    [DllImport("kernel32.dll")] private static extern nint GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)] private static extern nint OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool QueryFullProcessImageNameW(nint hProcess, uint dwFlags, char* lpExeName, uint* lpdwSize);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseHandle(nint hObject);

    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool OpenProcessToken(nint ProcessHandle, uint DesiredAccess, nint* TokenHandle);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetTokenInformation(nint TokenHandle, int TokenInformationClass, void* TokenInformation, uint TokenInformationLength, uint* ReturnLength);
}
