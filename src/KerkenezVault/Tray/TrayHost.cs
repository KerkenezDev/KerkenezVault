using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using KerkenezVault.Native;
using KerkenezVault.Ui;

namespace KerkenezVault.Tray;

/// <summary>
/// Single-process tray host window (top-level hidden 0x0 window so Windows broadcasts TaskbarCreated,
/// WM_POWERBROADCAST, WM_ENDSESSION, WM_SETTINGCHANGE, and WTS session lock/unlock events).
/// </summary>
internal sealed unsafe class TrayHost : IDisposable
{
    private const string HostClassName = "KerkenezVault_TrayHost";
    private const uint TrayIconId = 1;
    private const int HotkeyId = 1;
    private const long DismissDebounceMs = 220;

    private const uint WM_TRAYICON = Win32Methods.WM_APP + 1;
    private const uint WM_APP_STATE_SYNC = Win32Methods.WM_APP + 10;

    private static readonly nuint TimerTrimFastId = 1;
    private static readonly nuint TimerTrimSettleId = 2;
    private static readonly nuint TimerUnlockSyncId = 3;
    private static readonly nuint TimerOneShotExpiryId = 4;

    private static TrayHost? s_instance;

    private readonly VaultCoordinator _coordinator;
    private readonly TrayIconSet _icons;
    private nint _hwnd;
    private uint _wmTaskbarCreated;
    private uint _wmToggleFlyout;
    private uint _wmRequestExit;
    private long _lastPopupDismissTick;
    private bool _exiting;

    public TrayHost(VaultCoordinator coordinator)
    {
        _coordinator = coordinator;
        _icons = TrayIconSet.Create();
    }

    public int Run()
    {
        s_instance = this;
        nint hInst = Win32Methods.GetModuleHandleW(null);

        fixed (char* pClass = HostClassName)
        fixed (char* pTitle = "KerkenezVaultHost")
        {
            var wc = new Win32Methods.WNDCLASSEXW
            {
                cbSize = (uint)sizeof(Win32Methods.WNDCLASSEXW),
                lpfnWndProc = &WndProc,
                hInstance = hInst,
                hIcon = TrayIconSet.TryLoadAppIcon(small: false, shared: true),
                hIconSm = TrayIconSet.TryLoadAppIcon(small: true, shared: true),
                lpszClassName = pClass
            };
            _ = Win32Methods.RegisterClassExW(&wc);

            // Hidden top-level window (NOT HWND_MESSAGE) so broadcast messages are delivered
            _hwnd = Win32Methods.CreateWindowExW(
                0,
                pClass,
                pTitle,
                0,
                0, 0, 0, 0,
                0,
                0,
                hInst,
                0);
        }

        if (_hwnd == 0)
        {
            return 1;
        }

        _wmTaskbarCreated = Win32Methods.RegisterWindowMessageW("TaskbarCreated");
        _wmToggleFlyout = Win32Methods.RegisterWindowMessageW("KerkenezVault_ToggleFlyout");
        _wmRequestExit = Win32Methods.RegisterWindowMessageW("KerkenezVault_RequestExit");

        _ = Win32Methods.WTSRegisterSessionNotification(_hwnd, Win32Methods.NOTIFY_FOR_THIS_SESSION);

        _coordinator.StateChanged += OnCoordinatorStateChanged;
        _coordinator.HotkeyChanged += OnCoordinatorHotkeyChanged;
        _coordinator.AutoTypeAlert += OnAutoTypeAlert;
        _coordinator.RequestExit += OnCoordinatorRequestExit;

        AddTrayIcon();
        RegisterConfiguredHotkey(showBalloonOnConflict: true);

        // One-shot startup settle trim (zero periodic polling timers)
        ScheduleWorkingSetTrim();

        Win32Methods.MSG msg;
        while (Win32Methods.GetMessageW(&msg, 0, 0, 0) > 0)
        {
            _ = Win32Methods.TranslateMessage(&msg);
            _ = Win32Methods.DispatchMessageW(&msg);
        }

        Cleanup();
        return 0;
    }

    private void OnCoordinatorStateChanged()
    {
        if (_hwnd != 0 && !_exiting)
        {
            _ = Win32Methods.PostMessageW(_hwnd, WM_APP_STATE_SYNC, 0, 0);
        }
    }

    private void OnCoordinatorHotkeyChanged()
    {
        if (_hwnd != 0 && !_exiting)
        {
            RegisterConfiguredHotkey(showBalloonOnConflict: true);
        }
    }

    private void OnAutoTypeAlert(string msg, bool isError)
    {
        if (_hwnd != 0 && !_exiting)
        {
            ShowBalloon("Auto-Type", msg, isError);
        }
    }

    private void OnCoordinatorRequestExit()
    {
        if (_hwnd != 0 && !_exiting)
        {
            _exiting = true;
            Win32Methods.PostQuitMessage(0);
        }
    }

    private void RegisterConfiguredHotkey(bool showBalloonOnConflict)
    {
        string requested = _coordinator.Config.GlobalHotkey;
        var res = HotkeyHelper.RegisterWithFallback(_hwnd, HotkeyId, requested);
        if (res.FellBack && res.Active is not null)
        {
            _coordinator.UpdateConfig(c => c.GlobalHotkey = res.Active);
            if (showBalloonOnConflict)
            {
                ShowBalloon("Hotkey Conflict", $"'{requested}' is in use; switched to '{res.Active}'.", isError: false);
            }
        }
        else if (res.Active is null && showBalloonOnConflict)
        {
            ShowBalloon("Hotkey Unavailable", res.Error ?? "Could not register global hotkey.", isError: true);
        }
    }

    private void AddTrayIcon()
    {
        var nid = BuildNotifyIconData(
            Win32Methods.NIF_MESSAGE | Win32Methods.NIF_ICON | Win32Methods.NIF_TIP,
            _icons.ForState(_coordinator.LockState),
            GetTooltipText());
        _ = Win32Methods.Shell_NotifyIconW(Win32Methods.NIM_ADD, &nid);
    }

    private void UpdateTrayIcon()
    {
        var nid = BuildNotifyIconData(
            Win32Methods.NIF_ICON | Win32Methods.NIF_TIP,
            _icons.ForState(_coordinator.LockState),
            GetTooltipText());
        _ = Win32Methods.Shell_NotifyIconW(Win32Methods.NIM_MODIFY, &nid);
    }

    private void RemoveTrayIcon()
    {
        var nid = BuildNotifyIconData(0, 0, string.Empty);
        _ = Win32Methods.Shell_NotifyIconW(Win32Methods.NIM_DELETE, &nid);
    }

    private void ShowBalloon(string title, string body, bool isError)
    {
        var nid = BuildNotifyIconData(Win32Methods.NIF_INFO, 0, string.Empty);
        nid.dwInfoFlags = isError ? Win32Methods.NIIF_ERROR : Win32Methods.NIIF_INFO;
        CopyFixedString(title, nid.szInfoTitle, 64);
        CopyFixedString(body, nid.szInfo, 256);
        _ = Win32Methods.Shell_NotifyIconW(Win32Methods.NIM_MODIFY, &nid);
    }

    private string GetTooltipText() => _coordinator.LockState switch
    {
        VaultLockState.Syncing => "KerkenezVault (Syncing…)",
        VaultLockState.Unlocked => "KerkenezVault (Unlocked)",
        _ => "KerkenezVault (Locked)"
    };

    private Win32Methods.NOTIFYICONDATAW BuildNotifyIconData(uint flags, nint hIcon, string tip)
    {
        var nid = new Win32Methods.NOTIFYICONDATAW
        {
            cbSize = (uint)sizeof(Win32Methods.NOTIFYICONDATAW),
            hWnd = _hwnd,
            uID = TrayIconId,
            uFlags = flags,
            uCallbackMessage = WM_TRAYICON,
            hIcon = hIcon
        };
        if (!string.IsNullOrEmpty(tip))
        {
            CopyFixedString(tip, nid.szTip, 128);
        }
        return nid;
    }

    private static void CopyFixedString(string src, char* dst, int maxChars)
    {
        int count = Math.Min(src.Length, maxChars - 1);
        for (int i = 0; i < count; i++) dst[i] = src[i];
        dst[count] = '\0';
    }

    private void ScheduleWorkingSetTrim()
    {
        // Zero-Before-Trim invariant: only schedule trim when popups are closed
        _ = Win32Methods.SetTimer(_hwnd, TimerTrimFastId, 250, 0);
        _ = Win32Methods.SetTimer(_hwnd, TimerTrimSettleId, 2500, 0);
    }

    private void ScheduleOneShotExpiryTimerIfNeeded()
    {
        _ = Win32Methods.KillTimer(_hwnd, TimerOneShotExpiryId);
        int clipRem = _coordinator.Clipboard.RemainingSeconds;
        int sessRem = _coordinator.VaultMemory.RemainingTimeoutSeconds;
        int graceRem = _coordinator.RemainingUiGraceSeconds;

        int nextSec = 0;
        foreach (int candidate in new[] { clipRem, sessRem, graceRem })
        {
            if (candidate > 0 && (nextSec == 0 || candidate < nextSec))
            {
                nextSec = candidate;
            }
        }

        if (nextSec > 0)
        {
            uint ms = (uint)Math.Clamp((nextSec + 1) * 1000, 1000, 3_600_000);
            _ = Win32Methods.SetTimer(_hwnd, TimerOneShotExpiryId, ms, 0);
        }
    }

    private void OpenMainFlyout(MainFlyoutTab tab, int? anchorX = null, int? anchorY = null, bool forceExplicitTab = false, bool captureTarget = true)
    {
        if (TrayContextMenuWindow.IsOpen) TrayContextMenuWindow.Dismiss();
        if (ItemEditorWindow.IsOpen) ItemEditorWindow.Dismiss();
        if (MainFlyoutWindow.IsOpen)
        {
            MainFlyoutWindow.Dismiss();
            return;
        }
        if (Environment.TickCount64 - _lastPopupDismissTick <= DismissDebounceMs) return;

        if (captureTarget)
        {
            _coordinator.CaptureAutoTypeTarget();
        }

        var pt = new Win32Methods.POINT();
        if (anchorX.HasValue && anchorY.HasValue)
        {
            pt.X = anchorX.Value;
            pt.Y = anchorY.Value;
        }
        else
        {
            _ = Win32Methods.GetCursorPos(&pt);
        }

        MainFlyoutWindow.Open(_hwnd, pt.X, pt.Y, tab, _coordinator, () =>
        {
            _lastPopupDismissTick = Environment.TickCount64;
            ScheduleOneShotExpiryTimerIfNeeded();
            ScheduleWorkingSetTrim();
        }, forceExplicitTab);
    }

    private void OpenContextMenu()
    {
        if (MainFlyoutWindow.IsOpen) MainFlyoutWindow.Dismiss();
        if (ItemEditorWindow.IsOpen) ItemEditorWindow.Dismiss();
        if (TrayContextMenuWindow.IsOpen)
        {
            TrayContextMenuWindow.Dismiss();
            return;
        }
        if (Environment.TickCount64 - _lastPopupDismissTick <= DismissDebounceMs) return;

        _coordinator.CaptureAutoTypeTarget();
        var pt = new Win32Methods.POINT();
        _ = Win32Methods.GetCursorPos(&pt);
        int anchorX = pt.X;
        int anchorY = pt.Y;

        TrayContextMenuWindow.Open(
            _hwnd,
            anchorX,
            anchorY,
            _coordinator,
            tab =>
            {
                // Bypass debounce when transitioning from context menu -> flyout (preserve already captured target!)
                _lastPopupDismissTick = 0;
                OpenMainFlyout(tab, anchorX, anchorY, forceExplicitTab: tab == MainFlyoutTab.Settings, captureTarget: false);
            },
            () =>
            {
                _lastPopupDismissTick = Environment.TickCount64;
                ScheduleOneShotExpiryTimerIfNeeded();
                ScheduleWorkingSetTrim();
            });
    }

    private void Cleanup()
    {
        if (ItemEditorWindow.IsOpen) ItemEditorWindow.Dismiss();
        if (MainFlyoutWindow.IsOpen) MainFlyoutWindow.Dismiss();
        if (TrayContextMenuWindow.IsOpen) TrayContextMenuWindow.Dismiss();

        _coordinator.StateChanged -= OnCoordinatorStateChanged;
        _coordinator.HotkeyChanged -= OnCoordinatorHotkeyChanged;
        _coordinator.AutoTypeAlert -= OnAutoTypeAlert;
        _coordinator.RequestExit -= OnCoordinatorRequestExit;

        if (_hwnd != 0)
        {
            _ = Win32Methods.KillTimer(_hwnd, TimerTrimFastId);
            _ = Win32Methods.KillTimer(_hwnd, TimerTrimSettleId);
            _ = Win32Methods.KillTimer(_hwnd, TimerUnlockSyncId);
            _ = Win32Methods.KillTimer(_hwnd, TimerOneShotExpiryId);
            _ = Win32Methods.UnregisterHotKey(_hwnd, HotkeyId);
            _ = Win32Methods.WTSUnRegisterSessionNotification(_hwnd);
            RemoveTrayIcon();
            _ = Win32Methods.DestroyWindow(_hwnd);
            _hwnd = 0;
        }

        _coordinator.Dispose();
    }

    public void Dispose()
    {
        _icons.Dispose();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint WndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        try
        {
            var host = s_instance;
            if (host is null || (host._hwnd != 0 && host._hwnd != hwnd))
            {
                return Win32Methods.DefWindowProcW(hwnd, msg, wParam, lParam);
            }

            if (host._wmTaskbarCreated != 0 && msg == host._wmTaskbarCreated)
        {
            host.AddTrayIcon();
            return 0;
        }

        if (host._wmToggleFlyout != 0 && msg == host._wmToggleFlyout)
        {
            host.OpenMainFlyout(MainFlyoutTab.Vault);
            return 0;
        }

        if (host._wmRequestExit != 0 && msg == host._wmRequestExit)
        {
            host._coordinator.RequestCleanExit();
            return 0;
        }

        switch (msg)
        {
            case WM_TRAYICON:
                switch ((uint)lParam & 0xFFFF)
                {
                    case Win32Methods.WM_LBUTTONUP:
                        host.OpenMainFlyout(MainFlyoutTab.Vault);
                        return 0;
                    case Win32Methods.WM_RBUTTONUP:
                        host.OpenContextMenu();
                        return 0;
                }
                return 0;

            case Win32Methods.WM_HOTKEY:
                if ((int)wParam == HotkeyId)
                {
                    host._lastPopupDismissTick = 0;
                    host.OpenMainFlyout(MainFlyoutTab.Vault);
                    return 0;
                }
                break;

            case Win32Methods.WM_WTSSESSION_CHANGE:
                switch ((int)wParam)
                {
                    case Win32Methods.WTS_SESSION_LOCK:
                    case Win32Methods.WTS_CONSOLE_DISCONNECT:
                    case Win32Methods.WTS_REMOTE_DISCONNECT:
                        if (ItemEditorWindow.IsOpen) ItemEditorWindow.Dismiss();
                        if (MainFlyoutWindow.IsOpen) MainFlyoutWindow.Dismiss();
                        if (TrayContextMenuWindow.IsOpen) TrayContextMenuWindow.Dismiss();
                        host._coordinator.OnSystemLockOrSuspend();
                        host.ScheduleWorkingSetTrim();
                        return 0;

                    case Win32Methods.WTS_SESSION_UNLOCK:
                        _ = Win32Methods.SetTimer(hwnd, TimerUnlockSyncId, 5000, 0);
                        return 0;
                }
                break;

            case Win32Methods.WM_POWERBROADCAST:
                if ((int)wParam == Win32Methods.PBT_APMSUSPEND)
                {
                    if (ItemEditorWindow.IsOpen) ItemEditorWindow.Dismiss();
                    if (MainFlyoutWindow.IsOpen) MainFlyoutWindow.Dismiss();
                    if (TrayContextMenuWindow.IsOpen) TrayContextMenuWindow.Dismiss();
                    host._coordinator.OnSystemLockOrSuspend();
                    host.ScheduleWorkingSetTrim();
                    return 1;
                }
                break;

            case Win32Methods.WM_QUERYENDSESSION:
                return 1;

            case Win32Methods.WM_ENDSESSION:
                if (wParam != 0)
                {
                    host._coordinator.OnSystemLockOrSuspend();
                    Win32Methods.PostQuitMessage(0);
                }
                return 0;

            case Win32Methods.WM_SETTINGCHANGE:
                host.UpdateTrayIcon();
                return 0;

            case WM_APP_STATE_SYNC:
                host.UpdateTrayIcon();
                host.ScheduleOneShotExpiryTimerIfNeeded();
                return 0;

            case Win32Methods.WM_TIMER:
                if (wParam == TimerTrimFastId || wParam == TimerTrimSettleId)
                {
                    _ = Win32Methods.KillTimer(hwnd, wParam);
                    if (!ItemEditorWindow.IsOpen && !MainFlyoutWindow.IsOpen && !TrayContextMenuWindow.IsOpen)
                    {
                        LazyWin32.TrimWorkingSet();
                    }
                    return 0;
                }
                if (wParam == TimerUnlockSyncId)
                {
                    _ = Win32Methods.KillTimer(hwnd, TimerUnlockSyncId);
                    _ = host._coordinator.TriggerSyncAsync(isAutoUnlock: true);
                    return 0;
                }
                if (wParam == TimerOneShotExpiryId)
                {
                    _ = Win32Methods.KillTimer(hwnd, TimerOneShotExpiryId);
                    host._coordinator.OnHeartbeatTick();
                    host.ScheduleOneShotExpiryTimerIfNeeded();
                    if (!host._coordinator.IsUnlocked && !MainFlyoutWindow.IsOpen && !TrayContextMenuWindow.IsOpen)
                    {
                        host.ScheduleWorkingSetTrim();
                    }
                    return 0;
                }
                break;

            case Win32Methods.WM_DESTROY:
                Win32Methods.PostQuitMessage(0);
                return 0;
            }
        }
        catch
        {
        }

        return Win32Methods.DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}
