using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using KerkenezVault.Core.Providers;
using KerkenezVault.Native;
using KerkenezVault.Tray;

namespace KerkenezVault.Ui;

/// <summary>
/// Dedicated Windhawk TintedGlass Right-Click Tray Menu rendered via 32-bit premultiplied DIB + SetWindowCompositionAttribute.
/// Aggressively destroyed via DestroyWindow on dismiss (never hidden).
/// </summary>
internal sealed unsafe class TrayContextMenuWindow
{
    private const string WindowClassName = "KerkenezVault_ContextMenu";
    private const uint WM_MOUSELEAVE_CODE = 0x02A3;
    private static readonly nuint TimerRefreshId = 1;
    private static readonly nuint TimerAnimId = 2;
    private static bool s_classRegistered;
    private static TrayContextMenuWindow? s_active;

    private readonly VaultCoordinator _coordinator;
    private readonly Action<MainFlyoutTab> _openFlyoutAction;
    private readonly Action _onDismissed;

    private nint _hwnd;
    private int _dpi = 96;
    private float? _backdropLuminance;
    private VaultTheme _theme;
    private bool _acrylicActive;
    private FontSet? _fonts;
    private FrostedCanvas? _canvas;
    private ContextMenuLayout _layout;
    private ContextHitRegion? _hoverHit;
    private ContextHitRegion? _pressedHit;
    private bool _switchVaultExpanded;
    private float _switchDrawerAnim;
    private float _switchDrawerTarget;
    private long _lastAnimTick;
    private bool _animTimerRunning;
    private float _pointerX;
    private float _pointerY;
    private bool _pointerInside;
    private bool _mouseTracked;
    private bool _closing;

    public static bool IsOpen => s_active is not null && s_active._hwnd != 0;

    private TrayContextMenuWindow(
        VaultCoordinator coordinator,
        Action<MainFlyoutTab> openFlyoutAction,
        Action onDismissed)
    {
        _coordinator = coordinator;
        _openFlyoutAction = openFlyoutAction;
        _onDismissed = onDismissed;
        _theme = VaultTheme.Resolve(coordinator.Config.Theme);
        _layout = ContextMenuLayout.Build(96, coordinator.IsUnlocked, 0, false);
    }

    public static void Open(
        nint ownerHwnd,
        int anchorX,
        int anchorY,
        VaultCoordinator coordinator,
        Action<MainFlyoutTab> openFlyoutAction,
        Action onDismissed)
    {
        if (IsOpen)
        {
            Dismiss();
            return;
        }

        EnsureClassRegistered();
        var inst = new TrayContextMenuWindow(coordinator, openFlyoutAction, onDismissed);
        s_active = inst;

        nint hInst = Win32Methods.GetModuleHandleW(null);
        nint hwnd;
        fixed (char* pClass = WindowClassName)
        fixed (char* pTitle = "KerkenezVaultMenu")
        {
            hwnd = Win32Methods.CreateWindowExW(
                Win32Methods.WS_EX_TOPMOST | Win32Methods.WS_EX_TOOLWINDOW,
                pClass,
                pTitle,
                Win32Methods.WS_POPUP,
                0, 0, 280, 320,
                ownerHwnd,
                0,
                hInst,
                0);
        }

        if (hwnd == 0)
        {
            s_active = null;
            return;
        }

        inst._hwnd = hwnd;
        int dpi = (int)Win32Methods.GetDpiForWindow(hwnd);
        inst._dpi = dpi > 0 ? dpi : 96;

        inst.RebuildLayout();
        var workArea = GetMonitorWorkArea(anchorX, anchorY);
        var bounds = LayoutPrimitives.ComputePopupBounds(
            anchorX,
            anchorY,
            inst._layout.WidthPx,
            inst._layout.HeightPx,
            workArea,
            LayoutPrimitives.ScaleDip(8, inst._dpi));

        inst._backdropLuminance = BackdropContrastSampler.SampleAverageLuminance(bounds);
        if (inst._backdropLuminance is float lum)
        {
            inst._theme = inst._theme.AdaptForBackdrop(lum);
        }
        inst._acrylicActive = LazyWin32.ApplyFrostedFrame(
            hwnd,
            inst._theme.IsLight,
            inst._theme.EnableTransparency,
            inst._theme.AcrylicGradientAbgr,
            inst._theme.DwmBorderColorRef);

        inst._fonts = FontSet.Create(inst._dpi);
        nint screenDc = Win32Methods.GetDC(0);
        inst._canvas = FrostedCanvas.Create(screenDc, bounds.Width, bounds.Height);
        _ = Win32Methods.ReleaseDC(0, screenDc);

        coordinator.StateChanged += inst.OnCoordinatorStateChanged;
        _ = Win32Methods.SetTimer(hwnd, TimerRefreshId, 500, 0);

        _ = Win32Methods.SetWindowPos(
            hwnd,
            Win32Methods.HWND_TOPMOST,
            bounds.X, bounds.Y, bounds.Width, bounds.Height,
            Win32Methods.SWP_SHOWWINDOW | Win32Methods.SWP_NOOWNERZORDER);
        _ = Win32Methods.SetForegroundWindow(hwnd);
        _ = Win32Methods.InvalidateRect(hwnd, null, false);
    }

    public static void Dismiss()
    {
        var active = s_active;
        if (active is null || active._closing) return;
        active._closing = true;

        nint hwnd = active._hwnd;
        active._hwnd = 0;
        s_active = null;

        active._coordinator.StateChanged -= active.OnCoordinatorStateChanged;
        if (hwnd != 0)
        {
            _ = Win32Methods.KillTimer(hwnd, TimerRefreshId);
            if (active._animTimerRunning)
            {
                _ = Win32Methods.KillTimer(hwnd, TimerAnimId);
                active._animTimerRunning = false;
            }
            _ = Win32Methods.ReleaseCapture();
            _ = Win32Methods.DestroyWindow(hwnd);
        }

        active._fonts?.Dispose();
        active._fonts = null;
        active._canvas?.Dispose();
        active._canvas = null;
        active._onDismissed();
    }

    private void OnCoordinatorStateChanged()
    {
        if (_hwnd != 0 && !_closing)
        {
            _ = Win32Methods.PostMessageW(_hwnd, Win32Methods.WM_APP + 51, 0, 0);
        }
    }

    private void RebuildLayout()
    {
        int favCount = _coordinator.GetPinnedFavoritesForMenu().Count;
        bool hasToast = !string.IsNullOrEmpty(_coordinator.CurrentToast);
        int profCount = _coordinator.GetProfiles().Count;
        _layout = ContextMenuLayout.Build(_dpi, _coordinator.IsUnlocked, favCount, hasToast, _switchVaultExpanded, profCount, _switchDrawerAnim);
    }

    private void Repaint()
    {
        if (_hwnd == 0 || _canvas is null || _fonts is null) return;
        nint screenDc = Win32Methods.GetDC(0);
        _ = _canvas.ResizeIfNeeded(screenDc, _layout.WidthPx, _layout.HeightPx);
        _ = Win32Methods.ReleaseDC(0, screenDc);

        RenderContextMenu(
            _canvas,
            _fonts,
            _theme,
            _layout,
            _acrylicActive,
            _dpi,
            _coordinator,
            _hoverHit,
            _pointerX,
            _pointerY,
            _pointerInside);

        _ = Win32Methods.InvalidateRect(_hwnd, null, false);
    }

    public static void RenderContextMenu(
        FrostedCanvas canvas,
        FontSet fonts,
        VaultTheme theme,
        ContextMenuLayout layout,
        bool acrylicActive,
        int dpi,
        VaultCoordinator coordinator,
        ContextHitRegion? hoverHit,
        float pointerX = 0f,
        float pointerY = 0f,
        bool pointerInside = false)
    {
        int S(int d) => LayoutPrimitives.ScaleDip(d, dpi);

        canvas.ClearFrosted(theme.BgBase, acrylicActive);

        // 1. Status Header Card
        canvas.FillRoundedRect(layout.HeaderCardRect, S(7), theme.CardBg);
        canvas.StrokeRoundedRect(layout.HeaderCardRect, S(7), 1f, theme.Divider);

        Rgba8 dotCol = coordinator.LockState switch
        {
            VaultLockState.Syncing => theme.StatusSyncing,
            VaultLockState.Unlocked => theme.StatusUnlocked,
            _ => theme.StatusLocked
        };
        float dotCx = layout.HeaderCardRect.X + S(14);
        float dotCy = layout.HeaderCardRect.Y + layout.HeaderCardRect.Height * 0.5f;
        canvas.FillCircle(dotCx, dotCy, S(4), dotCol);

        var activeProf = coordinator.GetActiveProfile();
        string badge = VaultCoordinator.FormatProviderBadge(activeProf.ProviderKind);
        string subStatus = coordinator.LockState switch
        {
            VaultLockState.Syncing => $"{activeProf.Name} ({badge}) · Syncing…",
            VaultLockState.Unlocked when coordinator.VaultMemory.RemainingTimeoutSeconds > 0 =>
                $"{activeProf.Name} ({badge}) · {coordinator.VaultMemory.RemainingTimeoutSeconds}s",
            VaultLockState.Unlocked => $"{activeProf.Name} ({badge}) · Unlocked",
            _ => $"{activeProf.Name} ({badge}) · Locked"
        };

        int textRight = layout.LockPillRect is { } lp ? lp.X - S(6) : layout.HeaderCardRect.Right - S(8);
        var hdrTextRect = new TrayRect(layout.HeaderCardRect.X + S(24), layout.HeaderCardRect.Y, textRight - (layout.HeaderCardRect.X + S(24)), layout.HeaderCardRect.Height);
        canvas.DrawText(subStatus, fonts.Small, theme.TextPrimary, hdrTextRect, Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);

        if (layout.LockPillRect is { } lockRect)
        {
            bool hov = hoverHit?.Kind == ContextHitKind.LockPill;
            canvas.FillGlassPill(
                lockRect,
                S(5),
                theme.GlassBtnTint,
                hov ? theme.GlassBtnHoverEdgeAlpha : theme.GlassBtnEdgeAlpha,
                hov ? theme.GlassBtnHoverCenterAlpha : theme.GlassBtnCenterAlpha,
                theme.GlassBtnBorder.WithAlpha((byte)(theme.GlassBtnBorder.A / 3)),
                theme.TopSheen);
            canvas.DrawFluentReveal(lockRect, S(5), pointerX, pointerY, pointerInside, hov, theme, dpi);
            canvas.DrawText("Lock", fonts.Micro, theme.TextPrimary, lockRect, Win32Methods.DT_CENTER);
        }

        // 2. Primary CTA Glass Pill
        bool priHov = hoverHit?.Kind == ContextHitKind.PrimaryOpenVault;
        canvas.FillGlassPill(
            layout.PrimaryButtonRect,
            S(6),
            theme.GlassBtnTint,
            priHov ? theme.GlassBtnHoverEdgeAlpha : theme.GlassBtnEdgeAlpha,
            priHov ? theme.GlassBtnHoverCenterAlpha : theme.GlassBtnCenterAlpha,
            theme.GlassBtnBorder.WithAlpha((byte)(theme.GlassBtnBorder.A / 3)),
            theme.TopSheen);
        canvas.DrawFluentReveal(layout.PrimaryButtonRect, S(6), pointerX, pointerY, pointerInside, priHov, theme, dpi);

        string primaryLabel = coordinator.IsUnlocked ? "Open Vault" : "Unlock Vault";
        var priLeft = new TrayRect(layout.PrimaryButtonRect.X + S(12), layout.PrimaryButtonRect.Y, layout.PrimaryButtonRect.Width - S(84), layout.PrimaryButtonRect.Height);
        var priRight = new TrayRect(layout.PrimaryButtonRect.Right - S(76), layout.PrimaryButtonRect.Y, S(64), layout.PrimaryButtonRect.Height);
        canvas.DrawText(primaryLabel, fonts.Title, theme.TextPrimary, priLeft, Win32Methods.DT_LEFT);
        canvas.DrawText(coordinator.Config.GlobalHotkey, fonts.Micro, theme.TextMuted, priRight, Win32Methods.DT_RIGHT);

        // 3. Quick Utility Stack
        DrawMenuRow(canvas, fonts, theme, layout.QuickGenRect, hoverHit?.Kind == ContextHitKind.QuickGenPassword,
            "\uE8D7", "Quick Generate Password", string.Empty, S, dpi, pointerX, pointerY, pointerInside);

        string syncSub = coordinator.IsSyncing ? "Syncing…" : coordinator.FormatLastSyncedRelative();
        DrawMenuRow(canvas, fonts, theme, layout.SyncNowRect, hoverHit?.Kind == ContextHitKind.SyncNow,
            "\uE895", "Sync Now", syncSub, S, dpi, pointerX, pointerY, pointerInside);

        bool clipActive = coordinator.Clipboard.HasActiveSecret;
        int clipRem = coordinator.Clipboard.RemainingSeconds;
        string clipTitle = clipActive ? $"Clear Clipboard ({clipRem}s)" : "Clear Clipboard";
        if (clipActive)
        {
            bool clipHov = hoverHit?.Kind == ContextHitKind.ClearClipboard;
            canvas.FillGlassPill(
                layout.ClearClipboardRect,
                S(6),
                theme.GlassBtnTint,
                clipHov ? theme.GlassBtnHoverEdgeAlpha : theme.GlassBtnEdgeAlpha,
                clipHov ? theme.GlassBtnHoverCenterAlpha : theme.GlassBtnCenterAlpha,
                theme.GlassBtnBorder.WithAlpha((byte)(theme.GlassBtnBorder.A / 3)),
                theme.TopSheen);
            canvas.DrawFluentReveal(layout.ClearClipboardRect, S(6), pointerX, pointerY, pointerInside, clipHov, theme, dpi);
            var cText = new TrayRect(layout.ClearClipboardRect.X + S(10), layout.ClearClipboardRect.Y, layout.ClearClipboardRect.Width - S(20), layout.ClearClipboardRect.Height);
            canvas.DrawText(clipTitle, fonts.Body, theme.TextPrimary, cText, Win32Methods.DT_LEFT);
        }
        else
        {
            DrawMenuRow(canvas, fonts, theme, layout.ClearClipboardRect, hoverHit?.Kind == ContextHitKind.ClearClipboard,
                "\uED62", clipTitle, "Empty", S, dpi, pointerX, pointerY, pointerInside, mutedText: true);
        }

        // Conditional Pinned Favorites (strictly unlocked only)
        if (layout.PinnedRows.Count > 0)
        {
            var favs = coordinator.GetPinnedFavoritesForMenu();
            foreach (var (rowRect, _, _, idx) in layout.PinnedRows)
            {
                if (idx >= favs.Count) break;
                var item = favs[idx];
                bool rHov = hoverHit?.Kind == ContextHitKind.PinnedQuickCopy && hoverHit.Index == idx;
                canvas.DrawFluentReveal(rowRect, S(6), pointerX, pointerY, pointerInside, rHov, theme, dpi);
                var labelRect = new TrayRect(rowRect.X + S(10), rowRect.Y, rowRect.Width - S(64), rowRect.Height);
                var badgeRect = new TrayRect(rowRect.Right - S(52), rowRect.Y, S(44), rowRect.Height);
                canvas.DrawText(item.Name, fonts.Small, theme.TextPrimary, labelRect, Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
                canvas.DrawText("Copy", fonts.Micro, theme.Accent, badgeRect, Win32Methods.DT_RIGHT);
            }
        }

        // 4. Divider 1
        canvas.DrawHLine(S(12), layout.WidthPx - S(12), layout.Divider1Y, theme.Divider);

        // 5. Switch Vault + Auto-Lock Quick Cycle + Open Config Folder
        bool svHov = hoverHit?.Kind == ContextHitKind.SwitchVaultToggle;
        canvas.DrawFluentReveal(layout.SwitchVaultRowRect, S(6), pointerX, pointerY, pointerInside, svHov, theme, dpi);
        var svLabelRect = new TrayRect(layout.SwitchVaultRowRect.X + S(10), layout.SwitchVaultRowRect.Y, layout.SwitchVaultValuePillRect.X - layout.SwitchVaultRowRect.X - S(14), layout.SwitchVaultRowRect.Height);
        canvas.DrawText("Switch Vault", fonts.Small, theme.TextSecondary, svLabelRect, Win32Methods.DT_LEFT);
        canvas.FillRoundedRect(layout.SwitchVaultValuePillRect, S(5), theme.SegmentTrack);
        canvas.StrokeRoundedRect(layout.SwitchVaultValuePillRect, S(5), 1f, theme.Divider);
        string svChev = layout.SwitchVaultDrawerRect.HasValue ? "▴" : "▾";
        canvas.DrawText($"{activeProf.Name} {svChev}", fonts.Micro, theme.TextPrimary,
            new TrayRect(layout.SwitchVaultValuePillRect.X + S(4), layout.SwitchVaultValuePillRect.Y, layout.SwitchVaultValuePillRect.Width - S(8), layout.SwitchVaultValuePillRect.Height),
            Win32Methods.DT_CENTER | Win32Methods.DT_END_ELLIPSIS);

        if (layout.SwitchVaultDrawerRect is { } svDrawer)
        {
            canvas.FillRoundedRect(svDrawer, S(6), theme.CardBg);
            canvas.StrokeRoundedRect(svDrawer, S(6), 1f, theme.Divider);
            canvas.ClipRect = svDrawer;
            var profiles = coordinator.GetProfiles();
            foreach (var (pRow, pIdx) in layout.SwitchVaultProfileRows)
            {
                if (pIdx >= profiles.Count) break;
                var p = profiles[pIdx];
                bool isCurrent = string.Equals(p.Id, activeProf.Id, StringComparison.OrdinalIgnoreCase);
                bool pHov = hoverHit?.Kind == ContextHitKind.SwitchVaultProfile && hoverHit.Index == pIdx;
                if (isCurrent)
                {
                    canvas.FillRoundedRect(pRow, S(5), theme.SegmentTrack);
                }
                canvas.DrawFluentReveal(pRow, S(5), pointerX, pointerY, pointerInside, pHov, theme, dpi);
                canvas.FillCircle(pRow.X + S(10), pRow.Y + pRow.Height * 0.5f, S(3), isCurrent ? theme.StatusUnlocked : theme.Divider);
                canvas.DrawText(p.Name, fonts.Micro, isCurrent ? theme.TextPrimary : theme.TextSecondary,
                    new TrayRect(pRow.X + S(18), pRow.Y, pRow.Width - S(72), pRow.Height), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
                canvas.DrawText(VaultCoordinator.FormatProviderBadge(p.ProviderKind), fonts.Micro, isCurrent ? theme.Accent : theme.TextMuted,
                    new TrayRect(pRow.Right - S(52), pRow.Y, S(46), pRow.Height), Win32Methods.DT_RIGHT);
            }
            canvas.ClipRect = null;
        }

        bool alHov = hoverHit?.Kind == ContextHitKind.AutoLockCycle;
        canvas.DrawFluentReveal(layout.AutoLockRowRect, S(6), pointerX, pointerY, pointerInside, alHov, theme, dpi);
        var alLabelRect = new TrayRect(layout.AutoLockRowRect.X + S(10), layout.AutoLockRowRect.Y, layout.AutoLockValuePillRect.X - layout.AutoLockRowRect.X - S(14), layout.AutoLockRowRect.Height);
        canvas.DrawText("Auto-Lock", fonts.Small, theme.TextSecondary, alLabelRect, Win32Methods.DT_LEFT);
        canvas.FillRoundedRect(layout.AutoLockValuePillRect, S(5), theme.SegmentTrack);
        canvas.StrokeRoundedRect(layout.AutoLockValuePillRect, S(5), 1f, theme.Divider);
        canvas.DrawText(coordinator.FormatRetentionShortLabel(), fonts.Micro, theme.TextPrimary, layout.AutoLockValuePillRect, Win32Methods.DT_CENTER);

        DrawMenuRow(canvas, fonts, theme, layout.OpenConfigRowRect, hoverHit?.Kind == ContextHitKind.OpenConfigFolder,
            "\uE8B7", "Open Config Folder", string.Empty, S, dpi, pointerX, pointerY, pointerInside);

        // 6. Divider 2
        canvas.DrawHLine(S(12), layout.WidthPx - S(12), layout.Divider2Y, theme.Divider);

        // Toast if active
        if (layout.ToastRect is { } tr)
        {
            canvas.FillRoundedRect(tr, S(5), theme.CardBg);
            canvas.DrawText(coordinator.CurrentToast, fonts.Micro, theme.StatusUnlocked, new TrayRect(tr.X + S(8), tr.Y, tr.Width - S(16), tr.Height), Win32Methods.DT_CENTER | Win32Methods.DT_END_ELLIPSIS);
        }

        // 7. Stationary Footer (Settings + Exit)
        bool setHov = hoverHit?.Kind == ContextHitKind.FooterSettings;
        canvas.FillRoundedRect(layout.FooterSettingsRect, S(6), theme.CardBg);
        canvas.DrawFluentReveal(layout.FooterSettingsRect, S(6), pointerX, pointerY, pointerInside, setHov, theme, dpi);
        canvas.DrawText("Settings", fonts.Small, theme.TextPrimary, layout.FooterSettingsRect, Win32Methods.DT_CENTER);

        bool exitHov = hoverHit?.Kind == ContextHitKind.FooterExit;
        canvas.FillRoundedRect(layout.FooterExitRect, S(6), exitHov ? theme.DangerHoverBg : theme.CardBg);
        canvas.DrawFluentReveal(layout.FooterExitRect, S(6), pointerX, pointerY, pointerInside, exitHov, theme, dpi);
        canvas.DrawText("Exit", fonts.Small, exitHov ? theme.DangerText : theme.TextSecondary, layout.FooterExitRect, Win32Methods.DT_CENTER);
    }

    private static void DrawMenuRow(
        FrostedCanvas canvas,
        FontSet fonts,
        VaultTheme theme,
        TrayRect rect,
        bool hovered,
        string iconGlyph,
        string title,
        string rightHint,
        Func<int, int> S,
        int dpi,
        float pointerX,
        float pointerY,
        bool pointerInside,
        bool mutedText = false)
    {
        canvas.DrawFluentReveal(rect, S(6), pointerX, pointerY, pointerInside, hovered, theme, dpi);
        var iconRect = new TrayRect(rect.X + S(10), rect.Y, S(18), rect.Height);
        canvas.DrawText(iconGlyph, fonts.IconSm, mutedText ? theme.TextMuted : theme.TextSecondary, iconRect, Win32Methods.DT_LEFT);

        int hintW = string.IsNullOrEmpty(rightHint) ? 0 : S(92);
        var textRect = new TrayRect(rect.X + S(30), rect.Y, rect.Width - S(38) - hintW, rect.Height);
        canvas.DrawText(title, fonts.Small, mutedText ? theme.TextMuted : theme.TextPrimary, textRect, Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);

        if (hintW > 0)
        {
            var hintRect = new TrayRect(rect.Right - hintW - S(8), rect.Y, hintW, rect.Height);
            canvas.DrawText(rightHint, fonts.Micro, theme.TextMuted, hintRect, Win32Methods.DT_RIGHT | Win32Methods.DT_END_ELLIPSIS);
        }
    }

    private void ExecuteHit(ContextHitRegion hit)
    {
        switch (hit.Kind)
        {
            case ContextHitKind.LockPill:
                _coordinator.LockNow();
                RebuildLayout();
                Repaint();
                break;

            case ContextHitKind.PrimaryOpenVault:
                Dismiss();
                _openFlyoutAction(MainFlyoutTab.Vault);
                break;

            case ContextHitKind.QuickGenPassword:
                _ = _coordinator.TryQuickGeneratePassword(out _);
                RebuildLayout();
                ResizeWindowToLayout();
                Repaint();
                break;

            case ContextHitKind.SyncNow:
                _ = _coordinator.TriggerSyncAsync();
                RebuildLayout();
                Repaint();
                break;

            case ContextHitKind.ClearClipboard:
                if (_coordinator.Clipboard.ClearIfStillOwned())
                {
                    _coordinator.SetToast("Clipboard cleared");
                }
                RebuildLayout();
                ResizeWindowToLayout();
                Repaint();
                break;

            case ContextHitKind.PinnedQuickCopy:
            {
                var favs = _coordinator.GetPinnedFavoritesForMenu();
                if (hit.Index >= 0 && hit.Index < favs.Count)
                {
                    _ = _coordinator.TryCopyItemField(favs[hit.Index].Id, SecretFieldKind.Password, out _);
                    Dismiss();
                }
                break;
            }

            case ContextHitKind.SwitchVaultToggle:
                _switchVaultExpanded = !_switchVaultExpanded;
                _switchDrawerTarget = _switchVaultExpanded ? 1f : 0f;
                EnsureAnimTimerRunning();
                break;

            case ContextHitKind.SwitchVaultProfile:
            {
                var profiles = _coordinator.GetProfiles();
                if (hit.Index >= 0 && hit.Index < profiles.Count)
                {
                    _ = _coordinator.SwitchProfile(profiles[hit.Index].Id);
                    _switchVaultExpanded = false;
                    _switchDrawerTarget = 0f;
                    EnsureAnimTimerRunning();
                }
                break;
            }

            case ContextHitKind.AutoLockCycle:
                _coordinator.CycleAutoLockPolicy();
                RebuildLayout();
                Repaint();
                break;

            case ContextHitKind.OpenConfigFolder:
                Dismiss();
                _coordinator.OpenConfigFolderInExplorer();
                break;

            case ContextHitKind.FooterSettings:
                Dismiss();
                _openFlyoutAction(MainFlyoutTab.Settings);
                break;

            case ContextHitKind.FooterExit:
                Dismiss();
                _coordinator.RequestCleanExit();
                break;
        }
    }

    private void EnsureAnimTimerRunning()
    {
        if (_hwnd != 0 && !_animTimerRunning)
        {
            _lastAnimTick = Environment.TickCount64;
            _animTimerRunning = Win32Methods.SetTimer(_hwnd, TimerAnimId, 16, 0) != 0;
        }
    }

    private void StepAnimations()
    {
        long now = Environment.TickCount64;
        float dtMs = Math.Clamp(now - _lastAnimTick, 1, 100);
        _lastAnimTick = now;

        float step = dtMs / 170f;
        if (_switchDrawerAnim < _switchDrawerTarget)
        {
            _switchDrawerAnim = MathF.Min(_switchDrawerTarget, _switchDrawerAnim + step);
        }
        else if (_switchDrawerAnim > _switchDrawerTarget)
        {
            _switchDrawerAnim = MathF.Max(_switchDrawerTarget, _switchDrawerAnim - step);
        }

        if (MathF.Abs(_switchDrawerAnim - _switchDrawerTarget) < 0.005f)
        {
            _switchDrawerAnim = _switchDrawerTarget;
            if (_animTimerRunning && _hwnd != 0)
            {
                _ = Win32Methods.KillTimer(_hwnd, TimerAnimId);
                _animTimerRunning = false;
            }
        }

        RebuildLayout();
        ResizeWindowToLayout();
        Repaint();
    }

    private void ResizeWindowToLayout()
    {
        if (_hwnd == 0) return;
        _ = Win32Methods.SetWindowPos(_hwnd, 0, 0, 0, _layout.WidthPx, _layout.HeightPx,
            Win32Methods.SWP_NOMOVE | Win32Methods.SWP_NOZORDER | Win32Methods.SWP_NOACTIVATE);
    }

    private static TrayRect GetMonitorWorkArea(int x, int y)
    {
        var pt = new Win32Methods.POINT { X = x, Y = y };
        nint hMon = Win32Methods.MonitorFromPoint(pt, Win32Methods.MONITOR_DEFAULTTONEAREST);
        var mi = new Win32Methods.MONITORINFO { cbSize = (uint)sizeof(Win32Methods.MONITORINFO) };
        if (Win32Methods.GetMonitorInfoW(hMon, &mi))
        {
            return new TrayRect(mi.rcWork.Left, mi.rcWork.Top, mi.rcWork.Right - mi.rcWork.Left, mi.rcWork.Bottom - mi.rcWork.Top);
        }
        return new TrayRect(0, 0, 1920, 1040);
    }

    private static void EnsureClassRegistered()
    {
        if (s_classRegistered) return;
        nint hInst = Win32Methods.GetModuleHandleW(null);
        fixed (char* pClass = WindowClassName)
        {
            var wc = new Win32Methods.WNDCLASSEXW
            {
                cbSize = (uint)sizeof(Win32Methods.WNDCLASSEXW),
                lpfnWndProc = &WndProc,
                hInstance = hInst,
                lpszClassName = pClass
            };
            _ = Win32Methods.RegisterClassExW(&wc);
            s_classRegistered = true;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint WndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        try
        {
            var inst = s_active;
            if (inst is null || inst._hwnd != hwnd)
            {
                return Win32Methods.DefWindowProcW(hwnd, msg, wParam, lParam);
            }

            switch (msg)
            {
                case Win32Methods.WM_ERASEBKGND:
                    return 1;

                case Win32Methods.WM_PAINT:
                {
                    Win32Methods.PAINTSTRUCT ps;
                    nint hdc = Win32Methods.BeginPaint(hwnd, &ps);
                    try
                    {
                        if (inst._canvas is not null && inst._fonts is not null)
                        {
                            RenderContextMenu(inst._canvas, inst._fonts, inst._theme, inst._layout, inst._acrylicActive, inst._dpi, inst._coordinator, inst._hoverHit, inst._pointerX, inst._pointerY, inst._pointerInside);
                            _ = Win32Methods.BitBlt(hdc, 0, 0, inst._canvas.Width, inst._canvas.Height, inst._canvas.Hdc, 0, 0, Win32Methods.SRCCOPY);
                        }
                    }
                    finally
                    {
                        _ = Win32Methods.EndPaint(hwnd, &ps);
                    }
                    return 0;
                }

            case Win32Methods.WM_MOUSEMOVE:
            {
                if (!inst._mouseTracked)
                {
                    var tme = new Win32Methods.TRACKMOUSEEVENT
                    {
                        cbSize = (uint)sizeof(Win32Methods.TRACKMOUSEEVENT),
                        dwFlags = Win32Methods.TME_LEAVE,
                        hwndTrack = hwnd
                    };
                    inst._mouseTracked = Win32Methods.TrackMouseEvent(&tme);
                }

                int mx = Win32Methods.GET_X_LPARAM(lParam);
                int my = Win32Methods.GET_Y_LPARAM(lParam);
                inst._pointerX = mx;
                inst._pointerY = my;
                inst._pointerInside = true;
                inst._hoverHit = inst._layout.HitTest(mx, my);
                _ = Win32Methods.InvalidateRect(hwnd, null, false);
                return 0;
            }

            case WM_MOUSELEAVE_CODE:
                inst._mouseTracked = false;
                inst._pointerInside = false;
                if (inst._hoverHit is not null || true)
                {
                    inst._hoverHit = null;
                    _ = Win32Methods.InvalidateRect(hwnd, null, false);
                }
                return 0;

            case Win32Methods.WM_SETCURSOR:
                _ = Win32Methods.SetCursor(Win32Methods.LoadCursorW(0, inst._hoverHit is not null ? Win32Methods.IDC_HAND : Win32Methods.IDC_ARROW));
                return 1;

            case Win32Methods.WM_LBUTTONDOWN:
            {
                int mx = Win32Methods.GET_X_LPARAM(lParam);
                int my = Win32Methods.GET_Y_LPARAM(lParam);
                inst._pressedHit = inst._layout.HitTest(mx, my);
                _ = Win32Methods.SetCapture(hwnd);
                return 0;
            }

            case Win32Methods.WM_LBUTTONUP:
            {
                _ = Win32Methods.ReleaseCapture();
                int mx = Win32Methods.GET_X_LPARAM(lParam);
                int my = Win32Methods.GET_Y_LPARAM(lParam);
                var released = inst._layout.HitTest(mx, my);
                var pressed = inst._pressedHit;
                inst._pressedHit = null;
                if (pressed is not null && released == pressed)
                {
                    inst.ExecuteHit(released);
                }
                return 0;
            }

            case Win32Methods.WM_KEYDOWN:
                if ((int)wParam == Win32Methods.VK_ESCAPE)
                {
                    Dismiss();
                    return 0;
                }
                break;

            case Win32Methods.WM_ACTIVATE:
                if (((int)wParam & 0xFFFF) == Win32Methods.WA_INACTIVE)
                {
                    Dismiss();
                    return 0;
                }
                break;

            case Win32Methods.WM_TIMER:
                if (wParam == TimerAnimId)
                {
                    inst.StepAnimations();
                    return 0;
                }
                inst.RebuildLayout();
                inst.Repaint();
                return 0;

            case Win32Methods.WM_APP + 51:
                inst.RebuildLayout();
                inst.Repaint();
                return 0;
            }
        }
        catch
        {
        }

        return Win32Methods.DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}
