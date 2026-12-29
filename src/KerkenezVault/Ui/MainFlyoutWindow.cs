using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using KerkenezVault.Core.AutoType;
using KerkenezVault.Core.Config;
using KerkenezVault.Core.Generators;
using KerkenezVault.Core.Providers;
using KerkenezVault.Core.Providers.Bitwarden;
using KerkenezVault.Core.Search;
using KerkenezVault.Core.Security;
using KerkenezVault.Native;
using KerkenezVault.Tray;

namespace KerkenezVault.Ui;

/// <summary>
/// Windhawk TintedGlass 3-View Main Flyout (`Vault` / `Generator` / `Settings`) + 4-button bottom bar
/// with animated red-on-hover close `X` button, native Bitwarden Login (Email + Server + Password + 2FA),
/// Folder Selector, Bitwarden-style item cards, and `+` FAB.
/// </summary>
internal sealed unsafe class MainFlyoutWindow
{
    private const string WindowClassName = "KerkenezVault_MainFlyout";
    private const uint WM_MOUSELEAVE_CODE = 0x02A3;
    private const uint WM_APP_REFRESH = Win32Methods.WM_APP + 61;
    private const uint WM_APP_LOGIN_DONE = Win32Methods.WM_APP + 62;
    private const uint WM_APP_MUTATION_DONE = Win32Methods.WM_APP + 63;
    private const uint WM_APP_AUTO_HELLO = Win32Methods.WM_APP + 64;
    private const uint WM_APP_HELLO_DONE = Win32Methods.WM_APP + 65;
    private const int VK_MENU_CODE = 0x12;
    private static readonly nuint TimerTickId = 1;
    private static readonly nuint TimerAnimId = 2;

    private static bool s_classRegistered;
    private static MainFlyoutWindow? s_active;

    private enum LoginFocusField
    {
        Email = 0,
        Password = 1,
        ServerUrl = 2,
        TwoFactor = 3
    }

    private readonly VaultCoordinator _coordinator;
    private readonly Action _onDismissed;

    private readonly SecureInputBuffer _searchInput = new(96);
    private readonly SecureInputBuffer _serverUrlInput = new(160);
    private readonly SecureInputBuffer _emailInput = new(128);
    private readonly SecureInputBuffer _loginPasswordInput = new(128);
    private readonly SecureInputBuffer _twoFactorInput = new(16);
    private readonly SecureInputBuffer _authPrimaryInput = new(128);
    private readonly SecureInputBuffer _authPinInput = new(64);
    private readonly SecureInputBuffer _repromptInput = new(128);
    private readonly SecureInputBuffer _folderPromptInput = new(96);
    private readonly SecureInputBuffer _totpInput = new(128);
    private readonly SecureInputBuffer _kpPathInput = new(260);
    private readonly SecureInputBuffer _kpPasswordInput = new(128);

    private nint _ownerHwnd;
    private int _anchorX;
    private int _anchorY;
    private nint _hwnd;
    private int _dpi = 96;
    private float? _backdropLuminance;
    private VaultTheme _theme;
    private bool _acrylicActive;
    private FontSet? _fonts;
    private FrostedCanvas? _canvas;
    private MainFlyoutLayout _layout;

    private MainFlyoutTab _activeTab;
    private GeneratorSubTab _genTab = GeneratorSubTab.Password;

    // Login / Auth state
    private bool _showSignInForm;
    private bool _showKeePassForm;
    private bool _kpFocusPath;
    private string _kpKeyFilePath = string.Empty;
    private string _kpError = string.Empty;
    private bool _suppressDeactivateDismiss;
    private LoginServerPreset _serverPreset = LoginServerPreset.BitwardenUs;
    private LoginFocusField _loginFocus = LoginFocusField.Email;
    private bool _showTwoFactorInput;
    private int _twoFactorProvider;
    private bool _isLoggingIn;
    private string _loginError = string.Empty;
    private (BitwardenLoginStatus Status, IReadOnlyList<int> TwoFactorProviders, string Message)? _pendingLoginResult;

    private bool _forceMasterPrompt;
    private bool _forceEnrollMode;
    private bool _focusPinField;
    private bool _isVerifyingHello;
    private bool _helloFallbackUsePin;
    private UnsealResult? _pendingHelloResult;
    private string _authError = string.Empty;
    private string? _repromptItemId;
    private SecretFieldKind _repromptField;
    private bool _repromptAutoType;
    private bool _repromptAutoTypePasswordOnly;

    // Folder create/rename & delete mutation state
    private bool _folderPromptOpen;
    private string? _renamingFolderId;
    private string _folderPromptError = string.Empty;
    private bool _isMutating;
    private VaultMutationResult? _pendingMutationResult;
    private bool _deleteConfirmArmed;

    // Unlocked Vault view state
    private VaultFilterMode _filterMode = VaultFilterMode.All;
    private bool _folderDropdownOpen;
    private string? _selectedFolderId;
    private string _selectedFolderLabel = "All folders";
    private bool _allItemsCollapsed;
    private IReadOnlyList<FolderOption> _folderOptions = Array.Empty<FolderOption>();
    private List<VaultItemSummary> _filteredItems = new();
    private int _selectedCardIdx = -1;
    private int _scrollOffset;
    private int _folderScrollOffset;
    private int _settingsScrollOffset;
    private float _scrollPx;
    private float _targetScrollPx;
    private float _folderScrollPx;
    private float _targetFolderScrollPx;
    private float _settingsScrollPx;
    private float _targetSettingsScrollPx;
    private float _folderDropdownAnim;
    private float _folderDropdownTarget;
    private float _allItemsAnim = 1f;
    private float _allItemsTarget = 1f;
    private float _moreSheetAnim;
    private float _moreSheetTarget;
    private int _lastPointerY;
    private float _pointerX;
    private float _pointerY;
    private bool _pointerInside;
    private VaultItemSummary? _moreSheetItem;

    // Generator state
    private SecretBuffer? _genSecretPreview;
    private double _genEntropyBits;
    private TotpAlgorithm _totpAlg = TotpAlgorithm.Sha1;
    private int _totpDigits = 6;

    // Hover & smooth red-close animation state (zero idle timers when settled)
    private FlyoutHitRegion? _hoverHit;
    private FlyoutHitRegion? _pressedHit;
    private bool _mouseTracked;
    private float _closeHoverProgress;
    private float _closeHoverTarget;
    private long _lastAnimTick;
    private bool _animTimerRunning;
    private bool _closing;

    public static bool IsOpen => s_active is not null && s_active._hwnd != 0;

    private MainFlyoutWindow(VaultCoordinator coordinator, MainFlyoutTab initialTab, Action onDismissed, bool forceExplicitTab)
    {
        _coordinator = coordinator;
        _activeTab = initialTab;
        _onDismissed = onDismissed;
        _theme = VaultTheme.Resolve(coordinator.Config.Theme);

        var cfg = coordinator.Config;
        if (!string.IsNullOrWhiteSpace(cfg.BitwardenEmail))
        {
            foreach (char ch in cfg.BitwardenEmail) _emailInput.AppendChar(ch);
            _loginFocus = LoginFocusField.Password;
        }
        if (cfg.BitwardenServerUrl.Contains("bitwarden.eu", StringComparison.OrdinalIgnoreCase))
        {
            _serverPreset = LoginServerPreset.BitwardenEu;
        }
        else if (!cfg.BitwardenServerUrl.Contains("bitwarden.com", StringComparison.OrdinalIgnoreCase) &&
                 !string.IsNullOrWhiteSpace(cfg.BitwardenServerUrl))
        {
            _serverPreset = LoginServerPreset.SelfHosted;
            foreach (char ch in cfg.BitwardenServerUrl) _serverUrlInput.AppendChar(ch);
        }

        foreach (char ch in "GEZDGNBVGY3TQOJQ") _totpInput.AppendChar(ch);

        var provStatus = coordinator.InspectActiveProvider();
        _showSignInForm = !coordinator.IsUnlocked && !provStatus.IsConfigured && cfg.ActiveProvider == VaultProviderKind.Bitwarden;
        _showKeePassForm = !coordinator.IsUnlocked && !provStatus.IsConfigured && cfg.ActiveProvider == VaultProviderKind.KeePass;
        foreach (char ch in coordinator.ResolveKeePassDatabasePath()) _kpPathInput.AppendChar(ch);
        _kpKeyFilePath = cfg.KeePassKeyFilePath ?? string.Empty;
        _helloFallbackUsePin = coordinator.KeySealer.HasSealedKeyForMode(AuthMode.CustomPin);

        if (coordinator.TryConsumeFlyoutResumeState(out var resume, out var pendingPwd) && resume is not null)
        {
            using (pendingPwd)
            {
                if (!forceExplicitTab)
                {
                    _activeTab = resume.ActiveTab;
                }
                _genTab = resume.GenTab;
                _settingsScrollOffset = resume.SettingsScrollOffset;

                if (!coordinator.IsUnlocked && resume.ShowSignInForm)
                {
                    _showSignInForm = true;
                    _serverPreset = resume.ServerPreset;
                    _serverUrlInput.Clear();
                    foreach (char ch in resume.CustomServerUrl) _serverUrlInput.AppendChar(ch);
                    _emailInput.Clear();
                    foreach (char ch in resume.PendingEmail) _emailInput.AppendChar(ch);
                    _showTwoFactorInput = resume.ShowTwoFactorInput;
                    _twoFactorProvider = resume.TwoFactorProvider;
                    _loginError = resume.LoginError;

                    if (pendingPwd is not null && pendingPwd.ByteLength > 0)
                    {
                        _loginPasswordInput.Clear();
                        string tmpChars = Encoding.UTF8.GetString(pendingPwd.AsReadOnlySpan());
                        foreach (char ch in tmpChars) _loginPasswordInput.AppendChar(ch);
                    }
                    if (_showTwoFactorInput)
                    {
                        _loginFocus = LoginFocusField.TwoFactor;
                    }
                }
                else if (coordinator.IsUnlocked)
                {
                    _filterMode = resume.FilterMode;
                    _selectedFolderId = resume.SelectedFolderId;
                    _selectedFolderLabel = resume.SelectedFolderLabel;
                    _allItemsCollapsed = resume.AllItemsCollapsed;
                    _allItemsAnim = _allItemsCollapsed ? 0f : 1f;
                    _allItemsTarget = _allItemsAnim;
                    _scrollOffset = resume.ScrollOffset;
                    _selectedCardIdx = resume.SelectedCardIdx;
                    if (!string.IsNullOrEmpty(resume.SearchQuery))
                    {
                        foreach (char ch in resume.SearchQuery) _searchInput.AppendChar(ch);
                    }
                }
            }
        }

        _layout = BuildLayoutSnapshot();
    }

    public static void Open(
        nint ownerHwnd,
        int anchorX,
        int anchorY,
        MainFlyoutTab initialTab,
        VaultCoordinator coordinator,
        Action onDismissed,
        bool forceExplicitTab = false)
    {
        if (IsOpen)
        {
            Dismiss();
            return;
        }

        EnsureClassRegistered();
        var inst = new MainFlyoutWindow(coordinator, initialTab, onDismissed, forceExplicitTab);
        inst._ownerHwnd = ownerHwnd;
        inst._anchorX = anchorX;
        inst._anchorY = anchorY;
        s_active = inst;

        if (!coordinator.IsUnlocked && !inst._showSignInForm && coordinator.Config.AuthMode == AuthMode.ZeroPromptUnsafe)
        {
            _ = coordinator.TryAutoUnlockZeroPrompt();
        }
        else if (coordinator.IsUnlocked)
        {
            coordinator.RefreshMetadataIfUnlocked();
        }

        inst.RegeneratePreview();
        inst.RebuildItems();

        nint hInst = Win32Methods.GetModuleHandleW(null);
        nint hwnd;
        fixed (char* pClass = WindowClassName)
        fixed (char* pTitle = "KerkenezVault")
        {
            hwnd = Win32Methods.CreateWindowExW(
                Win32Methods.WS_EX_TOPMOST | Win32Methods.WS_EX_TOOLWINDOW,
                pClass,
                pTitle,
                Win32Methods.WS_POPUP,
                0, 0, MainFlyoutLayout.FlyoutDipWidth, MainFlyoutLayout.FlyoutDipHeight,
                ownerHwnd,
                0,
                hInst,
                0);
        }

        if (hwnd == 0)
        {
            inst.DisposeInputs();
            s_active = null;
            return;
        }

        inst._hwnd = hwnd;
        int dpi = (int)Win32Methods.GetDpiForWindow(hwnd);
        inst._dpi = dpi > 0 ? dpi : 96;
        inst._scrollPx = inst._scrollOffset * LayoutPrimitives.ScaleDip(62, inst._dpi);
        inst._targetScrollPx = inst._scrollPx;
        inst._settingsScrollPx = inst._settingsScrollOffset * LayoutPrimitives.ScaleDip(32, inst._dpi);
        inst._targetSettingsScrollPx = inst._settingsScrollPx;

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
        coordinator.ThemeChanged += inst.OnThemeChanged;
        _ = Win32Methods.SetTimer(hwnd, TimerTickId, 500, 0);

        _ = Win32Methods.SetWindowPos(
            hwnd,
            Win32Methods.HWND_TOPMOST,
            bounds.X, bounds.Y, bounds.Width, bounds.Height,
            Win32Methods.SWP_SHOWWINDOW | Win32Methods.SWP_NOOWNERZORDER);
        _ = Win32Methods.SetForegroundWindow(hwnd);
        _ = Win32Methods.InvalidateRect(hwnd, null, false);

        if (!coordinator.IsUnlocked &&
            inst._activeTab == MainFlyoutTab.Vault &&
            !inst._showSignInForm &&
            !inst._showKeePassForm &&
            !inst.NeedsEnrollment() &&
            coordinator.Config.AuthMode == AuthMode.WindowsHello)
        {
            _ = Win32Methods.PostMessageW(hwnd, WM_APP_AUTO_HELLO, 0, 0);
        }
    }

    public static void Dismiss() => Dismiss(notifyCoordinatorDismiss: true);

    private static void Dismiss(bool notifyCoordinatorDismiss)
    {
        var active = s_active;
        if (active is null || active._closing) return;
        active._closing = true;

        nint hwnd = active._hwnd;
        active._hwnd = 0;
        s_active = null;

        active._coordinator.StateChanged -= active.OnCoordinatorStateChanged;
        active._coordinator.ThemeChanged -= active.OnThemeChanged;

        if (hwnd != 0)
        {
            _ = Win32Methods.KillTimer(hwnd, TimerTickId);
            if (active._animTimerRunning)
            {
                _ = Win32Methods.KillTimer(hwnd, TimerAnimId);
                active._animTimerRunning = false;
            }
            _ = Win32Methods.ReleaseCapture();
            _ = Win32Methods.DestroyWindow(hwnd);
        }

        active.SaveResumeStateBeforeDispose();
        active.DisposeInputs();
        active._fonts?.Dispose();
        active._fonts = null;
        active._canvas?.Dispose();
        active._canvas = null;

        if (notifyCoordinatorDismiss)
        {
            active._coordinator.OnFlyoutDismissed();
        }
        active._onDismissed();
    }

    private void SaveResumeStateBeforeDispose()
    {
        bool keepSearch = _coordinator.IsUnlocked && _coordinator.Config.RamRetentionPolicy != RamRetentionPolicy.LockOnFlyoutClose && _coordinator.Config.RamRetentionPolicy != RamRetentionPolicy.PerAction;
        int savedScrollOffset = (int)MathF.Round(_targetScrollPx / Math.Max(1, LayoutPrimitives.ScaleDip(62, _dpi)));
        int savedSettingsScroll = (int)MathF.Round(_targetSettingsScrollPx / Math.Max(1, LayoutPrimitives.ScaleDip(32, _dpi)));
        var state = new FlyoutResumeState(
            _activeTab,
            _genTab,
            _showSignInForm,
            _serverPreset,
            _serverUrlInput.Length > 0 ? new string(_serverUrlInput.AsReadOnlySpan()) : string.Empty,
            _emailInput.Length > 0 ? new string(_emailInput.AsReadOnlySpan()) : string.Empty,
            _showTwoFactorInput,
            _twoFactorProvider,
            _loginError,
            _filterMode,
            _selectedFolderId,
            _selectedFolderLabel,
            _allItemsCollapsed,
            savedScrollOffset,
            _selectedCardIdx,
            keepSearch && _searchInput.Length > 0 ? new string(_searchInput.AsReadOnlySpan()) : string.Empty,
            savedSettingsScroll);

        if (_showSignInForm && _showTwoFactorInput && !_coordinator.IsUnlocked && _loginPasswordInput.Length > 0)
        {
            using var pwdUtf8 = _loginPasswordInput.ToUtf8SecretBuffer();
            _coordinator.SaveFlyoutResumeState(state, pwdUtf8.AsReadOnlySpan());
        }
        else
        {
            _coordinator.SaveFlyoutResumeState(state);
        }
    }

    private void DisposeInputs()
    {
        _searchInput.Dispose();
        _serverUrlInput.Dispose();
        _emailInput.Dispose();
        _loginPasswordInput.Dispose();
        _twoFactorInput.Dispose();
        _authPrimaryInput.Dispose();
        _authPinInput.Dispose();
        _repromptInput.Dispose();
        _folderPromptInput.Dispose();
        _totpInput.Dispose();
        _kpPathInput.Dispose();
        _kpPasswordInput.Dispose();
        _genSecretPreview?.Dispose();
        _genSecretPreview = null;
        _filteredItems.Clear();
        _moreSheetItem = null;
    }

    private void OnCoordinatorStateChanged()
    {
        if (_hwnd != 0 && !_closing)
        {
            _ = Win32Methods.PostMessageW(_hwnd, WM_APP_REFRESH, 0, 0);
        }
    }

    private void OnThemeChanged()
    {
        if (_hwnd == 0 || _closing) return;
        _theme = VaultTheme.Resolve(_coordinator.Config.Theme);
        if (_backdropLuminance is float lum)
        {
            _theme = _theme.AdaptForBackdrop(lum);
        }
        _acrylicActive = LazyWin32.ApplyFrostedFrame(
            _hwnd, _theme.IsLight, _theme.EnableTransparency, _theme.AcrylicGradientAbgr, _theme.DwmBorderColorRef);
        Repaint();
    }

    private bool NeedsEnrollment()
    {
        if (_forceEnrollMode) return true;
        var mode = _coordinator.Config.AuthMode;
        if (mode == AuthMode.MasterPassword) return false;
        return !_coordinator.KeySealer.HasSealedKeyForMode(mode);
    }

    private void RebuildItems()
    {
        var snap = _coordinator.GetMetadataSnapshot();
        if (snap is null || !_coordinator.IsUnlocked)
        {
            _folderOptions = Array.Empty<FolderOption>();
            _filteredItems = new List<VaultItemSummary>();
            _selectedCardIdx = -1;
            _scrollOffset = 0;
            _scrollPx = 0f;
            _targetScrollPx = 0f;
            _folderScrollOffset = 0;
            _folderScrollPx = 0f;
            _targetFolderScrollPx = 0f;
            return;
        }

        _folderOptions = VaultSearchEngine.BuildFolderOptions(snap);
        _folderScrollOffset = Math.Clamp(_folderScrollOffset, 0, Math.Max(0, _folderOptions.Count - MainFlyoutLayout.MaxVisibleFolderRows));
        if (_folderOptions.Count <= MainFlyoutLayout.MaxVisibleFolderRows)
        {
            _folderScrollPx = 0f;
            _targetFolderScrollPx = 0f;
        }
        string? matchedLabel = null;
        foreach (var opt in _folderOptions)
        {
            if (string.Equals(opt.FolderId, _selectedFolderId, StringComparison.Ordinal))
            {
                matchedLabel = opt.Name;
                break;
            }
        }
        if (matchedLabel is null)
        {
            _selectedFolderId = null;
            _selectedFolderLabel = "All folders";
        }
        else
        {
            _selectedFolderLabel = matchedLabel;
        }

        string q = _searchInput.Length > 0 ? new string(_searchInput.AsReadOnlySpan()) : string.Empty;
        _filteredItems = VaultSearchEngine.BuildFilteredItems(snap, q, _selectedFolderId, _filterMode);

        if (_filteredItems.Count == 0)
        {
            _selectedCardIdx = -1;
            _scrollOffset = 0;
            _scrollPx = 0f;
            _targetScrollPx = 0f;
        }
        else
        {
            if (_selectedCardIdx < 0 || _selectedCardIdx >= _filteredItems.Count) _selectedCardIdx = 0;
            if (_scrollOffset >= _filteredItems.Count) _scrollOffset = Math.Max(0, _filteredItems.Count - 1);
            int maxPx = Math.Max(0, (_filteredItems.Count - 1) * LayoutPrimitives.ScaleDip(62, _dpi));
            _scrollPx = Math.Clamp(_scrollPx, 0f, maxPx);
            _targetScrollPx = Math.Clamp(_targetScrollPx, 0f, maxPx);
        }
    }

    private bool CanRenameFolderOption(int optionIdx)
    {
        if (optionIdx < 0 || optionIdx >= _folderOptions.Count) return false;
        string? fid = _folderOptions[optionIdx].FolderId;
        return !string.IsNullOrEmpty(fid) &&
               !string.Equals(fid, "__favorites__", StringComparison.Ordinal) &&
               !string.Equals(fid, "__nofolder__", StringComparison.Ordinal);
    }

    private MainFlyoutLayout BuildLayoutSnapshot()
    {
        var authMode = _forceMasterPrompt ? AuthMode.MasterPassword : _coordinator.Config.AuthMode;
        bool hasConflict = _coordinator.IsUnlocked && (_coordinator.HasPendingSaveConflict || _coordinator.HasExternalVaultConflict);
        return MainFlyoutLayout.Build(
            _dpi,
            _activeTab,
            _genTab,
            _coordinator.IsUnlocked,
            _showSignInForm,
            _serverPreset,
            _showTwoFactorInput,
            NeedsEnrollment(),
            authMode,
            _repromptItemId is not null,
            _folderDropdownOpen,
            _folderOptions.Count,
            _allItemsCollapsed,
            _filteredItems.Count,
            _scrollOffset,
            _searchInput.Length > 0,
            _moreSheetItem is not null,
            _moreSheetItem?.HasTotp ?? false,
            !string.IsNullOrEmpty(_moreSheetItem?.PrimaryUri),
            !string.IsNullOrEmpty(_coordinator.CurrentToast),
            _settingsScrollOffset,
            _folderScrollOffset,
            _folderPromptOpen,
            CanRenameFolderOption,
            _showKeePassForm,
            !string.IsNullOrWhiteSpace(_kpKeyFilePath),
            hasConflict,
            _coordinator.KeySealer.HasSealedKeyForMode(AuthMode.CustomPin),
            _scrollPx,
            _folderScrollPx,
            _settingsScrollPx,
            _folderDropdownAnim,
            _allItemsAnim,
            _moreSheetAnim);
    }

    private void RebuildLayout() => _layout = BuildLayoutSnapshot();

    private void Repaint()
    {
        if (_hwnd == 0 || _canvas is null || _fonts is null) return;
        nint screenDc = Win32Methods.GetDC(0);
        _ = _canvas.ResizeIfNeeded(screenDc, _layout.WidthPx, _layout.HeightPx);
        _ = Win32Methods.ReleaseDC(0, screenDc);

        RenderFlyout(_canvas, _fonts, _theme, _layout, _acrylicActive, _dpi);
        _ = Win32Methods.InvalidateRect(_hwnd, null, false);
    }

    internal static void RenderCloseButton(
        FrostedCanvas canvas,
        VaultTheme theme,
        TrayRect closeRect,
        float closeHoverProgress,
        int dpi)
    {
        int S(int d) => LayoutPrimitives.ScaleDip(d, dpi);
        float p = Math.Clamp(closeHoverProgress, 0f, 1f);
        float eased = 1f - MathF.Pow(1f - p, 2f);

        if (eased > 0.005f)
        {
            byte bgAlpha = (byte)MathF.Round(eased * 224f);
            canvas.FillRect(closeRect, Rgba8.Rgba(214, 42, 54, bgAlpha));
        }

        float cx = closeRect.X + closeRect.Width * 0.5f;
        float cy = closeRect.Y + closeRect.Height * 0.5f;
        float crossHalf = S(6);
        byte iconAlpha = (byte)MathF.Round(210f + eased * 45f);
        canvas.DrawCross(cx, cy, crossHalf, MathF.Max(1.4f, S(2) * 0.85f), Rgba8.Rgba(255, 255, 255, iconAlpha));
    }

    private void RenderFlyout(
        FrostedCanvas c,
        FontSet f,
        VaultTheme t,
        MainFlyoutLayout l,
        bool acrylicActive,
        int dpi)
    {
        int S(int d) => LayoutPrimitives.ScaleDip(d, dpi);
        var cfg = _coordinator.Config;
        var status = _coordinator.InspectActiveProvider();

        c.ClearFrosted(t.BgBase, acrylicActive);

        // 1. Top Brand Header
        c.FillRect(l.HeaderRect, t.CardBg);
        c.DrawHLine(0, l.WidthPx, l.HeaderRect.Bottom, t.Divider);

        Rgba8 shieldCol = _coordinator.LockState switch
        {
            VaultLockState.Syncing => t.StatusSyncing,
            VaultLockState.Unlocked => t.StatusUnlocked,
            _ => t.Accent
        };
        c.DrawText("\uEA18", f.IconLg, shieldCol, new TrayRect(S(14), l.HeaderRect.Y, S(22), l.HeaderRect.Height), Win32Methods.DT_LEFT);
        c.DrawText("KerkenezVault", f.Title, t.TextPrimary,
            new TrayRect(S(40), l.HeaderRect.Y, l.HeaderSyncRect.X - S(46), l.HeaderRect.Height), Win32Methods.DT_LEFT);

        DrawIconTile(c, f, t, l.HeaderSyncRect, _hoverHit?.Kind == FlyoutHitKind.HeaderSync, _coordinator.IsSyncing ? "\uE895" : "\uE895", _coordinator.IsSyncing ? t.StatusSyncing : t.TextSecondary, S);
        if (l.HeaderLockRect is { } lockR)
        {
            DrawIconTile(c, f, t, lockR, _hoverHit?.Kind == FlyoutHitKind.HeaderLock, "\uE72E", t.TextSecondary, S);
        }

        // Account initials avatar circle
        float avCx = l.HeaderAvatarRect.X + l.HeaderAvatarRect.Width * 0.5f;
        float avCy = l.HeaderAvatarRect.Y + l.HeaderAvatarRect.Height * 0.5f;
        c.FillCircle(avCx, avCy, l.HeaderAvatarRect.Width * 0.5f, t.Accent.WithAlpha(210));
        string initials = ExtractInitials(status.AccountLabel);
        c.DrawText(initials, f.Micro, Rgba8.Rgb(255, 255, 255), l.HeaderAvatarRect, Win32Methods.DT_CENTER);

        // 2. View Title Row ("Vault" + "136 items")
        string tabTitle = _activeTab switch
        {
            MainFlyoutTab.Generator => "Generator",
            MainFlyoutTab.Settings => "Settings",
            _ => "Vault"
        };
        c.DrawText(tabTitle, f.TitleLg, t.TextPrimary, l.TitleRowRect, Win32Methods.DT_LEFT);
        var activeProf = _coordinator.GetActiveProfile();
        string profBadge = VaultCoordinator.FormatProviderBadge(activeProf.ProviderKind);
        string rightMeta = _activeTab == MainFlyoutTab.Vault && _coordinator.IsUnlocked
            ? $"{_filteredItems.Count} item{(_filteredItems.Count == 1 ? "" : "s")} · {profBadge}"
            : (_coordinator.IsSyncing ? "Syncing…" : $"{activeProf.Name} ({profBadge})");
        c.DrawText(rightMeta, f.Small, t.TextMuted, l.TitleRowRect, Win32Methods.DT_RIGHT);

        // 3. Content Area
        if (_activeTab == MainFlyoutTab.Vault)
        {
            RenderVaultView(c, f, t, l, cfg, status, S);
        }
        else if (_activeTab == MainFlyoutTab.Generator)
        {
            RenderGeneratorView(c, f, t, l, cfg, S);
        }
        else
        {
            RenderSettingsView(c, f, t, l, cfg, status, S);
        }

        // Toast pill floating cleanly above bottom nav
        if (l.ToastRect is { } tr)
        {
            c.FillRoundedRect(tr, S(6), t.DrawerBg);
            c.StrokeRoundedRect(tr, S(6), 1f, t.GlassBtnBorder);
            c.DrawText(_coordinator.CurrentToast, f.Micro, t.StatusUnlocked, new TrayRect(tr.X + S(10), tr.Y, tr.Width - S(20), tr.Height), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
        }

        // 4. Bottom 4-Button Navigation Bar (3 wider icon+label tabs + narrower white-X close button)
        c.FillRect(l.BottomNavRect, t.SegmentTrack);
        c.DrawHLine(0, l.WidthPx, l.BottomNavRect.Y, t.Divider);

        DrawBottomNavTab(c, f, t, l.TabVaultRect, _activeTab == MainFlyoutTab.Vault, _hoverHit?.Kind == FlyoutHitKind.TabVault, "\uE8D7", "Vault", S);
        DrawBottomNavTab(c, f, t, l.TabGeneratorRect, _activeTab == MainFlyoutTab.Generator, _hoverHit?.Kind == FlyoutHitKind.TabGenerator, "\uE895", "Generator", S);
        DrawBottomNavTab(c, f, t, l.TabSettingsRect, _activeTab == MainFlyoutTab.Settings, _hoverHit?.Kind == FlyoutHitKind.TabSettings, "\uE713", "Settings", S);

        c.DrawVLine(l.BottomCloseRect.X, l.BottomNavRect.Y + S(8), l.BottomNavRect.Bottom - S(8), t.Divider);
        RenderCloseButton(c, t, l.BottomCloseRect, _closeHoverProgress, dpi);
    }

    private void RenderVaultView(
        FrostedCanvas c,
        FontSet f,
        VaultTheme t,
        MainFlyoutLayout l,
        VaultConfig cfg,
        VaultProviderStatus status,
        Func<int, int> S)
    {
        if (_repromptItemId is not null && l.AuthCardRect is { } repCard)
        {
            c.FillRoundedRect(repCard, S(8), t.DrawerBg);
            c.StrokeRoundedRect(repCard, S(8), 1f, t.DrawerBorder);
            c.DrawText("Master Password Reprompt", f.Title, t.TextPrimary,
                new TrayRect(repCard.X + S(12), repCard.Y + S(12), repCard.Width - S(24), S(24)), Win32Methods.DT_LEFT);
            c.DrawText(_repromptAutoType ? "Verify your Master Password to auto-type this item." : "Verify your Master Password to copy this secret.", f.Small, t.TextSecondary,
                new TrayRect(repCard.X + S(12), repCard.Y + S(38), repCard.Width - S(24), S(22)), Win32Methods.DT_LEFT);

            if (l.AuthInputRect is { } inp)
            {
                DrawInputBox(c, f, t, inp, _repromptInput.AsReadOnlySpan(), "Enter Master Password…", isMasked: true, focused: true, S);
            }
            if (l.AuthCtaRect is { } okBtn)
            {
                DrawPrimaryGlassPill(c, f, t, okBtn, _hoverHit?.Kind == FlyoutHitKind.RepromptConfirm, _repromptAutoType ? "Verify & Auto-Type" : "Verify & Copy", S);
            }
            if (l.AuthAltCtaRect is { } cancelBtn)
            {
                c.FillRoundedRect(cancelBtn, S(6), _hoverHit?.Kind == FlyoutHitKind.RepromptCancel ? t.RowHover : t.CardBg);
                c.DrawText("Cancel", f.Small, t.TextSecondary, cancelBtn, Win32Methods.DT_CENTER);
            }
            if (!string.IsNullOrEmpty(_authError))
            {
                c.DrawText(_authError, f.Micro, t.DangerText, new TrayRect(repCard.X + S(12), repCard.Bottom - S(24), repCard.Width - S(24), S(18)), Win32Methods.DT_LEFT);
            }
            return;
        }

        if (_folderPromptOpen && l.FolderPromptCardRect is { } fpCard)
        {
            c.FillRoundedRect(fpCard, S(8), t.DrawerBg);
            c.StrokeRoundedRect(fpCard, S(8), 1f, t.DrawerBorder);
            c.DrawText(_renamingFolderId is null ? "Create Folder" : "Rename Folder", f.Title, t.TextPrimary,
                new TrayRect(fpCard.X + S(12), fpCard.Y + S(12), fpCard.Width - S(24), S(24)), Win32Methods.DT_LEFT);
            c.DrawText(_renamingFolderId is null ? "Enter a new vault folder name." : "Enter an updated folder name.", f.Small, t.TextSecondary,
                new TrayRect(fpCard.X + S(12), fpCard.Y + S(38), fpCard.Width - S(24), S(22)), Win32Methods.DT_LEFT);

            if (l.FolderPromptInputRect is { } fpInp)
            {
                DrawInputBox(c, f, t, fpInp, _folderPromptInput.AsReadOnlySpan(), "Folder name…", isMasked: false, focused: true, S);
            }
            if (l.FolderPromptSaveRect is { } fpSave)
            {
                DrawPrimaryGlassPill(c, f, t, fpSave, _hoverHit?.Kind == FlyoutHitKind.FolderPromptSave, _isMutating ? "Saving…" : "Save", S);
            }
            if (l.FolderPromptCancelRect is { } fpCancel)
            {
                c.FillRoundedRect(fpCancel, S(6), _hoverHit?.Kind == FlyoutHitKind.FolderPromptCancel ? t.RowHover : t.CardBg);
                c.DrawText("Cancel", f.Small, t.TextSecondary, fpCancel, Win32Methods.DT_CENTER);
            }
            if (!string.IsNullOrEmpty(_folderPromptError))
            {
                c.DrawText(_folderPromptError, f.Micro, t.DangerText, new TrayRect(fpCard.X + S(12), fpCard.Bottom - S(22), fpCard.Width - S(24), S(16)), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
            }
            return;
        }

        if (!_coordinator.IsUnlocked && _showKeePassForm && l.KpCardRect is { } kpc)
        {
            c.FillRoundedRect(kpc, S(8), t.CardBg);
            c.StrokeRoundedRect(kpc, S(8), 1f, t.Divider);

            c.DrawText("Local KeePass (.kdbx 4.x) Vault", f.Title, t.TextPrimary,
                new TrayRect(kpc.X + S(12), kpc.Y + S(10), kpc.Width - S(24), S(24)), Win32Methods.DT_LEFT);
            c.DrawText("Zero-dependency encrypted file · Syncthing / Nextcloud ready", f.Micro, t.TextSecondary,
                new TrayRect(kpc.X + S(12), kpc.Y + S(34), kpc.Width - S(24), S(18)), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);

            if (l.KpPathRect is { } kpPr)
            {
                DrawInputBox(c, f, t, kpPr, _kpPathInput.AsReadOnlySpan(), "Path to local.kdbx…", isMasked: false, focused: _kpFocusPath, S);
            }
            if (l.KpBrowseRect is { } kpBr)
            {
                DrawSmallGlassPill(c, f, t, kpBr, _hoverHit?.Kind == FlyoutHitKind.KpBrowseFile, "Browse", S);
            }
            if (l.KpKeyFileRect is { } kpKr)
            {
                bool kHov = _hoverHit?.Kind == FlyoutHitKind.KpKeyFilePick;
                c.FillRoundedRect(kpKr, S(6), kHov ? t.RowHover : t.SegmentTrack);
                c.StrokeRoundedRect(kpKr, S(6), 1f, t.Divider);
                string kfLabel = string.IsNullOrWhiteSpace(_kpKeyFilePath)
                    ? "Optional Key File (.keyx / raw)… [Click to pick]"
                    : $"Key File: {Path.GetFileName(_kpKeyFilePath)}";
                c.DrawText(kfLabel, f.Micro, string.IsNullOrWhiteSpace(_kpKeyFilePath) ? t.TextMuted : t.TextPrimary,
                    new TrayRect(kpKr.X + S(10), kpKr.Y, kpKr.Width - S(20), kpKr.Height), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
            }
            if (l.KpKeyClearRect is { } kpClr)
            {
                c.FillRoundedRect(kpClr, S(6), _hoverHit?.Kind == FlyoutHitKind.KpKeyFileClear ? t.RowHover : t.CardBg);
                c.DrawText("Clear", f.Micro, t.DangerText, kpClr, Win32Methods.DT_CENTER);
            }
            if (l.KpPasswordRect is { } kpPw)
            {
                DrawInputBox(c, f, t, kpPw, _kpPasswordInput.AsReadOnlySpan(), "Master Password…", isMasked: true, focused: !_kpFocusPath, S);
            }
            if (l.KpCreateRect is { } kpCr)
            {
                DrawPrimaryGlassPill(c, f, t, kpCr, _hoverHit?.Kind == FlyoutHitKind.KpCreateSubmit, "Create New Local Vault", S);
            }
            if (l.KpOpenExistingRect is { } kpOp)
            {
                c.FillRoundedRect(kpOp, S(6), _hoverHit?.Kind == FlyoutHitKind.KpOpenExisting ? t.RowHover : t.SegmentTrack);
                c.DrawText("Open Existing .kdbx File…", f.Small, t.TextPrimary, kpOp, Win32Methods.DT_CENTER);
            }
            if (l.KpSwitchAltRect is { } kpAl)
            {
                c.FillRoundedRect(kpAl, S(6), _hoverHit?.Kind == FlyoutHitKind.KpSwitchToBitwarden ? t.RowHover : Rgba8.Rgba(0, 0, 0, 0));
                c.DrawText("Switch to Bitwarden / Demo Vault", f.Micro, t.Accent, kpAl, Win32Methods.DT_CENTER);
            }

            string kpHint = !string.IsNullOrEmpty(_kpError) ? _kpError : "Argon2id + AES-256-CBC · Interoperable with KeePassXC";
            c.DrawText(kpHint, f.Micro, !string.IsNullOrEmpty(_kpError) ? t.DangerText : t.TextMuted,
                new TrayRect(kpc.X + S(12), kpc.Bottom - S(24), kpc.Width - S(24), S(18)), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
            return;
        }

        if (!_coordinator.IsUnlocked && _showSignInForm && l.LoginCardRect is { } lc)
        {
            c.FillRoundedRect(lc, S(8), t.CardBg);
            c.StrokeRoundedRect(lc, S(8), 1f, t.Divider);

            c.DrawText("Sign In to Bitwarden / Vaultwarden", f.Title, t.TextPrimary,
                new TrayRect(lc.X + S(12), lc.Y + S(10), lc.Width - S(24), S(24)), Win32Methods.DT_LEFT);

            DrawSegmentTab(c, f, t, l.LoginServerUsRect!.Value, _serverPreset == LoginServerPreset.BitwardenUs, _hoverHit?.Kind == FlyoutHitKind.LoginServerUs, "bitwarden.com", S);
            DrawSegmentTab(c, f, t, l.LoginServerEuRect!.Value, _serverPreset == LoginServerPreset.BitwardenEu, _hoverHit?.Kind == FlyoutHitKind.LoginServerEu, "bitwarden.eu", S);
            DrawSegmentTab(c, f, t, l.LoginServerCustomRect!.Value, _serverPreset == LoginServerPreset.SelfHosted, _hoverHit?.Kind == FlyoutHitKind.LoginServerCustom, "Self-hosted", S);

            if (l.LoginServerUrlRect is { } surl)
            {
                DrawInputBox(c, f, t, surl, _serverUrlInput.AsReadOnlySpan(), "https://vault.yourdomain.com", isMasked: false, focused: _loginFocus == LoginFocusField.ServerUrl, S);
            }

            DrawInputBox(c, f, t, l.LoginEmailRect!.Value, _emailInput.AsReadOnlySpan(), "Email address…", isMasked: false, focused: _loginFocus == LoginFocusField.Email, S);
            DrawInputBox(c, f, t, l.LoginPasswordRect!.Value, _loginPasswordInput.AsReadOnlySpan(), "Master Password…", isMasked: true, focused: _loginFocus == LoginFocusField.Password, S);

            if (l.LoginTwoFactorRect is { } tf)
            {
                string tfPlaceholder = _twoFactorProvider == -1 ? "Email New Device Code…" : "2FA Verification Code…";
                DrawInputBox(c, f, t, tf, _twoFactorInput.AsReadOnlySpan(), tfPlaceholder, isMasked: false, focused: _loginFocus == LoginFocusField.TwoFactor, S);
                if (l.LoginPasteCodeRect is { } pasteR)
                {
                    DrawSmallGlassPill(c, f, t, pasteR, _hoverHit?.Kind == FlyoutHitKind.LoginPasteCode, "Paste", S);
                }
            }

            string submitLabel = _isLoggingIn
                ? "Signing in & syncing…"
                : (_showTwoFactorInput ? "Verify 2FA & Sign In" : "Log In");
            DrawPrimaryGlassPill(c, f, t, l.LoginSubmitRect!.Value, _hoverHit?.Kind == FlyoutHitKind.LoginSubmit, submitLabel, S);

            c.FillRoundedRect(l.LoginUseDemoRect!.Value, S(6), _hoverHit?.Kind == FlyoutHitKind.LoginUseDemo ? t.RowHover : t.SegmentTrack);
            c.DrawText("Demo Vault", f.Micro, t.TextSecondary, l.LoginUseDemoRect.Value, Win32Methods.DT_CENTER);

            if (l.LoginUseKeePassRect is { } kpBtn)
            {
                c.FillRoundedRect(kpBtn, S(6), _hoverHit?.Kind == FlyoutHitKind.LoginUseKeePass ? t.RowHover : t.SegmentTrack);
                c.DrawText("Local .kdbx Vault", f.Micro, t.Accent, kpBtn, Win32Methods.DT_CENTER);
            }

            string hintOrErr = !string.IsNullOrEmpty(_loginError)
                ? _loginError
                : "Tab switches fields · Ctrl+V pastes · Enter logs in";
            c.DrawText(hintOrErr, f.Micro, !string.IsNullOrEmpty(_loginError) ? t.DangerText : t.TextMuted,
                new TrayRect(lc.X + S(12), lc.Bottom - S(26), lc.Width - S(24), S(18)), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
            return;
        }

        if (!_coordinator.IsUnlocked && l.AuthCardRect is { } ac)
        {
            c.FillRoundedRect(ac, S(8), t.CardBg);
            c.StrokeRoundedRect(ac, S(8), 1f, t.Divider);

            bool enroll = NeedsEnrollment();
            var mode = _forceMasterPrompt ? AuthMode.MasterPassword : cfg.AuthMode;
            string title = enroll
                ? "First-Run Key Enrollment"
                : mode switch
                {
                    AuthMode.WindowsHello => "Unlock with Windows Hello",
                    AuthMode.CustomPin => $"Unlock with App PIN ({_coordinator.KeySealer.RemainingPinAttempts} left)",
                    AuthMode.ZeroPromptUnsafe => "Zero-Prompt Unlock (Unsafe)",
                    _ => "Unlock with Master Password"
                };

            c.DrawText(title, f.Title, t.TextPrimary, new TrayRect(ac.X + S(12), ac.Y + S(10), ac.Width - S(24), S(24)), Win32Methods.DT_LEFT);
            string sub = status.KdfParameters is { } kp
                ? $"{status.AccountLabel} · {kp.Type} ({kp.Iterations:N0})"
                : status.AccountLabel;
            c.DrawText(sub, f.Micro, t.TextSecondary, new TrayRect(ac.X + S(12), ac.Y + S(36), ac.Width - S(24), S(18)), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);

            if (l.AuthFallbackKindToggleRect is { } fkt)
            {
                c.FillRoundedRect(fkt, S(5), _hoverHit?.Kind == FlyoutHitKind.AuthFallbackKindToggle ? t.RowHover : t.SegmentTrack);
                string kindLbl = _helloFallbackUsePin
                    ? $"Fallback: App PIN ({_coordinator.KeySealer.RemainingPinAttempts} left) · Switch to Master Pwd"
                    : "Fallback: Master Password · Switch to App PIN";
                c.DrawText(kindLbl, f.Micro, t.TextSecondary, fkt, Win32Methods.DT_CENTER);
            }
            if (l.AuthInputRect is { } inp)
            {
                string ph = mode == AuthMode.WindowsHello
                    ? (_helloFallbackUsePin && _coordinator.KeySealer.HasSealedKeyForMode(AuthMode.CustomPin)
                        ? "Or enter App PIN…"
                        : "Or enter Master Password…")
                    : (enroll || mode == AuthMode.MasterPassword ? "Master Password…" : "Enter App PIN…");
                DrawInputBox(c, f, t, inp, _authPrimaryInput.AsReadOnlySpan(), ph, isMasked: true, focused: !_focusPinField, S);
            }
            if (l.AuthPinInputRect is { } pinInp)
            {
                DrawInputBox(c, f, t, pinInp, _authPinInput.AsReadOnlySpan(), "Set New App PIN (min 4 chars)…", isMasked: true, focused: _focusPinField, S);
            }
            if (l.AuthCtaRect is { } cta)
            {
                string ctaText = enroll
                    ? "Enroll & Unlock"
                    : (mode == AuthMode.WindowsHello
                        ? (_isVerifyingHello ? "Verifying Windows Hello…" : "Verify Windows Hello")
                        : "Unlock Vault");
                DrawPrimaryGlassPill(c, f, t, cta, _hoverHit?.Kind == FlyoutHitKind.AuthUnlockOrEnrollCta, ctaText, S);
            }
            if (l.AuthFallbackSubmitRect is { } fsub)
            {
                string subLbl = _helloFallbackUsePin && _coordinator.KeySealer.HasSealedKeyForMode(AuthMode.CustomPin)
                    ? "Unlock with App PIN"
                    : "Unlock with Master Password";
                c.FillRoundedRect(fsub, S(6), _hoverHit?.Kind == FlyoutHitKind.AuthFallbackSubmitCta ? t.RowHover : t.SegmentTrack);
                c.StrokeRoundedRect(fsub, S(6), 1f, t.Divider);
                c.DrawText(subLbl, f.Small, t.TextPrimary, fsub, Win32Methods.DT_CENTER);
            }
            if (l.AuthAltCtaRect is { } alt)
            {
                c.FillRoundedRect(alt, S(6), _hoverHit?.Kind == FlyoutHitKind.AuthFallbackMasterCta ? t.RowHover : t.SegmentTrack);
                c.DrawText(_forceMasterPrompt ? "Use Configured Auth Mode" : "Use Master Password Instead", f.Micro, t.TextSecondary, alt, Win32Methods.DT_CENTER);
            }
            if (l.AuthSignOutRect is { } so)
            {
                c.FillRoundedRect(so, S(6), _hoverHit?.Kind == FlyoutHitKind.LoginSwitchToSignIn ? t.RowHover : Rgba8.Rgba(0, 0, 0, 0));
                c.DrawText("Sign In with Different Account / Server", f.Micro, t.Accent, so, Win32Methods.DT_CENTER);
            }
            if (!string.IsNullOrEmpty(_authError))
            {
                c.DrawText(_authError, f.Micro, t.DangerText, new TrayRect(ac.X + S(12), ac.Bottom - S(22), ac.Width - S(24), S(16)), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
            }
            return;
        }

        // Unlocked Bitwarden-style Vault View
        if (l.SearchBoxRect is { } sb)
        {
            c.FillRoundedRect(sb, S(8), t.SegmentTrack);
            c.StrokeRoundedRect(sb, S(8), 1f, t.GlassBtnBorder);
            c.DrawText("\uE721", f.IconSm, t.TextMuted, new TrayRect(sb.X + S(10), sb.Y, S(18), sb.Height), Win32Methods.DT_LEFT);

            int textW = sb.Width - S(38) - (l.SearchClearRect.HasValue ? S(26) : 0);
            var txtR = new TrayRect(sb.X + S(30), sb.Y, textW, sb.Height);
            if (_searchInput.Length == 0)
            {
                c.DrawText("Search", f.Body, t.TextMuted, txtR, Win32Methods.DT_LEFT);
            }
            else
            {
                c.DrawText(_searchInput.AsReadOnlySpan(), f.Body, t.TextPrimary, txtR, Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
            }

            if (l.SearchClearRect is { } clr)
            {
                bool clrHov = _hoverHit?.Kind == FlyoutHitKind.SearchClear;
                c.FillRoundedRect(clr, S(4), clrHov ? t.RowHover : t.CardBg);
                c.DrawFluentReveal(clr, S(4), _pointerX, _pointerY, _pointerInside, clrHov, t, _dpi);
                c.DrawCross(clr.X + clr.Width * 0.5f, clr.Y + clr.Height * 0.5f, S(4), 1.4f, t.TextSecondary);
            }
        }

        if (l.FilterBtnRect is { } fb)
        {
            bool activeFilter = _filterMode != VaultFilterMode.All;
            bool fHov = _hoverHit?.Kind == FlyoutHitKind.FilterCycle;
            if (activeFilter)
            {
                c.FillGlassPill(fb, S(8), t.GlassBtnTint, t.GlassBtnEdgeAlpha, t.GlassBtnCenterAlpha, t.GlassBtnBorder.WithAlpha((byte)(t.GlassBtnBorder.A / 3)), t.TopSheen);
            }
            else
            {
                c.FillRoundedRect(fb, S(8), t.CardBg);
                c.StrokeRoundedRect(fb, S(8), 1f, t.Divider.WithAlpha(24));
            }
            c.DrawFluentReveal(fb, S(8), _pointerX, _pointerY, _pointerInside, fHov, t, _dpi);
            c.DrawText("\uE71C", f.IconSm, activeFilter ? t.Accent : t.TextSecondary, fb, Win32Methods.DT_CENTER);
        }

        // Folder Selector Header (replaces "Autofill suggestions" slot)
        if (l.FolderSelectorRect is { } fsr)
        {
            bool hov = _hoverHit?.Kind == FlyoutHitKind.FolderSelectorToggle;
            c.FillRoundedRect(fsr, S(6), t.CardBg);
            c.StrokeRoundedRect(fsr, S(6), 1f, _folderDropdownOpen ? t.GlassBtnBorder : t.Divider.WithAlpha(24));
            c.DrawFluentReveal(fsr, S(6), _pointerX, _pointerY, _pointerInside, hov || _folderDropdownOpen, t, _dpi);
            string filterSuffix = _filterMode switch
            {
                VaultFilterMode.Favorites => " · ★",
                VaultFilterMode.HasTotp => " · 2FA",
                _ => string.Empty
            };
            c.DrawText($"Folders: {_selectedFolderLabel}{filterSuffix}", f.Small, t.TextPrimary,
                new TrayRect(fsr.X + S(10), fsr.Y, fsr.Width - S(64), fsr.Height), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
            string chev = _folderDropdownOpen ? "▴" : "▾";
            c.DrawText($"{_folderOptions.Count}  {chev}", f.Micro, t.TextSecondary,
                new TrayRect(fsr.Right - S(58), fsr.Y, S(48), fsr.Height), Win32Methods.DT_RIGHT);
        }

        // "All items" / selected folder section header
        if (l.AllItemsHeaderRect is { } aih)
        {
            bool hov = _hoverHit?.Kind == FlyoutHitKind.AllItemsToggle;
            c.DrawFluentReveal(aih, S(6), _pointerX, _pointerY, _pointerInside, hov, t, _dpi);
            string secTitle = _selectedFolderId is null ? "All items" : _selectedFolderLabel;
            c.DrawText(secTitle, f.Small, t.TextPrimary, new TrayRect(aih.X + S(4), aih.Y, aih.Width - S(60), aih.Height), Win32Methods.DT_LEFT);
            string chev = _allItemsCollapsed ? "▾" : "▴";
            c.DrawText($"{_filteredItems.Count}  {chev}", f.Micro, t.TextSecondary,
                new TrayRect(aih.Right - S(56), aih.Y, S(52), aih.Height), Win32Methods.DT_RIGHT);
        }

        // Bitwarden-style Item Cards (clipped for sub-item smooth scrolling and collapsible animation)
        if (_allItemsAnim > 0.01f && l.ListViewportRect is { } lv && lv.Height > 0)
        {
            c.ClipRect = lv;
            if (_filteredItems.Count == 0)
            {
                c.DrawText(_searchInput.Length > 0 ? "No matching items." : "No items in this folder.", f.Small, t.TextMuted, lv, Win32Methods.DT_CENTER);
            }

            double totpProg = (30 - (DateTimeOffset.UtcNow.ToUnixTimeSeconds() % 30)) / 30.0;
            foreach (var vc in l.VisibleCards)
            {
                if (vc.ItemIndex >= _filteredItems.Count) break;
                var item = _filteredItems[vc.ItemIndex];
                bool selected = vc.ItemIndex == _selectedCardIdx;
                bool hov = _hoverHit is not null && _hoverHit.Index == vc.ItemIndex;

                c.FillRoundedRect(vc.CardRect, S(9), t.CardBg);
                if (selected)
                {
                    int barW = Math.Max(2, S(3));
                    c.FillRoundedRect(new TrayRect(vc.CardRect.X + S(2), vc.CardRect.Y + S(12), barW, vc.CardRect.Height - S(24)), barW * 0.5f, t.Accent);
                }
                c.DrawFluentReveal(vc.CardRect, S(9), _pointerX, _pointerY, _pointerInside, hov, t, _dpi);

                // Site monogram / avatar badge
                Rgba8 avBg = PickAvatarColor(item.Name, t);
                c.FillRoundedRect(vc.AvatarRect, S(7), avBg);
                string mono = ExtractMonogram(item.Name);
                c.DrawText(mono, f.Avatar, Rgba8.Rgb(255, 255, 255), vc.AvatarRect, Win32Methods.DT_CENTER);

                int rightStop = item.HasTotp ? vc.CopyTotpRect.X : vc.CopyUserRect.X;
                int txtX = vc.AvatarRect.Right + S(10);
                int txtW = Math.Max(S(50), rightStop - txtX - S(6));

                string title = item.Reprompt ? $"{item.Name} 🔒" : item.Name;
                c.DrawText(title, f.Body, item.OrgKeyMissing ? t.TextMuted : t.TextPrimary,
                    new TrayRect(txtX, vc.CardRect.Y + S(8), txtW, S(20)), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
                string subtitle = !string.IsNullOrEmpty(item.Username) ? item.Username : item.PrimaryUri;
                if (!string.IsNullOrEmpty(subtitle))
                {
                    c.DrawText(subtitle, f.Small, t.TextMuted,
                        new TrayRect(txtX, vc.CardRect.Y + S(28), txtW, S(18)), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
                }

                if (!item.OrgKeyMissing)
                {
                    if (item.HasTotp)
                    {
                        bool tHov = _hoverHit?.Kind == FlyoutHitKind.ItemCopyTotp && _hoverHit.Index == vc.ItemIndex;
                        c.DrawFluentReveal(vc.CopyTotpRect, S(5), _pointerX, _pointerY, _pointerInside, tHov, t, _dpi);
                        c.DrawProgressRing(
                            vc.CopyTotpRect.X + vc.CopyTotpRect.Width * 0.5f,
                            vc.CopyTotpRect.Y + vc.CopyTotpRect.Height * 0.5f,
                            S(7), MathF.Max(1.5f, S(2)), totpProg, t.Divider, t.StatusUnlocked);
                    }
                    if (!string.IsNullOrEmpty(item.Username))
                    {
                        bool uHov = _hoverHit?.Kind == FlyoutHitKind.ItemCopyUser && _hoverHit.Index == vc.ItemIndex;
                        c.DrawFluentReveal(vc.CopyUserRect, S(5), _pointerX, _pointerY, _pointerInside, uHov, t, _dpi);
                        c.DrawText("\uE77B", f.IconSm, uHov ? t.TextPrimary : t.TextSecondary, vc.CopyUserRect, Win32Methods.DT_CENTER);
                    }
                    if (item.HasPassword)
                    {
                        bool pHov = _hoverHit?.Kind == FlyoutHitKind.ItemCopyPass && _hoverHit.Index == vc.ItemIndex;
                        c.DrawFluentReveal(vc.CopyPassRect, S(5), _pointerX, _pointerY, _pointerInside, pHov, t, _dpi);
                        c.DrawText("\uE8C8", f.IconSm, pHov ? t.Accent : t.TextSecondary, vc.CopyPassRect, Win32Methods.DT_CENTER);
                    }
                    bool mHov = _hoverHit?.Kind == FlyoutHitKind.ItemMoreMenu && _hoverHit.Index == vc.ItemIndex;
                    c.DrawFluentReveal(vc.MoreRect, S(5), _pointerX, _pointerY, _pointerInside, mHov, t, _dpi);
                    c.DrawVerticalDots(
                        vc.MoreRect.X + vc.MoreRect.Width * 0.5f,
                        vc.MoreRect.Y + vc.MoreRect.Height * 0.5f,
                        S(4), MathF.Max(1.2f, S(1) * 1.2f), t.TextSecondary);
                }
            }
            c.ClipRect = null;
        }

        // Floating circular '+' FAB
        if (l.AddItemFabRect is { } fab)
        {
            bool fabHov = _hoverHit?.Kind == FlyoutHitKind.AddItemFab;
            float fcx = fab.X + fab.Width * 0.5f;
            float fcy = fab.Y + fab.Height * 0.5f;
            float fr = fab.Width * 0.5f;
            c.FillCircle(fcx, fcy, fr, fabHov ? t.Accent : t.Accent.WithAlpha(225));
            c.DrawFluentReveal(fab, fr, _pointerX, _pointerY, _pointerInside, fabHov, t, _dpi);
            c.DrawPlus(fcx, fcy, S(8), MathF.Max(1.8f, S(2)), Rgba8.Rgb(16, 20, 28));
        }

        // Floating Scrollable Folder Dropdown overlay (smoothly animated + clipped)
        if ((_folderDropdownOpen || _folderDropdownAnim > 0.01f) && l.FolderDropdownRect is { } fdr && fdr.Height > 4)
        {
            c.FillRoundedRect(fdr, S(8), t.DrawerBg.WithAlpha((byte)(t.IsLight ? 248 : 242)));
            c.StrokeRoundedRect(fdr, S(8), 1f, t.DrawerBorder);

            var ddListClip = l.FolderListViewportRect ?? fdr;
            c.ClipRect = ddListClip;
            foreach (var (rect, optIdx) in l.FolderDropdownRows)
            {
                if (optIdx >= _folderOptions.Count) break;
                var opt = _folderOptions[optIdx];
                bool selected = string.Equals(opt.FolderId, _selectedFolderId, StringComparison.Ordinal);
                bool hov = _hoverHit?.Kind == FlyoutHitKind.FolderOption && _hoverHit.Index == optIdx;
                if (selected)
                {
                    c.FillRoundedRect(rect, S(6), t.CardBg);
                    c.StrokeRoundedRect(rect, S(6), 1f, t.GlassBtnBorder.WithAlpha((byte)(t.GlassBtnBorder.A / 2)));
                }
                c.DrawFluentReveal(rect, S(6), _pointerX, _pointerY, _pointerInside, hov, t, _dpi);
                c.DrawText(opt.Name, f.Small, selected ? t.Accent : t.TextPrimary,
                    new TrayRect(rect.X + S(10), rect.Y, rect.Width - S(52), rect.Height), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
                c.DrawText(opt.Count.ToString(), f.Micro, t.TextMuted,
                    new TrayRect(rect.Right - S(42), rect.Y, S(34), rect.Height), Win32Methods.DT_RIGHT);
            }

            foreach (var (rRect, optIdx) in l.FolderRenameRects)
            {
                bool rHov = _hoverHit?.Kind == FlyoutHitKind.FolderRenamePill && _hoverHit.Index == optIdx;
                c.DrawFluentReveal(rRect, S(5), _pointerX, _pointerY, _pointerInside, rHov, t, _dpi);
                c.DrawText("\uE70F", f.IconSm, rHov ? t.Accent : t.TextSecondary, rRect, Win32Methods.DT_CENTER);
            }
            c.ClipRect = null;

            c.ClipRect = fdr;
            if (l.FolderCreateRowRect is { } fcr)
            {
                c.DrawHLine(fdr.X + S(6), fdr.Right - S(6), fcr.Y - S(3), t.Divider);
                bool cHov = _hoverHit?.Kind == FlyoutHitKind.FolderCreateRow;
                c.DrawFluentReveal(fcr, S(6), _pointerX, _pointerY, _pointerInside, cHov, t, _dpi);
                c.DrawText("+ New Folder", f.Small, t.Accent, new TrayRect(fcr.X + S(10), fcr.Y, fcr.Width - S(20), fcr.Height), Win32Methods.DT_LEFT);
            }

            if (l.FolderScrollbarThumbRect is { } thumbR && l.FolderScrollbarTrackRect is { } trackR)
            {
                var trackVisual = new TrayRect(thumbR.X, trackR.Y, thumbR.Width, trackR.Height);
                c.FillRoundedRect(trackVisual, thumbR.Width * 0.5f, t.Divider);
                c.FillRoundedRect(thumbR, thumbR.Width * 0.5f, t.ScrollbarThumb);
            }
            c.ClipRect = null;
        }

        // Auto-Type target preview banner above bottom nav
        if (l.AutoTypeBannerRect is { } atb)
        {
            var target = _coordinator.CapturedAutoTypeTarget;
            string msg = target is null
                ? "Auto-Type -> No target window"
                : target.IsElevated
                    ? $"Auto-Type -> {target.ProcessName} [Elevated -> Clipboard]"
                    : $"Auto-Type -> {target.ProcessName} (Ctrl+Shift+Enter)";
            Rgba8 col = target is { IsElevated: true } ? t.Accent : t.TextMuted;
            c.DrawText(msg, f.Micro, col, atb, Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
        }

        // More Actions Sheet overlay (smooth slide-up + scrim fade)
        if ((_moreSheetItem is not null || _moreSheetAnim > 0.01f) && l.MoreSheetRect is { } msr)
        {
            byte scrimAlpha = (byte)Math.Clamp((int)MathF.Round(t.DrawerScrim.A * Math.Clamp(_moreSheetAnim, 0f, 1f)), 0, 255);
            c.FillRoundedRect(l.ContentRect, S(8), t.DrawerScrim.WithAlpha(scrimAlpha));
            c.FillRoundedRect(msr, S(9), t.DrawerBg);
            c.StrokeRoundedRect(msr, S(9), 1f, t.DrawerBorder);

            c.ClipRect = msr;
            foreach (var (kind, label, rect) in l.MoreSheetRows)
            {
                bool hov = _hoverHit?.Kind == kind;
                c.DrawFluentReveal(rect, S(6), _pointerX, _pointerY, _pointerInside, hov, t, _dpi);
                string text = kind == FlyoutHitKind.MoreActionDelete && _deleteConfirmArmed
                    ? "Confirm Delete?"
                    : label;
                Rgba8 col = kind switch
                {
                    FlyoutHitKind.MoreActionClose => t.TextSecondary,
                    FlyoutHitKind.MoreActionDelete => t.DangerText,
                    FlyoutHitKind.MoreActionAutoType or FlyoutHitKind.MoreActionAutoTypePass => t.Accent,
                    _ => t.TextPrimary
                };
                c.DrawText(text, f.Small, col,
                    new TrayRect(rect.X + S(12), rect.Y, rect.Width - S(24), rect.Height), Win32Methods.DT_LEFT);
            }
            c.ClipRect = null;
        }

        // External Sync Conflict Resolution Overlay
        if (l.ConflictCardRect is { } ccr)
        {
            c.FillRoundedRect(l.ContentRect, S(8), t.DrawerScrim);
            c.FillRoundedRect(ccr, S(9), t.DrawerBg);
            c.StrokeRoundedRect(ccr, S(9), 1.5f, t.DangerText);
            c.DrawText("External .kdbx Change Detected", f.Title, t.DangerText,
                new TrayRect(ccr.X + S(14), ccr.Y + S(12), ccr.Width - S(28), S(24)), Win32Methods.DT_LEFT);
            c.DrawText("Syncthing / Nextcloud / another device updated the file.", f.Micro, t.TextSecondary,
                new TrayRect(ccr.X + S(14), ccr.Y + S(38), ccr.Width - S(28), S(20)), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
            c.DrawText("Choose how to resolve before continuing:", f.Micro, t.TextMuted,
                new TrayRect(ccr.X + S(14), ccr.Y + S(56), ccr.Width - S(28), S(18)), Win32Methods.DT_LEFT);

            if (l.ConflictReloadRect is { } crR)
            {
                DrawPrimaryGlassPill(c, f, t, crR, _hoverHit?.Kind == FlyoutHitKind.ConflictReload, "Reload External Changes", S);
            }
            if (l.ConflictSaveCopyRect is { } csR)
            {
                c.FillRoundedRect(csR, S(7), _hoverHit?.Kind == FlyoutHitKind.ConflictSaveCopy ? t.RowHover : t.CardBg);
                c.StrokeRoundedRect(csR, S(7), 1f, t.Divider);
                c.DrawText("Save Local Copy (.conflict.kdbx)", f.Small, t.TextPrimary, csR, Win32Methods.DT_CENTER);
            }
            if (l.ConflictOverwriteRect is { } coR)
            {
                c.FillRoundedRect(coR, S(7), _hoverHit?.Kind == FlyoutHitKind.ConflictOverwrite ? t.DangerHoverBg : t.CardBg);
                c.StrokeRoundedRect(coR, S(7), 1f, t.DangerText.WithAlpha(160));
                c.DrawText("Overwrite External File", f.Small, t.DangerText, coR, Win32Methods.DT_CENTER);
            }
        }
    }

    private void RenderGeneratorView(
        FrostedCanvas c,
        FontSet f,
        VaultTheme t,
        MainFlyoutLayout l,
        VaultConfig cfg,
        Func<int, int> S)
    {
        if (l.GenSubTrackRect is { } trk)
        {
            c.FillRoundedRect(trk, S(7), t.SegmentTrack);
            DrawSegmentTab(c, f, t, l.GenSubPwdRect!.Value, _genTab == GeneratorSubTab.Password, _hoverHit?.Kind == FlyoutHitKind.GenSubPassword, "Password", S);
            DrawSegmentTab(c, f, t, l.GenSubPhraseRect!.Value, _genTab == GeneratorSubTab.Passphrase, _hoverHit?.Kind == FlyoutHitKind.GenSubPassphrase, "Passphrase", S);
            DrawSegmentTab(c, f, t, l.GenSubTotpRect!.Value, _genTab == GeneratorSubTab.Totp, _hoverHit?.Kind == FlyoutHitKind.GenSubTotp, "TOTP", S);
        }

        if (l.GenOutputCardRect is { } outCard)
        {
            c.FillRoundedRect(outCard, S(8), t.CardBg);
            c.StrokeRoundedRect(outCard, S(8), 1f, t.Divider);

            if (_genTab == GeneratorSubTab.Totp)
            {
                Span<char> codeChars = stackalloc char[8];
                int codeLen = 0;
                int rem = 30;
                double prog = 1.0;
                string errText = string.Empty;

                if (TotpGenerator.TryParseInput(_totpInput.AsReadOnlySpan(), out var seedBuf, out var parsedParams, out string pErr) && seedBuf is not null)
                {
                    using (seedBuf)
                    {
                        var effParams = _totpInput.AsReadOnlySpan().Contains("://", StringComparison.Ordinal)
                            ? parsedParams
                            : parsedParams with { Algorithm = _totpAlg, Digits = _totpDigits };
                        codeLen = TotpGenerator.ComputeCode(seedBuf.AsReadOnlySpan(), effParams, DateTimeOffset.UtcNow, codeChars, out rem, out prog);
                    }
                }
                else
                {
                    errText = pErr;
                }

                if (codeLen > 0)
                {
                    c.DrawText(codeChars[..codeLen], f.TitleLg, t.StatusUnlocked,
                        new TrayRect(outCard.X + S(12), outCard.Y + S(6), outCard.Width - S(58), S(30)), Win32Methods.DT_LEFT);
                    c.DrawProgressRing(outCard.Right - S(24), outCard.Y + S(22), S(10), S(2), prog, t.Divider, t.StatusUnlocked);
                    c.DrawText($"{rem}s", f.Micro, t.TextSecondary, new TrayRect(outCard.Right - S(42), outCard.Y + S(36), S(36), S(16)), Win32Methods.DT_CENTER);
                }
                else
                {
                    c.DrawText(errText, f.Micro, t.DangerText, new TrayRect(outCard.X + S(12), outCard.Y + S(10), outCard.Width - S(24), S(24)), Win32Methods.DT_LEFT);
                }

                c.DrawText(_totpInput.AsReadOnlySpan(), f.Micro, t.TextMuted,
                    new TrayRect(outCard.X + S(12), outCard.Bottom - S(24), outCard.Width - S(24), S(18)), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(codeChars));
            }
            else
            {
                if (_genSecretPreview is not null)
                {
                    c.DrawText(_genSecretPreview.AsReadOnlyCharSpan(), f.Mono, t.TextPrimary,
                        new TrayRect(outCard.X + S(12), outCard.Y + S(8), outCard.Width - S(24), S(36)), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
                }
                string entLabel = $"Entropy: {_genEntropyBits:F0} bits ({(_genEntropyBits >= 80 ? "Strong" : _genEntropyBits >= 60 ? "Good" : "Fair")})";
                c.DrawText(entLabel, f.Micro, _genEntropyBits >= 80 ? t.StatusUnlocked : t.TextSecondary,
                    new TrayRect(outCard.X + S(12), outCard.Bottom - S(24), outCard.Width - S(24), S(18)), Win32Methods.DT_LEFT);
            }
        }

        if (l.GenRegenRect is { } regenR && l.GenCopyRect is { } copyR)
        {
            DrawPrimaryGlassPill(c, f, t, regenR, _hoverHit?.Kind == FlyoutHitKind.GenRegenerate, _genTab == GeneratorSubTab.Totp ? "Clear Seed" : "Regenerate", S);
            DrawPrimaryGlassPill(c, f, t, copyR, _hoverHit?.Kind == FlyoutHitKind.GenCopy, "Copy Secret", S);
        }

        foreach (var (kind, label, _, _, rect, minusR, plusR) in l.GenControls)
        {
            bool hov = _hoverHit?.Kind == kind;
            if (minusR is { } mr && plusR is { } pr)
            {
                c.FillRoundedRect(rect, S(6), t.CardBg);
                c.DrawText(label, f.Small, t.TextPrimary, new TrayRect(rect.X + S(10), rect.Y, S(130), rect.Height), Win32Methods.DT_LEFT);
                DrawSmallGlassPill(c, f, t, mr, _hoverHit?.Kind == kind, "−", S);
                string val = kind == FlyoutHitKind.GenPwdLenMinus ? $"{cfg.GenPasswordLength}" : $"{cfg.GenPassphraseWords}";
                c.DrawText(val, f.Small, t.TextPrimary, new TrayRect(mr.Right, rect.Y, pr.X - mr.Right, rect.Height), Win32Methods.DT_CENTER);
                DrawSmallGlassPill(c, f, t, pr, _hoverHit?.Kind == FlyoutHitKind.GenPwdLenPlus || _hoverHit?.Kind == FlyoutHitKind.GenPhraseWordsPlus, "+", S);
            }
            else
            {
                if (hov) c.FillRoundedRect(rect, S(6), t.RowHover);
                c.DrawText(label, f.Small, t.TextPrimary, new TrayRect(rect.X + S(10), rect.Y, rect.Width - S(90), rect.Height), Win32Methods.DT_LEFT);

                if (kind is FlyoutHitKind.GenPhraseSepCycle or FlyoutHitKind.GenTotpAlgCycle or FlyoutHitKind.GenTotpDigitsToggle)
                {
                    string pillVal = kind switch
                    {
                        FlyoutHitKind.GenPhraseSepCycle => cfg.GenPassphraseSeparator == ' ' ? "Space" : cfg.GenPassphraseSeparator.ToString(),
                        FlyoutHitKind.GenTotpAlgCycle => _totpAlg.ToString().ToUpperInvariant(),
                        FlyoutHitKind.GenTotpDigitsToggle => $"{_totpDigits} digits",
                        _ => string.Empty
                    };
                    var vp = new TrayRect(rect.Right - S(72), rect.Y + S(4), S(64), rect.Height - S(8));
                    c.FillRoundedRect(vp, S(5), t.SegmentTrack);
                    c.DrawText(pillVal, f.Micro, t.TextPrimary, vp, Win32Methods.DT_CENTER);
                }
                else
                {
                    bool on = kind switch
                    {
                        FlyoutHitKind.GenToggleUpper => cfg.GenIncludeUpper,
                        FlyoutHitKind.GenToggleLower => cfg.GenIncludeLower,
                        FlyoutHitKind.GenToggleDigits => cfg.GenIncludeDigits,
                        FlyoutHitKind.GenToggleSymbols => cfg.GenIncludeSymbols,
                        FlyoutHitKind.GenToggleAmbiguous => cfg.GenExcludeAmbiguous,
                        FlyoutHitKind.GenPhraseCapToggle => cfg.GenPassphraseCapitalize,
                        FlyoutHitKind.GenPhraseNumToggle => cfg.GenPassphraseIncludeNumber,
                        _ => false
                    };
                    var sw = new TrayRect(rect.Right - S(42), rect.Y + (rect.Height - S(17)) / 2, S(34), S(17));
                    c.DrawToggleSwitch(sw, on, t);
                }
            }
        }
    }

    private void RenderSettingsView(
        FrostedCanvas c,
        FontSet f,
        VaultTheme t,
        MainFlyoutLayout l,
        VaultConfig cfg,
        VaultProviderStatus status,
        Func<int, int> S)
    {
        c.ClipRect = l.ContentRect;
        foreach (var (kind, label, _, _, rect) in l.SettingsRows)
        {
            bool hov = _hoverHit?.Kind == kind;
            c.DrawFluentReveal(rect, S(6), _pointerX, _pointerY, _pointerInside, hov, t, _dpi);
            c.DrawText(label, f.Small, t.TextPrimary, new TrayRect(rect.X + S(10), rect.Y, rect.Width - S(130), rect.Height), Win32Methods.DT_LEFT);

            if (kind is FlyoutHitKind.SetHelloFallbackToggle or FlyoutHitKind.SetStartWithWinToggle or FlyoutHitKind.SetIncludeNotesToggle or FlyoutHitKind.SetLanSelfSignedTlsToggle or FlyoutHitKind.SetKeePassRecycleBinToggle)
            {
                bool on = kind switch
                {
                    FlyoutHitKind.SetHelloFallbackToggle => cfg.AllowWindowsHelloDpapiFallback,
                    FlyoutHitKind.SetStartWithWinToggle => cfg.StartWithWindows,
                    FlyoutHitKind.SetIncludeNotesToggle => cfg.IncludeSecureNotes,
                    FlyoutHitKind.SetLanSelfSignedTlsToggle => cfg.TrustSelfSignedLanCert,
                    FlyoutHitKind.SetKeePassRecycleBinToggle => cfg.KeePassIncludeRecycleBin,
                    _ => false
                };
                var sw = new TrayRect(rect.Right - S(42), rect.Y + (rect.Height - S(17)) / 2, S(34), S(17));
                c.DrawToggleSwitch(sw, on, t);
            }
            else
            {
                var prof = _coordinator.GetActiveProfile();
                string val = kind switch
                {
                    FlyoutHitKind.SetProfileSwitchCycle => $"{prof.Name} ({VaultCoordinator.FormatProviderBadge(prof.ProviderKind)})",
                    FlyoutHitKind.SetAddLocalKeePassProfile => "+ Create",
                    FlyoutHitKind.SetAddBitwardenProfile => "+ Create",
                    FlyoutHitKind.SetProviderCycle => cfg.ActiveProvider switch
                    {
                        VaultProviderKind.Mock => "Demo Vault",
                        VaultProviderKind.KeePass => "KeePass (.kdbx)",
                        _ => "Bitwarden"
                    },
                    FlyoutHitKind.SetKeePassFilePick => string.IsNullOrWhiteSpace(cfg.KeePassDatabasePath) ? "local.kdbx" : Path.GetFileName(cfg.KeePassDatabasePath),
                    FlyoutHitKind.SetKeePassKeyFilePick => string.IsNullOrWhiteSpace(cfg.KeePassKeyFilePath) ? "None (Click)" : Path.GetFileName(cfg.KeePassKeyFilePath),
                    FlyoutHitKind.SetSyncNow => _coordinator.IsSyncing ? "Syncing…" : _coordinator.FormatLastSyncedRelative(),
                    FlyoutHitKind.SetSyncEngineCycle => cfg.UseBwCliFallbackSync ? "bw CLI" : "Native REST",
                    FlyoutHitKind.SetSignInOrOut => status.IsConfigured ? "Sign Out" : "Sign In",
                    FlyoutHitKind.SetAutoTypeModeCycle => cfg.AutoTypeInjectionMode == AutoTypeInjectionMode.ScanCodeFallback ? "Scan-Code" : "Unicode",
                    FlyoutHitKind.SetAutoTypeSeqCycle => cfg.AutoTypeSequence == AutoTypeSequenceParser.PasswordEnterSequence
                        ? "Pwd+Enter"
                        : (cfg.AutoTypeSequence == AutoTypeSequenceParser.PasswordOnlySequence ? "Pwd Only" : "User+Pwd"),
                    FlyoutHitKind.SetAuthModeCycle => cfg.AuthMode switch
                    {
                        AuthMode.WindowsHello => "Windows Hello",
                        AuthMode.CustomPin => "App PIN",
                        AuthMode.MasterPassword => "Master Pwd",
                        _ => "Zero-Prompt (!)"
                    },
                    FlyoutHitKind.SetReenrollStart => _coordinator.KeySealer.HasSealedKeyForMode(cfg.AuthMode) ? "Sealed" : "Not Enrolled",
                    FlyoutHitKind.SetRetentionCycle => _coordinator.FormatRetentionShortLabel(),
                    FlyoutHitKind.SetClipboardDurationCycle => $"{cfg.ClipboardAutoClearSeconds}s",
                    FlyoutHitKind.SetUiGraceCycle => _coordinator.FormatUiGraceLabel(),
                    FlyoutHitKind.SetHotkeyCycle => cfg.GlobalHotkey,
                    FlyoutHitKind.SetThemeCycle => cfg.Theme.ToString(),
                    FlyoutHitKind.SetCreateShortcuts => _coordinator.GetShortcutStatus() is { StartMenuExists: true, DesktopExists: true } ? "Added" : "Add Shortcuts",
                    FlyoutHitKind.SetOpenConfigFolder => "Open…",
                    _ => string.Empty
                };

                var vp = new TrayRect(rect.Right - S(116), rect.Y + S(3), S(108), rect.Height - S(6));
                c.FillRoundedRect(vp, S(5), t.SegmentTrack);
                c.StrokeRoundedRect(vp, S(5), 1f, t.Divider);
                Rgba8 valCol = kind == FlyoutHitKind.SetAuthModeCycle && cfg.AuthMode == AuthMode.ZeroPromptUnsafe
                    ? t.DangerText
                    : (kind == FlyoutHitKind.SetSignInOrOut && status.IsConfigured
                        ? t.DangerText
                        : (kind == FlyoutHitKind.SetCreateShortcuts
                            ? (_coordinator.GetShortcutStatus() is { StartMenuExists: true, DesktopExists: true } ? t.StatusUnlocked : t.Accent)
                            : t.TextSecondary));
                c.DrawText(val, f.Micro, valCol, new TrayRect(vp.X + S(4), vp.Y, vp.Width - S(8), vp.Height), Win32Methods.DT_CENTER | Win32Methods.DT_END_ELLIPSIS);
            }
        }
        c.ClipRect = null;
    }

    private void DrawIconTile(FrostedCanvas c, FontSet f, VaultTheme t, TrayRect r, bool hovered, string glyph, Rgba8 iconCol, Func<int, int> S)
    {
        c.DrawFluentReveal(r, S(6), _pointerX, _pointerY, _pointerInside, hovered, t, _dpi);
        c.DrawText(glyph, f.IconSm, iconCol, r, Win32Methods.DT_CENTER);
    }

    private void DrawBottomNavTab(FrostedCanvas c, FontSet f, VaultTheme t, TrayRect r, bool active, bool hovered, string glyph, string label, Func<int, int> S)
    {
        var pillRect = new TrayRect(r.X + S(6), r.Y + S(4), r.Width - S(12), r.Height - S(8));
        if (active)
        {
            c.FillRoundedRect(pillRect, S(7), t.CardBg);
            c.DrawHLine(r.X + S(22), r.Right - S(22), r.Y + S(1), t.Accent);
        }
        c.DrawFluentReveal(pillRect, S(7), _pointerX, _pointerY, _pointerInside, hovered, t, _dpi);

        Rgba8 col = active ? t.Accent : (hovered ? t.TextPrimary : t.TextSecondary);
        c.DrawText(glyph, f.IconMd, col, new TrayRect(r.X, r.Y + S(7), r.Width, S(20)), Win32Methods.DT_CENTER);
        c.DrawText(label, f.Micro, col, new TrayRect(r.X, r.Y + S(29), r.Width, S(18)), Win32Methods.DT_CENTER);
    }

    private void DrawSegmentTab(FrostedCanvas c, FontSet f, VaultTheme t, TrayRect r, bool active, bool hovered, string title, Func<int, int> S)
    {
        if (active)
        {
            c.FillGlassPill(r, S(6), t.GlassBtnTint, t.GlassBtnEdgeAlpha, t.GlassBtnCenterAlpha, t.SegmentSelectedBorder, t.TopSheen);
        }
        c.DrawFluentReveal(r, S(6), _pointerX, _pointerY, _pointerInside, hovered, t, _dpi);
        c.DrawText(title, f.Micro, active ? t.TextPrimary : t.TextSecondary, r, Win32Methods.DT_CENTER);
    }

    private void DrawPrimaryGlassPill(FrostedCanvas c, FontSet f, VaultTheme t, TrayRect r, bool hovered, string title, Func<int, int> S)
    {
        c.FillGlassPill(
            r, S(7), t.GlassBtnTint,
            hovered ? t.GlassBtnHoverEdgeAlpha : t.GlassBtnEdgeAlpha,
            hovered ? t.GlassBtnHoverCenterAlpha : t.GlassBtnCenterAlpha,
            t.GlassBtnBorder.WithAlpha((byte)(t.GlassBtnBorder.A / 3)), t.TopSheen);
        c.DrawFluentReveal(r, S(7), _pointerX, _pointerY, _pointerInside, hovered, t, _dpi);
        c.DrawText(title, f.Small, t.TextPrimary, r, Win32Methods.DT_CENTER);
    }

    private void DrawSmallGlassPill(FrostedCanvas c, FontSet f, VaultTheme t, TrayRect r, bool hovered, string title, Func<int, int> S)
    {
        c.FillGlassPill(
            r, S(5), t.GlassBtnTint,
            hovered ? t.GlassBtnHoverEdgeAlpha : t.GlassBtnEdgeAlpha,
            hovered ? t.GlassBtnHoverCenterAlpha : t.GlassBtnCenterAlpha,
            t.GlassBtnBorder.WithAlpha((byte)(t.GlassBtnBorder.A / 3)), t.TopSheen);
        c.DrawFluentReveal(r, S(5), _pointerX, _pointerY, _pointerInside, hovered, t, _dpi);
        c.DrawText(title, f.Micro, t.TextPrimary, r, Win32Methods.DT_CENTER);
    }

    private static void DrawInputBox(
        FrostedCanvas c,
        FontSet f,
        VaultTheme t,
        TrayRect r,
        ReadOnlySpan<char> text,
        string placeholder,
        bool isMasked,
        bool focused,
        Func<int, int> S)
    {
        c.FillRoundedRect(r, S(7), t.SegmentTrack);
        c.StrokeRoundedRect(r, S(7), 1f, focused ? t.Accent : t.Divider);
        var txtR = new TrayRect(r.X + S(10), r.Y, r.Width - S(20), r.Height);
        if (text.IsEmpty)
        {
            c.DrawText(placeholder, f.Small, t.TextMuted, txtR, Win32Methods.DT_LEFT);
        }
        else if (isMasked)
        {
            int dots = Math.Min(text.Length, 32);
            Span<char> mask = stackalloc char[dots];
            mask.Fill('•');
            c.DrawText(mask, f.Body, t.TextPrimary, txtR, Win32Methods.DT_LEFT);
        }
        else
        {
            c.DrawText(text, f.Small, t.TextPrimary, txtR, Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
        }

        if (focused && text.IsEmpty)
        {
            c.DrawVLine(r.X + S(10), r.Y + S(9), r.Bottom - S(9), t.Accent);
        }
    }

    private static string ExtractInitials(string emailOrLabel)
    {
        if (string.IsNullOrWhiteSpace(emailOrLabel)) return "KV";
        string clean = emailOrLabel.Trim();
        if (clean.Length >= 2) return clean[..2].ToUpperInvariant();
        return clean.ToUpperInvariant();
    }

    private static string ExtractMonogram(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "?";
        foreach (char ch in name)
        {
            if (char.IsLetterOrDigit(ch)) return char.ToUpperInvariant(ch).ToString();
        }
        return "?";
    }

    private static Rgba8 PickAvatarColor(string name, VaultTheme t)
    {
        uint h = 2166136261u;
        foreach (char ch in name) h = (h ^ ch) * 16777619u;
        return (h % 5) switch
        {
            0 => Rgba8.Rgba(44, 108, 196, 220),
            1 => Rgba8.Rgba(34, 146, 164, 220),
            2 => Rgba8.Rgba(122, 86, 186, 220),
            3 => Rgba8.Rgba(190, 96, 54, 220),
            _ => t.Accent.WithAlpha(210)
        };
    }

    private void UpdateCloseHoverTarget()
    {
        SyncAnimationTargetsAndSchedule();
    }

    private void SyncAnimationTargetsAndSchedule()
    {
        _closeHoverTarget = _hoverHit?.Kind == FlyoutHitKind.BottomClose ? 1f : 0f;
        _folderDropdownTarget = _folderDropdownOpen ? 1f : 0f;
        _allItemsTarget = _allItemsCollapsed ? 0f : 1f;
        _moreSheetTarget = _moreSheetItem is not null ? 1f : 0f;

        if (HasPendingAnimations() && _hwnd != 0 && !_animTimerRunning)
        {
            _lastAnimTick = Environment.TickCount64;
            _animTimerRunning = Win32Methods.SetTimer(_hwnd, TimerAnimId, 16, 0) != 0;
        }
    }

    private bool HasPendingAnimations() =>
        MathF.Abs(_closeHoverProgress - _closeHoverTarget) >= 0.005f ||
        MathF.Abs(_folderDropdownAnim - _folderDropdownTarget) >= 0.005f ||
        MathF.Abs(_allItemsAnim - _allItemsTarget) >= 0.005f ||
        MathF.Abs(_moreSheetAnim - _moreSheetTarget) >= 0.005f ||
        MathF.Abs(_scrollPx - _targetScrollPx) >= 0.5f ||
        MathF.Abs(_folderScrollPx - _targetFolderScrollPx) >= 0.5f ||
        MathF.Abs(_settingsScrollPx - _targetSettingsScrollPx) >= 0.5f;

    private static float StepToward(float current, float target, float factor, float snapEpsilon)
    {
        float diff = target - current;
        if (MathF.Abs(diff) <= snapEpsilon) return target;
        return current + diff * factor;
    }

    private void StepAnimations()
    {
        long now = Environment.TickCount64;
        float dtMs = Math.Clamp(now - _lastAnimTick, 1, 100);
        _lastAnimTick = now;

        _closeHoverTarget = _hoverHit?.Kind == FlyoutHitKind.BottomClose ? 1f : 0f;
        _folderDropdownTarget = _folderDropdownOpen ? 1f : 0f;
        _allItemsTarget = _allItemsCollapsed ? 0f : 1f;
        _moreSheetTarget = _moreSheetItem is not null ? 1f : 0f;

        float step = dtMs / 240f;
        if (_closeHoverProgress < _closeHoverTarget)
        {
            _closeHoverProgress = MathF.Min(_closeHoverTarget, _closeHoverProgress + step);
        }
        else if (_closeHoverProgress > _closeHoverTarget)
        {
            _closeHoverProgress = MathF.Max(_closeHoverTarget, _closeHoverProgress - step);
        }
        if (MathF.Abs(_closeHoverProgress - _closeHoverTarget) < 0.005f)
        {
            _closeHoverProgress = _closeHoverTarget;
        }

        float animFactor = 1f - MathF.Exp(-dtMs / 48f);
        float scrollFactor = 1f - MathF.Exp(-dtMs / 42f);

        float nextFolderAnim = StepToward(_folderDropdownAnim, _folderDropdownTarget, animFactor, 0.005f);
        float nextAllAnim = StepToward(_allItemsAnim, _allItemsTarget, animFactor, 0.005f);
        float nextMoreAnim = StepToward(_moreSheetAnim, _moreSheetTarget, animFactor, 0.005f);
        float nextScroll = StepToward(_scrollPx, _targetScrollPx, scrollFactor, 0.5f);
        float nextFolderScroll = StepToward(_folderScrollPx, _targetFolderScrollPx, scrollFactor, 0.5f);
        float nextSettingsScroll = StepToward(_settingsScrollPx, _targetSettingsScrollPx, scrollFactor, 0.5f);

        bool layoutChanged =
            MathF.Abs(nextFolderAnim - _folderDropdownAnim) > 0.0001f ||
            MathF.Abs(nextAllAnim - _allItemsAnim) > 0.0001f ||
            MathF.Abs(nextMoreAnim - _moreSheetAnim) > 0.0001f ||
            MathF.Abs(nextScroll - _scrollPx) > 0.01f ||
            MathF.Abs(nextFolderScroll - _folderScrollPx) > 0.01f ||
            MathF.Abs(nextSettingsScroll - _settingsScrollPx) > 0.01f;

        _folderDropdownAnim = nextFolderAnim;
        _allItemsAnim = nextAllAnim;
        _moreSheetAnim = nextMoreAnim;
        _scrollPx = nextScroll;
        _folderScrollPx = nextFolderScroll;
        _settingsScrollPx = nextSettingsScroll;

        if (layoutChanged)
        {
            RebuildLayout();
            _targetScrollPx = Math.Clamp(_targetScrollPx, 0f, _layout.MaxScrollPx);
            _targetFolderScrollPx = Math.Clamp(_targetFolderScrollPx, 0f, _layout.MaxFolderScrollPx);
            _targetSettingsScrollPx = Math.Clamp(_targetSettingsScrollPx, 0f, _layout.MaxSettingsScrollPx);
        }

        if (!HasPendingAnimations())
        {
            if (_animTimerRunning && _hwnd != 0)
            {
                _ = Win32Methods.KillTimer(_hwnd, TimerAnimId);
                _animTimerRunning = false;
            }
        }
    }

    private void ExecuteHit(FlyoutHitRegion hit)
    {
        switch (hit.Kind)
        {
            case FlyoutHitKind.BottomClose:
                Dismiss();
                return;

            case FlyoutHitKind.TabVault:
                _activeTab = MainFlyoutTab.Vault;
                _folderDropdownOpen = false;
                _moreSheetItem = null;
                SyncAnimationTargetsAndSchedule();
                break;
            case FlyoutHitKind.TabGenerator:
                _activeTab = MainFlyoutTab.Generator;
                _folderDropdownOpen = false;
                _moreSheetItem = null;
                SyncAnimationTargetsAndSchedule();
                break;
            case FlyoutHitKind.TabSettings:
                _activeTab = MainFlyoutTab.Settings;
                _folderDropdownOpen = false;
                _moreSheetItem = null;
                SyncAnimationTargetsAndSchedule();
                break;

            case FlyoutHitKind.HeaderSync:
            case FlyoutHitKind.SetSyncNow:
                _ = _coordinator.TriggerSyncAsync();
                break;

            case FlyoutHitKind.HeaderLock:
                _coordinator.LockNow();
                _forceMasterPrompt = false;
                _folderDropdownOpen = false;
                _moreSheetItem = null;
                SyncAnimationTargetsAndSchedule();
                break;

            case FlyoutHitKind.HeaderAvatar:
                _activeTab = MainFlyoutTab.Settings;
                _folderDropdownOpen = false;
                SyncAnimationTargetsAndSchedule();
                break;

            // Sign-in form interactions
            case FlyoutHitKind.LoginServerUs:
                _serverPreset = LoginServerPreset.BitwardenUs;
                break;
            case FlyoutHitKind.LoginServerEu:
                _serverPreset = LoginServerPreset.BitwardenEu;
                break;
            case FlyoutHitKind.LoginServerCustom:
                _serverPreset = LoginServerPreset.SelfHosted;
                _loginFocus = LoginFocusField.ServerUrl;
                break;
            case FlyoutHitKind.LoginServerUrlInput:
                _loginFocus = LoginFocusField.ServerUrl;
                break;
            case FlyoutHitKind.LoginEmailInput:
                _loginFocus = LoginFocusField.Email;
                break;
            case FlyoutHitKind.LoginPasswordInput:
                _loginFocus = LoginFocusField.Password;
                break;
            case FlyoutHitKind.LoginTwoFactorInput:
                _loginFocus = LoginFocusField.TwoFactor;
                break;
            case FlyoutHitKind.LoginPasteCode:
                _loginFocus = LoginFocusField.TwoFactor;
                if (HardenedClipboard.TryReadTextDirect(span =>
                {
                    _twoFactorInput.Clear();
                    foreach (char ch in span)
                    {
                        if (!char.IsControl(ch) && !char.IsWhiteSpace(ch))
                        {
                            _twoFactorInput.AppendChar(ch);
                        }
                    }
                }))
                {
                    _loginError = string.Empty;
                }
                break;
            case FlyoutHitKind.LoginSubmit:
                StartAsyncBitwardenLogin();
                break;
            case FlyoutHitKind.LoginUseDemo:
                _coordinator.SwitchToDemoVault();
                _showSignInForm = false;
                _showKeePassForm = false;
                _loginError = string.Empty;
                break;
            case FlyoutHitKind.LoginUseKeePass:
                _coordinator.UpdateConfig(c => c.ActiveProvider = VaultProviderKind.KeePass, providerChanged: true);
                _showSignInForm = false;
                _showKeePassForm = !_coordinator.InspectActiveProvider().IsConfigured;
                SyncKeePassFormFromConfig();
                _loginError = string.Empty;
                break;
            case FlyoutHitKind.LoginSwitchToSignIn:
                _showSignInForm = true;
                _showKeePassForm = false;
                _loginError = string.Empty;
                _authError = string.Empty;
                break;

            // KeePass Onboarding & Conflict Resolution
            case FlyoutHitKind.KpPathInput:
                _kpFocusPath = true;
                break;
            case FlyoutHitKind.KpPasswordInput:
                _kpFocusPath = false;
                break;
            case FlyoutHitKind.KpBrowseFile:
                PickKeePassSaveOrOpenFile(createNew: true);
                break;
            case FlyoutHitKind.KpOpenExisting:
                PickKeePassSaveOrOpenFile(createNew: false);
                break;
            case FlyoutHitKind.KpKeyFilePick:
                PickKeePassKeyFile();
                break;
            case FlyoutHitKind.KpKeyFileClear:
                _kpKeyFilePath = string.Empty;
                _coordinator.UpdateConfig(c => c.KeePassKeyFilePath = null);
                break;
            case FlyoutHitKind.KpCreateSubmit:
                HandleCreateLocalKeePassSubmit();
                break;
            case FlyoutHitKind.KpSwitchToBitwarden:
                _coordinator.UpdateConfig(c => c.ActiveProvider = VaultProviderKind.Bitwarden, providerChanged: true);
                _showKeePassForm = false;
                _showSignInForm = !_coordinator.InspectActiveProvider().IsConfigured;
                break;

            case FlyoutHitKind.ConflictReload:
                _ = _coordinator.ResolveConflictReload(out _);
                RebuildItems();
                break;
            case FlyoutHitKind.ConflictSaveCopy:
                _ = _coordinator.ResolveConflictSaveCopy(out _, out _);
                RebuildItems();
                break;
            case FlyoutHitKind.ConflictOverwrite:
                _ = _coordinator.ResolveConflictOverwrite();
                RebuildItems();
                break;

            // Unlock / Reprompt
            case FlyoutHitKind.AuthInputFocus:
                _focusPinField = false;
                break;
            case FlyoutHitKind.AuthPinFocus:
                _focusPinField = true;
                break;
            case FlyoutHitKind.AuthFallbackMasterCta:
                _forceMasterPrompt = !_forceMasterPrompt;
                _authPrimaryInput.Clear();
                _authError = string.Empty;
                break;
            case FlyoutHitKind.AuthFallbackKindToggle:
                _helloFallbackUsePin = !_helloFallbackUsePin;
                _authPrimaryInput.Clear();
                _authError = string.Empty;
                break;
            case FlyoutHitKind.AuthFallbackSubmitCta:
                HandleInlineFallbackSubmit();
                break;
            case FlyoutHitKind.AuthUnlockOrEnrollCta:
                HandleAuthSubmit();
                break;
            case FlyoutHitKind.RepromptConfirm:
                HandleRepromptSubmit();
                break;
            case FlyoutHitKind.RepromptCancel:
                _repromptItemId = null;
                _repromptAutoType = false;
                _repromptAutoTypePasswordOnly = false;
                _repromptInput.Clear();
                _authError = string.Empty;
                break;

            // Unlocked Bitwarden-style Vault interactions
            case FlyoutHitKind.SearchBox:
                _folderDropdownOpen = false;
                break;

            case FlyoutHitKind.SearchClear:
                _folderDropdownOpen = false;
                _searchInput.Clear();
                _scrollOffset = 0;
                _scrollPx = 0f;
                _targetScrollPx = 0f;
                RebuildItems();
                SyncAnimationTargetsAndSchedule();
                break;

            case FlyoutHitKind.FilterCycle:
                _folderDropdownOpen = false;
                _filterMode = _filterMode switch
                {
                    VaultFilterMode.All => VaultFilterMode.Favorites,
                    VaultFilterMode.Favorites => VaultFilterMode.HasTotp,
                    _ => VaultFilterMode.All
                };
                _scrollOffset = 0;
                _scrollPx = 0f;
                _targetScrollPx = 0f;
                RebuildItems();
                SyncAnimationTargetsAndSchedule();
                break;

            case FlyoutHitKind.FolderSelectorToggle:
                _folderDropdownOpen = !_folderDropdownOpen;
                if (_folderDropdownOpen && _folderOptions.Count > MainFlyoutLayout.MaxVisibleFolderRows)
                {
                    int selIdx = 0;
                    for (int i = 0; i < _folderOptions.Count; i++)
                    {
                        if (string.Equals(_folderOptions[i].FolderId, _selectedFolderId, StringComparison.Ordinal))
                        {
                            selIdx = i;
                            break;
                        }
                    }
                    int rowPx = LayoutPrimitives.ScaleDip(30, _dpi);
                    int maxPx = Math.Max(0, (_folderOptions.Count - MainFlyoutLayout.MaxVisibleFolderRows) * rowPx);
                    float selTopPx = selIdx * rowPx;
                    float visHeightPx = MainFlyoutLayout.MaxVisibleFolderRows * rowPx;
                    if (selTopPx < _targetFolderScrollPx)
                    {
                        _targetFolderScrollPx = selTopPx;
                    }
                    else if (selTopPx + rowPx > _targetFolderScrollPx + visHeightPx)
                    {
                        _targetFolderScrollPx = selTopPx + rowPx - visHeightPx;
                    }
                    _targetFolderScrollPx = Math.Clamp(_targetFolderScrollPx, 0f, maxPx);
                    _folderScrollPx = _targetFolderScrollPx;
                }
                SyncAnimationTargetsAndSchedule();
                break;

            case FlyoutHitKind.FolderDropdownBackdrop:
                break;

            case FlyoutHitKind.FolderScrollbarTrack:
                if (_layout.FolderScrollbarTrackRect is { } tr && _folderOptions.Count > MainFlyoutLayout.MaxVisibleFolderRows)
                {
                    float ratio = Math.Clamp((_lastPointerY - tr.Y) / (float)Math.Max(1, tr.Height), 0f, 1f);
                    _targetFolderScrollPx = ratio * _layout.MaxFolderScrollPx;
                    SyncAnimationTargetsAndSchedule();
                }
                break;

            case FlyoutHitKind.FolderOption:
                if (hit.Index >= 0 && hit.Index < _folderOptions.Count)
                {
                    var opt = _folderOptions[hit.Index];
                    _selectedFolderId = opt.FolderId;
                    _selectedFolderLabel = opt.Name;
                    _folderDropdownOpen = false;
                    _scrollOffset = 0;
                    _scrollPx = 0f;
                    _targetScrollPx = 0f;
                    RebuildItems();
                    SyncAnimationTargetsAndSchedule();
                }
                break;

            case FlyoutHitKind.FolderCreateRow:
                _folderDropdownOpen = false;
                _folderPromptOpen = true;
                _renamingFolderId = null;
                _folderPromptInput.Clear();
                _folderPromptError = string.Empty;
                SyncAnimationTargetsAndSchedule();
                break;

            case FlyoutHitKind.FolderRenamePill:
                if (CanRenameFolderOption(hit.Index))
                {
                    var opt = _folderOptions[hit.Index];
                    _folderDropdownOpen = false;
                    _folderPromptOpen = true;
                    _renamingFolderId = opt.FolderId;
                    _folderPromptInput.Clear();
                    foreach (char ch in opt.Name) _folderPromptInput.AppendChar(ch);
                    _folderPromptError = string.Empty;
                    SyncAnimationTargetsAndSchedule();
                }
                break;

            case FlyoutHitKind.FolderPromptInput:
                break;

            case FlyoutHitKind.FolderPromptSave:
                StartAsyncFolderSave();
                break;

            case FlyoutHitKind.FolderPromptCancel:
                _folderPromptOpen = false;
                _renamingFolderId = null;
                _folderPromptInput.Clear();
                _folderPromptError = string.Empty;
                break;

            case FlyoutHitKind.AllItemsToggle:
                _folderDropdownOpen = false;
                _allItemsCollapsed = !_allItemsCollapsed;
                SyncAnimationTargetsAndSchedule();
                break;

            case FlyoutHitKind.ItemCard:
                _folderDropdownOpen = false;
                if (hit.Index >= 0 && hit.Index < _filteredItems.Count)
                {
                    _selectedCardIdx = hit.Index;
                }
                SyncAnimationTargetsAndSchedule();
                break;

            case FlyoutHitKind.ItemCopyUser:
                _folderDropdownOpen = false;
                CopyItemFieldFromIndex(hit.Index, SecretFieldKind.Username);
                SyncAnimationTargetsAndSchedule();
                break;
            case FlyoutHitKind.ItemCopyPass:
                _folderDropdownOpen = false;
                CopyItemFieldFromIndex(hit.Index, SecretFieldKind.Password);
                SyncAnimationTargetsAndSchedule();
                break;
            case FlyoutHitKind.ItemCopyTotp:
                _folderDropdownOpen = false;
                CopyItemFieldFromIndex(hit.Index, SecretFieldKind.TotpCode);
                SyncAnimationTargetsAndSchedule();
                break;
            case FlyoutHitKind.ItemMoreMenu:
                _folderDropdownOpen = false;
                if (hit.Index >= 0 && hit.Index < _filteredItems.Count)
                {
                    _moreSheetItem = _filteredItems[hit.Index];
                    _deleteConfirmArmed = false;
                }
                SyncAnimationTargetsAndSchedule();
                break;

            case FlyoutHitKind.MoreActionBackdrop:
            case FlyoutHitKind.MoreActionClose:
                _moreSheetItem = null;
                _deleteConfirmArmed = false;
                SyncAnimationTargetsAndSchedule();
                break;
            case FlyoutHitKind.MoreActionAutoType:
                if (_moreSheetItem is not null)
                {
                    var item = _moreSheetItem;
                    _moreSheetItem = null;
                    _deleteConfirmArmed = false;
                    if (TriggerAutoTypeItem(item, passwordOnly: false)) return;
                }
                break;
            case FlyoutHitKind.MoreActionAutoTypePass:
                if (_moreSheetItem is not null)
                {
                    var item = _moreSheetItem;
                    _moreSheetItem = null;
                    _deleteConfirmArmed = false;
                    if (TriggerAutoTypeItem(item, passwordOnly: true)) return;
                }
                break;
            case FlyoutHitKind.MoreActionEdit:
                if (_moreSheetItem is not null)
                {
                    var item = _moreSheetItem;
                    _moreSheetItem = null;
                    _deleteConfirmArmed = false;
                    OpenItemEditor(item);
                    return;
                }
                break;
            case FlyoutHitKind.MoreActionCopyUser:
                if (_moreSheetItem is not null)
                {
                    var item = _moreSheetItem;
                    _moreSheetItem = null;
                    _deleteConfirmArmed = false;
                    _ = _coordinator.TryCopyItemField(item.Id, SecretFieldKind.Username, out _);
                    SyncAnimationTargetsAndSchedule();
                }
                break;
            case FlyoutHitKind.MoreActionCopyPass:
                if (_moreSheetItem is not null)
                {
                    var item = _moreSheetItem;
                    _moreSheetItem = null;
                    _deleteConfirmArmed = false;
                    CopyItemDirect(item, SecretFieldKind.Password);
                    SyncAnimationTargetsAndSchedule();
                }
                break;
            case FlyoutHitKind.MoreActionCopyTotp:
                if (_moreSheetItem is not null)
                {
                    var item = _moreSheetItem;
                    _moreSheetItem = null;
                    _deleteConfirmArmed = false;
                    CopyItemDirect(item, SecretFieldKind.TotpCode);
                    SyncAnimationTargetsAndSchedule();
                }
                break;
            case FlyoutHitKind.MoreActionOpenUrl:
                if (_moreSheetItem is not null)
                {
                    string url = _moreSheetItem.PrimaryUri;
                    _moreSheetItem = null;
                    _deleteConfirmArmed = false;
                    TryOpenUrl(url);
                    SyncAnimationTargetsAndSchedule();
                }
                break;
            case FlyoutHitKind.MoreActionDelete:
                if (_moreSheetItem is not null)
                {
                    if (!_deleteConfirmArmed)
                    {
                        _deleteConfirmArmed = true;
                    }
                    else
                    {
                        string delId = _moreSheetItem.Id;
                        _moreSheetItem = null;
                        _deleteConfirmArmed = false;
                        StartAsyncDeleteItem(delId);
                        SyncAnimationTargetsAndSchedule();
                    }
                }
                break;

            case FlyoutHitKind.AddItemFab:
                _folderDropdownOpen = false;
                OpenItemEditor(null);
                return;

            // Generator
            case FlyoutHitKind.GenSubPassword:
                _genTab = GeneratorSubTab.Password;
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenSubPassphrase:
                _genTab = GeneratorSubTab.Passphrase;
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenSubTotp:
                _genTab = GeneratorSubTab.Totp;
                break;
            case FlyoutHitKind.GenPwdLenMinus:
                _coordinator.UpdateConfig(c => c.GenPasswordLength = Math.Max(8, c.GenPasswordLength - 1));
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenPwdLenPlus:
                _coordinator.UpdateConfig(c => c.GenPasswordLength = Math.Min(128, c.GenPasswordLength + 1));
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenToggleUpper:
                _coordinator.UpdateConfig(c => c.GenIncludeUpper = !c.GenIncludeUpper);
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenToggleLower:
                _coordinator.UpdateConfig(c => c.GenIncludeLower = !c.GenIncludeLower);
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenToggleDigits:
                _coordinator.UpdateConfig(c => c.GenIncludeDigits = !c.GenIncludeDigits);
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenToggleSymbols:
                _coordinator.UpdateConfig(c => c.GenIncludeSymbols = !c.GenIncludeSymbols);
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenToggleAmbiguous:
                _coordinator.UpdateConfig(c => c.GenExcludeAmbiguous = !c.GenExcludeAmbiguous);
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenPhraseWordsMinus:
                _coordinator.UpdateConfig(c => c.GenPassphraseWords = Math.Max(3, c.GenPassphraseWords - 1));
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenPhraseWordsPlus:
                _coordinator.UpdateConfig(c => c.GenPassphraseWords = Math.Min(10, c.GenPassphraseWords + 1));
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenPhraseSepCycle:
                _coordinator.UpdateConfig(c => c.GenPassphraseSeparator = c.GenPassphraseSeparator switch { '-' => '.', '.' => '_', '_' => ' ', _ => '-' });
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenPhraseCapToggle:
                _coordinator.UpdateConfig(c => c.GenPassphraseCapitalize = !c.GenPassphraseCapitalize);
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenPhraseNumToggle:
                _coordinator.UpdateConfig(c => c.GenPassphraseIncludeNumber = !c.GenPassphraseIncludeNumber);
                RegeneratePreview();
                break;
            case FlyoutHitKind.GenTotpAlgCycle:
                _totpAlg = _totpAlg switch { TotpAlgorithm.Sha1 => TotpAlgorithm.Sha256, TotpAlgorithm.Sha256 => TotpAlgorithm.Sha512, _ => TotpAlgorithm.Sha1 };
                break;
            case FlyoutHitKind.GenTotpDigitsToggle:
                _totpDigits = _totpDigits == 6 ? 8 : 6;
                break;
            case FlyoutHitKind.GenRegenerate:
                if (_genTab == GeneratorSubTab.Totp) _totpInput.Clear();
                else RegeneratePreview();
                break;
            case FlyoutHitKind.GenCopy:
                CopyGeneratorSecret();
                break;

            // Settings
            case FlyoutHitKind.SetProfileSwitchCycle:
            {
                var profiles = _coordinator.GetProfiles();
                if (profiles.Count > 1)
                {
                    var active = _coordinator.GetActiveProfile();
                    int idx = 0;
                    for (int i = 0; i < profiles.Count; i++)
                    {
                        if (string.Equals(profiles[i].Id, active.Id, StringComparison.OrdinalIgnoreCase))
                        {
                            idx = (i + 1) % profiles.Count;
                            break;
                        }
                    }
                    _ = _coordinator.SwitchProfile(profiles[idx].Id);
                    SyncAuthFormsAfterProviderChange();
                }
                else
                {
                    _coordinator.SetToast("Add another profile below to switch.");
                }
                break;
            }
            case FlyoutHitKind.SetAddLocalKeePassProfile:
            {
                int count = _coordinator.GetProfiles().Count(p => p.ProviderKind == VaultProviderKind.KeePass) + 1;
                _ = _coordinator.AddProfile($"Local Vault {count}", VaultProviderKind.KeePass, switchToNew: true);
                SyncKeePassFormFromConfig();
                _showKeePassForm = true;
                _showSignInForm = false;
                _activeTab = MainFlyoutTab.Vault;
                break;
            }
            case FlyoutHitKind.SetAddBitwardenProfile:
            {
                int count = _coordinator.GetProfiles().Count(p => p.ProviderKind == VaultProviderKind.Bitwarden) + 1;
                _ = _coordinator.AddProfile($"Bitwarden {count}", VaultProviderKind.Bitwarden, switchToNew: true);
                _showSignInForm = true;
                _showKeePassForm = false;
                _activeTab = MainFlyoutTab.Vault;
                break;
            }
            case FlyoutHitKind.SetProviderCycle:
                _coordinator.UpdateConfig(c => c.ActiveProvider = c.ActiveProvider switch
                {
                    VaultProviderKind.Bitwarden => VaultProviderKind.KeePass,
                    VaultProviderKind.KeePass => VaultProviderKind.Mock,
                    _ => VaultProviderKind.Bitwarden
                }, providerChanged: true);
                SyncAuthFormsAfterProviderChange();
                break;
            case FlyoutHitKind.SetKeePassFilePick:
                PickKeePassSaveOrOpenFile(createNew: false);
                break;
            case FlyoutHitKind.SetKeePassKeyFilePick:
                if (!string.IsNullOrWhiteSpace(_coordinator.Config.KeePassKeyFilePath))
                {
                    _kpKeyFilePath = string.Empty;
                    _coordinator.UpdateConfig(c => c.KeePassKeyFilePath = null);
                    _coordinator.SetToast("Key file cleared.");
                }
                else
                {
                    PickKeePassKeyFile();
                }
                break;
            case FlyoutHitKind.SetKeePassRecycleBinToggle:
                _coordinator.UpdateConfig(c => c.KeePassIncludeRecycleBin = !c.KeePassIncludeRecycleBin);
                _coordinator.RefreshMetadataIfUnlocked();
                RebuildItems();
                break;
            case FlyoutHitKind.SetSyncEngineCycle:
                _coordinator.UpdateConfig(c => c.UseBwCliFallbackSync = !c.UseBwCliFallbackSync);
                break;
            case FlyoutHitKind.SetLanSelfSignedTlsToggle:
                _coordinator.UpdateConfig(c => c.TrustSelfSignedLanCert = !c.TrustSelfSignedLanCert);
                break;
            case FlyoutHitKind.SetAutoTypeModeCycle:
                _coordinator.UpdateConfig(c => c.AutoTypeInjectionMode = c.AutoTypeInjectionMode == AutoTypeInjectionMode.Unicode
                    ? AutoTypeInjectionMode.ScanCodeFallback
                    : AutoTypeInjectionMode.Unicode);
                break;
            case FlyoutHitKind.SetAutoTypeSeqCycle:
                _coordinator.UpdateConfig(c => c.AutoTypeSequence = c.AutoTypeSequence switch
                {
                    var s when s == AutoTypeSequenceParser.DefaultSequence => AutoTypeSequenceParser.PasswordEnterSequence,
                    var s when s == AutoTypeSequenceParser.PasswordEnterSequence => AutoTypeSequenceParser.PasswordOnlySequence,
                    _ => AutoTypeSequenceParser.DefaultSequence
                });
                break;
            case FlyoutHitKind.SetSignInOrOut:
                if (_coordinator.InspectActiveProvider().IsConfigured)
                {
                    _coordinator.LogoutBitwarden();
                    _showSignInForm = true;
                    _activeTab = MainFlyoutTab.Vault;
                }
                else
                {
                    _showSignInForm = true;
                    _activeTab = MainFlyoutTab.Vault;
                }
                break;
            case FlyoutHitKind.SetAuthModeCycle:
            {
                var nextMode = _coordinator.Config.AuthMode switch
                {
                    AuthMode.WindowsHello => AuthMode.CustomPin,
                    AuthMode.CustomPin => AuthMode.MasterPassword,
                    AuthMode.MasterPassword => AuthMode.ZeroPromptUnsafe,
                    _ => AuthMode.WindowsHello
                };
                _ = _coordinator.TrySwitchAuthMode(nextMode, out _);
                _helloFallbackUsePin = _coordinator.KeySealer.HasSealedKeyForMode(AuthMode.CustomPin);
                break;
            }
            case FlyoutHitKind.SetHelloFallbackToggle:
                _coordinator.UpdateConfig(c => c.AllowWindowsHelloDpapiFallback = !c.AllowWindowsHelloDpapiFallback);
                break;
            case FlyoutHitKind.SetReenrollStart:
                _coordinator.LockNow();
                _showSignInForm = false;
                _forceEnrollMode = true;
                _activeTab = MainFlyoutTab.Vault;
                break;
            case FlyoutHitKind.SetRetentionCycle:
                _coordinator.CycleAutoLockPolicy();
                break;
            case FlyoutHitKind.SetClipboardDurationCycle:
                _coordinator.UpdateConfig(c => c.ClipboardAutoClearSeconds = c.ClipboardAutoClearSeconds switch { 10 => 20, 20 => 25, 25 => 30, 30 => 60, _ => 10 });
                break;
            case FlyoutHitKind.SetUiGraceCycle:
                _coordinator.UpdateConfig(c => c.UiResumeGraceSeconds = c.UiResumeGraceSeconds switch { 0 => 30, 30 => 60, 60 => 120, 120 => 300, _ => 0 });
                break;
            case FlyoutHitKind.SetHotkeyCycle:
                _coordinator.UpdateConfig(c => c.GlobalHotkey = c.GlobalHotkey switch { "Ctrl+Alt+V" => "Ctrl+Shift+V", "Ctrl+Shift+V" => "Alt+Shift+V", _ => "Ctrl+Alt+V" }, hotkeyChanged: true);
                break;
            case FlyoutHitKind.SetThemeCycle:
                _coordinator.UpdateConfig(c => c.Theme = c.Theme switch { ThemePreference.Dark => ThemePreference.System, ThemePreference.System => ThemePreference.Light, _ => ThemePreference.Dark }, themeChanged: true);
                break;
            case FlyoutHitKind.SetStartWithWinToggle:
                _coordinator.UpdateConfig(c => c.StartWithWindows = !c.StartWithWindows);
                break;
            case FlyoutHitKind.SetCreateShortcuts:
                _ = _coordinator.TryCreateStartMenuAndDesktopShortcuts(out _);
                break;
            case FlyoutHitKind.SetIncludeNotesToggle:
                _coordinator.UpdateConfig(c => c.IncludeSecureNotes = !c.IncludeSecureNotes);
                _coordinator.RefreshMetadataIfUnlocked();
                RebuildItems();
                break;
            case FlyoutHitKind.SetOpenConfigFolder:
                _coordinator.OpenConfigFolderInExplorer();
                break;
        }

        RebuildLayout();
        Repaint();
    }

    private void SyncKeePassFormFromConfig()
    {
        _kpPathInput.Clear();
        foreach (char ch in _coordinator.ResolveKeePassDatabasePath()) _kpPathInput.AppendChar(ch);
        _kpKeyFilePath = _coordinator.Config.KeePassKeyFilePath ?? string.Empty;
        _kpError = string.Empty;
    }

    private void SyncAuthFormsAfterProviderChange()
    {
        var cfg = _coordinator.Config;
        bool configured = _coordinator.InspectActiveProvider().IsConfigured;
        _showSignInForm = !_coordinator.IsUnlocked && cfg.ActiveProvider == VaultProviderKind.Bitwarden && !configured;
        _showKeePassForm = !_coordinator.IsUnlocked && cfg.ActiveProvider == VaultProviderKind.KeePass && !configured;
        if (cfg.ActiveProvider == VaultProviderKind.KeePass)
        {
            SyncKeePassFormFromConfig();
        }
    }

    private void PickKeePassSaveOrOpenFile(bool createNew)
    {
        _suppressDeactivateDismiss = true;
        try
        {
            string currentPath = _kpPathInput.Length > 0 ? new string(_kpPathInput.AsReadOnlySpan()).Trim() : _coordinator.ResolveKeePassDatabasePath();
            string? initDir = Path.GetDirectoryName(currentPath);
            if (string.IsNullOrEmpty(initDir) || !Directory.Exists(initDir)) initDir = _coordinator.GetActiveProfileDataDirectory();
            const string filter = "KeePass Database (*.kdbx)\0*.kdbx\0All Files (*.*)\0*.*\0\0";

            string? picked = createNew
                ? LazyWin32.TryPickSaveFile(_hwnd, "Choose Local .kdbx Location", filter, "kdbx", Path.GetFileName(currentPath), initDir)
                : LazyWin32.TryPickOpenFile(_hwnd, "Open Existing .kdbx Vault", filter, initDir);

            if (!string.IsNullOrWhiteSpace(picked))
            {
                _kpPathInput.Clear();
                foreach (char ch in picked) _kpPathInput.AppendChar(ch);
                _coordinator.UpdateConfig(c =>
                {
                    c.ActiveProvider = VaultProviderKind.KeePass;
                    c.KeePassDatabasePath = picked;
                }, providerChanged: !createNew);

                if (!createNew && File.Exists(picked))
                {
                    _showKeePassForm = false;
                    _showSignInForm = false;
                    _activeTab = MainFlyoutTab.Vault;
                    _kpError = string.Empty;
                }
            }
        }
        finally
        {
            _suppressDeactivateDismiss = false;
            if (_hwnd != 0 && !_closing)
            {
                _ = Win32Methods.SetForegroundWindow(_hwnd);
            }
        }
    }

    private void PickKeePassKeyFile()
    {
        _suppressDeactivateDismiss = true;
        try
        {
            const string filter = "KeePass Key Files (*.keyx;*.key)\0*.keyx;*.key\0All Files (*.*)\0*.*\0\0";
            string? picked = LazyWin32.TryPickOpenFile(_hwnd, "Select KeePass Key File", filter, _coordinator.GetActiveProfileDataDirectory());
            if (!string.IsNullOrWhiteSpace(picked))
            {
                _kpKeyFilePath = picked;
                _coordinator.UpdateConfig(c => c.KeePassKeyFilePath = picked);
                _kpError = string.Empty;
            }
        }
        finally
        {
            _suppressDeactivateDismiss = false;
            if (_hwnd != 0 && !_closing)
            {
                _ = Win32Methods.SetForegroundWindow(_hwnd);
            }
        }
    }

    private void HandleCreateLocalKeePassSubmit()
    {
        _kpError = string.Empty;
        string path = _kpPathInput.Length > 0 ? new string(_kpPathInput.AsReadOnlySpan()).Trim() : _coordinator.ResolveKeePassDatabasePath();
        if (string.IsNullOrWhiteSpace(path))
        {
            _kpError = "Enter a .kdbx file path.";
            return;
        }
        if (_kpPasswordInput.Length == 0 && string.IsNullOrWhiteSpace(_kpKeyFilePath))
        {
            _kpError = "Enter a Master Password or choose a Key File.";
            return;
        }

        using var pwdUtf8 = _kpPasswordInput.ToUtf8SecretBuffer();
        bool ok = _coordinator.TryCreateLocalKeePassVault(
            path,
            pwdUtf8.AsReadOnlySpan(),
            string.IsNullOrWhiteSpace(_kpKeyFilePath) ? null : _kpKeyFilePath,
            enrollIntoActiveMode: true,
            out string msg);

        if (ok)
        {
            _kpPasswordInput.Clear();
            _showKeePassForm = false;
            _kpError = string.Empty;
            RebuildItems();
        }
        else
        {
            _kpError = msg;
        }
    }

    private void StartAsyncBitwardenLogin()
    {
        if (_isLoggingIn) return;
        _loginError = string.Empty;

        string serverUrl = _serverPreset switch
        {
            LoginServerPreset.BitwardenEu => BitwardenApiClient.DefaultEuServerUrl,
            LoginServerPreset.SelfHosted => new string(_serverUrlInput.AsReadOnlySpan()).Trim(),
            _ => BitwardenApiClient.DefaultUsServerUrl
        };

        if (string.IsNullOrWhiteSpace(serverUrl))
        {
            _loginError = "Enter your self-hosted server URL.";
            return;
        }

        string email = new string(_emailInput.AsReadOnlySpan()).Trim();
        if (string.IsNullOrWhiteSpace(email) || !email.Contains('@'))
        {
            _loginError = "Enter a valid Bitwarden email address.";
            return;
        }

        if (_loginPasswordInput.Length == 0)
        {
            _loginError = "Enter your Master Password.";
            return;
        }

        string? twoFa = _showTwoFactorInput && _twoFactorInput.Length > 0
            ? new string(_twoFactorInput.AsReadOnlySpan()).Trim()
            : null;
        int tfProvider = _twoFactorProvider;

        using var pwdBuf = _loginPasswordInput.ToUtf8SecretBuffer();
        byte[] pwdBytes = pwdBuf.AsReadOnlySpan().ToArray();

        _isLoggingIn = true;
        nint targetHwnd = _hwnd;

        _ = Task.Run(() =>
        {
            try
            {
                var res = _coordinator.LoginBitwardenAsync(
                    serverUrl,
                    email,
                    pwdBytes,
                    twoFa,
                    tfProvider).GetAwaiter().GetResult();
                _pendingLoginResult = res;
            }
            catch (Exception ex)
            {
                _pendingLoginResult = (BitwardenLoginStatus.NetworkError, Array.Empty<int>(), ex.Message);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pwdBytes);
                if (targetHwnd != 0 && !_closing)
                {
                    _ = Win32Methods.PostMessageW(targetHwnd, WM_APP_LOGIN_DONE, 0, 0);
                }
            }
        });
    }

    private void HandleLoginCompleted()
    {
        _isLoggingIn = false;
        var res = _pendingLoginResult;
        _pendingLoginResult = null;
        if (res is null) return;

        if (res.Value.Status == BitwardenLoginStatus.Success)
        {
            _loginPasswordInput.Clear();
            _twoFactorInput.Clear();
            _showTwoFactorInput = false;
            _showSignInForm = false;
            _loginError = string.Empty;
            RebuildItems();
        }
        else if (res.Value.Status == BitwardenLoginStatus.TwoFactorRequired)
        {
            _showTwoFactorInput = true;
            _twoFactorProvider = res.Value.TwoFactorProviders.Count > 0 ? res.Value.TwoFactorProviders[0] : 0;
            _loginFocus = LoginFocusField.TwoFactor;
            string grace = _coordinator.FormatUiGraceLabel();
            string graceNote = grace == "Off" ? string.Empty : $" (saved for {grace} if you switch apps)";
            _loginError = _twoFactorProvider == -1
                ? $"Check your email for the code{graceNote}."
                : $"Enter your 2FA code{graceNote}.";
        }
        else
        {
            _loginError = res.Value.Message;
        }

        RebuildLayout();
        Repaint();
    }

    private void HandleAuthSubmit()
    {
        _authError = string.Empty;
        bool enroll = NeedsEnrollment();
        var mode = _forceMasterPrompt ? AuthMode.MasterPassword : _coordinator.Config.AuthMode;

        if (enroll)
        {
            using var pwdUtf8 = _authPrimaryInput.ToUtf8SecretBuffer();
            if (_coordinator.Config.AuthMode == AuthMode.CustomPin)
            {
                if (_coordinator.TryEnrollPin(pwdUtf8.AsReadOnlySpan(), _authPinInput.AsReadOnlySpan(), out string msg))
                {
                    _forceEnrollMode = false;
                    _authPrimaryInput.Clear();
                    _authPinInput.Clear();
                    RebuildItems();
                }
                else
                {
                    _authError = msg;
                }
            }
            else if (_coordinator.TryUnlockWithMasterPassword(pwdUtf8.AsReadOnlySpan(), enrollIntoActiveMode: true, out string msg))
            {
                _forceEnrollMode = false;
                _authPrimaryInput.Clear();
                RebuildItems();
            }
            else
            {
                _authError = msg;
            }
            return;
        }

        if (mode == AuthMode.WindowsHello)
        {
            StartAsyncWindowsHelloVerify();
        }
        else if (mode == AuthMode.CustomPin)
        {
            var res = _coordinator.TryUnlockWithPin(_authPrimaryInput.AsReadOnlySpan());
            _authPrimaryInput.Clear();
            if (res.Status == UnsealStatus.Success) RebuildItems();
            else _authError = res.Message;
        }
        else
        {
            UnlockWithMasterPasswordFallback();
        }
    }

    private void HandleInlineFallbackSubmit()
    {
        _authError = string.Empty;
        if (_helloFallbackUsePin && _coordinator.KeySealer.HasSealedKeyForMode(AuthMode.CustomPin))
        {
            var res = _coordinator.TryUnlockWithPin(_authPrimaryInput.AsReadOnlySpan());
            _authPrimaryInput.Clear();
            if (res.Status == UnsealStatus.Success)
            {
                RebuildItems();
            }
            else
            {
                if (res.Status == UnsealStatus.LockedOutBlobDeleted)
                {
                    _helloFallbackUsePin = false;
                }
                _authError = res.Message;
            }
            return;
        }

        UnlockWithMasterPasswordFallback();
    }

    private void UnlockWithMasterPasswordFallback()
    {
        using var pwdUtf8 = _authPrimaryInput.ToUtf8SecretBuffer();
        _authPrimaryInput.Clear();
        bool shouldResealHello = _coordinator.Config.AuthMode == AuthMode.WindowsHello &&
            !_coordinator.KeySealer.HasSealedKeyForMode(AuthMode.WindowsHello);
        if (_coordinator.TryUnlockWithMasterPassword(pwdUtf8.AsReadOnlySpan(), enrollIntoActiveMode: shouldResealHello, out string msg))
        {
            _forceMasterPrompt = false;
            RebuildItems();
        }
        else
        {
            _authError = msg;
        }
    }

    private void StartAsyncWindowsHelloVerify()
    {
        if (_isVerifyingHello || _hwnd == 0 || _closing) return;
        _isVerifyingHello = true;
        _suppressDeactivateDismiss = true;
        _authError = string.Empty;
        nint targetHwnd = _hwnd;

        _ = Task.Run(() =>
        {
            try
            {
                _pendingHelloResult = _coordinator.TryUnlockWithWindowsHello(targetHwnd);
            }
            catch (Exception ex)
            {
                _pendingHelloResult = new UnsealResult(UnsealStatus.HardwareUnavailable, null, false, _coordinator.KeySealer.RemainingPinAttempts, ex.Message);
            }
            finally
            {
                if (targetHwnd != 0 && !_closing)
                {
                    _ = Win32Methods.PostMessageW(targetHwnd, WM_APP_HELLO_DONE, 0, 0);
                }
            }
        });
    }

    private void HandleWindowsHelloCompleted()
    {
        _isVerifyingHello = false;
        _suppressDeactivateDismiss = false;
        var res = _pendingHelloResult;
        _pendingHelloResult = null;
        if (res is null) return;

        if (res.Status == UnsealStatus.Success)
        {
            _authPrimaryInput.Clear();
            _authError = string.Empty;
            RebuildItems();
        }
        else if (res.Status == UnsealStatus.NoSealedKey)
        {
            _forceEnrollMode = true;
            _authError = res.Message;
        }
        else
        {
            _authError = res.Message;
        }

        RebuildLayout();
        Repaint();
        if (_hwnd != 0 && !_closing)
        {
            _ = Win32Methods.SetForegroundWindow(_hwnd);
        }
    }

    private void HandleRepromptSubmit()
    {
        if (_repromptItemId is null) return;
        using var pwdUtf8 = _repromptInput.ToUtf8SecretBuffer();
        _repromptInput.Clear();
        if (_coordinator.ActiveProvider.TryVerifyMasterPassword(pwdUtf8.AsReadOnlySpan(), out string err))
        {
            string id = _repromptItemId;
            var field = _repromptField;
            bool isAutoType = _repromptAutoType;
            bool pwdOnly = _repromptAutoTypePasswordOnly;
            _repromptItemId = null;
            _repromptAutoType = false;
            _repromptAutoTypePasswordOnly = false;
            _authError = string.Empty;

            if (isAutoType)
            {
                var coord = _coordinator;
                Dismiss(notifyCoordinatorDismiss: false);
                _ = Task.Run(() =>
                {
                    try
                    {
                        _ = coord.ExecuteAutoType(id, pwdOnly);
                    }
                    catch
                    {
                    }
                    finally
                    {
                        coord.OnFlyoutDismissed();
                    }
                });
            }
            else
            {
                _ = _coordinator.TryCopyItemField(id, field, out _);
            }
        }
        else
        {
            _authError = err;
        }
    }

    private void OpenItemEditor(VaultItemSummary? existingItem)
    {
        var owner = _ownerHwnd;
        int ax = _anchorX;
        int ay = _anchorY;
        var coord = _coordinator;
        var onDis = _onDismissed;

        Dismiss(notifyCoordinatorDismiss: false);
        ItemEditorWindow.Open(owner, ax, ay, coord, existingItem, saved =>
        {
            if (saved)
            {
                coord.RefreshMetadataIfUnlocked();
            }
            Open(owner, ax, ay, MainFlyoutTab.Vault, coord, onDis, forceExplicitTab: true);
        });
    }

    private bool TriggerAutoTypeItem(VaultItemSummary item, bool passwordOnly)
    {
        if (item.Reprompt)
        {
            _repromptItemId = item.Id;
            _repromptAutoType = true;
            _repromptAutoTypePasswordOnly = passwordOnly;
            _repromptInput.Clear();
            _authError = string.Empty;
            return false;
        }

        var coord = _coordinator;
        string itemId = item.Id;
        Dismiss(notifyCoordinatorDismiss: false);
        _ = Task.Run(() =>
        {
            try
            {
                _ = coord.ExecuteAutoType(itemId, passwordOnly);
            }
            catch
            {
            }
            finally
            {
                coord.OnFlyoutDismissed();
            }
        });
        return true;
    }

    private void StartAsyncFolderSave()
    {
        if (_isMutating) return;
        string name = new string(_folderPromptInput.AsReadOnlySpan()).Trim();
        if (string.IsNullOrWhiteSpace(name))
        {
            _folderPromptError = "Folder name is required.";
            return;
        }

        string? renamingId = _renamingFolderId;
        _folderPromptError = string.Empty;
        _isMutating = true;
        nint targetHwnd = _hwnd;

        _ = Task.Run(() =>
        {
            try
            {
                _pendingMutationResult = renamingId is null
                    ? _coordinator.CreateFolderAsync(name).GetAwaiter().GetResult()
                    : _coordinator.RenameFolderAsync(renamingId, name).GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                _pendingMutationResult = new VaultMutationResult(false, null, ex.Message);
            }
            finally
            {
                if (targetHwnd != 0 && !_closing)
                {
                    _ = Win32Methods.PostMessageW(targetHwnd, WM_APP_MUTATION_DONE, 0, 0);
                }
            }
        });
    }

    private void StartAsyncDeleteItem(string itemId)
    {
        if (_isMutating) return;
        _isMutating = true;
        nint targetHwnd = _hwnd;

        _ = Task.Run(() =>
        {
            try
            {
                _pendingMutationResult = _coordinator.SoftDeleteItemAsync(itemId).GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                _pendingMutationResult = new VaultMutationResult(false, null, ex.Message);
            }
            finally
            {
                if (targetHwnd != 0 && !_closing)
                {
                    _ = Win32Methods.PostMessageW(targetHwnd, WM_APP_MUTATION_DONE, 0, 0);
                }
            }
        });
    }

    private void HandleMutationCompleted()
    {
        _isMutating = false;
        var res = _pendingMutationResult;
        _pendingMutationResult = null;
        if (res is null) return;

        if (res.Succeeded)
        {
            _folderPromptOpen = false;
            _renamingFolderId = null;
            _folderPromptInput.Clear();
            _folderPromptError = string.Empty;
            RebuildItems();
        }
        else if (_folderPromptOpen)
        {
            _folderPromptError = res.Message;
        }

        RebuildLayout();
        Repaint();
    }

    private void CopyItemFieldFromIndex(int itemIdx, SecretFieldKind field)
    {
        if (itemIdx < 0 || itemIdx >= _filteredItems.Count) return;
        CopyItemDirect(_filteredItems[itemIdx], field);
    }

    private void CopyItemDirect(VaultItemSummary item, SecretFieldKind field)
    {
        if (item.Reprompt && field is SecretFieldKind.Password or SecretFieldKind.TotpCode)
        {
            _repromptItemId = item.Id;
            _repromptField = field;
            _repromptInput.Clear();
            _authError = string.Empty;
            return;
        }
        _ = _coordinator.TryCopyItemField(item.Id, field, out _);
    }

    private static void TryOpenUrl(string url)
    {
        if (string.IsNullOrWhiteSpace(url)) return;
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
            (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp))
        {
            try
            {
                Process.Start(new ProcessStartInfo { FileName = uri.ToString(), UseShellExecute = true });
            }
            catch { }
        }
    }

    private void RegeneratePreview()
    {
        _genSecretPreview?.Dispose();
        _genSecretPreview = null;
        var cfg = _coordinator.Config;

        if (_genTab == GeneratorSubTab.Password)
        {
            var opts = new PasswordOptions(cfg.GenPasswordLength, cfg.GenIncludeUpper, cfg.GenIncludeLower, cfg.GenIncludeDigits, cfg.GenIncludeSymbols, cfg.GenExcludeAmbiguous);
            _genSecretPreview = PasswordGenerator.Generate(opts);
            _genEntropyBits = PasswordGenerator.EstimateEntropyBits(opts);
        }
        else if (_genTab == GeneratorSubTab.Passphrase)
        {
            var opts = new PassphraseOptions(cfg.GenPassphraseWords, cfg.GenPassphraseSeparator, cfg.GenPassphraseCapitalize, cfg.GenPassphraseIncludeNumber);
            _genSecretPreview = PassphraseGenerator.Generate(opts);
            _genEntropyBits = PassphraseGenerator.EstimateEntropyBits(opts);
        }
    }

    private void CopyGeneratorSecret()
    {
        if (_genTab == GeneratorSubTab.Totp)
        {
            if (TotpGenerator.TryParseInput(_totpInput.AsReadOnlySpan(), out var seedBuf, out var parsedParams, out string err) && seedBuf is not null)
            {
                using (seedBuf)
                {
                    var effParams = _totpInput.AsReadOnlySpan().Contains("://", StringComparison.Ordinal)
                        ? parsedParams
                        : parsedParams with { Algorithm = _totpAlg, Digits = _totpDigits };
                    Span<char> codeBuf = stackalloc char[8];
                    try
                    {
                        int len = TotpGenerator.ComputeCode(seedBuf.AsReadOnlySpan(), effParams, DateTimeOffset.UtcNow, codeBuf, out int rem, out _);
                        using var sec = SecretBuffer.FromChars(codeBuf[..len]);
                        _ = _coordinator.CopySecretBuffer(sec, $"TOTP ({rem}s)", out _);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(codeBuf));
                    }
                }
            }
            else
            {
                _coordinator.SetToast(err);
            }
            return;
        }

        if (_genSecretPreview is not null)
        {
            _ = _coordinator.CopySecretBuffer(_genSecretPreview, _genTab == GeneratorSubTab.Password ? "Password" : "Passphrase", out _);
        }
    }

    private SecureInputBuffer? GetActiveInputBuffer()
    {
        if (_activeTab == MainFlyoutTab.Vault)
        {
            if (_repromptItemId is not null) return _repromptInput;
            if (_folderPromptOpen) return _folderPromptInput;
            if (!_coordinator.IsUnlocked && _showKeePassForm)
            {
                return _kpFocusPath ? _kpPathInput : _kpPasswordInput;
            }
            if (!_coordinator.IsUnlocked && _showSignInForm)
            {
                return _loginFocus switch
                {
                    LoginFocusField.ServerUrl => _serverUrlInput,
                    LoginFocusField.Email => _emailInput,
                    LoginFocusField.Password => _loginPasswordInput,
                    LoginFocusField.TwoFactor => _twoFactorInput,
                    _ => _emailInput
                };
            }
            if (!_coordinator.IsUnlocked) return _focusPinField ? _authPinInput : _authPrimaryInput;
            return _searchInput;
        }
        if (_activeTab == MainFlyoutTab.Generator && _genTab == GeneratorSubTab.Totp)
        {
            return _totpInput;
        }
        return null;
    }

    private void HandleKeyDown(int vk)
    {
        if (vk == Win32Methods.VK_ESCAPE)
        {
            if (_moreSheetItem is not null) { _moreSheetItem = null; _deleteConfirmArmed = false; RebuildLayout(); Repaint(); return; }
            if (_folderPromptOpen) { _folderPromptOpen = false; _renamingFolderId = null; _folderPromptInput.Clear(); _folderPromptError = string.Empty; RebuildLayout(); Repaint(); return; }
            if (_folderDropdownOpen) { _folderDropdownOpen = false; RebuildLayout(); Repaint(); return; }
            if (_repromptItemId is not null) { _repromptItemId = null; _repromptAutoType = false; _repromptAutoTypePasswordOnly = false; _repromptInput.Clear(); RebuildLayout(); Repaint(); return; }
            Dismiss();
            return;
        }

        bool ctrl = (Win32Methods.GetKeyState(Win32Methods.VK_CONTROL) & 0x8000) != 0;
        if (ctrl && vk == 'V')
        {
            var target = GetActiveInputBuffer();
            if (target is not null && HardenedClipboard.TryReadTextDirect(span =>
            {
                foreach (char ch in span)
                {
                    if (!char.IsControl(ch)) target.AppendChar(ch);
                }
            }))
            {
                if (ReferenceEquals(target, _searchInput))
                {
                    _scrollOffset = 0;
                    _selectedCardIdx = 0;
                    RebuildItems();
                }
                RebuildLayout();
                Repaint();
            }
            return;
        }

        if (ctrl && vk == 'A')
        {
            var target = GetActiveInputBuffer();
            if (target is not null)
            {
                target.Clear();
                if (ReferenceEquals(target, _searchInput)) RebuildItems();
                RebuildLayout();
                Repaint();
            }
            return;
        }

        if (_activeTab != MainFlyoutTab.Vault) return;

        if (vk == Win32Methods.VK_TAB && !_coordinator.IsUnlocked)
        {
            if (_showKeePassForm)
            {
                _kpFocusPath = !_kpFocusPath;
            }
            else if (_showSignInForm)
            {
                _loginFocus = (_loginFocus, _serverPreset == LoginServerPreset.SelfHosted, _showTwoFactorInput) switch
                {
                    (LoginFocusField.ServerUrl, _, _) => LoginFocusField.Email,
                    (LoginFocusField.Email, _, _) => LoginFocusField.Password,
                    (LoginFocusField.Password, _, true) => LoginFocusField.TwoFactor,
                    (LoginFocusField.Password, true, false) => LoginFocusField.ServerUrl,
                    (LoginFocusField.Password, false, false) => LoginFocusField.Email,
                    (LoginFocusField.TwoFactor, true, _) => LoginFocusField.ServerUrl,
                    _ => LoginFocusField.Email
                };
            }
            else if (NeedsEnrollment() && _coordinator.Config.AuthMode == AuthMode.CustomPin)
            {
                _focusPinField = !_focusPinField;
            }
            Repaint();
            return;
        }

        if (vk == Win32Methods.VK_RETURN)
        {
            if (_repromptItemId is not null)
            {
                bool autoTypeReprompt = _repromptAutoType;
                HandleRepromptSubmit();
                if (!autoTypeReprompt || _repromptItemId is not null)
                {
                    RebuildLayout();
                    Repaint();
                }
                return;
            }
            if (_folderPromptOpen) { StartAsyncFolderSave(); RebuildLayout(); Repaint(); return; }
            if (!_coordinator.IsUnlocked && _showKeePassForm) { HandleCreateLocalKeePassSubmit(); RebuildLayout(); Repaint(); return; }
            if (!_coordinator.IsUnlocked && _showSignInForm) { StartAsyncBitwardenLogin(); RebuildLayout(); Repaint(); return; }
            if (!_coordinator.IsUnlocked)
            {
                if (!NeedsEnrollment() && _coordinator.Config.AuthMode == AuthMode.WindowsHello && _authPrimaryInput.Length > 0)
                {
                    HandleInlineFallbackSubmit();
                }
                else
                {
                    HandleAuthSubmit();
                }
                RebuildLayout();
                Repaint();
                return;
            }
            if (_selectedCardIdx >= 0 && _selectedCardIdx < _filteredItems.Count)
            {
                bool shift = (Win32Methods.GetKeyState(Win32Methods.VK_SHIFT) & 0x8000) != 0;
                bool alt = (Win32Methods.GetKeyState(VK_MENU_CODE) & 0x8000) != 0;
                if (ctrl && (shift || alt))
                {
                    if (TriggerAutoTypeItem(_filteredItems[_selectedCardIdx], passwordOnly: alt && !shift))
                    {
                        return;
                    }
                    RebuildLayout();
                    Repaint();
                    return;
                }
                CopyItemFieldFromIndex(_selectedCardIdx, SecretFieldKind.Password);
                RebuildLayout();
                Repaint();
            }
            return;
        }

        if (!_coordinator.IsUnlocked) return;

        if (_folderDropdownOpen && _folderOptions.Count > 0)
        {
            int rowPx = LayoutPrimitives.ScaleDip(30, _dpi);
            int? delta = vk switch
            {
                Win32Methods.VK_DOWN => 1,
                Win32Methods.VK_UP => -1,
                Win32Methods.VK_NEXT => MainFlyoutLayout.MaxVisibleFolderRows,
                Win32Methods.VK_PRIOR => -MainFlyoutLayout.MaxVisibleFolderRows,
                _ => null
            };
            if (delta.HasValue)
            {
                _targetFolderScrollPx = Math.Clamp(_targetFolderScrollPx + delta.Value * rowPx, 0f, _layout.MaxFolderScrollPx);
                SyncAnimationTargetsAndSchedule();
                RebuildLayout();
                Repaint();
                return;
            }
        }

        if (ctrl && _selectedCardIdx >= 0)
        {
            if (vk == 'U') { CopyItemFieldFromIndex(_selectedCardIdx, SecretFieldKind.Username); RebuildLayout(); Repaint(); return; }
            if (vk == 'T') { CopyItemFieldFromIndex(_selectedCardIdx, SecretFieldKind.TotpCode); RebuildLayout(); Repaint(); return; }
        }

        if (vk == Win32Methods.VK_DOWN && _filteredItems.Count > 0)
        {
            _selectedCardIdx = Math.Min(_filteredItems.Count - 1, _selectedCardIdx + 1);
            EnsureSelectedCardVisible();
            SyncAnimationTargetsAndSchedule();
            RebuildLayout();
            Repaint();
        }
        else if (vk == Win32Methods.VK_UP && _filteredItems.Count > 0)
        {
            _selectedCardIdx = Math.Max(0, _selectedCardIdx - 1);
            EnsureSelectedCardVisible();
            SyncAnimationTargetsAndSchedule();
            RebuildLayout();
            Repaint();
        }
    }

    private void EnsureSelectedCardVisible()
    {
        if (_selectedCardIdx < 0 || _layout.ListViewportRect is not { } lv) return;
        int cardH = LayoutPrimitives.ScaleDip(56, _dpi);
        int pitch = LayoutPrimitives.ScaleDip(62, _dpi);
        float top = _selectedCardIdx * pitch;
        float bottom = top + cardH;
        if (top < _targetScrollPx)
        {
            _targetScrollPx = top;
        }
        else if (bottom > _targetScrollPx + lv.Height)
        {
            _targetScrollPx = bottom - lv.Height;
        }
        _targetScrollPx = Math.Clamp(_targetScrollPx, 0f, _layout.MaxScrollPx);
    }

    private void HandleCharInput(char ch)
    {
        if (ch == '\r' || ch == '\n' || ch == '\t' || ch == 27 || ch == 22 /* Ctrl+V */ || ch == 1 /* Ctrl+A */) return;
        var target = GetActiveInputBuffer();
        if (target is null) return;

        if (ch == '\b') target.Backspace();
        else if (!char.IsControl(ch)) target.AppendChar(ch);

        if (ReferenceEquals(target, _searchInput))
        {
            _scrollOffset = 0;
            _scrollPx = 0f;
            _targetScrollPx = 0f;
            _selectedCardIdx = 0;
            RebuildItems();
            RebuildLayout();
        }
        Repaint();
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
                hIcon = TrayIconSet.TryLoadAppIcon(small: false, shared: true),
                hIconSm = TrayIconSet.TryLoadAppIcon(small: true, shared: true),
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
                            inst.RenderFlyout(inst._canvas, inst._fonts, inst._theme, inst._layout, inst._acrylicActive, inst._dpi);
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
                bool moved = MathF.Abs(mx - inst._pointerX) >= 0.5f || MathF.Abs(my - inst._pointerY) >= 0.5f || !inst._pointerInside;
                inst._pointerX = mx;
                inst._pointerY = my;
                inst._pointerInside = true;
                var next = inst._layout.HitTest(mx, my);
                if (next != inst._hoverHit)
                {
                    inst._hoverHit = next;
                    inst.UpdateCloseHoverTarget();
                    moved = true;
                }
                if (moved)
                {
                    _ = Win32Methods.InvalidateRect(hwnd, null, false);
                }
                return 0;
            }

            case WM_MOUSELEAVE_CODE:
                inst._mouseTracked = false;
                if (inst._pointerInside || inst._hoverHit is not null)
                {
                    inst._pointerInside = false;
                    inst._hoverHit = null;
                    inst.UpdateCloseHoverTarget();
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
                inst._lastPointerY = my;
                var released = inst._layout.HitTest(mx, my);
                var pressed = inst._pressedHit;
                inst._pressedHit = null;
                if (pressed is not null && released == pressed)
                {
                    inst.ExecuteHit(released);
                }
                return 0;
            }

            case Win32Methods.WM_MOUSEWHEEL:
                if (inst._activeTab == MainFlyoutTab.Vault && inst._coordinator.IsUnlocked)
                {
                    int delta = Win32Methods.GET_WHEEL_DELTA_WPARAM(wParam);
                    float notches = -delta / 120f;

                    if (inst._folderDropdownOpen && inst._layout.FolderDropdownRect is { } fdr)
                    {
                        var pt = new Win32Methods.POINT
                        {
                            X = Win32Methods.GET_X_LPARAM(lParam),
                            Y = Win32Methods.GET_Y_LPARAM(lParam)
                        };
                        _ = Win32Methods.ScreenToClient(hwnd, &pt);
                        bool overFolderUi = fdr.Contains(pt.X, pt.Y) || (inst._layout.FolderSelectorRect is { } fs && fs.Contains(pt.X, pt.Y));
                        if (overFolderUi)
                        {
                            if (inst._layout.MaxFolderScrollPx > 0)
                            {
                                float stepPx = notches * LayoutPrimitives.ScaleDip(36, inst._dpi);
                                inst._targetFolderScrollPx = Math.Clamp(inst._targetFolderScrollPx + stepPx, 0f, inst._layout.MaxFolderScrollPx);
                                inst.SyncAnimationTargetsAndSchedule();
                            }
                            return 0;
                        }
                    }

                    if (inst._layout.MaxScrollPx > 0)
                    {
                        float stepPx = notches * LayoutPrimitives.ScaleDip(54, inst._dpi);
                        inst._targetScrollPx = Math.Clamp(inst._targetScrollPx + stepPx, 0f, inst._layout.MaxScrollPx);
                        inst.SyncAnimationTargetsAndSchedule();
                    }
                }
                else if (inst._activeTab == MainFlyoutTab.Settings && inst._layout.MaxSettingsScrollPx > 0)
                {
                    int delta = Win32Methods.GET_WHEEL_DELTA_WPARAM(wParam);
                    float stepPx = (-delta / 120f) * LayoutPrimitives.ScaleDip(48, inst._dpi);
                    inst._targetSettingsScrollPx = Math.Clamp(inst._targetSettingsScrollPx + stepPx, 0f, inst._layout.MaxSettingsScrollPx);
                    inst.SyncAnimationTargetsAndSchedule();
                }
                return 0;

            case Win32Methods.WM_KEYDOWN:
                inst.HandleKeyDown((int)wParam);
                return 0;

            case Win32Methods.WM_CHAR:
                inst.HandleCharInput((char)wParam);
                return 0;

            case Win32Methods.WM_ACTIVATE:
                if (((int)wParam & 0xFFFF) == Win32Methods.WA_INACTIVE && !inst._suppressDeactivateDismiss)
                {
                    Dismiss();
                    return 0;
                }
                break;

            case WM_APP_LOGIN_DONE:
                inst.HandleLoginCompleted();
                return 0;

            case WM_APP_MUTATION_DONE:
                inst.HandleMutationCompleted();
                return 0;

            case WM_APP_AUTO_HELLO:
                inst.StartAsyncWindowsHelloVerify();
                inst.RebuildLayout();
                inst.Repaint();
                return 0;

            case WM_APP_HELLO_DONE:
                inst.HandleWindowsHelloCompleted();
                return 0;

            case Win32Methods.WM_TIMER:
                if (wParam == TimerAnimId)
                {
                    inst.StepAnimations();
                    inst.Repaint();
                    return 0;
                }
                inst.RebuildItems();
                inst.RebuildLayout();
                inst.Repaint();
                return 0;

            case WM_APP_REFRESH:
                inst.RebuildItems();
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
