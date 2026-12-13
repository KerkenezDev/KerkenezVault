using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using KerkenezVault.Core.Generators;
using KerkenezVault.Core.Providers;
using KerkenezVault.Core.Security;
using KerkenezVault.Native;
using KerkenezVault.Tray;

namespace KerkenezVault.Ui;

/// <summary>
/// Dedicated Windhawk TintedGlass modal item editor (Create / Edit Login item).
/// Destroyed via DestroyWindow on Save/Cancel/Esc with unconditional SecureInputBuffer zeroization.
/// </summary>
internal sealed unsafe class ItemEditorWindow
{
    private const string WindowClassName = "KerkenezVault_ItemEditor";
    private const uint WM_MOUSELEAVE_CODE = 0x02A3;
    private const uint WM_APP_SAVE_DONE = Win32Methods.WM_APP + 72;
    private const nuint TimerSlideAnimId = 1;
    private const float SlideDurationMs = 210f;

    private static bool s_classRegistered;
    private static ItemEditorWindow? s_active;

    private enum EditorFocusField
    {
        Name = 0,
        Username = 1,
        Password = 2,
        Totp = 3,
        Uri = 4,
        Notes = 5
    }

    private readonly VaultCoordinator _coordinator;
    private readonly Action<bool> _onClosed;
    private readonly string? _editingItemId;
    private readonly IReadOnlyList<VaultFolder> _folders;

    private readonly SecureInputBuffer _nameInput = new(128);
    private readonly SecureInputBuffer _userInput = new(128);
    private readonly SecureInputBuffer _pwdInput = new(128);
    private readonly SecureInputBuffer _totpInput = new(192);
    private readonly SecureInputBuffer _uriInput = new(256);
    private readonly SecureInputBuffer _notesInput = new(512);

    private int _folderIndex = -1; // -1 = No Folder
    private bool _favorite;
    private bool _reprompt;
    private bool _revealPassword;
    private bool _isSaving;
    private string _errorMessage = string.Empty;
    private VaultMutationResult? _pendingResult;

    private EditorFocusField _focus = EditorFocusField.Name;
    private nint _hwnd;
    private int _dpi = 96;
    private VaultTheme _theme;
    private bool _acrylicActive;
    private FontSet? _fonts;
    private FrostedCanvas? _canvas;
    private ItemEditorLayout _layout;
    private EditorHitRegion? _hoverHit;
    private EditorHitRegion? _pressedHit;
    private bool _mouseTracked;
    private bool _closing;
    private float _pointerX;
    private float _pointerY;
    private bool _pointerInside;
    private float _slideProgress;
    private long _slideStartTick;
    private bool _slideTimerRunning;
    private TrayRect _targetBounds;
    private int _hwndSlideOffsetPx;

    public static bool IsOpen => s_active is not null && s_active._hwnd != 0;

    private ItemEditorWindow(
        VaultCoordinator coordinator,
        VaultItemSummary? existingItem,
        IReadOnlyList<VaultFolder> folders,
        Action<bool> onClosed)
    {
        _coordinator = coordinator;
        _onClosed = onClosed;
        _folders = folders;
        _theme = VaultTheme.Resolve(coordinator.Config.Theme);
        _layout = ItemEditorLayout.Build(96);

        if (existingItem is not null)
        {
            _editingItemId = existingItem.Id;
            AppendText(_nameInput, existingItem.Name);
            AppendText(_userInput, existingItem.Username);
            AppendText(_uriInput, existingItem.PrimaryUri);
            _favorite = existingItem.Favorite;
            _reprompt = existingItem.Reprompt;

            for (int i = 0; i < folders.Count; i++)
            {
                if (string.Equals(folders[i].Id, existingItem.FolderId, StringComparison.Ordinal))
                {
                    _folderIndex = i;
                    break;
                }
            }

            // Load sensitive fields directly from decrypted SecretBuffers into SecureInputBuffers
            if (existingItem.HasPassword)
            {
                var pRes = coordinator.ReadItemFieldForEditor(existingItem.Id, SecretFieldKind.Password);
                if (pRes.Succeeded && pRes.ValueChars is not null)
                {
                    using (pRes.ValueChars)
                    {
                        foreach (char ch in pRes.ValueChars.AsReadOnlyCharSpan()) _pwdInput.AppendChar(ch);
                    }
                }
            }
            if (existingItem.HasTotp)
            {
                var tRes = coordinator.ReadItemFieldForEditor(existingItem.Id, SecretFieldKind.TotpSeed);
                if (tRes.Succeeded && tRes.ValueChars is not null)
                {
                    using (tRes.ValueChars)
                    {
                        foreach (char ch in tRes.ValueChars.AsReadOnlyCharSpan()) _totpInput.AppendChar(ch);
                    }
                }
            }
            var nRes = coordinator.ReadItemFieldForEditor(existingItem.Id, SecretFieldKind.Notes);
            if (nRes.Succeeded && nRes.ValueChars is not null)
            {
                using (nRes.ValueChars)
                {
                    foreach (char ch in nRes.ValueChars.AsReadOnlyCharSpan()) _notesInput.AppendChar(ch);
                }
            }
        }
    }

    public static void Open(
        nint ownerHwnd,
        int anchorX,
        int anchorY,
        VaultCoordinator coordinator,
        VaultItemSummary? existingItem,
        Action<bool> onClosed)
    {
        if (IsOpen) Dismiss();

        var snap = coordinator.GetMetadataSnapshot();
        var folders = snap?.Folders ?? Array.Empty<VaultFolder>();

        EnsureClassRegistered();
        var inst = new ItemEditorWindow(coordinator, existingItem, folders, onClosed);
        s_active = inst;

        nint hInst = Win32Methods.GetModuleHandleW(null);
        nint hwnd;
        fixed (char* pClass = WindowClassName)
        fixed (char* pTitle = existingItem is null ? "New Item" : "Edit Item")
        {
            hwnd = Win32Methods.CreateWindowExW(
                Win32Methods.WS_EX_TOPMOST | Win32Methods.WS_EX_TOOLWINDOW,
                pClass, pTitle, Win32Methods.WS_POPUP,
                0, 0, ItemEditorLayout.EditorDipWidth, ItemEditorLayout.EditorDipHeight,
                ownerHwnd, 0, hInst, 0);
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
        inst._layout = ItemEditorLayout.Build(inst._dpi);

        var workArea = GetMonitorWorkArea(anchorX, anchorY);
        var bounds = LayoutPrimitives.ComputePopupBounds(
            anchorX, anchorY, inst._layout.WidthPx, inst._layout.HeightPx, workArea, LayoutPrimitives.ScaleDip(8, inst._dpi));
        inst._targetBounds = bounds;
        if (BackdropContrastSampler.SampleAverageLuminance(bounds) is { } lum)
        {
            inst._theme = inst._theme.AdaptForBackdrop(lum);
        }

        inst._acrylicActive = LazyWin32.ApplyFrostedFrame(
            hwnd, inst._theme.IsLight, inst._theme.EnableTransparency, inst._theme.AcrylicGradientAbgr, inst._theme.DwmBorderColorRef);

        inst._fonts = FontSet.Create(inst._dpi);
        nint screenDc = Win32Methods.GetDC(0);
        inst._canvas = FrostedCanvas.Create(screenDc, bounds.Width, bounds.Height);
        _ = Win32Methods.ReleaseDC(0, screenDc);

        inst._slideProgress = 0f;
        inst._slideStartTick = Environment.TickCount64;
        inst._hwndSlideOffsetPx = Math.Min(LayoutPrimitives.ScaleDip(28, inst._dpi), Math.Max(0, workArea.Right - bounds.Right));

        _ = Win32Methods.SetWindowPos(
            hwnd, Win32Methods.HWND_TOPMOST, bounds.X + inst._hwndSlideOffsetPx, bounds.Y, bounds.Width, bounds.Height,
            Win32Methods.SWP_SHOWWINDOW | Win32Methods.SWP_NOOWNERZORDER);
        inst._slideTimerRunning = Win32Methods.SetTimer(hwnd, TimerSlideAnimId, 16, 0) != 0;
        _ = Win32Methods.SetForegroundWindow(hwnd);
        _ = Win32Methods.InvalidateRect(hwnd, null, false);
    }

    public static void Dismiss(bool saved = false)
    {
        var active = s_active;
        if (active is null || active._closing) return;
        active._closing = true;

        nint hwnd = active._hwnd;
        active._hwnd = 0;
        s_active = null;

        if (hwnd != 0)
        {
            if (active._slideTimerRunning)
            {
                _ = Win32Methods.KillTimer(hwnd, TimerSlideAnimId);
                active._slideTimerRunning = false;
            }
            _ = Win32Methods.ReleaseCapture();
            _ = Win32Methods.DestroyWindow(hwnd);
        }

        active.DisposeInputs();
        active._fonts?.Dispose();
        active._fonts = null;
        active._canvas?.Dispose();
        active._canvas = null;
        active._onClosed(saved);
    }

    private void DisposeInputs()
    {
        _nameInput.Dispose();
        _userInput.Dispose();
        _pwdInput.Dispose();
        _totpInput.Dispose();
        _uriInput.Dispose();
        _notesInput.Dispose();
    }

    private void Repaint()
    {
        if (_hwnd == 0 || _canvas is null || _fonts is null) return;
        RenderEditor();
        _ = Win32Methods.InvalidateRect(_hwnd, null, false);
    }

    private void StepSlideAnimation()
    {
        float t = Math.Clamp((Environment.TickCount64 - _slideStartTick) / SlideDurationMs, 0f, 1f);
        _slideProgress = t;
        float inv = 1f - t;
        float eased = 1f - inv * inv * inv;

        if (_hwnd != 0 && _hwndSlideOffsetPx > 0)
        {
            int curOffset = (int)MathF.Round((1f - eased) * _hwndSlideOffsetPx);
            _ = Win32Methods.SetWindowPos(
                _hwnd, 0, _targetBounds.X + curOffset, _targetBounds.Y, 0, 0,
                Win32Methods.SWP_NOSIZE | Win32Methods.SWP_NOZORDER | Win32Methods.SWP_NOACTIVATE);
        }

        if (t >= 1f && _slideTimerRunning && _hwnd != 0)
        {
            _ = Win32Methods.KillTimer(_hwnd, TimerSlideAnimId);
            _slideTimerRunning = false;
        }
    }

    private void RenderEditor()
    {
        if (_canvas is null || _fonts is null) return;
        int S(int d) => LayoutPrimitives.ScaleDip(d, _dpi);
        var c = _canvas;
        var f = _fonts;
        var t = _theme;
        var l = _layout;

        float invSlide = 1f - Math.Clamp(_slideProgress, 0f, 1f);
        float eased = 1f - invSlide * invSlide * invSlide;
        int dx = (int)MathF.Round((1f - eased) * S(64));
        static TrayRect Sh(TrayRect r, int offset) => offset == 0 ? r : new TrayRect(r.X + offset, r.Y, r.Width, r.Height);

        c.ClearFrosted(t.BgBase, _acrylicActive);
        c.ClipRect = new TrayRect(0, 0, l.WidthPx, l.HeightPx);

        // Header
        c.FillRect(l.HeaderRect, t.CardBg);
        c.DrawHLine(0, l.WidthPx, l.HeaderRect.Bottom, t.Divider);
        string title = _editingItemId is null ? "New Login Item" : "Edit Login Item";
        c.DrawText(title, f.Title, t.TextPrimary, new TrayRect(S(14) + dx, l.HeaderRect.Y, l.CloseRect.X - S(20), l.HeaderRect.Height), Win32Methods.DT_LEFT);

        var closeR = Sh(l.CloseRect, dx);
        bool closeHov = _hoverHit?.Kind == EditorHitKind.CloseX;
        if (closeHov)
        {
            c.FillRoundedRect(closeR, S(6), Rgba8.Rgba(214, 42, 54, 210));
        }
        c.DrawFluentReveal(closeR, S(6), _pointerX, _pointerY, _pointerInside, closeHov, t, _dpi);
        c.DrawCross(closeR.X + closeR.Width * 0.5f, closeR.Y + closeR.Height * 0.5f, S(5), 1.5f, t.TextPrimary);

        DrawField(c, f, t, Sh(l.NameRect, dx), _nameInput.AsReadOnlySpan(), "Item Name (required)…", false, _focus == EditorFocusField.Name, S);

        // Folder Selector row
        var folderR = Sh(l.FolderRect, dx);
        bool fHov = _hoverHit?.Kind == EditorHitKind.FieldFolderCycle;
        c.FillRoundedRect(folderR, S(7), t.CardBg);
        c.StrokeRoundedRect(folderR, S(7), 1f, t.Divider.WithAlpha(24));
        c.DrawFluentReveal(folderR, S(7), _pointerX, _pointerY, _pointerInside, fHov, t, _dpi);
        string folderName = _folderIndex >= 0 && _folderIndex < _folders.Count ? _folders[_folderIndex].Name : "No Folder";
        c.DrawText($"Folder: {folderName}", f.Small, t.TextPrimary, new TrayRect(folderR.X + S(10), folderR.Y, folderR.Width - S(40), folderR.Height), Win32Methods.DT_LEFT);
        c.DrawText("▾", f.Micro, t.TextMuted, new TrayRect(folderR.Right - S(24), folderR.Y, S(16), folderR.Height), Win32Methods.DT_RIGHT);

        DrawField(c, f, t, Sh(l.UsernameRect, dx), _userInput.AsReadOnlySpan(), "Username or Email…", false, _focus == EditorFocusField.Username, S);

        // Password box with Reveal + Gen pills
        var pwdR = Sh(l.PasswordRect, dx);
        var revR = Sh(l.RevealPasswordRect, dx);
        var genR = Sh(l.GeneratePasswordRect, dx);
        c.FillRoundedRect(pwdR, S(7), t.SegmentTrack);
        c.StrokeRoundedRect(pwdR, S(7), 1f, _focus == EditorFocusField.Password ? t.Accent : t.Divider);
        var pwdTextRect = new TrayRect(pwdR.X + S(10), pwdR.Y, revR.X - pwdR.X - S(14), pwdR.Height);
        if (_pwdInput.Length == 0)
        {
            c.DrawText("Password…", f.Small, t.TextMuted, pwdTextRect, Win32Methods.DT_LEFT);
        }
        else if (_revealPassword)
        {
            c.DrawText(_pwdInput.AsReadOnlySpan(), f.Mono, t.TextPrimary, pwdTextRect, Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
        }
        else
        {
            int dots = Math.Min(_pwdInput.Length, 24);
            Span<char> mask = stackalloc char[dots];
            mask.Fill('•');
            c.DrawText(mask, f.Body, t.TextPrimary, pwdTextRect, Win32Methods.DT_LEFT);
        }

        DrawMiniPill(c, f, t, revR, _hoverHit?.Kind == EditorHitKind.ToggleRevealPassword, _revealPassword ? "Hide" : "Show", S);
        DrawMiniPill(c, f, t, genR, _hoverHit?.Kind == EditorHitKind.GeneratePassword, "Gen", S);

        DrawField(c, f, t, Sh(l.TotpRect, dx), _totpInput.AsReadOnlySpan(), "TOTP Key or otpauth:// URI…", true, _focus == EditorFocusField.Totp, S);
        DrawField(c, f, t, Sh(l.UriRect, dx), _uriInput.AsReadOnlySpan(), "Website URL (https://…)…", false, _focus == EditorFocusField.Uri, S);
        DrawField(c, f, t, Sh(l.NotesRect, dx), _notesInput.AsReadOnlySpan(), "Notes…", false, _focus == EditorFocusField.Notes, S);

        DrawToggleRow(c, f, t, Sh(l.FavoriteRect, dx), "Favorite", _favorite, _hoverHit?.Kind == EditorHitKind.ToggleFavorite, S);
        DrawToggleRow(c, f, t, Sh(l.RepromptRect, dx), "Master Password Reprompt", _reprompt, _hoverHit?.Kind == EditorHitKind.ToggleReprompt, S);

        if (!string.IsNullOrEmpty(_errorMessage))
        {
            c.DrawText(_errorMessage, f.Micro, t.DangerText, Sh(l.ErrorRect, dx), Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
        }

        var cancelR = Sh(l.CancelRect, dx);
        bool cancelHov = _hoverHit?.Kind == EditorHitKind.ButtonCancel;
        c.FillRoundedRect(cancelR, S(7), t.CardBg);
        c.StrokeRoundedRect(cancelR, S(7), 1f, t.Divider.WithAlpha(24));
        c.DrawFluentReveal(cancelR, S(7), _pointerX, _pointerY, _pointerInside, cancelHov, t, _dpi);
        c.DrawText("Cancel", f.Small, t.TextSecondary, cancelR, Win32Methods.DT_CENTER);

        var saveR = Sh(l.SaveRect, dx);
        bool saveHov = _hoverHit?.Kind == EditorHitKind.ButtonSave;
        c.FillGlassPill(saveR, S(7), t.GlassBtnTint,
            saveHov ? t.GlassBtnHoverEdgeAlpha : t.GlassBtnEdgeAlpha,
            saveHov ? t.GlassBtnHoverCenterAlpha : t.GlassBtnCenterAlpha,
            t.GlassBtnBorder.WithAlpha((byte)(t.GlassBtnBorder.A / 3)), t.TopSheen);
        c.DrawFluentReveal(saveR, S(7), _pointerX, _pointerY, _pointerInside, saveHov, t, _dpi);
        c.DrawText(_isSaving ? "Saving…" : "Save Item", f.Small, t.TextPrimary, saveR, Win32Methods.DT_CENTER);

        c.ClipRect = null;
    }

    private static void DrawField(FrostedCanvas c, FontSet f, VaultTheme t, TrayRect r, ReadOnlySpan<char> text, string placeholder, bool masked, bool focused, Func<int, int> S)
    {
        c.FillRoundedRect(r, S(7), t.SegmentTrack);
        c.StrokeRoundedRect(r, S(7), 1f, focused ? t.Accent : t.Divider);
        var txtR = new TrayRect(r.X + S(10), r.Y, r.Width - S(20), r.Height);
        if (text.IsEmpty)
        {
            c.DrawText(placeholder, f.Small, t.TextMuted, txtR, Win32Methods.DT_LEFT);
            if (focused) c.DrawVLine(r.X + S(10), r.Y + S(8), r.Bottom - S(8), t.Accent);
        }
        else if (masked)
        {
            int dots = Math.Min(text.Length, 28);
            Span<char> mask = stackalloc char[dots];
            mask.Fill('•');
            c.DrawText(mask, f.Body, t.TextPrimary, txtR, Win32Methods.DT_LEFT);
        }
        else
        {
            c.DrawText(text, f.Small, t.TextPrimary, txtR, Win32Methods.DT_LEFT | Win32Methods.DT_END_ELLIPSIS);
        }
    }

    private void DrawMiniPill(FrostedCanvas c, FontSet f, VaultTheme t, TrayRect r, bool hov, string title, Func<int, int> S)
    {
        c.FillGlassPill(r, S(5), t.GlassBtnTint,
            hov ? t.GlassBtnHoverEdgeAlpha : t.GlassBtnEdgeAlpha,
            hov ? t.GlassBtnHoverCenterAlpha : t.GlassBtnCenterAlpha,
            t.GlassBtnBorder.WithAlpha((byte)(t.GlassBtnBorder.A / 3)), t.TopSheen);
        c.DrawFluentReveal(r, S(5), _pointerX, _pointerY, _pointerInside, hov, t, _dpi);
        c.DrawText(title, f.Micro, t.TextPrimary, r, Win32Methods.DT_CENTER);
    }

    private void DrawToggleRow(FrostedCanvas c, FontSet f, VaultTheme t, TrayRect r, string label, bool isOn, bool hov, Func<int, int> S)
    {
        c.DrawFluentReveal(r, S(6), _pointerX, _pointerY, _pointerInside, hov, t, _dpi);
        c.DrawText(label, f.Small, t.TextPrimary, new TrayRect(r.X + S(8), r.Y, r.Width - S(56), r.Height), Win32Methods.DT_LEFT);
        var sw = new TrayRect(r.Right - S(42), r.Y + (r.Height - S(17)) / 2, S(34), S(17));
        c.DrawToggleSwitch(sw, isOn, t);
    }

    private void ExecuteHit(EditorHitRegion hit)
    {
        switch (hit.Kind)
        {
            case EditorHitKind.CloseX:
            case EditorHitKind.ButtonCancel:
                Dismiss(saved: false);
                return;
            case EditorHitKind.FieldName:
                _focus = EditorFocusField.Name;
                break;
            case EditorHitKind.FieldFolderCycle:
                _folderIndex = _folders.Count == 0 ? -1 : (_folderIndex + 1 >= _folders.Count ? -1 : _folderIndex + 1);
                break;
            case EditorHitKind.FieldUsername:
                _focus = EditorFocusField.Username;
                break;
            case EditorHitKind.FieldPassword:
                _focus = EditorFocusField.Password;
                break;
            case EditorHitKind.ToggleRevealPassword:
                _revealPassword = !_revealPassword;
                break;
            case EditorHitKind.GeneratePassword:
            {
                var cfg = _coordinator.Config;
                using var gen = PasswordGenerator.Generate(new PasswordOptions(
                    cfg.GenPasswordLength, cfg.GenIncludeUpper, cfg.GenIncludeLower, cfg.GenIncludeDigits, cfg.GenIncludeSymbols, cfg.GenExcludeAmbiguous));
                _pwdInput.Clear();
                foreach (char ch in gen.AsReadOnlyCharSpan()) _pwdInput.AppendChar(ch);
                _focus = EditorFocusField.Password;
                break;
            }
            case EditorHitKind.FieldTotp:
                _focus = EditorFocusField.Totp;
                break;
            case EditorHitKind.FieldUri:
                _focus = EditorFocusField.Uri;
                break;
            case EditorHitKind.FieldNotes:
                _focus = EditorFocusField.Notes;
                break;
            case EditorHitKind.ToggleFavorite:
                _favorite = !_favorite;
                break;
            case EditorHitKind.ToggleReprompt:
                _reprompt = !_reprompt;
                break;
            case EditorHitKind.ButtonSave:
                StartSave();
                break;
        }
        Repaint();
    }

    private void StartSave()
    {
        if (_isSaving) return;
        _errorMessage = string.Empty;
        string name = new string(_nameInput.AsReadOnlySpan()).Trim();
        if (string.IsNullOrEmpty(name))
        {
            _errorMessage = "Item name is required.";
            return;
        }

        string? folderId = _folderIndex >= 0 && _folderIndex < _folders.Count ? _folders[_folderIndex].Id : null;
        var draft = new VaultItemDraft
        {
            Id = _editingItemId,
            Name = name,
            FolderId = folderId,
            Username = new string(_userInput.AsReadOnlySpan()).Trim(),
            PrimaryUri = new string(_uriInput.AsReadOnlySpan()).Trim(),
            Favorite = _favorite,
            Reprompt = _reprompt,
            PasswordChars = _pwdInput.Length > 0 ? SecretBuffer.FromChars(_pwdInput.AsReadOnlySpan()) : null,
            TotpChars = _totpInput.Length > 0 ? SecretBuffer.FromChars(_totpInput.AsReadOnlySpan()) : null,
            NotesChars = _notesInput.Length > 0 ? SecretBuffer.FromChars(_notesInput.AsReadOnlySpan()) : null
        };

        _isSaving = true;
        nint targetHwnd = _hwnd;
        bool isUpdate = _editingItemId is not null;

        _ = Task.Run(() =>
        {
            try
            {
                _pendingResult = isUpdate
                    ? _coordinator.UpdateItemAsync(draft).GetAwaiter().GetResult()
                    : _coordinator.CreateItemAsync(draft).GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                _pendingResult = new VaultMutationResult(false, null, ex.Message);
            }
            finally
            {
                draft.Dispose();
                if (targetHwnd != 0 && !_closing)
                {
                    _ = Win32Methods.PostMessageW(targetHwnd, WM_APP_SAVE_DONE, 0, 0);
                }
            }
        });
    }

    private void HandleSaveCompleted()
    {
        _isSaving = false;
        var res = _pendingResult;
        _pendingResult = null;
        if (res is null) return;

        if (res.Succeeded)
        {
            Dismiss(saved: true);
        }
        else if (res.ConflictDetected)
        {
            Dismiss(saved: false);
        }
        else
        {
            _errorMessage = res.Message;
            Repaint();
        }
    }

    private SecureInputBuffer ActiveInput => _focus switch
    {
        EditorFocusField.Username => _userInput,
        EditorFocusField.Password => _pwdInput,
        EditorFocusField.Totp => _totpInput,
        EditorFocusField.Uri => _uriInput,
        EditorFocusField.Notes => _notesInput,
        _ => _nameInput
    };

    private void HandleKeyDown(int vk)
    {
        if (vk == Win32Methods.VK_ESCAPE)
        {
            Dismiss(saved: false);
            return;
        }
        if (vk == Win32Methods.VK_TAB)
        {
            bool shift = (Win32Methods.GetKeyState(Win32Methods.VK_SHIFT) & 0x8000) != 0;
            int next = ((int)_focus + (shift ? 5 : 1)) % 6;
            _focus = (EditorFocusField)next;
            Repaint();
            return;
        }
        if (vk == Win32Methods.VK_RETURN)
        {
            StartSave();
            Repaint();
            return;
        }

        bool ctrl = (Win32Methods.GetKeyState(Win32Methods.VK_CONTROL) & 0x8000) != 0;
        if (ctrl && vk == 'V')
        {
            if (HardenedClipboard.TryReadTextDirect(span =>
            {
                var target = ActiveInput;
                foreach (char ch in span)
                {
                    if (!char.IsControl(ch)) target.AppendChar(ch);
                }
            }))
            {
                Repaint();
            }
            return;
        }
        if (ctrl && vk == 'A')
        {
            ActiveInput.Clear();
            Repaint();
        }
    }

    private void HandleChar(char ch)
    {
        if (ch == '\r' || ch == '\n' || ch == '\t' || ch == 27 || ch == 22 || ch == 1) return;
        if (ch == '\b') ActiveInput.Backspace();
        else if (!char.IsControl(ch)) ActiveInput.AppendChar(ch);
        Repaint();
    }

    private static void AppendText(SecureInputBuffer dst, string text)
    {
        foreach (char ch in text)
        {
            if (!char.IsControl(ch)) dst.AppendChar(ch);
        }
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
                            inst.RenderEditor();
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
                    var tme = new Win32Methods.TRACKMOUSEEVENT { cbSize = (uint)sizeof(Win32Methods.TRACKMOUSEEVENT), dwFlags = Win32Methods.TME_LEAVE, hwndTrack = hwnd };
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
                    _ = Win32Methods.InvalidateRect(hwnd, null, false);
                }
                return 0;
            case Win32Methods.WM_TIMER:
                if (wParam == TimerSlideAnimId)
                {
                    inst.StepSlideAnimation();
                    _ = Win32Methods.InvalidateRect(hwnd, null, false);
                    return 0;
                }
                break;
            case Win32Methods.WM_SETCURSOR:
                _ = Win32Methods.SetCursor(Win32Methods.LoadCursorW(0, inst._hoverHit is not null ? Win32Methods.IDC_HAND : Win32Methods.IDC_ARROW));
                return 1;
            case Win32Methods.WM_LBUTTONDOWN:
                inst._pressedHit = inst._layout.HitTest(Win32Methods.GET_X_LPARAM(lParam), Win32Methods.GET_Y_LPARAM(lParam));
                _ = Win32Methods.SetCapture(hwnd);
                return 0;
            case Win32Methods.WM_LBUTTONUP:
            {
                _ = Win32Methods.ReleaseCapture();
                var released = inst._layout.HitTest(Win32Methods.GET_X_LPARAM(lParam), Win32Methods.GET_Y_LPARAM(lParam));
                var pressed = inst._pressedHit;
                inst._pressedHit = null;
                if (pressed is not null && released == pressed) inst.ExecuteHit(released);
                return 0;
            }
            case Win32Methods.WM_KEYDOWN:
                inst.HandleKeyDown((int)wParam);
                return 0;
            case Win32Methods.WM_CHAR:
                inst.HandleChar((char)wParam);
                return 0;
            case WM_APP_SAVE_DONE:
                inst.HandleSaveCompleted();
                return 0;
            case Win32Methods.WM_ACTIVATE:
                if (((int)wParam & 0xFFFF) == Win32Methods.WA_INACTIVE && !inst._isSaving)
                {
                    Dismiss(saved: false);
                    return 0;
                }
                break;
            }
        }
        catch
        {
        }
        return Win32Methods.DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}
