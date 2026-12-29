using KerkenezVault.Core.Security;

namespace KerkenezVault.Ui;

public enum MainFlyoutTab
{
    Vault = 0,
    Generator = 1,
    Settings = 2
}

public enum GeneratorSubTab
{
    Password = 0,
    Passphrase = 1,
    Totp = 2
}

public enum LoginServerPreset
{
    BitwardenUs = 0,
    BitwardenEu = 1,
    SelfHosted = 2
}

public enum FlyoutHitKind
{
    None = 0,
    HeaderSync,
    HeaderLock,
    HeaderAvatar,
    TabVault,
    TabGenerator,
    TabSettings,
    BottomClose,

    // Sign-in / Unlock / Reprompt
    LoginServerUs,
    LoginServerEu,
    LoginServerCustom,
    LoginServerUrlInput,
    LoginEmailInput,
    LoginPasswordInput,
    LoginTwoFactorInput,
    LoginPasteCode,
    LoginSubmit,
    LoginUseDemo,
    LoginUseKeePass,
    LoginSwitchToSignIn,
    LoginSignOut,

    // KeePass local onboarding & conflict resolution
    KpPathInput,
    KpBrowseFile,
    KpKeyFilePick,
    KpKeyFileClear,
    KpPasswordInput,
    KpCreateSubmit,
    KpOpenExisting,
    KpSwitchToBitwarden,

    ConflictReload,
    ConflictSaveCopy,
    ConflictOverwrite,

    AuthInputFocus,
    AuthPinFocus,
    AuthUnlockOrEnrollCta,
    AuthFallbackMasterCta,
    AuthFallbackKindToggle,
    AuthFallbackSubmitCta,
    RepromptInputFocus,
    RepromptConfirm,
    RepromptCancel,

    // Vault view - Unlocked (Bitwarden-style)
    SearchBox,
    SearchClear,
    FilterCycle,
    FolderSelectorToggle,
    FolderDropdownBackdrop,
    FolderOption,
    FolderCreateRow,
    FolderRenamePill,
    FolderScrollbarTrack,
    FolderPromptInput,
    FolderPromptSave,
    FolderPromptCancel,
    AllItemsToggle,
    ItemCard,
    ItemCopyUser,
    ItemCopyPass,
    ItemCopyTotp,
    ItemMoreMenu,
    AddItemFab,

    // Item More Action Sheet
    MoreActionBackdrop,
    MoreActionAutoType,
    MoreActionAutoTypePass,
    MoreActionEdit,
    MoreActionCopyUser,
    MoreActionCopyPass,
    MoreActionCopyTotp,
    MoreActionOpenUrl,
    MoreActionDelete,
    MoreActionClose,

    // Generator view
    GenSubPassword,
    GenSubPassphrase,
    GenSubTotp,
    GenPwdLenMinus,
    GenPwdLenPlus,
    GenToggleUpper,
    GenToggleLower,
    GenToggleDigits,
    GenToggleSymbols,
    GenToggleAmbiguous,
    GenPhraseWordsMinus,
    GenPhraseWordsPlus,
    GenPhraseSepCycle,
    GenPhraseCapToggle,
    GenPhraseNumToggle,
    GenTotpSecretFocus,
    GenTotpAlgCycle,
    GenTotpDigitsToggle,
    GenRegenerate,
    GenCopy,

    // Settings view
    SetProfileSwitchCycle,
    SetAddLocalKeePassProfile,
    SetAddBitwardenProfile,
    SetProviderCycle,
    SetKeePassFilePick,
    SetKeePassKeyFilePick,
    SetKeePassRecycleBinToggle,
    SetSyncNow,
    SetSyncEngineCycle,
    SetLanSelfSignedTlsToggle,
    SetSignInOrOut,
    SetAutoTypeModeCycle,
    SetAutoTypeSeqCycle,
    SetAuthModeCycle,
    SetHelloFallbackToggle,
    SetReenrollStart,
    SetRetentionCycle,
    SetClipboardDurationCycle,
    SetUiGraceCycle,
    SetHotkeyCycle,
    SetThemeCycle,
    SetStartWithWinToggle,
    SetCreateShortcuts,
    SetIncludeNotesToggle,
    SetOpenConfigFolder
}

public sealed record FlyoutHitRegion(FlyoutHitKind Kind, TrayRect Bounds, int Index = -1);

public sealed record VaultCardLayout(
    TrayRect CardRect,
    TrayRect AvatarRect,
    TrayRect CopyUserRect,
    TrayRect CopyPassRect,
    TrayRect CopyTotpRect,
    TrayRect MoreRect,
    int ItemIndex);

public sealed class MainFlyoutLayout
{
    public const int FlyoutDipWidth = 376;
    public const int FlyoutDipHeight = 540;
    public const int MaxVisibleFolderRows = 6;

    public int WidthPx { get; init; }
    public int HeightPx { get; init; }

    public TrayRect HeaderRect { get; init; }
    public TrayRect HeaderSyncRect { get; init; }
    public TrayRect? HeaderLockRect { get; init; }
    public TrayRect HeaderAvatarRect { get; init; }
    public TrayRect TitleRowRect { get; init; }
    public TrayRect ContentRect { get; init; }
    public TrayRect? ToastRect { get; init; }

    // Bottom 4-button navigation bar (3 wider tabs + 1 narrower red-hover X close)
    public TrayRect BottomNavRect { get; init; }
    public TrayRect TabVaultRect { get; init; }
    public TrayRect TabGeneratorRect { get; init; }
    public TrayRect TabSettingsRect { get; init; }
    public TrayRect BottomCloseRect { get; init; }

    // Sign-in form
    public TrayRect? LoginCardRect { get; init; }
    public TrayRect? LoginServerUsRect { get; init; }
    public TrayRect? LoginServerEuRect { get; init; }
    public TrayRect? LoginServerCustomRect { get; init; }
    public TrayRect? LoginServerUrlRect { get; init; }
    public TrayRect? LoginEmailRect { get; init; }
    public TrayRect? LoginPasswordRect { get; init; }
    public TrayRect? LoginTwoFactorRect { get; init; }
    public TrayRect? LoginPasteCodeRect { get; init; }
    public TrayRect? LoginSubmitRect { get; init; }
    public TrayRect? LoginUseDemoRect { get; init; }
    public TrayRect? LoginUseKeePassRect { get; init; }

    // KeePass Onboarding & Conflict Overlay
    public TrayRect? KpCardRect { get; init; }
    public TrayRect? KpPathRect { get; init; }
    public TrayRect? KpBrowseRect { get; init; }
    public TrayRect? KpKeyFileRect { get; init; }
    public TrayRect? KpKeyClearRect { get; init; }
    public TrayRect? KpPasswordRect { get; init; }
    public TrayRect? KpCreateRect { get; init; }
    public TrayRect? KpOpenExistingRect { get; init; }
    public TrayRect? KpSwitchAltRect { get; init; }

    public TrayRect? ConflictCardRect { get; init; }
    public TrayRect? ConflictReloadRect { get; init; }
    public TrayRect? ConflictSaveCopyRect { get; init; }
    public TrayRect? ConflictOverwriteRect { get; init; }

    // Unlock / enroll / reprompt
    public TrayRect? AuthCardRect { get; init; }
    public TrayRect? AuthInputRect { get; init; }
    public TrayRect? AuthPinInputRect { get; init; }
    public TrayRect? AuthCtaRect { get; init; }
    public TrayRect? AuthAltCtaRect { get; init; }
    public TrayRect? AuthFallbackKindToggleRect { get; init; }
    public TrayRect? AuthFallbackSubmitRect { get; init; }
    public TrayRect? AuthSignOutRect { get; init; }

    // Vault unlocked (Bitwarden-style)
    public TrayRect? SearchBoxRect { get; init; }
    public TrayRect? SearchClearRect { get; init; }
    public TrayRect? FilterBtnRect { get; init; }
    public TrayRect? FolderSelectorRect { get; init; }
    public TrayRect? FolderDropdownRect { get; init; }
    public TrayRect? FolderListViewportRect { get; init; }
    public TrayRect? FolderScrollbarTrackRect { get; init; }
    public TrayRect? FolderScrollbarThumbRect { get; init; }
    public IReadOnlyList<(TrayRect Rect, int OptionIndex)> FolderDropdownRows { get; init; } = Array.Empty<(TrayRect, int)>();
    public IReadOnlyList<(TrayRect Rect, int OptionIndex)> FolderRenameRects { get; init; } = Array.Empty<(TrayRect, int)>();
    public TrayRect? FolderCreateRowRect { get; init; }
    public TrayRect? FolderPromptCardRect { get; init; }
    public TrayRect? FolderPromptInputRect { get; init; }
    public TrayRect? FolderPromptSaveRect { get; init; }
    public TrayRect? FolderPromptCancelRect { get; init; }
    public TrayRect? AllItemsHeaderRect { get; init; }
    public TrayRect? ListViewportRect { get; init; }
    public IReadOnlyList<VaultCardLayout> VisibleCards { get; init; } = Array.Empty<VaultCardLayout>();
    public TrayRect? AddItemFabRect { get; init; }
    public TrayRect? AutoTypeBannerRect { get; init; }
    public float MaxScrollPx { get; init; }
    public float MaxFolderScrollPx { get; init; }
    public float MaxSettingsScrollPx { get; init; }

    // More action sheet
    public TrayRect? MoreSheetRect { get; init; }
    public IReadOnlyList<(FlyoutHitKind Kind, string Label, TrayRect Rect)> MoreSheetRows { get; init; } = Array.Empty<(FlyoutHitKind, string, TrayRect)>();

    // Generator
    public TrayRect? GenSubTrackRect { get; init; }
    public TrayRect? GenSubPwdRect { get; init; }
    public TrayRect? GenSubPhraseRect { get; init; }
    public TrayRect? GenSubTotpRect { get; init; }
    public TrayRect? GenOutputCardRect { get; init; }
    public TrayRect? GenRegenRect { get; init; }
    public TrayRect? GenCopyRect { get; init; }
    public IReadOnlyList<(FlyoutHitKind Kind, string Label, string ValueText, bool? ToggleState, TrayRect Rect, TrayRect? MinusRect, TrayRect? PlusRect)> GenControls { get; init; }
        = Array.Empty<(FlyoutHitKind, string, string, bool?, TrayRect, TrayRect?, TrayRect?)>();

    // Settings
    public IReadOnlyList<(FlyoutHitKind Kind, string Label, string ValueText, bool? ToggleState, TrayRect Rect)> SettingsRows { get; init; }
        = Array.Empty<(FlyoutHitKind, string, string, bool?, TrayRect)>();
    public int MaxSettingsScrollOffset { get; init; }

    public IReadOnlyList<FlyoutHitRegion> HitRegions { get; init; } = Array.Empty<FlyoutHitRegion>();

    public FlyoutHitRegion? HitTest(int px, int py)
    {
        for (int i = HitRegions.Count - 1; i >= 0; i--)
        {
            if (HitRegions[i].Bounds.Contains(px, py))
            {
                return HitRegions[i];
            }
        }
        return null;
    }

    public static MainFlyoutLayout Build(
        int dpi,
        MainFlyoutTab activeTab,
        GeneratorSubTab genTab,
        bool isUnlocked,
        bool showSignInForm,
        LoginServerPreset serverPreset,
        bool showTwoFactorInput,
        bool needsEnrollment,
        AuthMode authMode,
        bool isRepromptOpen,
        bool folderDropdownOpen,
        int folderOptionCount,
        bool allItemsCollapsed,
        int itemCount,
        int scrollOffset,
        bool hasSearchQuery,
        bool hasMoreSheet,
        bool moreSheetHasTotp,
        bool moreSheetHasUrl,
        bool hasToast,
        int settingsScrollOffset = 0,
        int folderScrollOffset = 0,
        bool hasFolderPrompt = false,
        Func<int, bool>? canRenameFolderOption = null,
        bool showKeePassOnboarding = false,
        bool hasKeePassKeyFile = false,
        bool hasConflictOverlay = false,
        bool hasSealedPin = false,
        float? scrollPixelOffset = null,
        float? folderScrollPixelOffset = null,
        float? settingsScrollPixelOffset = null,
        float? folderDropdownAnim = null,
        float? allItemsAnim = null,
        float? moreSheetAnim = null)
    {
        int S(int dip) => LayoutPrimitives.ScaleDip(dip, dpi);

        int widthPx = S(FlyoutDipWidth);
        int heightPx = S(FlyoutDipHeight);
        int padX = S(14);
        int innerW = widthPx - padX * 2;
        var hits = new List<FlyoutHitRegion>(64);

        // 1. Top Brand Header (44 DIP)
        var headerRect = new TrayRect(0, 0, widthPx, S(44));
        int btnSz = S(28);
        int btnY = (headerRect.Height - btnSz) / 2;
        var avatarRect = new TrayRect(widthPx - padX - btnSz, btnY, btnSz, btnSz);
        hits.Add(new FlyoutHitRegion(FlyoutHitKind.HeaderAvatar, avatarRect));

        TrayRect? headerLock = null;
        int syncX;
        if (isUnlocked)
        {
            headerLock = new TrayRect(avatarRect.X - S(6) - btnSz, btnY, btnSz, btnSz);
            hits.Add(new FlyoutHitRegion(FlyoutHitKind.HeaderLock, headerLock.Value));
            syncX = headerLock.Value.X - S(6) - btnSz;
        }
        else
        {
            syncX = avatarRect.X - S(6) - btnSz;
        }
        var headerSync = new TrayRect(syncX, btnY, btnSz, btnSz);
        hits.Add(new FlyoutHitRegion(FlyoutHitKind.HeaderSync, headerSync));

        // 2. View Title Row (32 DIP)
        var titleRowRect = new TrayRect(padX, headerRect.Bottom + S(4), innerW, S(30));

        // 3. Bottom 4-button Navigation Bar (54 DIP tall)
        int navH = S(54);
        var bottomNavRect = new TrayRect(0, heightPx - navH, widthPx, navH);
        int closeW = S(54);
        int tabsAreaW = widthPx - closeW;
        int tabW = tabsAreaW / 3;
        var tabVault = new TrayRect(0, bottomNavRect.Y, tabW, navH);
        var tabGen = new TrayRect(tabW, bottomNavRect.Y, tabW, navH);
        var tabSet = new TrayRect(tabW * 2, bottomNavRect.Y, tabsAreaW - tabW * 2, navH);
        var bottomClose = new TrayRect(tabsAreaW, bottomNavRect.Y, closeW, navH);

        hits.Add(new FlyoutHitRegion(FlyoutHitKind.TabVault, tabVault));
        hits.Add(new FlyoutHitRegion(FlyoutHitKind.TabGenerator, tabGen));
        hits.Add(new FlyoutHitRegion(FlyoutHitKind.TabSettings, tabSet));
        hits.Add(new FlyoutHitRegion(FlyoutHitKind.BottomClose, bottomClose));

        var contentRect = new TrayRect(padX, titleRowRect.Bottom + S(6), innerW, bottomNavRect.Y - S(8) - (titleRowRect.Bottom + S(6)));
        bool showAutoTypeBanner = activeTab == MainFlyoutTab.Vault && isUnlocked && !isRepromptOpen && !hasFolderPrompt;
        TrayRect? autoTypeBanner = showAutoTypeBanner
            ? new TrayRect(padX, bottomNavRect.Y - S(22), innerW, S(18))
            : null;
        int toastBottom = showAutoTypeBanner ? autoTypeBanner!.Value.Y - S(4) : bottomNavRect.Y - S(6);
        TrayRect? toastRect = hasToast
            ? new TrayRect(padX, toastBottom - S(26), innerW - S(56), S(26))
            : null;

        TrayRect? loginCard = null, srvUs = null, srvEu = null, srvCustom = null, srvUrl = null, loginEmail = null, loginPwd = null, login2fa = null, loginPaste = null, loginSub = null, loginDemo = null, loginKp = null;
        TrayRect? kpCard = null, kpPath = null, kpBrowse = null, kpKey = null, kpKeyClr = null, kpPwd = null, kpCreate = null, kpOpen = null, kpAlt = null;
        TrayRect? conflictCard = null, conflictReload = null, conflictSaveCopy = null, conflictOverwrite = null;
        TrayRect? authCard = null, authInput = null, authPinInput = null, authCta = null, authAltCta = null, authFallbackKindToggle = null, authFallbackSubmit = null, authSignOut = null;
        TrayRect? searchBox = null, searchClear = null, filterBtn = null, folderSel = null, folderDropdownRect = null, folderListViewport = null, folderScrollTrack = null, folderScrollThumb = null, folderCreateRow = null, folderPromptCard = null, folderPromptInput = null, folderPromptSave = null, folderPromptCancel = null, allItemsHdr = null, listViewport = null, addFab = null;
        var folderRows = new List<(TrayRect, int)>();
        var folderRenameRows = new List<(TrayRect, int)>();
        var visibleCards = new List<VaultCardLayout>();
        TrayRect? moreSheet = null;
        var moreSheetRows = new List<(FlyoutHitKind, string, TrayRect)>();

        TrayRect? genSubTrack = null, genSubPwd = null, genSubPhrase = null, genSubTotp = null, genOut = null, genRegen = null, genCopy = null;
        var genControls = new List<(FlyoutHitKind, string, string, bool?, TrayRect, TrayRect?, TrayRect?)>();
        var settingsRows = new List<(FlyoutHitKind, string, string, bool?, TrayRect)>();
        int maxSettingsScrollOffset = 0;
        float maxScrollPx = 0f, maxFolderScrollPx = 0f, maxSettingsScrollPx = 0f;

        static TrayRect? ClipTo(TrayRect r, TrayRect clip)
        {
            int x0 = Math.Max(r.X, clip.X);
            int y0 = Math.Max(r.Y, clip.Y);
            int x1 = Math.Min(r.Right, clip.Right);
            int y1 = Math.Min(r.Bottom, clip.Bottom);
            return x1 > x0 && y1 > y0 ? new TrayRect(x0, y0, x1 - x0, y1 - y0) : null;
        }
        static float EaseOutCubic(float t)
        {
            float c = Math.Clamp(t, 0f, 1f);
            float inv = 1f - c;
            return 1f - inv * inv * inv;
        }

        if (activeTab == MainFlyoutTab.Vault)
        {
            if (isRepromptOpen)
            {
                authCard = new TrayRect(padX, contentRect.Y + S(12), innerW, S(210));
                authInput = new TrayRect(authCard.Value.X + S(12), authCard.Value.Y + S(74), authCard.Value.Width - S(24), S(36));
                int halfW = (authCard.Value.Width - S(30)) / 2;
                authCta = new TrayRect(authCard.Value.X + S(12), authInput.Value.Bottom + S(14), halfW, S(36));
                authAltCta = new TrayRect(authCta.Value.Right + S(6), authCta.Value.Y, authCard.Value.Width - S(30) - halfW, S(36));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.RepromptInputFocus, authInput.Value));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.RepromptConfirm, authCta.Value));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.RepromptCancel, authAltCta.Value));
            }
            else if (isUnlocked && hasFolderPrompt)
            {
                folderPromptCard = new TrayRect(padX, contentRect.Y + S(14), innerW, S(186));
                folderPromptInput = new TrayRect(folderPromptCard.Value.X + S(12), folderPromptCard.Value.Y + S(70), folderPromptCard.Value.Width - S(24), S(36));
                int halfW = (folderPromptCard.Value.Width - S(30)) / 2;
                folderPromptSave = new TrayRect(folderPromptCard.Value.X + S(12), folderPromptInput.Value.Bottom + S(14), halfW, S(36));
                folderPromptCancel = new TrayRect(folderPromptSave.Value.Right + S(6), folderPromptSave.Value.Y, folderPromptCard.Value.Width - S(30) - halfW, S(36));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.FolderPromptInput, folderPromptInput.Value));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.FolderPromptSave, folderPromptSave.Value));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.FolderPromptCancel, folderPromptCancel.Value));
            }
            else if (!isUnlocked && showKeePassOnboarding)
            {
                kpCard = new TrayRect(padX, contentRect.Y, innerW, contentRect.Height);
                int kx = kpCard.Value.X + S(12);
                int kw = kpCard.Value.Width - S(24);
                int ky = kpCard.Value.Y + S(58);

                int browseW = S(64);
                kpPath = new TrayRect(kx, ky, kw - browseW - S(6), S(34));
                kpBrowse = new TrayRect(kpPath.Value.Right + S(6), ky, browseW, S(34));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.KpPathInput, kpPath.Value));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.KpBrowseFile, kpBrowse.Value));
                ky += S(42);

                if (hasKeePassKeyFile)
                {
                    int clrW = S(54);
                    kpKey = new TrayRect(kx, ky, kw - clrW - S(6), S(30));
                    kpKeyClr = new TrayRect(kpKey.Value.Right + S(6), ky, clrW, S(30));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.KpKeyFilePick, kpKey.Value));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.KpKeyFileClear, kpKeyClr.Value));
                }
                else
                {
                    kpKey = new TrayRect(kx, ky, kw, S(30));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.KpKeyFilePick, kpKey.Value));
                }
                ky += S(38);

                kpPwd = new TrayRect(kx, ky, kw, S(36));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.KpPasswordInput, kpPwd.Value));
                ky += S(44);

                kpCreate = new TrayRect(kx, ky, kw, S(36));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.KpCreateSubmit, kpCreate.Value));
                ky += S(42);

                kpOpen = new TrayRect(kx, ky, kw, S(30));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.KpOpenExisting, kpOpen.Value));
                ky += S(36);

                kpAlt = new TrayRect(kx, ky, kw, S(26));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.KpSwitchToBitwarden, kpAlt.Value));
            }
            else if (!isUnlocked && showSignInForm)
            {
                loginCard = new TrayRect(padX, contentRect.Y, innerW, contentRect.Height);
                int lx = loginCard.Value.X + S(12);
                int lw = loginCard.Value.Width - S(24);
                int ly = loginCard.Value.Y + S(42);

                // Server preset segmented pills
                int srvH = S(26);
                int sw = (lw - S(8)) / 3;
                srvUs = new TrayRect(lx, ly, sw, srvH);
                srvEu = new TrayRect(srvUs.Value.Right + S(4), ly, sw, srvH);
                srvCustom = new TrayRect(srvEu.Value.Right + S(4), ly, lw - sw * 2 - S(8), srvH);
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginServerUs, srvUs.Value));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginServerEu, srvEu.Value));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginServerCustom, srvCustom.Value));
                ly += srvH + S(8);

                if (serverPreset == LoginServerPreset.SelfHosted)
                {
                    srvUrl = new TrayRect(lx, ly, lw, S(32));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginServerUrlInput, srvUrl.Value));
                    ly += S(38);
                }

                loginEmail = new TrayRect(lx, ly, lw, S(34));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginEmailInput, loginEmail.Value));
                ly += S(40);

                loginPwd = new TrayRect(lx, ly, lw, S(34));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginPasswordInput, loginPwd.Value));
                ly += S(40);

                if (showTwoFactorInput)
                {
                    login2fa = new TrayRect(lx, ly, lw, S(34));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginTwoFactorInput, login2fa.Value));
                    int pW = S(52);
                    int pH = S(22);
                    loginPaste = new TrayRect(login2fa.Value.Right - pW - S(6), login2fa.Value.Y + (login2fa.Value.Height - pH) / 2, pW, pH);
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginPasteCode, loginPaste.Value));
                    ly += S(40);
                }

                loginSub = new TrayRect(lx, ly + S(2), lw, S(36));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginSubmit, loginSub.Value));
                ly += S(42);

                int halfOpt = (lw - S(6)) / 2;
                loginDemo = new TrayRect(lx, ly, halfOpt, S(28));
                loginKp = new TrayRect(loginDemo.Value.Right + S(6), ly, lw - halfOpt - S(6), S(28));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginUseDemo, loginDemo.Value));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginUseKeePass, loginKp.Value));
            }
            else if (!isUnlocked)
            {
                bool isHelloDirect = !needsEnrollment && authMode == AuthMode.WindowsHello;
                int cardH = isHelloDirect
                    ? S(326)
                    : (needsEnrollment && authMode == AuthMode.CustomPin ? S(316) : S(268));
                authCard = new TrayRect(padX, contentRect.Y + S(6), innerW, Math.Min(cardH, contentRect.Height - S(8)));
                int ax = authCard.Value.X + S(12);
                int aw = authCard.Value.Width - S(24);
                int ay = authCard.Value.Y + S(64);

                if (isHelloDirect)
                {
                    authCta = new TrayRect(ax, ay, aw, S(36));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.AuthUnlockOrEnrollCta, authCta.Value));
                    ay += S(44);

                    if (hasSealedPin)
                    {
                        authFallbackKindToggle = new TrayRect(ax, ay, aw, S(24));
                        hits.Add(new FlyoutHitRegion(FlyoutHitKind.AuthFallbackKindToggle, authFallbackKindToggle.Value));
                        ay += S(30);
                    }
                    else
                    {
                        ay += S(18);
                    }

                    authInput = new TrayRect(ax, ay, aw, S(36));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.AuthInputFocus, authInput.Value));
                    ay += S(42);

                    authFallbackSubmit = new TrayRect(ax, ay, aw, S(34));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.AuthFallbackSubmitCta, authFallbackSubmit.Value));
                    ay += S(40);

                    authSignOut = new TrayRect(ax, Math.Min(authCard.Value.Bottom - S(46), ay), aw, S(26));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginSwitchToSignIn, authSignOut.Value));
                }
                else
                {
                    if (needsEnrollment || authMode is AuthMode.CustomPin or AuthMode.MasterPassword)
                    {
                        authInput = new TrayRect(ax, ay, aw, S(36));
                        hits.Add(new FlyoutHitRegion(FlyoutHitKind.AuthInputFocus, authInput.Value));
                        ay += S(44);
                    }

                    if (needsEnrollment && authMode == AuthMode.CustomPin)
                    {
                        authPinInput = new TrayRect(ax, ay, aw, S(36));
                        hits.Add(new FlyoutHitRegion(FlyoutHitKind.AuthPinFocus, authPinInput.Value));
                        ay += S(44);
                    }

                    authCta = new TrayRect(ax, ay + S(4), aw, S(38));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.AuthUnlockOrEnrollCta, authCta.Value));
                    ay += S(48);

                    if (!needsEnrollment && authMode != AuthMode.MasterPassword)
                    {
                        authAltCta = new TrayRect(ax, ay, aw, S(28));
                        hits.Add(new FlyoutHitRegion(FlyoutHitKind.AuthFallbackMasterCta, authAltCta.Value));
                        ay += S(34);
                    }

                    authSignOut = new TrayRect(ax, Math.Min(authCard.Value.Bottom - S(34), ay), aw, S(28));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.LoginSwitchToSignIn, authSignOut.Value));
                }
            }
            else
            {
                // Unlocked Bitwarden-style Vault View
                int vy = contentRect.Y;
                int filterSz = S(36);
                searchBox = new TrayRect(padX, vy, innerW - filterSz - S(8), filterSz);
                filterBtn = new TrayRect(searchBox.Value.Right + S(8), vy, filterSz, filterSz);
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.SearchBox, searchBox.Value));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.FilterCycle, filterBtn.Value));

                if (hasSearchQuery)
                {
                    int clrSz = S(22);
                    searchClear = new TrayRect(searchBox.Value.Right - clrSz - S(8), searchBox.Value.Y + (filterSz - clrSz) / 2, clrSz, clrSz);
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.SearchClear, searchClear.Value));
                }
                vy += filterSz + S(10);

                // Folder Selector (replaces "Autofill suggestions" slot from screenshot)
                folderSel = new TrayRect(padX, vy, innerW, S(28));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.FolderSelectorToggle, folderSel.Value));
                vy += S(28) + S(6);

                // "All items" (or selected folder) header (stays anchored when dropdown opens)
                allItemsHdr = new TrayRect(padX, vy, innerW, S(26));
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.AllItemsToggle, allItemsHdr.Value));
                vy += S(26) + S(6);

                int vaultBottom = autoTypeBanner!.Value.Y - S(4);
                int fullListH = Math.Max(0, vaultBottom - vy);
                float effAllItemsAnim = Math.Clamp(allItemsAnim ?? (allItemsCollapsed ? 0f : 1f), 0f, 1f);
                float listAnimEased = EaseOutCubic(allItemsCollapsed ? Math.Min(effAllItemsAnim, 1f) : effAllItemsAnim);
                int animatedListH = allItemsCollapsed && effAllItemsAnim <= 0.005f
                    ? 0
                    : (int)MathF.Round(fullListH * listAnimEased);
                listViewport = new TrayRect(padX, vy, innerW, animatedListH);

                if (itemCount > 0 && fullListH > S(30) && listViewport.Value.Height > S(6))
                {
                    int cardH = S(56);
                    int cardGap = S(6);
                    int stride = cardH + cardGap;
                    int totalContentH = itemCount * cardH + Math.Max(0, itemCount - 1) * cardGap;
                    maxScrollPx = Math.Max(0f, totalContentH - fullListH);
                    float effScrollPx = scrollPixelOffset.HasValue
                        ? Math.Clamp(scrollPixelOffset.Value, 0f, maxScrollPx)
                        : Math.Clamp(scrollOffset * (float)stride, 0f, maxScrollPx);
                    int scrollPxInt = (int)MathF.Round(effScrollPx);

                    int firstIdx = Math.Max(0, scrollPxInt / stride);
                    int lastIdx = Math.Min(itemCount - 1, (scrollPxInt + listViewport.Value.Height) / stride + 1);

                    int actSz = S(26);
                    int actGap = S(4);
                    int avSz = S(32);

                    for (int idx = firstIdx; idx <= lastIdx; idx++)
                    {
                        int cy = vy + idx * stride - scrollPxInt;
                        if (cy >= listViewport.Value.Bottom || cy + cardH <= listViewport.Value.Y) continue;

                        var card = new TrayRect(padX, cy, innerW, cardH);
                        var av = new TrayRect(card.X + S(10), card.Y + (cardH - avSz) / 2, avSz, avSz);

                        int ay = card.Y + (cardH - actSz) / 2;
                        var moreR = new TrayRect(card.Right - actSz - S(6), ay, actSz, actSz);
                        var passR = new TrayRect(moreR.X - actSz - actGap, ay, actSz, actSz);
                        var userR = new TrayRect(passR.X - actSz - actGap, ay, actSz, actSz);
                        var totpR = new TrayRect(userR.X - actSz - actGap, ay, actSz, actSz);

                        visibleCards.Add(new VaultCardLayout(card, av, userR, passR, totpR, moreR, idx));

                        if (ClipTo(card, listViewport.Value) is { } hitCard)
                        {
                            hits.Add(new FlyoutHitRegion(FlyoutHitKind.ItemCard, hitCard, idx));
                        }
                        if (ClipTo(totpR, listViewport.Value) is { } hitTotp)
                        {
                            hits.Add(new FlyoutHitRegion(FlyoutHitKind.ItemCopyTotp, hitTotp, idx));
                        }
                        if (ClipTo(userR, listViewport.Value) is { } hitUser)
                        {
                            hits.Add(new FlyoutHitRegion(FlyoutHitKind.ItemCopyUser, hitUser, idx));
                        }
                        if (ClipTo(passR, listViewport.Value) is { } hitPass)
                        {
                            hits.Add(new FlyoutHitRegion(FlyoutHitKind.ItemCopyPass, hitPass, idx));
                        }
                        if (ClipTo(moreR, listViewport.Value) is { } hitMore)
                        {
                            hits.Add(new FlyoutHitRegion(FlyoutHitKind.ItemMoreMenu, hitMore, idx));
                        }
                    }
                }

                // Floating scrollable folder dropdown overlay (pushed after cards so clicks win over cards)
                float effFolderAnim = Math.Clamp(folderDropdownAnim ?? (folderDropdownOpen ? 1f : 0f), 0f, 1f);
                float folderAnimEased = EaseOutCubic(effFolderAnim);
                if ((folderDropdownOpen || effFolderAnim > 0.005f) && folderOptionCount > 0 && folderAnimEased > 0.005f)
                {
                    int visFolders = Math.Min(folderOptionCount, MaxVisibleFolderRows);
                    int dropPad = S(4);
                    int fRowH = S(28);
                    int fRowGap = S(2);
                    int fStride = fRowH + fRowGap;
                    int createRowH = S(28);
                    int listH = visFolders * fRowH + Math.Max(0, visFolders - 1) * fRowGap;
                    int fullDropH = dropPad * 2 + listH + S(6) + createRowH;
                    int dropH = Math.Max(1, (int)MathF.Round(fullDropH * folderAnimEased));
                    int dropY = folderSel.Value.Bottom + S(3);

                    folderDropdownRect = new TrayRect(padX, dropY, innerW, dropH);
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.FolderDropdownBackdrop, folderDropdownRect.Value));

                    bool needsScrollbar = folderOptionCount > visFolders;
                    int scrollColW = needsScrollbar ? S(10) : 0;
                    int rowW = innerW - dropPad * 2 - scrollColW;

                    int totalFoldersH = folderOptionCount * fRowH + Math.Max(0, folderOptionCount - 1) * fRowGap;
                    maxFolderScrollPx = Math.Max(0f, totalFoldersH - listH);
                    float effFolderPx = folderScrollPixelOffset.HasValue
                        ? Math.Clamp(folderScrollPixelOffset.Value, 0f, maxFolderScrollPx)
                        : Math.Clamp(folderScrollOffset * (float)fStride, 0f, maxFolderScrollPx);
                    int folderPxInt = (int)MathF.Round(effFolderPx);

                    int listTopY = dropY + dropPad;
                    int clippedListH = Math.Max(0, Math.Min(listH, folderDropdownRect.Value.Bottom - dropPad - listTopY));
                    folderListViewport = new TrayRect(padX + dropPad, listTopY, innerW - dropPad * 2, clippedListH);

                    int firstOpt = Math.Max(0, folderPxInt / fStride);
                    int lastOpt = Math.Min(folderOptionCount - 1, (folderPxInt + listH) / fStride + 1);
                    int slideOffsetY = (int)MathF.Round((1f - folderAnimEased) * S(8));

                    for (int optIdx = firstOpt; optIdx <= lastOpt; optIdx++)
                    {
                        int ry = listTopY + optIdx * fStride - folderPxInt - slideOffsetY;
                        if (ry >= folderListViewport.Value.Bottom || ry + fRowH <= folderListViewport.Value.Y) continue;

                        bool canRename = canRenameFolderOption is not null && canRenameFolderOption(optIdx);
                        int renameW = canRename ? S(26) : 0;
                        int renameGap = canRename ? S(4) : 0;
                        var fr = new TrayRect(padX + dropPad, ry, rowW - renameW - renameGap, fRowH);
                        folderRows.Add((fr, optIdx));
                        if (folderAnimEased > 0.25f && ClipTo(fr, folderListViewport.Value) is { } hitFr)
                        {
                            hits.Add(new FlyoutHitRegion(FlyoutHitKind.FolderOption, hitFr, optIdx));
                        }
                        if (canRename)
                        {
                            var rr = new TrayRect(fr.Right + renameGap, ry, renameW, fRowH);
                            folderRenameRows.Add((rr, optIdx));
                            if (folderAnimEased > 0.25f && ClipTo(rr, folderListViewport.Value) is { } hitRr)
                            {
                                hits.Add(new FlyoutHitRegion(FlyoutHitKind.FolderRenamePill, hitRr, optIdx));
                            }
                        }
                    }

                    if (needsScrollbar && folderAnimEased > 0.4f)
                    {
                        int trackX = folderDropdownRect.Value.Right - dropPad - S(5);
                        int trackY = dropY + dropPad + S(2);
                        int trackH = Math.Max(S(16), listH - S(4));
                        folderScrollTrack = new TrayRect(trackX - S(3), trackY, S(10), trackH);

                        int thumbH = Math.Max(S(20), (int)MathF.Round(trackH * ((float)visFolders / folderOptionCount)));
                        int maxThumbTravel = Math.Max(0, trackH - thumbH);
                        float frac = maxFolderScrollPx > 0f ? effFolderPx / maxFolderScrollPx : 0f;
                        int thumbY = trackY + (int)MathF.Round(maxThumbTravel * frac);
                        folderScrollThumb = new TrayRect(trackX, thumbY, S(4), thumbH);
                        hits.Add(new FlyoutHitRegion(FlyoutHitKind.FolderScrollbarTrack, folderScrollTrack.Value));
                    }

                    var rawCreate = new TrayRect(padX + dropPad, dropY + dropPad + listH + S(6) - slideOffsetY, innerW - dropPad * 2, createRowH);
                    if (ClipTo(rawCreate, folderDropdownRect.Value) is { } clippedCreate)
                    {
                        folderCreateRow = rawCreate;
                        if (folderAnimEased > 0.35f)
                        {
                            hits.Add(new FlyoutHitRegion(FlyoutHitKind.FolderCreateRow, clippedCreate));
                        }
                    }
                }

                // Floating circular '+' FAB in bottom-right of Vault area (pushed AFTER cards so clicks always win)
                int fabSz = S(44);
                addFab = new TrayRect(contentRect.Right - fabSz - S(6), vaultBottom - fabSz - S(4), fabSz, fabSz);
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.AddItemFab, addFab.Value));

                float effMoreAnim = Math.Clamp(moreSheetAnim ?? (hasMoreSheet ? 1f : 0f), 0f, 1f);
                float moreEased = EaseOutCubic(effMoreAnim);
                if ((hasMoreSheet || effMoreAnim > 0.005f) && moreEased > 0.005f)
                {
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.MoreActionBackdrop, contentRect));
                    int rowCnt = 7 + (moreSheetHasTotp ? 1 : 0) + (moreSheetHasUrl ? 1 : 0);
                    int sRowH = S(30);
                    int sRowGap = S(3);
                    int sh = S(14) + rowCnt * sRowH + Math.Max(0, rowCnt - 1) * sRowGap;
                    int sw = S(226);
                    int finalY = Math.Max(contentRect.Y + S(12), vaultBottom - sh - S(8));
                    int slideUpY = (int)MathF.Round((1f - moreEased) * S(24));
                    int animH = Math.Max(1, (int)MathF.Round(sh * (0.35f + 0.65f * moreEased)));
                    moreSheet = new TrayRect(contentRect.Right - sw, finalY + (sh - animH) + slideUpY, sw, animH);

                    int sy = moreSheet.Value.Y + S(7);
                    void AddMoreRow(FlyoutHitKind k, string lbl)
                    {
                        var rr = new TrayRect(moreSheet.Value.X + S(8), sy, moreSheet.Value.Width - S(16), sRowH);
                        moreSheetRows.Add((k, lbl, rr));
                        if (ClipTo(rr, moreSheet.Value) is { } clippedRow)
                        {
                            hits.Add(new FlyoutHitRegion(k, clippedRow));
                        }
                        sy += sRowH + sRowGap;
                    }
                    AddMoreRow(FlyoutHitKind.MoreActionAutoType, "Auto-Type Sequence");
                    AddMoreRow(FlyoutHitKind.MoreActionAutoTypePass, "Auto-Type Password");
                    AddMoreRow(FlyoutHitKind.MoreActionEdit, "Edit Item");
                    AddMoreRow(FlyoutHitKind.MoreActionCopyUser, "Copy Username");
                    AddMoreRow(FlyoutHitKind.MoreActionCopyPass, "Copy Password");
                    if (moreSheetHasTotp) AddMoreRow(FlyoutHitKind.MoreActionCopyTotp, "Copy TOTP Code");
                    if (moreSheetHasUrl) AddMoreRow(FlyoutHitKind.MoreActionOpenUrl, "Open Website");
                    AddMoreRow(FlyoutHitKind.MoreActionDelete, "Delete Item");
                    AddMoreRow(FlyoutHitKind.MoreActionClose, "Close");
                }
                if (hasConflictOverlay)
                {
                    conflictCard = new TrayRect(padX + S(6), contentRect.Y + S(42), innerW - S(12), S(236));
                    int cx = conflictCard.Value.X + S(14);
                    int cw = conflictCard.Value.Width - S(28);
                    int cy = conflictCard.Value.Y + S(82);
                    conflictReload = new TrayRect(cx, cy, cw, S(36));
                    conflictSaveCopy = new TrayRect(cx, cy + S(44), cw, S(36));
                    conflictOverwrite = new TrayRect(cx, cy + S(88), cw, S(36));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.ConflictReload, conflictReload.Value));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.ConflictSaveCopy, conflictSaveCopy.Value));
                    hits.Add(new FlyoutHitRegion(FlyoutHitKind.ConflictOverwrite, conflictOverwrite.Value));
                }
            }
        }
        else if (activeTab == MainFlyoutTab.Generator)
        {
            int gy = contentRect.Y;
            int subH = S(30);
            int subPad = S(3);
            genSubTrack = new TrayRect(padX, gy, innerW, subH);
            int sw = (innerW - subPad * 4) / 3;
            genSubPwd = new TrayRect(padX + subPad, gy + subPad, sw, subH - subPad * 2);
            genSubPhrase = new TrayRect(genSubPwd.Value.Right + subPad, gy + subPad, sw, subH - subPad * 2);
            genSubTotp = new TrayRect(genSubPhrase.Value.Right + subPad, gy + subPad, innerW - subPad * 4 - sw * 2, subH - subPad * 2);
            hits.Add(new FlyoutHitRegion(FlyoutHitKind.GenSubPassword, genSubPwd.Value));
            hits.Add(new FlyoutHitRegion(FlyoutHitKind.GenSubPassphrase, genSubPhrase.Value));
            hits.Add(new FlyoutHitRegion(FlyoutHitKind.GenSubTotp, genSubTotp.Value));
            gy += subH + S(10);

            genOut = new TrayRect(padX, gy, innerW, S(72));
            if (genTab == GeneratorSubTab.Totp)
            {
                hits.Add(new FlyoutHitRegion(FlyoutHitKind.GenTotpSecretFocus, genOut.Value));
            }
            gy += genOut.Value.Height + S(10);

            int halfBtn = (innerW - S(8)) / 2;
            genRegen = new TrayRect(padX, gy, halfBtn, S(36));
            genCopy = new TrayRect(genRegen.Value.Right + S(8), gy, innerW - halfBtn - S(8), S(36));
            hits.Add(new FlyoutHitRegion(FlyoutHitKind.GenRegenerate, genRegen.Value));
            hits.Add(new FlyoutHitRegion(FlyoutHitKind.GenCopy, genCopy.Value));
            gy += S(36) + S(12);

            int ctrlH = S(30);
            int ctrlGap = S(4);
            void AddStepRow(FlyoutHitKind minusK, FlyoutHitKind plusK, string label)
            {
                var r = new TrayRect(padX, gy, innerW, ctrlH);
                int bSz = S(24);
                var plusR = new TrayRect(r.Right - bSz - S(6), r.Y + (ctrlH - bSz) / 2, bSz, bSz);
                var minusR = new TrayRect(plusR.X - S(40) - bSz, plusR.Y, bSz, bSz);
                genControls.Add((minusK, label, string.Empty, null, r, minusR, plusR));
                hits.Add(new FlyoutHitRegion(minusK, minusR));
                hits.Add(new FlyoutHitRegion(plusK, plusR));
                gy += ctrlH + ctrlGap;
            }
            void AddToggleRow(FlyoutHitKind kind, string label)
            {
                var r = new TrayRect(padX, gy, innerW, ctrlH);
                genControls.Add((kind, label, string.Empty, true, r, null, null));
                hits.Add(new FlyoutHitRegion(kind, r));
                gy += ctrlH + ctrlGap;
            }

            if (genTab == GeneratorSubTab.Password)
            {
                AddStepRow(FlyoutHitKind.GenPwdLenMinus, FlyoutHitKind.GenPwdLenPlus, "Length");
                AddToggleRow(FlyoutHitKind.GenToggleUpper, "Uppercase (A–Z)");
                AddToggleRow(FlyoutHitKind.GenToggleLower, "Lowercase (a–z)");
                AddToggleRow(FlyoutHitKind.GenToggleDigits, "Digits (0–9)");
                AddToggleRow(FlyoutHitKind.GenToggleSymbols, "Symbols (!@#…)");
                AddToggleRow(FlyoutHitKind.GenToggleAmbiguous, "Exclude Ambiguous (0O1lI)");
            }
            else if (genTab == GeneratorSubTab.Passphrase)
            {
                AddStepRow(FlyoutHitKind.GenPhraseWordsMinus, FlyoutHitKind.GenPhraseWordsPlus, "Words");
                AddToggleRow(FlyoutHitKind.GenPhraseSepCycle, "Separator");
                AddToggleRow(FlyoutHitKind.GenPhraseCapToggle, "Capitalize Words");
                AddToggleRow(FlyoutHitKind.GenPhraseNumToggle, "Include Number");
            }
            else
            {
                AddToggleRow(FlyoutHitKind.GenTotpAlgCycle, "Algorithm");
                AddToggleRow(FlyoutHitKind.GenTotpDigitsToggle, "Digits");
            }
        }
        else if (activeTab == MainFlyoutTab.Settings)
        {
            int rowH = S(28);
            int rowGap = S(4);
            int stride = rowH + rowGap;
            (FlyoutHitKind Kind, string Label)[] defs =
            [
                (FlyoutHitKind.SetProfileSwitchCycle, "Vault Profile"),
                (FlyoutHitKind.SetAddLocalKeePassProfile, "New Local (.kdbx)"),
                (FlyoutHitKind.SetAddBitwardenProfile, "New Bitwarden Prof"),
                (FlyoutHitKind.SetProviderCycle, "Active Provider"),
                (FlyoutHitKind.SetKeePassFilePick, "KeePass .kdbx File"),
                (FlyoutHitKind.SetKeePassKeyFilePick, "KeePass Key File"),
                (FlyoutHitKind.SetKeePassRecycleBinToggle, "Include Recycle Bin"),
                (FlyoutHitKind.SetSyncNow, "Sync Vault Now"),
                (FlyoutHitKind.SetSyncEngineCycle, "Sync Engine"),
                (FlyoutHitKind.SetLanSelfSignedTlsToggle, "LAN Self-Signed TLS"),
                (FlyoutHitKind.SetSignInOrOut, "Bitwarden Account"),
                (FlyoutHitKind.SetAutoTypeModeCycle, "Auto-Type Mode"),
                (FlyoutHitKind.SetAutoTypeSeqCycle, "Auto-Type Seq"),
                (FlyoutHitKind.SetAuthModeCycle, "Unlock Auth Mode"),
                (FlyoutHitKind.SetHelloFallbackToggle, "Hello DPAPI Fallback"),
                (FlyoutHitKind.SetReenrollStart, "Re-Enroll Unlock Key"),
                (FlyoutHitKind.SetRetentionCycle, "RAM Retention"),
                (FlyoutHitKind.SetClipboardDurationCycle, "Clipboard Auto-Clear"),
                (FlyoutHitKind.SetUiGraceCycle, "Resume Grace"),
                (FlyoutHitKind.SetHotkeyCycle, "Global Hotkey"),
                (FlyoutHitKind.SetThemeCycle, "Theme"),
                (FlyoutHitKind.SetStartWithWinToggle, "Start with Windows"),
                (FlyoutHitKind.SetCreateShortcuts, "Start Menu & Desktop"),
                (FlyoutHitKind.SetIncludeNotesToggle, "Include Secure Notes"),
                (FlyoutHitKind.SetOpenConfigFolder, "Open Config Folder")
            ];

            int maxRows = Math.Max(1, (contentRect.Height + rowGap) / stride);
            maxSettingsScrollOffset = Math.Max(0, defs.Length - maxRows);
            int totalSettingsH = defs.Length * rowH + Math.Max(0, defs.Length - 1) * rowGap;
            maxSettingsScrollPx = Math.Max(0f, totalSettingsH - contentRect.Height);
            float effSetPx = settingsScrollPixelOffset.HasValue
                ? Math.Clamp(settingsScrollPixelOffset.Value, 0f, maxSettingsScrollPx)
                : Math.Clamp(settingsScrollOffset * (float)stride, 0f, maxSettingsScrollPx);
            int setPxInt = (int)MathF.Round(effSetPx);

            for (int i = 0; i < defs.Length; i++)
            {
                int sy = contentRect.Y + i * stride - setPxInt;
                if (sy >= contentRect.Bottom || sy + rowH <= contentRect.Y) continue;
                var (kind, label) = defs[i];
                var r = new TrayRect(padX, sy, innerW, rowH);
                settingsRows.Add((kind, label, string.Empty, null, r));
                if (ClipTo(r, contentRect) is { } hitR)
                {
                    hits.Add(new FlyoutHitRegion(kind, hitR));
                }
            }
        }

        return new MainFlyoutLayout
        {
            WidthPx = widthPx,
            HeightPx = heightPx,
            HeaderRect = headerRect,
            HeaderSyncRect = headerSync,
            HeaderLockRect = headerLock,
            HeaderAvatarRect = avatarRect,
            TitleRowRect = titleRowRect,
            ContentRect = contentRect,
            ToastRect = toastRect,
            BottomNavRect = bottomNavRect,
            TabVaultRect = tabVault,
            TabGeneratorRect = tabGen,
            TabSettingsRect = tabSet,
            BottomCloseRect = bottomClose,
            LoginCardRect = loginCard,
            LoginServerUsRect = srvUs,
            LoginServerEuRect = srvEu,
            LoginServerCustomRect = srvCustom,
            LoginServerUrlRect = srvUrl,
            LoginEmailRect = loginEmail,
            LoginPasswordRect = loginPwd,
            LoginTwoFactorRect = login2fa,
            LoginPasteCodeRect = loginPaste,
            LoginSubmitRect = loginSub,
            LoginUseDemoRect = loginDemo,
            LoginUseKeePassRect = loginKp,
            KpCardRect = kpCard,
            KpPathRect = kpPath,
            KpBrowseRect = kpBrowse,
            KpKeyFileRect = kpKey,
            KpKeyClearRect = kpKeyClr,
            KpPasswordRect = kpPwd,
            KpCreateRect = kpCreate,
            KpOpenExistingRect = kpOpen,
            KpSwitchAltRect = kpAlt,
            ConflictCardRect = conflictCard,
            ConflictReloadRect = conflictReload,
            ConflictSaveCopyRect = conflictSaveCopy,
            ConflictOverwriteRect = conflictOverwrite,
            AuthCardRect = authCard,
            AuthInputRect = authInput,
            AuthPinInputRect = authPinInput,
            AuthCtaRect = authCta,
            AuthAltCtaRect = authAltCta,
            AuthFallbackKindToggleRect = authFallbackKindToggle,
            AuthFallbackSubmitRect = authFallbackSubmit,
            AuthSignOutRect = authSignOut,
            SearchBoxRect = searchBox,
            SearchClearRect = searchClear,
            FilterBtnRect = filterBtn,
            FolderSelectorRect = folderSel,
            FolderDropdownRect = folderDropdownRect,
            FolderListViewportRect = folderListViewport,
            FolderScrollbarTrackRect = folderScrollTrack,
            FolderScrollbarThumbRect = folderScrollThumb,
            FolderDropdownRows = folderRows,
            FolderRenameRects = folderRenameRows,
            FolderCreateRowRect = folderCreateRow,
            FolderPromptCardRect = folderPromptCard,
            FolderPromptInputRect = folderPromptInput,
            FolderPromptSaveRect = folderPromptSave,
            FolderPromptCancelRect = folderPromptCancel,
            AllItemsHeaderRect = allItemsHdr,
            ListViewportRect = listViewport,
            VisibleCards = visibleCards,
            AddItemFabRect = addFab,
            AutoTypeBannerRect = autoTypeBanner,
            MaxScrollPx = maxScrollPx,
            MaxFolderScrollPx = maxFolderScrollPx,
            MaxSettingsScrollPx = maxSettingsScrollPx,
            MoreSheetRect = moreSheet,
            MoreSheetRows = moreSheetRows,
            GenSubTrackRect = genSubTrack,
            GenSubPwdRect = genSubPwd,
            GenSubPhraseRect = genSubPhrase,
            GenSubTotpRect = genSubTotp,
            GenOutputCardRect = genOut,
            GenRegenRect = genRegen,
            GenCopyRect = genCopy,
            GenControls = genControls,
            SettingsRows = settingsRows,
            MaxSettingsScrollOffset = maxSettingsScrollOffset,
            HitRegions = hits
        };
    }
}
