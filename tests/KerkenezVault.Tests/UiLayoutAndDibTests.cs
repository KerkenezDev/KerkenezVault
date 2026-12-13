using System.Runtime.InteropServices;
using KerkenezVault.Core.Providers;
using KerkenezVault.Core.Security;
using KerkenezVault.Native;
using KerkenezVault.Tray;
using KerkenezVault.Ui;
using Xunit;

namespace KerkenezVault.Tests;

public sealed class UiLayoutAndDibTests
{
    [Fact]
    public void VaultTheme_Matches_Windhawk_TintedGlass_Tokens_In_Dark_And_Light()
    {
        var dark = VaultTheme.Build(isLight: false, enableTransparency: true, rawAccent: null);
        var light = VaultTheme.Build(isLight: true, enableTransparency: true, rawAccent: null);

        Assert.False(dark.IsLight);
        Assert.True(light.IsLight);
        Assert.Equal(0x8000_0000u, dark.AcrylicGradientAbgr);
        Assert.Equal(0xB0FC_F9F8u, light.AcrylicGradientAbgr);
        Assert.True(dark.BgBase.Luminance < 0.15f);
        Assert.True(light.BgBase.Luminance > 0.85f);
        Assert.True(dark.TextPrimary.Luminance > 0.85f);
        Assert.True(light.TextPrimary.Luminance < 0.15f);
        Assert.True(dark.GlassBtnCenterAlpha > dark.GlassBtnEdgeAlpha);
        Assert.True(light.GlassBtnCenterAlpha > light.GlassBtnEdgeAlpha);
    }

    [Theory]
    [InlineData(96)]
    [InlineData(120)]
    [InlineData(144)]
    [InlineData(192)]
    public void ContextMenu_And_MainFlyout_Layouts_Scale_Without_Overlaps_And_Hide_Pinned_When_Locked(int dpi)
    {
        var lockedMenu = ContextMenuLayout.Build(dpi, isUnlocked: false, pinnedCount: 3, hasToast: false);
        Assert.Null(lockedMenu.LockPillRect);
        Assert.Empty(lockedMenu.PinnedRows); // Zero metadata leak while locked

        var unlockedMenu = ContextMenuLayout.Build(dpi, isUnlocked: true, pinnedCount: 2, hasToast: true);
        Assert.NotNull(unlockedMenu.LockPillRect);
        Assert.Equal(2, unlockedMenu.PinnedRows.Count);
        Assert.True(unlockedMenu.PrimaryButtonRect.Y - unlockedMenu.HeaderCardRect.Bottom >= LayoutPrimitives.ScaleDip(6, dpi));
        Assert.True(unlockedMenu.QuickGenRect.Y - unlockedMenu.PrimaryButtonRect.Bottom >= LayoutPrimitives.ScaleDip(8, dpi));
        Assert.False(unlockedMenu.FooterSettingsRect.Intersects(unlockedMenu.FooterExitRect));

        // MainFlyout across all 3 tabs (4-button bottom nav bar: 3 wider tabs + narrower right X close button)
        foreach (MainFlyoutTab tab in Enum.GetValues<MainFlyoutTab>())
        {
            var flyout = MainFlyoutLayout.Build(
                dpi,
                tab,
                GeneratorSubTab.Password,
                isUnlocked: true,
                showSignInForm: false,
                LoginServerPreset.BitwardenUs,
                showTwoFactorInput: false,
                needsEnrollment: false,
                AuthMode.CustomPin,
                isRepromptOpen: false,
                folderDropdownOpen: true,
                folderOptionCount: 4,
                allItemsCollapsed: false,
                itemCount: 5,
                scrollOffset: 0,
                hasSearchQuery: true,
                hasMoreSheet: false,
                moreSheetHasTotp: true,
                moreSheetHasUrl: true,
                hasToast: false);

            Assert.False(flyout.TabVaultRect.Intersects(flyout.TabGeneratorRect));
            Assert.False(flyout.TabGeneratorRect.Intersects(flyout.TabSettingsRect));
            Assert.False(flyout.TabSettingsRect.Intersects(flyout.BottomCloseRect));
            Assert.True(flyout.BottomCloseRect.Width < flyout.TabVaultRect.Width);
            Assert.Equal(flyout.BottomNavRect.Right, flyout.BottomCloseRect.Right);

            if (tab == MainFlyoutTab.Vault)
            {
                Assert.NotNull(flyout.FolderSelectorRect);
                Assert.Equal(4, flyout.FolderDropdownRows.Count);
                Assert.NotNull(flyout.AddItemFabRect);

                // Floating '+' FAB must win hit-testing over cards underneath
                int fabCx = flyout.AddItemFabRect.Value.X + flyout.AddItemFabRect.Value.Width / 2;
                int fabCy = flyout.AddItemFabRect.Value.Y + flyout.AddItemFabRect.Value.Height / 2;
                Assert.Equal(FlyoutHitKind.AddItemFab, flyout.HitTest(fabCx, fabCy)?.Kind);

                foreach (var vc in flyout.VisibleCards)
                {
                    Assert.False(vc.CopyTotpRect.Intersects(vc.CopyUserRect));
                    Assert.False(vc.CopyUserRect.Intersects(vc.CopyPassRect));
                    Assert.False(vc.CopyPassRect.Intersects(vc.MoreRect));
                }
            }
        }

        // Sign-in form layout check (Server + Email + Password + 2FA + Paste pill)
        var signIn = MainFlyoutLayout.Build(
            dpi, MainFlyoutTab.Vault, GeneratorSubTab.Password,
            isUnlocked: false, showSignInForm: true, LoginServerPreset.SelfHosted, showTwoFactorInput: true,
            needsEnrollment: false, AuthMode.CustomPin, false, false, 0, false, 0, 0, false, false, false, false, false, 0);
        Assert.NotNull(signIn.LoginServerUrlRect);
        Assert.NotNull(signIn.LoginEmailRect);
        Assert.NotNull(signIn.LoginPasswordRect);
        Assert.NotNull(signIn.LoginTwoFactorRect);
        Assert.NotNull(signIn.LoginPasteCodeRect);
        Assert.False(signIn.LoginEmailRect.Value.Intersects(signIn.LoginPasswordRect.Value));
        Assert.False(signIn.LoginPasswordRect.Value.Intersects(signIn.LoginTwoFactorRect.Value));
        int pCx = signIn.LoginPasteCodeRect.Value.X + signIn.LoginPasteCodeRect.Value.Width / 2;
        int pCy = signIn.LoginPasteCodeRect.Value.Y + signIn.LoginPasteCodeRect.Value.Height / 2;
        Assert.Equal(FlyoutHitKind.LoginPasteCode, signIn.HitTest(pCx, pCy)?.Kind);
    }

    [Fact]
    public void FrostedCanvas_Renders_Acrylic_Clear_Background_And_Glass_Pill_Pixels()
    {
        nint screenDc = Win32Methods.GetDC(0);
        try
        {
            using var canvas = FrostedCanvas.Create(screenDc, 280, 120);
            Assert.NotNull(canvas);

            using var fonts = FontSet.Create(96);
            var theme = VaultTheme.Build(isLight: false, enableTransparency: true, rawAccent: null);

            canvas.ClearFrosted(theme.BgBase, acrylicActive: true);
            // Corner pixel (0,0) must be pure 0x00000000 for Windhawk #80000000 Acrylic pass-through
            Assert.Equal(0x0000_0000u, canvas.Pixels[0]);

            var pill = new TrayRect(20, 20, 200, 38);
            canvas.FillGlassPill(pill, 6f, theme.GlassBtnTint, theme.GlassBtnEdgeAlpha, theme.GlassBtnCenterAlpha, theme.GlassBtnBorder, theme.TopSheen);
            canvas.DrawText("Unlock Vault", fonts.Title, theme.TextPrimary, pill, Win32Methods.DT_CENTER);

            // Center pixel must be non-zero and brighter/more opaque than edge pixel
            uint edgePx = canvas.Pixels[39 * 280 + 24];
            uint centerPx = canvas.Pixels[39 * 280 + 120];
            uint edgeAlpha = (edgePx >> 24) & 0xFF;
            uint centerAlpha = (centerPx >> 24) & 0xFF;
            Assert.True(edgeAlpha > 0);
            Assert.True(centerAlpha >= edgeAlpha);

            // Verify red-on-hover close X button rendering
            var closeRect = new TrayRect(226, 66, 54, 54);
            canvas.ClearFrosted(theme.BgBase, acrylicActive: true);
            MainFlyoutWindow.RenderCloseButton(canvas, theme, closeRect, closeHoverProgress: 0f, dpi: 96);
            uint idleCorner = canvas.Pixels[68 * 280 + 228];
            Assert.Equal(0u, idleCorner); // Transparent when not hovered

            MainFlyoutWindow.RenderCloseButton(canvas, theme, closeRect, closeHoverProgress: 1f, dpi: 96);
            uint hoverCorner = canvas.Pixels[68 * 280 + 228];
            uint hoverRed = (hoverCorner >> 16) & 0xFF;
            uint hoverGreen = (hoverCorner >> 8) & 0xFF;
            Assert.True(hoverRed > 150 && hoverRed > hoverGreen * 2);

            uint centerCross = canvas.Pixels[(66 + 27) * 280 + (226 + 27)];
            Assert.Equal(255u, (centerCross >> 16) & 0xFF);
            Assert.Equal(255u, (centerCross >> 8) & 0xFF);
            Assert.Equal(255u, centerCross & 0xFF);
        }
        finally
        {
            _ = Win32Methods.ReleaseDC(0, screenDc);
        }
    }

    [Fact]
    public void Headless_ContextMenu_Render_Produces_Valid_DIB_Buffer()
    {
        string dir = Path.Combine(Path.GetTempPath(), "KerkenezVault_UiTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            using var coord = new VaultCoordinator(dir);
            coord.UpdateConfig(c => c.ActiveProvider = VaultProviderKind.Mock);
            var layout = ContextMenuLayout.Build(96, isUnlocked: false, pinnedCount: 0, hasToast: false);
            var theme = VaultTheme.Resolve(coord.Config.Theme);

            nint screenDc = Win32Methods.GetDC(0);
            try
            {
                using var canvas = FrostedCanvas.Create(screenDc, layout.WidthPx, layout.HeightPx)!;
                using var fonts = FontSet.Create(96);
                TrayContextMenuWindow.RenderContextMenu(canvas, fonts, theme, layout, acrylicActive: true, 96, coord, null);
                byte[] bgra = canvas.CopyBgraBytes();
                Assert.Equal(layout.WidthPx * layout.HeightPx * 4, bgra.Length);
                Assert.Contains(bgra, b => b != 0);
            }
            finally
            {
                _ = Win32Methods.ReleaseDC(0, screenDc);
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void FolderDropdown_Scrolls_To_Reveal_All_Folders_And_Wins_HitTesting_Over_Cards()
    {
        var topLayout = MainFlyoutLayout.Build(
            dpi: 96,
            activeTab: MainFlyoutTab.Vault,
            genTab: GeneratorSubTab.Password,
            isUnlocked: true,
            showSignInForm: false,
            serverPreset: LoginServerPreset.BitwardenUs,
            showTwoFactorInput: false,
            needsEnrollment: false,
            authMode: AuthMode.CustomPin,
            isRepromptOpen: false,
            folderDropdownOpen: true,
            folderOptionCount: 10,
            allItemsCollapsed: false,
            itemCount: 20,
            scrollOffset: 0,
            hasSearchQuery: false,
            hasMoreSheet: false,
            moreSheetHasTotp: false,
            moreSheetHasUrl: false,
            hasToast: false,
            settingsScrollOffset: 0,
            folderScrollOffset: 0);

        Assert.NotNull(topLayout.FolderDropdownRect);
        Assert.Equal(MainFlyoutLayout.MaxVisibleFolderRows, topLayout.FolderDropdownRows.Count);
        for (int i = 0; i < MainFlyoutLayout.MaxVisibleFolderRows; i++)
        {
            Assert.Equal(i, topLayout.FolderDropdownRows[i].OptionIndex);
        }
        Assert.NotNull(topLayout.FolderScrollbarTrackRect);
        Assert.NotNull(topLayout.FolderScrollbarThumbRect);
        var thumbAtZero = topLayout.FolderScrollbarThumbRect.Value;

        var firstRow = topLayout.FolderDropdownRows[0].Rect;
        var hitTop = topLayout.HitTest(firstRow.X + firstRow.Width / 2, firstRow.Y + firstRow.Height / 2);
        Assert.NotNull(hitTop);
        Assert.Equal(FlyoutHitKind.FolderOption, hitTop.Kind);
        Assert.Equal(0, hitTop.Index);

        var bottomLayout = MainFlyoutLayout.Build(
            dpi: 96,
            activeTab: MainFlyoutTab.Vault,
            genTab: GeneratorSubTab.Password,
            isUnlocked: true,
            showSignInForm: false,
            serverPreset: LoginServerPreset.BitwardenUs,
            showTwoFactorInput: false,
            needsEnrollment: false,
            authMode: AuthMode.CustomPin,
            isRepromptOpen: false,
            folderDropdownOpen: true,
            folderOptionCount: 10,
            allItemsCollapsed: false,
            itemCount: 20,
            scrollOffset: 0,
            hasSearchQuery: false,
            hasMoreSheet: false,
            moreSheetHasTotp: false,
            moreSheetHasUrl: false,
            hasToast: false,
            settingsScrollOffset: 0,
            folderScrollOffset: 99);

        Assert.Equal(MainFlyoutLayout.MaxVisibleFolderRows, bottomLayout.FolderDropdownRows.Count);
        for (int i = 0; i < MainFlyoutLayout.MaxVisibleFolderRows; i++)
        {
            Assert.Equal(4 + i, bottomLayout.FolderDropdownRows[i].OptionIndex);
        }
        Assert.NotNull(bottomLayout.FolderScrollbarThumbRect);
        Assert.True(bottomLayout.FolderScrollbarThumbRect.Value.Y > thumbAtZero.Y);

        var lastRow = bottomLayout.FolderDropdownRows[^1].Rect;
        var hitBottom = bottomLayout.HitTest(lastRow.X + lastRow.Width / 2, lastRow.Y + lastRow.Height / 2);
        Assert.NotNull(hitBottom);
        Assert.Equal(FlyoutHitKind.FolderOption, hitBottom.Kind);
        Assert.Equal(9, hitBottom.Index);
        Assert.NotNull(bottomLayout.FolderCreateRowRect);
        var createR = bottomLayout.FolderCreateRowRect.Value;
        Assert.Equal(FlyoutHitKind.FolderCreateRow, bottomLayout.HitTest(createR.X + 8, createR.Y + createR.Height / 2)?.Kind);
    }

    [Theory]
    [InlineData(96)]
    [InlineData(120)]
    [InlineData(144)]
    [InlineData(192)]
    public void ItemEditorLayout_And_Phase3_FlyoutOverlays_Have_No_Overlapping_Controls(int dpi)
    {
        var ed = ItemEditorLayout.Build(dpi);
        Assert.False(ed.HeaderRect.Intersects(ed.NameRect));
        Assert.False(ed.PasswordRect.Intersects(ed.RevealPasswordRect));
        Assert.False(ed.RevealPasswordRect.Intersects(ed.GeneratePasswordRect));
        Assert.False(ed.FavoriteRect.Intersects(ed.RepromptRect));
        Assert.False(ed.CancelRect.Intersects(ed.SaveRect));
        Assert.True(ed.SaveRect.Bottom < ed.HeightPx);

        for (int i = 0; i < ed.HitRegions.Count; i++)
        {
            for (int j = i + 1; j < ed.HitRegions.Count; j++)
            {
                Assert.False(ed.HitRegions[i].Bounds.Intersects(ed.HitRegions[j].Bounds));
            }
        }

        // Flyout with AutoTypeBanner + MoreSheet + FolderPrompt
        var moreLayout = MainFlyoutLayout.Build(
            dpi,
            MainFlyoutTab.Vault,
            GeneratorSubTab.Password,
            isUnlocked: true,
            showSignInForm: false,
            LoginServerPreset.BitwardenUs,
            showTwoFactorInput: false,
            needsEnrollment: false,
            AuthMode.CustomPin,
            isRepromptOpen: false,
            folderDropdownOpen: false,
            folderOptionCount: 3,
            allItemsCollapsed: false,
            itemCount: 3,
            scrollOffset: 0,
            hasSearchQuery: false,
            hasMoreSheet: true,
            moreSheetHasTotp: true,
            moreSheetHasUrl: true,
            hasToast: false);

        Assert.NotNull(moreLayout.AutoTypeBannerRect);
        Assert.True(moreLayout.AutoTypeBannerRect.Value.Bottom <= moreLayout.BottomNavRect.Y);
        Assert.Contains(moreLayout.MoreSheetRows, r => r.Kind == FlyoutHitKind.MoreActionAutoType);
        Assert.Contains(moreLayout.MoreSheetRows, r => r.Kind == FlyoutHitKind.MoreActionEdit);
        Assert.Contains(moreLayout.MoreSheetRows, r => r.Kind == FlyoutHitKind.MoreActionDelete);

        var promptLayout = MainFlyoutLayout.Build(
            dpi,
            MainFlyoutTab.Vault,
            GeneratorSubTab.Password,
            isUnlocked: true,
            showSignInForm: false,
            LoginServerPreset.BitwardenUs,
            showTwoFactorInput: false,
            needsEnrollment: false,
            AuthMode.CustomPin,
            isRepromptOpen: false,
            folderDropdownOpen: false,
            folderOptionCount: 3,
            allItemsCollapsed: false,
            itemCount: 3,
            scrollOffset: 0,
            hasSearchQuery: false,
            hasMoreSheet: false,
            moreSheetHasTotp: false,
            moreSheetHasUrl: false,
            hasToast: false,
            hasFolderPrompt: true);

        Assert.NotNull(promptLayout.FolderPromptCardRect);
        Assert.NotNull(promptLayout.FolderPromptInputRect);
        Assert.NotNull(promptLayout.FolderPromptSaveRect);
        Assert.NotNull(promptLayout.FolderPromptCancelRect);
        Assert.False(promptLayout.FolderPromptSaveRect.Value.Intersects(promptLayout.FolderPromptCancelRect.Value));
    }

    [Theory]
    [InlineData(96)]
    [InlineData(120)]
    [InlineData(144)]
    [InlineData(192)]
    public void Phase4_SwitchVault_Drawer_KeePassOnboarding_And_ConflictOverlay_Have_No_Overlaps(int dpi)
    {
        var expandedMenu = ContextMenuLayout.Build(dpi, isUnlocked: false, pinnedCount: 0, hasToast: true, switchVaultExpanded: true, profileCount: 3);
        Assert.NotNull(expandedMenu.SwitchVaultDrawerRect);
        Assert.Equal(3, expandedMenu.SwitchVaultProfileRows.Count);
        Assert.False(expandedMenu.SwitchVaultRowRect.Intersects(expandedMenu.SwitchVaultDrawerRect.Value));
        Assert.False(expandedMenu.SwitchVaultDrawerRect.Value.Intersects(expandedMenu.AutoLockRowRect));
        Assert.False(expandedMenu.AutoLockRowRect.Intersects(expandedMenu.OpenConfigRowRect));
        Assert.False(expandedMenu.FooterSettingsRect.Intersects(expandedMenu.FooterExitRect));

        for (int i = 0; i < expandedMenu.SwitchVaultProfileRows.Count; i++)
        {
            var r = expandedMenu.SwitchVaultProfileRows[i].RowRect;
            Assert.Equal(ContextHitKind.SwitchVaultProfile, expandedMenu.HitTest(r.X + r.Width / 2, r.Y + r.Height / 2)?.Kind);
            if (i + 1 < expandedMenu.SwitchVaultProfileRows.Count)
            {
                Assert.False(r.Intersects(expandedMenu.SwitchVaultProfileRows[i + 1].RowRect));
            }
        }

        var kpOnboard = MainFlyoutLayout.Build(
            dpi,
            MainFlyoutTab.Vault,
            GeneratorSubTab.Password,
            isUnlocked: false,
            showSignInForm: false,
            LoginServerPreset.BitwardenUs,
            showTwoFactorInput: false,
            needsEnrollment: false,
            AuthMode.CustomPin,
            isRepromptOpen: false,
            folderDropdownOpen: false,
            folderOptionCount: 0,
            allItemsCollapsed: false,
            itemCount: 0,
            scrollOffset: 0,
            hasSearchQuery: false,
            hasMoreSheet: false,
            moreSheetHasTotp: false,
            moreSheetHasUrl: false,
            hasToast: false,
            showKeePassOnboarding: true,
            hasKeePassKeyFile: true);

        Assert.NotNull(kpOnboard.KpCardRect);
        Assert.NotNull(kpOnboard.KpPathRect);
        Assert.NotNull(kpOnboard.KpBrowseRect);
        Assert.NotNull(kpOnboard.KpKeyFileRect);
        Assert.NotNull(kpOnboard.KpKeyClearRect);
        Assert.NotNull(kpOnboard.KpPasswordRect);
        Assert.NotNull(kpOnboard.KpCreateRect);
        Assert.NotNull(kpOnboard.KpOpenExistingRect);
        Assert.False(kpOnboard.KpPathRect.Value.Intersects(kpOnboard.KpBrowseRect.Value));
        Assert.False(kpOnboard.KpKeyFileRect.Value.Intersects(kpOnboard.KpKeyClearRect.Value));
        Assert.False(kpOnboard.KpCreateRect.Value.Intersects(kpOnboard.KpOpenExistingRect.Value));

        var conflictLayout = MainFlyoutLayout.Build(
            dpi,
            MainFlyoutTab.Vault,
            GeneratorSubTab.Password,
            isUnlocked: true,
            showSignInForm: false,
            LoginServerPreset.BitwardenUs,
            showTwoFactorInput: false,
            needsEnrollment: false,
            AuthMode.CustomPin,
            isRepromptOpen: false,
            folderDropdownOpen: false,
            folderOptionCount: 1,
            allItemsCollapsed: false,
            itemCount: 1,
            scrollOffset: 0,
            hasSearchQuery: false,
            hasMoreSheet: false,
            moreSheetHasTotp: false,
            moreSheetHasUrl: false,
            hasToast: false,
            hasConflictOverlay: true);

        Assert.NotNull(conflictLayout.ConflictCardRect);
        Assert.NotNull(conflictLayout.ConflictReloadRect);
        Assert.NotNull(conflictLayout.ConflictSaveCopyRect);
        Assert.NotNull(conflictLayout.ConflictOverwriteRect);
        Assert.False(conflictLayout.ConflictReloadRect.Value.Intersects(conflictLayout.ConflictSaveCopyRect.Value));
        Assert.False(conflictLayout.ConflictSaveCopyRect.Value.Intersects(conflictLayout.ConflictOverwriteRect.Value));
        var ovR = conflictLayout.ConflictOverwriteRect.Value;
        Assert.Equal(FlyoutHitKind.ConflictOverwrite, conflictLayout.HitTest(ovR.X + ovR.Width / 2, ovR.Y + ovR.Height / 2)?.Kind);

        var helloLock = MainFlyoutLayout.Build(
            dpi,
            MainFlyoutTab.Vault,
            GeneratorSubTab.Password,
            isUnlocked: false,
            showSignInForm: false,
            LoginServerPreset.BitwardenUs,
            showTwoFactorInput: false,
            needsEnrollment: false,
            AuthMode.WindowsHello,
            isRepromptOpen: false,
            folderDropdownOpen: false,
            folderOptionCount: 0,
            allItemsCollapsed: false,
            itemCount: 0,
            scrollOffset: 0,
            hasSearchQuery: false,
            hasMoreSheet: false,
            moreSheetHasTotp: false,
            moreSheetHasUrl: false,
            hasToast: false,
            hasSealedPin: true);

        Assert.NotNull(helloLock.AuthCardRect);
        Assert.NotNull(helloLock.AuthCtaRect);
        Assert.NotNull(helloLock.AuthFallbackKindToggleRect);
        Assert.NotNull(helloLock.AuthInputRect);
        Assert.NotNull(helloLock.AuthFallbackSubmitRect);
        Assert.NotNull(helloLock.AuthSignOutRect);
        Assert.False(helloLock.AuthCtaRect.Value.Intersects(helloLock.AuthFallbackKindToggleRect.Value));
        Assert.False(helloLock.AuthFallbackKindToggleRect.Value.Intersects(helloLock.AuthInputRect.Value));
        Assert.False(helloLock.AuthInputRect.Value.Intersects(helloLock.AuthFallbackSubmitRect.Value));
        Assert.False(helloLock.AuthFallbackSubmitRect.Value.Intersects(helloLock.AuthSignOutRect.Value));
        var fsR = helloLock.AuthFallbackSubmitRect.Value;
        Assert.Equal(FlyoutHitKind.AuthFallbackSubmitCta, helloLock.HitTest(fsR.X + fsR.Width / 2, fsR.Y + fsR.Height / 2)?.Kind);
    }

    [Fact]
    public void Headless_ContextMenu_SwitchVault_Render_Updates_Provider_Badge()
    {
        string dir = Path.Combine(Path.GetTempPath(), "KerkenezVault_UiSwitchTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            using var coord = new VaultCoordinator(dir);
            var kpProf = coord.AddProfile("Offline Local", VaultProviderKind.KeePass, switchToNew: true);
            Assert.Equal("Offline Local (KDBX)", coord.ActiveProfileDisplayName);

            var layout = ContextMenuLayout.Build(96, isUnlocked: false, pinnedCount: 0, hasToast: false, switchVaultExpanded: true, profileCount: coord.GetProfiles().Count);
            var theme = VaultTheme.Resolve(coord.Config.Theme);

            nint screenDc = Win32Methods.GetDC(0);
            try
            {
                using var canvas = FrostedCanvas.Create(screenDc, layout.WidthPx, layout.HeightPx)!;
                using var fonts = FontSet.Create(96);
                TrayContextMenuWindow.RenderContextMenu(canvas, fonts, theme, layout, acrylicActive: true, 96, coord, null);
                byte[] bgra = canvas.CopyBgraBytes();
                Assert.Contains(bgra, b => b != 0);
            }
            finally
            {
                _ = Win32Methods.ReleaseDC(0, screenDc);
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }
}
