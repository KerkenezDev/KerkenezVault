using KerkenezVault.Core.Providers;
using KerkenezVault.Tray;

namespace KerkenezVault.Ui;

public enum ContextHitKind
{
    None = 0,
    LockPill,
    PrimaryOpenVault,
    QuickGenPassword,
    SyncNow,
    ClearClipboard,
    PinnedQuickCopy,
    SwitchVaultToggle,
    SwitchVaultProfile,
    AutoLockCycle,
    OpenConfigFolder,
    FooterSettings,
    FooterExit
}

public sealed record ContextHitRegion(ContextHitKind Kind, TrayRect Bounds, int Index = -1);

/// <summary>
/// DPI-scaled layout engine for the Windhawk TintedGlass Right-Click Tray Menu (280 DIP wide).
/// Generous spacing: 12 DIP outer padding, 8 DIP after primary CTA, 4 DIP between utility rows, 6 DIP around dividers.
/// </summary>
public sealed class ContextMenuLayout
{
    public const int MenuDipWidth = 280;
    public const int MaxVisibleSwitchProfiles = 6;

    public int WidthPx { get; init; }
    public int HeightPx { get; init; }
    public TrayRect HeaderCardRect { get; init; }
    public TrayRect? LockPillRect { get; init; }
    public TrayRect PrimaryButtonRect { get; init; }
    public TrayRect QuickGenRect { get; init; }
    public TrayRect SyncNowRect { get; init; }
    public TrayRect ClearClipboardRect { get; init; }
    public IReadOnlyList<(TrayRect RowRect, TrayRect CopyPassRect, TrayRect CopyTotpRect, int ItemIndex)> PinnedRows { get; init; } = Array.Empty<(TrayRect, TrayRect, TrayRect, int)>();
    public int Divider1Y { get; init; }
    public TrayRect SwitchVaultRowRect { get; init; }
    public TrayRect SwitchVaultValuePillRect { get; init; }
    public TrayRect? SwitchVaultDrawerRect { get; init; }
    public IReadOnlyList<(TrayRect RowRect, int ProfileIndex)> SwitchVaultProfileRows { get; init; } = Array.Empty<(TrayRect, int)>();
    public TrayRect AutoLockRowRect { get; init; }
    public TrayRect AutoLockValuePillRect { get; init; }
    public TrayRect OpenConfigRowRect { get; init; }
    public int Divider2Y { get; init; }
    public TrayRect FooterSettingsRect { get; init; }
    public TrayRect FooterExitRect { get; init; }
    public TrayRect? ToastRect { get; init; }
    public IReadOnlyList<ContextHitRegion> HitRegions { get; init; } = Array.Empty<ContextHitRegion>();

    public ContextHitRegion? HitTest(int px, int py)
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

    public static ContextMenuLayout Build(
        int dpi,
        bool isUnlocked,
        int pinnedCount,
        bool hasToast,
        bool switchVaultExpanded = false,
        int profileCount = 0,
        float? switchVaultProgress = null)
    {
        int S(int dip) => LayoutPrimitives.ScaleDip(dip, dpi);

        int widthPx = S(MenuDipWidth);
        int padX = S(12);
        int cardX = S(8);
        int cardW = widthPx - cardX * 2;
        int innerW = widthPx - padX * 2;
        var hits = new List<ContextHitRegion>(24);

        int y = S(10);

        // 1. Status Header Card (42 DIP)
        var headerRect = new TrayRect(cardX, y, cardW, S(42));
        TrayRect? lockPill = null;
        if (isUnlocked)
        {
            int lw = S(58);
            int lh = S(22);
            lockPill = new TrayRect(headerRect.Right - lw - S(8), headerRect.Y + (headerRect.Height - lh) / 2, lw, lh);
            hits.Add(new ContextHitRegion(ContextHitKind.LockPill, lockPill.Value));
        }
        y += headerRect.Height + S(6);

        // 2. Primary CTA Glass Pill (38 DIP, 8 DIP gap below)
        var primaryRect = new TrayRect(padX, y, innerW, S(38));
        hits.Add(new ContextHitRegion(ContextHitKind.PrimaryOpenVault, primaryRect));
        y += primaryRect.Height + S(8);

        // 3. Quick Utility Stack (30 DIP rows, 4 DIP vertical gap)
        int rowH = S(30);
        int rowGap = S(4);

        var quickGenRect = new TrayRect(cardX, y, cardW, rowH);
        hits.Add(new ContextHitRegion(ContextHitKind.QuickGenPassword, quickGenRect));
        y += rowH + rowGap;

        var syncNowRect = new TrayRect(cardX, y, cardW, rowH);
        hits.Add(new ContextHitRegion(ContextHitKind.SyncNow, syncNowRect));
        y += rowH + rowGap;

        var clearClipRect = new TrayRect(cardX, y, cardW, rowH);
        hits.Add(new ContextHitRegion(ContextHitKind.ClearClipboard, clearClipRect));
        y += rowH + rowGap;

        // Conditional Pinned / Favorites Quick-Copy slot (strictly hidden when locked!)
        var pinnedRows = new List<(TrayRect, TrayRect, TrayRect, int)>();
        if (isUnlocked && pinnedCount > 0)
        {
            int count = Math.Min(3, pinnedCount);
            for (int i = 0; i < count; i++)
            {
                var pRow = new TrayRect(cardX, y, cardW, S(28));
                int pillW = S(42);
                int pillH = S(20);
                var passPill = new TrayRect(pRow.Right - pillW - S(6), pRow.Y + (pRow.Height - pillH) / 2, pillW, pillH);
                var totpPill = new TrayRect(passPill.X - pillW - S(6), passPill.Y, pillW, pillH);
                pinnedRows.Add((pRow, passPill, totpPill, i));
                hits.Add(new ContextHitRegion(ContextHitKind.PinnedQuickCopy, pRow, i));
                y += pRow.Height + rowGap;
            }
        }

        // 4. Divider 1 (1 DIP, 6 DIP top/bottom breathing room)
        y += S(2);
        int div1Y = y;
        y += S(1) + S(6);

        // 5. Switch Vault + Quick Policy & Utility Rows (28 DIP rows, 4 DIP gap)
        int polH = S(28);
        var switchVaultRect = new TrayRect(cardX, y, cardW, polH);
        int svPillW = S(104);
        int svPillH = S(20);
        var switchVaultPillRect = new TrayRect(switchVaultRect.Right - svPillW - S(6), switchVaultRect.Y + (switchVaultRect.Height - svPillH) / 2, svPillW, svPillH);
        hits.Add(new ContextHitRegion(ContextHitKind.SwitchVaultToggle, switchVaultRect));
        y += polH + S(4);

        TrayRect? switchDrawerRect = null;
        var switchProfileRows = new List<(TrayRect, int)>();
        float effProgress = Math.Clamp(switchVaultProgress ?? (switchVaultExpanded ? 1f : 0f), 0f, 1f);
        if ((switchVaultExpanded || effProgress > 0.01f) && profileCount > 0)
        {
            int vis = Math.Min(MaxVisibleSwitchProfiles, profileCount);
            int pRowH = S(26);
            int pRowGap = S(2);
            int dPad = S(4);
            int fullDrawerH = dPad * 2 + vis * pRowH + Math.Max(0, vis - 1) * pRowGap;
            float eased = 1f - MathF.Pow(1f - effProgress, 3f);
            int drawerH = Math.Max(1, (int)MathF.Round(fullDrawerH * eased));
            switchDrawerRect = new TrayRect(cardX + S(4), y, cardW - S(8), drawerH);
            int slideY = (int)MathF.Round((1f - eased) * S(6));
            int py = y + dPad - slideY;
            for (int i = 0; i < vis; i++)
            {
                var pr = new TrayRect(switchDrawerRect.Value.X + dPad, py, switchDrawerRect.Value.Width - dPad * 2, pRowH);
                switchProfileRows.Add((pr, i));
                if (effProgress > 0.25f)
                {
                    int cy0 = Math.Max(pr.Y, switchDrawerRect.Value.Y);
                    int cy1 = Math.Min(pr.Bottom, switchDrawerRect.Value.Bottom);
                    if (cy1 > cy0)
                    {
                        hits.Add(new ContextHitRegion(ContextHitKind.SwitchVaultProfile, new TrayRect(pr.X, cy0, pr.Width, cy1 - cy0), i));
                    }
                }
                py += pRowH + pRowGap;
            }
            y += drawerH + S(4);
        }

        var autoLockRect = new TrayRect(cardX, y, cardW, polH);
        int valW = S(68);
        int valH = S(20);
        var autoLockValRect = new TrayRect(autoLockRect.Right - valW - S(6), autoLockRect.Y + (autoLockRect.Height - valH) / 2, valW, valH);
        hits.Add(new ContextHitRegion(ContextHitKind.AutoLockCycle, autoLockRect));
        y += polH + S(4);

        var openCfgRect = new TrayRect(cardX, y, cardW, polH);
        hits.Add(new ContextHitRegion(ContextHitKind.OpenConfigFolder, openCfgRect));
        y += polH + S(6);

        // 6. Divider 2
        int div2Y = y;
        y += S(1) + S(6);

        TrayRect? toastRect = null;
        if (hasToast)
        {
            toastRect = new TrayRect(cardX, y, cardW, S(24));
            y += S(24) + S(6);
        }

        // 7. Stationary Footer (28 DIP, 6 DIP horizontal gap)
        int footerH = S(28);
        int exitW = S(86);
        int cfgW = Math.Max(S(80), cardW - exitW - S(6));
        var footerSettings = new TrayRect(cardX, y, cfgW, footerH);
        var footerExit = new TrayRect(widthPx - cardX - exitW, y, exitW, footerH);
        hits.Add(new ContextHitRegion(ContextHitKind.FooterSettings, footerSettings));
        hits.Add(new ContextHitRegion(ContextHitKind.FooterExit, footerExit));

        int totalHeight = y + footerH + S(8);

        return new ContextMenuLayout
        {
            WidthPx = widthPx,
            HeightPx = totalHeight,
            HeaderCardRect = headerRect,
            LockPillRect = lockPill,
            PrimaryButtonRect = primaryRect,
            QuickGenRect = quickGenRect,
            SyncNowRect = syncNowRect,
            ClearClipboardRect = clearClipRect,
            PinnedRows = pinnedRows,
            Divider1Y = div1Y,
            SwitchVaultRowRect = switchVaultRect,
            SwitchVaultValuePillRect = switchVaultPillRect,
            SwitchVaultDrawerRect = switchDrawerRect,
            SwitchVaultProfileRows = switchProfileRows,
            AutoLockRowRect = autoLockRect,
            AutoLockValuePillRect = autoLockValRect,
            OpenConfigRowRect = openCfgRect,
            Divider2Y = div2Y,
            FooterSettingsRect = footerSettings,
            FooterExitRect = footerExit,
            ToastRect = toastRect,
            HitRegions = hits
        };
    }
}
