using KerkenezVault.Core.Config;
using Microsoft.Win32;

namespace KerkenezVault.Ui;

public readonly record struct Rgba8(byte R, byte G, byte B, byte A)
{
    public static Rgba8 Rgba(byte r, byte g, byte b, byte a) => new(r, g, b, a);
    public static Rgba8 Rgb(byte r, byte g, byte b) => new(r, g, b, 255);
    public Rgba8 WithAlpha(byte a) => new(R, G, B, a);

    public float Luminance => (0.2126f * R + 0.7152f * G + 0.0722f * B) / 255f;

    public Rgba8 Lerp(Rgba8 other, float t)
    {
        t = Math.Clamp(t, 0f, 1f);
        byte Ch(byte a, byte b) => (byte)MathF.Round(a + (b - a) * t);
        return new Rgba8(Ch(R, other.R), Ch(G, other.G), Ch(B, other.B), Ch(A, other.A));
    }

    public uint ToColorRef() => ((uint)B << 16) | ((uint)G << 8) | R;
}

/// <summary>
/// Windhawk TintedGlass Visual System matching ..\KerkenezSpeech\src\daemon\theme.rs.
/// </summary>
public sealed class VaultTheme
{
    public bool IsLight { get; init; }
    public bool EnableTransparency { get; init; }
    public uint AcrylicGradientAbgr { get; init; }
    public Rgba8 BgBase { get; init; }
    public Rgba8 DrawerBg { get; init; }
    public Rgba8 DrawerBorder { get; init; }
    public Rgba8 DrawerScrim { get; init; }
    public Rgba8 CardBg { get; init; }
    public Rgba8 RowHover { get; init; }
    public Rgba8 SegmentTrack { get; init; }
    public Rgba8 SegmentSelectedBorder { get; init; }
    public Rgba8 Divider { get; init; }
    public Rgba8 SwitchOffBg { get; init; }
    public Rgba8 SwitchOffBorder { get; init; }
    public Rgba8 SwitchKnob { get; init; }
    public Rgba8 ScrollbarThumb { get; init; }
    public Rgba8 Accent { get; init; }
    public Rgba8 GlassBtnTint { get; init; }
    public byte GlassBtnEdgeAlpha { get; init; }
    public byte GlassBtnCenterAlpha { get; init; }
    public byte GlassBtnHoverEdgeAlpha { get; init; }
    public byte GlassBtnHoverCenterAlpha { get; init; }
    public Rgba8 GlassBtnBorder { get; init; }
    public Rgba8 GlassDangerTint { get; init; }
    public Rgba8 TopSheen { get; init; }
    public Rgba8 TextPrimary { get; init; }
    public Rgba8 TextSecondary { get; init; }
    public Rgba8 TextMuted { get; init; }
    public Rgba8 DangerHoverBg { get; init; }
    public Rgba8 DangerText { get; init; }
    public Rgba8 StatusLocked { get; init; }
    public Rgba8 StatusSyncing { get; init; }
    public Rgba8 StatusUnlocked { get; init; }
    public Rgba8 StatusAlert { get; init; }
    public uint DwmBorderColorRef { get; init; }

    public static bool DetectSystemUsesLightTheme()
    {
        const string keyPath = @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
        if (ReadHkcuDword(keyPath, "SystemUsesLightTheme") is int v1) return v1 != 0;
        if (ReadHkcuDword(keyPath, "AppsUseLightTheme") is int v2) return v2 != 0;
        return false;
    }

    public static bool DetectTransparencyEnabled()
    {
        const string keyPath = @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
        return (ReadHkcuDword(keyPath, "EnableTransparency") ?? 1) != 0;
    }

    public static Rgba8? DetectAccentColor()
    {
        const string keyPath = @"Software\Microsoft\Windows\DWM";
        if (ReadHkcuDword(keyPath, "AccentColor") is not int raw) return null;
        uint abgr = unchecked((uint)raw);
        return Rgba8.Rgb((byte)(abgr & 0xFF), (byte)((abgr >> 8) & 0xFF), (byte)((abgr >> 16) & 0xFF));
    }

    private static int? ReadHkcuDword(string subKey, string valueName)
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(subKey, writable: false);
            return key?.GetValue(valueName) is int d ? d : null;
        }
        catch
        {
            return null;
        }
    }

    private static Rgba8 AdjustAccent(Rgba8 raw, bool isLight)
    {
        float lum = raw.Luminance;
        if (isLight)
        {
            return lum > 0.42f ? raw.Lerp(Rgba8.Rgb(0, 40, 92), 0.38f) : raw;
        }
        return lum < 0.42f ? raw.Lerp(Rgba8.Rgb(166, 217, 255), 0.45f) : raw;
    }

    public static VaultTheme Resolve(ThemePreference preference)
    {
        bool isLight = preference switch
        {
            ThemePreference.Light => true,
            ThemePreference.System => DetectSystemUsesLightTheme(),
            _ => false // Dark default
        };
        return Build(isLight, DetectTransparencyEnabled(), DetectAccentColor());
    }

    /// <summary>
    /// Tunes Acrylic/glass opacity and surface contrast when the popup sits over an opposing
    /// background (e.g., Dark theme over a bright white window, or Light theme over a pure black window).
    /// </summary>
    public VaultTheme AdaptForBackdrop(float backdropLuminance)
    {
        if (!EnableTransparency)
        {
            return this;
        }

        float lum = Math.Clamp(backdropLuminance, 0f, 1f);
        if (!IsLight && lum > 0.45f)
        {
            float opposition = Math.Clamp((lum - 0.45f) / 0.50f, 0f, 1f);
            byte acrylicAlpha = (byte)MathF.Round(128f + opposition * (224f - 128f)); // 0x80 -> 0xE0
            uint abgr = ((uint)acrylicAlpha << 24) | 0x0010_0D0Du; // ABGR for #0D0D10

            byte cardAlpha = (byte)MathF.Round(24f + opposition * 84f);
            byte drawerAlpha = (byte)MathF.Round(Math.Max(DrawerBg.A, 224f + opposition * 24f));
            return CloneWith(
                acrylicGradientAbgr: abgr,
                cardBg: Rgba8.Rgba(16, 18, 24, cardAlpha),
                drawerBg: DrawerBg.WithAlpha(drawerAlpha),
                rowHover: Rgba8.Rgba(255, 255, 255, (byte)MathF.Round(RowHover.A + opposition * 14f)),
                segmentTrack: Rgba8.Rgba(6, 8, 12, (byte)MathF.Round(SegmentTrack.A + opposition * 64f)),
                divider: Rgba8.Rgba(255, 255, 255, (byte)MathF.Round(Divider.A + opposition * 14f)),
                textSecondary: TextSecondary.Lerp(Rgba8.Rgb(220, 226, 238), opposition * 0.45f),
                textMuted: TextMuted.Lerp(Rgba8.Rgb(180, 188, 206), opposition * 0.52f));
        }

        if (IsLight && lum < 0.55f)
        {
            float opposition = Math.Clamp((0.55f - lum) / 0.50f, 0f, 1f);
            byte acrylicAlpha = (byte)MathF.Round(176f + opposition * (238f - 176f)); // 0xB0 -> 0xEE
            uint abgr = ((uint)acrylicAlpha << 24) | 0x00FC_F9F8u;

            byte cardAlpha = (byte)MathF.Round(120f + opposition * 96f);
            byte drawerAlpha = (byte)MathF.Round(Math.Max(DrawerBg.A, 234f + opposition * 18f));
            return CloneWith(
                acrylicGradientAbgr: abgr,
                cardBg: Rgba8.Rgba(255, 255, 255, cardAlpha),
                drawerBg: DrawerBg.WithAlpha(drawerAlpha),
                rowHover: Rgba8.Rgba(0, 0, 0, (byte)MathF.Round(RowHover.A + opposition * 10f)),
                segmentTrack: Rgba8.Rgba(235, 237, 242, (byte)MathF.Round(140f + opposition * 70f)),
                divider: Rgba8.Rgba(0, 0, 0, (byte)MathF.Round(Divider.A + opposition * 14f)),
                textSecondary: TextSecondary.Lerp(Rgba8.Rgb(38, 44, 58), opposition * 0.48f),
                textMuted: TextMuted.Lerp(Rgba8.Rgb(68, 76, 94), opposition * 0.52f));
        }

        return this;
    }

    private VaultTheme CloneWith(
        uint acrylicGradientAbgr,
        Rgba8 cardBg,
        Rgba8 drawerBg,
        Rgba8 rowHover,
        Rgba8 segmentTrack,
        Rgba8 divider,
        Rgba8 textSecondary,
        Rgba8 textMuted) => new()
        {
            IsLight = IsLight,
            EnableTransparency = EnableTransparency,
            AcrylicGradientAbgr = acrylicGradientAbgr,
            BgBase = BgBase,
            DrawerBg = drawerBg,
            DrawerBorder = DrawerBorder,
            DrawerScrim = DrawerScrim,
            CardBg = cardBg,
            RowHover = rowHover,
            SegmentTrack = segmentTrack,
            SegmentSelectedBorder = SegmentSelectedBorder,
            Divider = divider,
            SwitchOffBg = SwitchOffBg,
            SwitchOffBorder = SwitchOffBorder,
            SwitchKnob = SwitchKnob,
            ScrollbarThumb = ScrollbarThumb,
            Accent = Accent,
            GlassBtnTint = GlassBtnTint,
            GlassBtnEdgeAlpha = GlassBtnEdgeAlpha,
            GlassBtnCenterAlpha = GlassBtnCenterAlpha,
            GlassBtnHoverEdgeAlpha = GlassBtnHoverEdgeAlpha,
            GlassBtnHoverCenterAlpha = GlassBtnHoverCenterAlpha,
            GlassBtnBorder = GlassBtnBorder,
            GlassDangerTint = GlassDangerTint,
            TopSheen = TopSheen,
            TextPrimary = TextPrimary,
            TextSecondary = textSecondary,
            TextMuted = textMuted,
            DangerHoverBg = DangerHoverBg,
            DangerText = DangerText,
            StatusLocked = StatusLocked,
            StatusSyncing = StatusSyncing,
            StatusUnlocked = StatusUnlocked,
            StatusAlert = StatusAlert,
            DwmBorderColorRef = DwmBorderColorRef
        };

    public static VaultTheme Build(bool isLight, bool enableTransparency, Rgba8? rawAccent)
    {
        if (isLight)
        {
            Rgba8 accent = rawAccent is { } c ? AdjustAccent(c, true) : Rgba8.Rgb(0, 95, 184);
            Rgba8 glassTint = accent.Lerp(Rgba8.Rgb(255, 255, 255), 0.14f);

            return new VaultTheme
            {
                IsLight = true,
                EnableTransparency = enableTransparency,
                AcrylicGradientAbgr = 0xB0FC_F9F8,
                BgBase = Rgba8.Rgba(246, 246, 248, 255),
                DrawerBg = Rgba8.Rgba(250, 250, 252, (byte)(enableTransparency ? 232 : 255)),
                DrawerBorder = Rgba8.Rgba(0, 0, 0, 24),
                DrawerScrim = Rgba8.Rgba(15, 18, 26, 36),
                CardBg = Rgba8.Rgba(255, 255, 255, 120),
                RowHover = Rgba8.Rgba(0, 0, 0, 12),
                SegmentTrack = Rgba8.Rgba(0, 0, 0, 14),
                SegmentSelectedBorder = Rgba8.Rgba(0, 0, 0, 32),
                Divider = Rgba8.Rgba(0, 0, 0, 20),
                SwitchOffBg = Rgba8.Rgba(0, 0, 0, 22),
                SwitchOffBorder = Rgba8.Rgba(0, 0, 0, 56),
                SwitchKnob = Rgba8.Rgb(255, 255, 255),
                ScrollbarThumb = Rgba8.Rgba(0, 0, 0, 68),
                Accent = accent,
                GlassBtnTint = glassTint,
                GlassBtnEdgeAlpha = 26,
                GlassBtnCenterAlpha = 62,
                GlassBtnHoverEdgeAlpha = 40,
                GlassBtnHoverCenterAlpha = 86,
                GlassBtnBorder = accent.WithAlpha(92),
                GlassDangerTint = Rgba8.Rgb(216, 52, 62),
                TopSheen = Rgba8.Rgba(255, 255, 255, 150),
                TextPrimary = Rgba8.Rgb(24, 26, 34),
                TextSecondary = Rgba8.Rgb(84, 91, 107),
                TextMuted = Rgba8.Rgb(116, 123, 140),
                DangerHoverBg = Rgba8.Rgba(196, 43, 28, 30),
                DangerText = Rgba8.Rgb(184, 38, 28),
                StatusLocked = Rgba8.Rgb(122, 132, 148),
                StatusSyncing = Rgba8.Rgb(214, 142, 0),
                StatusUnlocked = Rgba8.Rgb(0, 148, 174),
                StatusAlert = Rgba8.Rgb(216, 52, 62),
                DwmBorderColorRef = Rgba8.Rgb(212, 212, 218).ToColorRef()
            };
        }
        else
        {
            Rgba8 accent = rawAccent is { } c ? AdjustAccent(c, false) : Rgba8.Rgb(118, 168, 255);
            Rgba8 glassTint = accent.Lerp(Rgba8.Rgb(160, 176, 205), 0.18f);

            return new VaultTheme
            {
                IsLight = false,
                EnableTransparency = enableTransparency,
                AcrylicGradientAbgr = 0x8000_0000, // Exact Windhawk TintedGlass #80000000
                BgBase = Rgba8.Rgba(14, 14, 16, 255),
                DrawerBg = Rgba8.Rgba(10, 10, 12, (byte)(enableTransparency ? 218 : 255)),
                DrawerBorder = Rgba8.Rgba(255, 255, 255, 26), // #1AFFFFFF
                DrawerScrim = Rgba8.Rgba(0, 0, 0, 120),
                CardBg = Rgba8.Rgba(255, 255, 255, 12), // #0CFFFFFF
                RowHover = Rgba8.Rgba(255, 255, 255, 20), // #14FFFFFF
                SegmentTrack = Rgba8.Rgba(0, 0, 0, 72), // #48000000
                SegmentSelectedBorder = Rgba8.Rgba(255, 255, 255, 44),
                Divider = Rgba8.Rgba(255, 255, 255, 26), // #1AFFFFFF
                SwitchOffBg = Rgba8.Rgba(255, 255, 255, 20),
                SwitchOffBorder = Rgba8.Rgba(255, 255, 255, 62),
                SwitchKnob = Rgba8.Rgb(243, 245, 250),
                ScrollbarThumb = Rgba8.Rgba(255, 255, 255, 72),
                Accent = accent,
                GlassBtnTint = glassTint,
                GlassBtnEdgeAlpha = 34,
                GlassBtnCenterAlpha = 74,
                GlassBtnHoverEdgeAlpha = 52,
                GlassBtnHoverCenterAlpha = 104,
                GlassBtnBorder = accent.WithAlpha(96),
                GlassDangerTint = Rgba8.Rgb(235, 78, 88),
                TopSheen = Rgba8.Rgba(255, 255, 255, 26), // #1AFFFFFF
                TextPrimary = Rgba8.Rgb(243, 245, 250), // #F3F5FA
                TextSecondary = Rgba8.Rgb(178, 184, 200), // #B2B8C8
                TextMuted = Rgba8.Rgb(133, 140, 160), // #858CA0
                DangerHoverBg = Rgba8.Rgba(235, 78, 88, 44), // #2CEB4E58
                DangerText = Rgba8.Rgb(255, 140, 146), // #FF8C92
                StatusLocked = Rgba8.Rgb(148, 158, 174), // #949EAE
                StatusSyncing = Rgba8.Rgb(255, 192, 48), // #FFC030
                StatusUnlocked = Rgba8.Rgb(64, 208, 230), // #40D0E6
                StatusAlert = Rgba8.Rgb(235, 78, 88),
                DwmBorderColorRef = Rgba8.Rgb(42, 42, 46).ToColorRef() // #2A2A2E
            };
        }
    }
}
