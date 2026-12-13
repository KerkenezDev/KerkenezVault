using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using KerkenezVault.Native;

namespace KerkenezVault.Ui;

internal sealed unsafe class DibSurface : IDisposable
{
    public nint Dc { get; }
    public nint Bitmap { get; }
    private readonly nint _oldBitmap;
    public uint* Bits { get; }
    public int Width { get; }
    public int Height { get; }

    private DibSurface(nint dc, nint bmp, nint oldBmp, uint* bits, int width, int height)
    {
        Dc = dc;
        Bitmap = bmp;
        _oldBitmap = oldBmp;
        Bits = bits;
        Width = width;
        Height = height;
    }

    public static DibSurface? Create(nint refDc, int width, int height)
    {
        int w = Math.Max(1, width);
        int h = Math.Max(1, height);

        var bmi = new Win32Methods.BITMAPINFO
        {
            bmiHeader = new Win32Methods.BITMAPINFOHEADER
            {
                biSize = (uint)sizeof(Win32Methods.BITMAPINFOHEADER),
                biWidth = w,
                biHeight = -h, // top-down DIB
                biPlanes = 1,
                biBitCount = 32,
                biCompression = Win32Methods.BI_RGB
            }
        };

        nint dc = Win32Methods.CreateCompatibleDC(refDc);
        if (dc == 0) return null;

        void* bitsPtr = null;
        nint bmp = Win32Methods.CreateDIBSection(dc, &bmi, Win32Methods.DIB_RGB_COLORS, &bitsPtr, 0, 0);
        if (bmp == 0 || bitsPtr is null)
        {
            Win32Methods.DeleteDC(dc);
            return null;
        }

        nint oldBmp = Win32Methods.SelectObject(dc, bmp);
        return new DibSurface(dc, bmp, oldBmp, (uint*)bitsPtr, w, h);
    }

    public Span<uint> Pixels => new(Bits, Width * Height);

    public void Dispose()
    {
        if (_oldBitmap != 0) Win32Methods.SelectObject(Dc, _oldBitmap);
        if (Bitmap != 0) Win32Methods.DeleteObject(Bitmap);
        if (Dc != 0) Win32Methods.DeleteDC(Dc);
    }
}

internal sealed unsafe class FontSet : IDisposable
{
    private const int TextSupersample = 2;

    public int Dpi { get; }
    public nint TitleLg { get; }
    public nint Title { get; }
    public nint Body { get; }
    public nint Small { get; }
    public nint Micro { get; }
    public nint Mono { get; }
    public nint Avatar { get; }
    public nint IconLg { get; }
    public nint IconMd { get; }
    public nint IconSm { get; }

    private FontSet(int dpi, nint titleLg, nint title, nint body, nint small, nint micro, nint mono, nint avatar, nint iconLg, nint iconMd, nint iconSm)
    {
        Dpi = dpi;
        TitleLg = titleLg;
        Title = title;
        Body = body;
        Small = small;
        Micro = micro;
        Mono = mono;
        Avatar = avatar;
        IconLg = iconLg;
        IconMd = iconMd;
        IconSm = iconSm;
    }

    public static FontSet Create(int dpi)
    {
        int S2(float dip) => -(int)MathF.Max(14f, MathF.Round(dip * (Math.Max(96, dpi) / 96f) * TextSupersample));

        string uiFace = ResolveUiFontName();
        string iconFace = ResolveIconFontName();
        string monoFace = ResolveMonoFontName();

        return new FontSet(
            dpi,
            MakeFont(uiFace, S2(16f), Win32Methods.FW_SEMIBOLD),
            MakeFont(uiFace, S2(13.5f), Win32Methods.FW_SEMIBOLD),
            MakeFont(uiFace, S2(12.5f), Win32Methods.FW_NORMAL),
            MakeFont(uiFace, S2(11.5f), Win32Methods.FW_NORMAL),
            MakeFont(uiFace, S2(10f), Win32Methods.FW_MEDIUM),
            MakeFont(monoFace, S2(12.5f), Win32Methods.FW_SEMIBOLD),
            MakeFont(uiFace, S2(12f), Win32Methods.FW_BOLD),
            MakeFont(iconFace, S2(16f), Win32Methods.FW_NORMAL),
            MakeFont(iconFace, S2(13.5f), Win32Methods.FW_NORMAL),
            MakeFont(iconFace, S2(11f), Win32Methods.FW_NORMAL));
    }

    private static nint MakeFont(string face, int height, int weight)
    {
        fixed (char* pFace = face)
        {
            return Win32Methods.CreateFontW(
                height, 0, 0, 0, weight,
                0, 0, 0, 1 /* DEFAULT_CHARSET */, 0, 0,
                Win32Methods.ANTIALIASED_QUALITY, 0, pFace);
        }
    }

    private static string ResolveUiFontName()
    {
        string fontsDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Fonts");
        return File.Exists(Path.Combine(fontsDir, "SegUIVar.ttf")) ? "Segoe UI Variable Text" : "Segoe UI";
    }

    private static string ResolveIconFontName()
    {
        string fontsDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Fonts");
        return File.Exists(Path.Combine(fontsDir, "SegoeIcons.ttf")) ? "Segoe Fluent Icons" : "Segoe MDL2 Assets";
    }

    private static string ResolveMonoFontName()
    {
        string fontsDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Fonts");
        return File.Exists(Path.Combine(fontsDir, "CascadiaMono.ttf")) ? "Cascadia Mono" : "Consolas";
    }

    public void Dispose()
    {
        foreach (nint f in new[] { TitleLg, Title, Body, Small, Micro, Mono, Avatar, IconLg, IconMd, IconSm })
        {
            if (f != 0) Win32Methods.DeleteObject(f);
        }
    }
}

/// <summary>
/// 32-bit premultiplied BGRA software renderer + 2x supersampled GDI text compositor (zero gdiplus.dll),
/// matching ..\KerkenezSpeech\src\daemon\popup.rs FrostedCanvas.
/// </summary>
public sealed unsafe class FrostedCanvas : IDisposable
{
    private const int TextSupersample = 2;
    private DibSurface _main;
    private DibSurface _textScratch;

    public TrayRect? ClipRect { get; set; }
    public int Width => _main.Width;
    public int Height => _main.Height;
    public nint Hdc => _main.Dc;

    private FrostedCanvas(DibSurface main, DibSurface textScratch)
    {
        _main = main;
        _textScratch = textScratch;
    }

    public static FrostedCanvas? Create(nint refDc, int width, int height)
    {
        var main = DibSurface.Create(refDc, width, height);
        if (main is null) return null;
        int scratchW = Math.Max(640, width * TextSupersample);
        var scratch = DibSurface.Create(refDc, scratchW, 128);
        if (scratch is null)
        {
            main.Dispose();
            return null;
        }
        return new FrostedCanvas(main, scratch);
    }

    public bool ResizeIfNeeded(nint refDc, int width, int height)
    {
        if (_main.Width != width || _main.Height != height)
        {
            var next = DibSurface.Create(refDc, width, height);
            if (next is null) return false;
            _main.Dispose();
            _main = next;
        }
        int reqW = Math.Max(640, width * TextSupersample);
        if (_textScratch.Width < reqW)
        {
            var nextScr = DibSurface.Create(refDc, reqW, 128);
            if (nextScr is not null)
            {
                _textScratch.Dispose();
                _textScratch = nextScr;
            }
        }
        return true;
    }

    public ReadOnlySpan<uint> Pixels => _main.Pixels;

    public byte[] CopyBgraBytes()
    {
        var px = _main.Pixels;
        byte[] bytes = new byte[px.Length * 4];
        MemoryMarshal.AsBytes(px).CopyTo(bytes);
        return bytes;
    }

    public void ClearFrosted(Rgba8 bg, bool acrylicActive)
    {
        uint px = acrylicActive ? 0x0000_0000u : PackPremul(bg.R, bg.G, bg.B, 255);
        _main.Pixels.Fill(px);
    }

    public void FillRect(TrayRect rect, Rgba8 color)
    {
        if (color.A == 0) return;
        (int x0, int y0, int x1, int y1) = ClipBounds(rect.X, rect.Y, rect.Right, rect.Bottom);
        if (x0 >= x1 || y0 >= y1) return;

        int w = _main.Width;
        Span<uint> buf = _main.Pixels;
        for (int y = y0; y < y1; y++)
        {
            int row = y * w;
            for (int x = x0; x < x1; x++)
            {
                buf[row + x] = BlendPremul(buf[row + x], color, 1f);
            }
        }
    }

    public void FillRoundedRect(TrayRect rect, float radius, Rgba8 color)
    {
        if (rect.Width <= 0 || rect.Height <= 0 || color.A == 0) return;
        (int x0, int y0, int x1, int y1) = ClipBounds(rect.X - 1, rect.Y - 1, rect.Right + 1, rect.Bottom + 1);
        if (x0 >= x1 || y0 >= y1) return;

        float hw = rect.Width * 0.5f;
        float hh = rect.Height * 0.5f;
        float cx = rect.X + hw;
        float cy = rect.Y + hh;
        float r = Math.Clamp(radius, 0.5f, Math.Min(hw, hh));
        float bx = hw - r;
        float by = hh - r;

        int stride = _main.Width;
        Span<uint> buf = _main.Pixels;

        for (int py = y0; py < y1; py++)
        {
            float dy = MathF.Abs(py + 0.5f - cy) - by;
            int row = py * stride;
            for (int px = x0; px < x1; px++)
            {
                float dx = MathF.Abs(px + 0.5f - cx) - bx;
                float ox = MathF.Max(0f, dx);
                float oy = MathF.Max(0f, dy);
                float sdf = MathF.Sqrt(ox * ox + oy * oy) + MathF.Min(0f, MathF.Max(dx, dy)) - r;
                float cov = Math.Clamp(0.5f - sdf, 0f, 1f);
                if (cov > 0.002f)
                {
                    buf[row + px] = BlendPremul(buf[row + px], color, cov);
                }
            }
        }
    }

    public void StrokeRoundedRect(TrayRect rect, float radius, float strokeWidth, Rgba8 color)
    {
        if (rect.Width <= 0 || rect.Height <= 0 || color.A == 0) return;
        (int x0, int y0, int x1, int y1) = ClipBounds(rect.X - 1, rect.Y - 1, rect.Right + 1, rect.Bottom + 1);
        if (x0 >= x1 || y0 >= y1) return;

        float hw = rect.Width * 0.5f;
        float hh = rect.Height * 0.5f;
        float cx = rect.X + hw;
        float cy = rect.Y + hh;
        float r = Math.Clamp(radius, 0.5f, Math.Min(hw, hh));
        float bx = hw - r;
        float by = hh - r;
        float halfS = MathF.Max(0.5f, strokeWidth) * 0.5f;

        int stride = _main.Width;
        Span<uint> buf = _main.Pixels;

        for (int py = y0; py < y1; py++)
        {
            float dy = MathF.Abs(py + 0.5f - cy) - by;
            int row = py * stride;
            for (int px = x0; px < x1; px++)
            {
                float dx = MathF.Abs(px + 0.5f - cx) - bx;
                float ox = MathF.Max(0f, dx);
                float oy = MathF.Max(0f, dy);
                float sdf = MathF.Sqrt(ox * ox + oy * oy) + MathF.Min(0f, MathF.Max(dx, dy)) - r;
                float cov = Math.Clamp(halfS + 0.5f - MathF.Abs(sdf), 0f, 1f);
                if (cov > 0.002f)
                {
                    buf[row + px] = BlendPremul(buf[row + px], color, cov);
                }
            }
        }
    }

    /// <summary>
    /// Center-weighted translucent glass pill with vertical highlight, 1px rim, and top sheen.
    /// </summary>
    public void FillGlassPill(
        TrayRect rect,
        float radius,
        Rgba8 tint,
        byte edgeAlpha,
        byte centerAlpha,
        Rgba8 borderColor,
        Rgba8 topSheen)
    {
        if (rect.Width <= 0 || rect.Height <= 0) return;
        (int x0, int y0, int x1, int y1) = ClipBounds(rect.X - 1, rect.Y - 1, rect.Right + 1, rect.Bottom + 1);
        if (x0 >= x1 || y0 >= y1) return;

        float hw = rect.Width * 0.5f;
        float hh = rect.Height * 0.5f;
        float cx = rect.X + hw;
        float cy = rect.Y + hh;
        float r = Math.Clamp(radius, 0.5f, Math.Min(hw, hh));
        float bx = hw - r;
        float by = hh - r;
        float wf = Math.Max(1, rect.Width);
        float hf = Math.Max(1, rect.Height);

        int stride = _main.Width;
        Span<uint> buf = _main.Pixels;

        for (int py = y0; py < y1; py++)
        {
            float dy = MathF.Abs(py + 0.5f - cy) - by;
            float v = Math.Clamp((py + 0.5f - rect.Y) / hf, 0f, 1f);
            float vertLift = (1f - v) * (1f - v) * 10f;
            int row = py * stride;
            for (int px = x0; px < x1; px++)
            {
                float dx = MathF.Abs(px + 0.5f - cx) - bx;
                float ox = MathF.Max(0f, dx);
                float oy = MathF.Max(0f, dy);
                float sdf = MathF.Sqrt(ox * ox + oy * oy) + MathF.Min(0f, MathF.Max(dx, dy)) - r;
                float cov = Math.Clamp(0.5f - sdf, 0f, 1f);
                if (cov > 0.002f)
                {
                    float u = Math.Clamp((px + 0.5f - rect.X) / wf, 0f, 1f);
                    float bell = Math.Clamp(1f - (2f * u - 1f) * (2f * u - 1f), 0f, 1f);
                    byte alpha = (byte)MathF.Round(Math.Clamp(edgeAlpha + (centerAlpha - edgeAlpha) * bell + vertLift, 0f, 255f));
                    buf[row + px] = BlendPremul(buf[row + px], tint.WithAlpha(alpha), cov);
                }
            }
        }

        StrokeRoundedRect(rect, radius, 1f, borderColor);
        if (topSheen.A > 0 && rect.Width > 12)
        {
            int pad = (int)MathF.Round(radius * 0.6f);
            DrawHLine(rect.X + pad, rect.Right - pad, rect.Y + 1, topSheen);
        }
    }

    public void DrawRevealSurface(
        TrayRect rect,
        float radius,
        float cursorX,
        float cursorY,
        float spotlightRadius,
        Rgba8 glowColor)
    {
        if (rect.Width <= 0 || rect.Height <= 0 || glowColor.A == 0 || spotlightRadius <= 1f) return;

        int minX = Math.Max(rect.X - 1, (int)MathF.Floor(cursorX - spotlightRadius));
        int minY = Math.Max(rect.Y - 1, (int)MathF.Floor(cursorY - spotlightRadius));
        int maxX = Math.Min(rect.Right + 1, (int)MathF.Ceiling(cursorX + spotlightRadius));
        int maxY = Math.Min(rect.Bottom + 1, (int)MathF.Ceiling(cursorY + spotlightRadius));
        (int x0, int y0, int x1, int y1) = ClipBounds(minX, minY, maxX, maxY);
        if (x0 >= x1 || y0 >= y1) return;

        float hw = rect.Width * 0.5f;
        float hh = rect.Height * 0.5f;
        float cx = rect.X + hw;
        float cy = rect.Y + hh;
        float r = Math.Clamp(radius, 0.5f, Math.Min(hw, hh));
        float bx = hw - r;
        float by = hh - r;
        float rSq = spotlightRadius * spotlightRadius;

        int stride = _main.Width;
        Span<uint> buf = _main.Pixels;

        for (int py = y0; py < y1; py++)
        {
            float pcy = py + 0.5f;
            float gdy = pcy - cursorY;
            float gdy2 = gdy * gdy;
            if (gdy2 >= rSq) continue;

            float dy = MathF.Abs(pcy - cy) - by;
            int row = py * stride;
            for (int px = x0; px < x1; px++)
            {
                float pcx = px + 0.5f;
                float gdx = pcx - cursorX;
                float d2 = gdx * gdx + gdy2;
                if (d2 >= rSq) continue;

                float dx = MathF.Abs(pcx - cx) - bx;
                float ox = MathF.Max(0f, dx);
                float oy = MathF.Max(0f, dy);
                float sdf = MathF.Sqrt(ox * ox + oy * oy) + MathF.Min(0f, MathF.Max(dx, dy)) - r;
                float cov = Math.Clamp(0.5f - sdf, 0f, 1f);
                if (cov > 0.002f)
                {
                    float t = 1f - MathF.Sqrt(d2) / spotlightRadius;
                    float falloff = t * MathF.Sqrt(t);
                    buf[row + px] = BlendPremul(buf[row + px], glowColor, cov * falloff);
                }
            }
        }
    }

    public void DrawRevealBorder(
        TrayRect rect,
        float radius,
        float strokeWidth,
        float cursorX,
        float cursorY,
        float borderRadius,
        Rgba8 glowColor)
    {
        if (rect.Width <= 0 || rect.Height <= 0 || glowColor.A == 0 || borderRadius <= 1f) return;

        float nearX = Math.Clamp(cursorX, rect.X, rect.Right);
        float nearY = Math.Clamp(cursorY, rect.Y, rect.Bottom);
        float ndx = cursorX - nearX;
        float ndy = cursorY - nearY;
        float rSq = borderRadius * borderRadius;
        if (ndx * ndx + ndy * ndy > rSq) return;

        int minX = Math.Max(rect.X - 1, (int)MathF.Floor(cursorX - borderRadius));
        int minY = Math.Max(rect.Y - 1, (int)MathF.Floor(cursorY - borderRadius));
        int maxX = Math.Min(rect.Right + 1, (int)MathF.Ceiling(cursorX + borderRadius));
        int maxY = Math.Min(rect.Bottom + 1, (int)MathF.Ceiling(cursorY + borderRadius));
        (int x0, int y0, int x1, int y1) = ClipBounds(minX, minY, maxX, maxY);
        if (x0 >= x1 || y0 >= y1) return;

        float hw = rect.Width * 0.5f;
        float hh = rect.Height * 0.5f;
        float cx = rect.X + hw;
        float cy = rect.Y + hh;
        float r = Math.Clamp(radius, 0.5f, Math.Min(hw, hh));
        float bx = hw - r;
        float by = hh - r;
        float halfS = MathF.Max(0.5f, strokeWidth) * 0.5f;

        int stride = _main.Width;
        Span<uint> buf = _main.Pixels;

        for (int py = y0; py < y1; py++)
        {
            float pcy = py + 0.5f;
            float gdy = pcy - cursorY;
            float gdy2 = gdy * gdy;
            if (gdy2 >= rSq) continue;

            float dy = MathF.Abs(pcy - cy) - by;
            int row = py * stride;
            for (int px = x0; px < x1; px++)
            {
                float pcx = px + 0.5f;
                float gdx = pcx - cursorX;
                float d2 = gdx * gdx + gdy2;
                if (d2 >= rSq) continue;

                float dx = MathF.Abs(pcx - cx) - bx;
                float ox = MathF.Max(0f, dx);
                float oy = MathF.Max(0f, dy);
                float sdf = MathF.Sqrt(ox * ox + oy * oy) + MathF.Min(0f, MathF.Max(dx, dy)) - r;
                float cov = Math.Clamp(halfS + 0.5f - MathF.Abs(sdf + halfS), 0f, 1f);
                if (cov > 0.002f)
                {
                    float t = 1f - MathF.Sqrt(d2) / borderRadius;
                    float smooth = t * t * (3f - 2f * t);
                    float falloff = smooth * t;
                    buf[row + px] = BlendPremul(buf[row + px], glowColor, cov * falloff);
                }
            }
        }
    }

    public void DrawFluentReveal(
        TrayRect rect,
        float radius,
        float cursorX,
        float cursorY,
        bool cursorInside,
        bool isHovered,
        VaultTheme theme,
        int dpi)
    {
        if (!cursorInside || rect.Width <= 0 || rect.Height <= 0) return;

        float borderStroke = MathF.Max(1.15f, (dpi / 96f) * 1.25f);
        float spotR = MathF.Max(LayoutPrimitives.ScaleDip(136, dpi), MathF.Min(rect.Width, rect.Height) * 1.45f);
        float borderR = isHovered
            ? MathF.Max(LayoutPrimitives.ScaleDip(128, dpi), MathF.Min(rect.Width, rect.Height) * 1.35f)
            : LayoutPrimitives.ScaleDip(104, dpi);

        if (isHovered)
        {
            Rgba8 baseLift = theme.IsLight ? Rgba8.Rgba(0, 0, 0, 10) : Rgba8.Rgba(255, 255, 255, 14);
            FillRoundedRect(rect, radius, baseLift);
            Rgba8 surfGlow = theme.IsLight ? Rgba8.Rgba(0, 0, 0, 30) : Rgba8.Rgba(255, 255, 255, 56);
            DrawRevealSurface(rect, radius, cursorX, cursorY, spotR, surfGlow);
        }

        Rgba8 borderGlow = theme.IsLight
            ? Rgba8.Rgba(18, 22, 32, isHovered ? (byte)175 : (byte)120)
            : Rgba8.Rgba(255, 255, 255, isHovered ? (byte)228 : (byte)165);
        DrawRevealBorder(rect, radius, borderStroke, cursorX, cursorY, borderR, borderGlow);
    }

    public void FillCircle(float cx, float cy, float radius, Rgba8 color)
    {
        if (radius <= 0f || color.A == 0) return;
        (int x0, int y0, int x1, int y1) = ClipBounds(
            (int)MathF.Floor(cx - radius - 1f),
            (int)MathF.Floor(cy - radius - 1f),
            (int)MathF.Ceiling(cx + radius + 1f),
            (int)MathF.Ceiling(cy + radius + 1f));
        if (x0 >= x1 || y0 >= y1) return;

        int stride = _main.Width;
        Span<uint> buf = _main.Pixels;

        for (int py = y0; py < y1; py++)
        {
            float dy = py + 0.5f - cy;
            int row = py * stride;
            for (int px = x0; px < x1; px++)
            {
                float dx = px + 0.5f - cx;
                float dist = MathF.Sqrt(dx * dx + dy * dy);
                float cov = Math.Clamp(radius + 0.5f - dist, 0f, 1f);
                if (cov > 0.002f)
                {
                    buf[row + px] = BlendPremul(buf[row + px], color, cov);
                }
            }
        }
    }

    /// <summary>
    /// Draws a crisp 30s countdown ring (track + active arc clockwise from 12 o'clock).
    /// </summary>
    public void DrawProgressRing(float cx, float cy, float radius, float thickness, double fraction, Rgba8 trackColor, Rgba8 arcColor)
    {
        if (radius <= 1f) return;
        (int x0, int y0, int x1, int y1) = ClipBounds(
            (int)MathF.Floor(cx - radius - thickness - 1f),
            (int)MathF.Floor(cy - radius - thickness - 1f),
            (int)MathF.Ceiling(cx + radius + thickness + 1f),
            (int)MathF.Ceiling(cy + radius + thickness + 1f));
        if (x0 >= x1 || y0 >= y1) return;

        float halfT = MathF.Max(0.75f, thickness * 0.5f);
        float maxAngle = (float)(Math.Clamp(fraction, 0.0, 1.0) * Math.PI * 2.0);
        int stride = _main.Width;
        Span<uint> buf = _main.Pixels;

        for (int py = y0; py < y1; py++)
        {
            float dy = py + 0.5f - cy;
            int row = py * stride;
            for (int px = x0; px < x1; px++)
            {
                float dx = px + 0.5f - cx;
                float dist = MathF.Sqrt(dx * dx + dy * dy);
                float ringCov = Math.Clamp(halfT + 0.5f - MathF.Abs(dist - radius), 0f, 1f);
                if (ringCov <= 0.002f) continue;

                buf[row + px] = BlendPremul(buf[row + px], trackColor, ringCov);

                if (maxAngle > 0.01f)
                {
                    float angle = MathF.Atan2(dx, -dy);
                    if (angle < 0f) angle += MathF.PI * 2f;
                    if (angle <= maxAngle)
                    {
                        buf[row + px] = BlendPremul(buf[row + px], arcColor, ringCov);
                    }
                }
            }
        }
    }

    public void DrawHLine(int x1, int x2, int y, Rgba8 color)
    {
        if (color.A == 0) return;
        (int sx, int sy, int ex, int ey) = ClipBounds(x1, y, x2, y + 1);
        if (sx >= ex || sy >= ey) return;
        int row = sy * _main.Width;
        Span<uint> buf = _main.Pixels;
        for (int x = sx; x < ex; x++)
        {
            buf[row + x] = BlendPremul(buf[row + x], color, 1f);
        }
    }

    public void DrawVLine(int x, int y1, int y2, Rgba8 color)
    {
        if (color.A == 0) return;
        (int sx, int sy, int ex, int ey) = ClipBounds(x, y1, x + 1, y2);
        if (sx >= ex || sy >= ey) return;
        int stride = _main.Width;
        Span<uint> buf = _main.Pixels;
        for (int y = sy; y < ey; y++)
        {
            buf[y * stride + sx] = BlendPremul(buf[y * stride + sx], color, 1f);
        }
    }

    public void DrawLine(float x0, float y0, float x1, float y1, float thickness, Rgba8 color)
    {
        if (color.A == 0 || thickness <= 0f) return;
        float pad = thickness * 0.5f + 1.5f;
        (int bx0, int by0, int bx1, int by1) = ClipBounds(
            (int)MathF.Floor(MathF.Min(x0, x1) - pad),
            (int)MathF.Floor(MathF.Min(y0, y1) - pad),
            (int)MathF.Ceiling(MathF.Max(x0, x1) + pad),
            (int)MathF.Ceiling(MathF.Max(y0, y1) + pad));
        if (bx0 >= bx1 || by0 >= by1) return;

        float dx = x1 - x0;
        float dy = y1 - y0;
        float lenSq = dx * dx + dy * dy;
        float halfT = thickness * 0.5f;
        int stride = _main.Width;
        Span<uint> buf = _main.Pixels;

        for (int py = by0; py < by1; py++)
        {
            float cy = py + 0.5f;
            int row = py * stride;
            for (int px = bx0; px < bx1; px++)
            {
                float cx = px + 0.5f;
                float t = lenSq > 1e-5f ? Math.Clamp(((cx - x0) * dx + (cy - y0) * dy) / lenSq, 0f, 1f) : 0f;
                float nx = x0 + t * dx - cx;
                float ny = y0 + t * dy - cy;
                float dist = MathF.Sqrt(nx * nx + ny * ny);
                float cov = Math.Clamp(halfT + 0.5f - dist, 0f, 1f);
                if (cov > 0.002f)
                {
                    buf[row + px] = BlendPremul(buf[row + px], color, cov);
                }
            }
        }
    }

    public void DrawCross(float cx, float cy, float halfSize, float thickness, Rgba8 color)
    {
        DrawLine(cx - halfSize, cy - halfSize, cx + halfSize, cy + halfSize, thickness, color);
        DrawLine(cx + halfSize, cy - halfSize, cx - halfSize, cy + halfSize, thickness, color);
    }

    public void DrawPlus(float cx, float cy, float halfSize, float thickness, Rgba8 color)
    {
        DrawLine(cx - halfSize, cy, cx + halfSize, cy, thickness, color);
        DrawLine(cx, cy - halfSize, cx, cy + halfSize, thickness, color);
    }

    public void DrawVerticalDots(float cx, float cy, float spacing, float radius, Rgba8 color)
    {
        FillCircle(cx, cy - spacing, radius, color);
        FillCircle(cx, cy, radius, color);
        FillCircle(cx, cy + spacing, radius, color);
    }

    public void DrawToggleSwitch(TrayRect rect, bool isOn, VaultTheme theme)
    {
        float r = rect.Height * 0.5f;
        if (isOn)
        {
            FillGlassPill(
                rect,
                r,
                theme.GlassBtnTint,
                theme.GlassBtnHoverEdgeAlpha,
                (byte)Math.Min(255, theme.GlassBtnHoverCenterAlpha + 40),
                theme.GlassBtnBorder,
                Rgba8.Rgba(0, 0, 0, 0));
        }
        else
        {
            FillRoundedRect(rect, r, theme.SwitchOffBg);
            StrokeRoundedRect(rect, r, 1f, theme.SwitchOffBorder);
        }

        float knobR = rect.Height * 0.5f - 2.6f;
        float knobCx = isOn ? rect.Right - r : rect.X + r;
        float knobCy = rect.Y + r;
        FillCircle(knobCx, knobCy, knobR, isOn ? theme.TextPrimary : theme.SwitchKnob);
    }

    public void DrawText(
        ReadOnlySpan<char> text,
        nint font,
        Rgba8 color,
        TrayRect rect,
        uint alignFlags = Win32Methods.DT_LEFT)
    {
        if (text.IsEmpty || rect.Width <= 0 || rect.Height <= 0 || color.A == 0) return;

        int maxW = _textScratch.Width / TextSupersample;
        int maxH = _textScratch.Height / TextSupersample;
        int w = Math.Min(rect.Width, maxW);
        int h = Math.Min(rect.Height, maxH);
        if (w <= 0 || h <= 0) return;

        int sw = w * TextSupersample;
        int sh = h * TextSupersample;
        int scrStride = _textScratch.Width;
        Span<uint> scrPixels = _textScratch.Pixels;
        for (int sy = 0; sy < sh; sy++)
        {
            scrPixels.Slice(sy * scrStride, sw).Clear();
        }

        var rc = new Win32Methods.RECT { Left = 0, Top = 0, Right = sw, Bottom = sh };
        nint prevFont = Win32Methods.SelectObject(_textScratch.Dc, font);
        Win32Methods.SetBkMode(_textScratch.Dc, Win32Methods.TRANSPARENT);
        Win32Methods.SetTextColor(_textScratch.Dc, 0x00FF_FFFFu);
        uint flags = alignFlags | Win32Methods.DT_SINGLELINE | Win32Methods.DT_VCENTER | Win32Methods.DT_NOPREFIX;

        fixed (char* pText = text)
        {
            _ = Win32Methods.DrawTextW(_textScratch.Dc, pText, text.Length, &rc, flags);
        }
        _ = Win32Methods.SelectObject(_textScratch.Dc, prevFont);

        (int dx0, int dy0, int dx1, int dy1) = ClipBounds(rect.X, rect.Y, rect.X + w, rect.Y + h);
        if (dx0 >= dx1 || dy0 >= dy1) return;

        int dstStride = _main.Width;
        Span<uint> dstPixels = _main.Pixels;

        for (int dy = dy0; dy < dy1; dy++)
        {
            int sy = dy - rect.Y;
            int sRow0 = (sy * 2) * scrStride;
            int sRow1 = (sy * 2 + 1) * scrStride;
            int dRow = dy * dstStride;
            for (int dx = dx0; dx < dx1; dx++)
            {
                int sx = dx - rect.X;
                int x2 = sx * 2;
                uint g00 = (scrPixels[sRow0 + x2] >> 8) & 0xFF;
                uint g01 = (scrPixels[sRow0 + x2 + 1] >> 8) & 0xFF;
                uint g10 = (scrPixels[sRow1 + x2] >> 8) & 0xFF;
                uint g11 = (scrPixels[sRow1 + x2 + 1] >> 8) & 0xFF;
                uint sum = g00 + g01 + g10 + g11;
                if (sum > 0)
                {
                    float cov = sum / (4f * 255f);
                    dstPixels[dRow + dx] = BlendPremul(dstPixels[dRow + dx], color, cov);
                }
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private (int x0, int y0, int x1, int y1) ClipBounds(int x0, int y0, int x1, int y1)
    {
        int cx0 = Math.Max(0, x0);
        int cy0 = Math.Max(0, y0);
        int cx1 = Math.Min(_main.Width, x1);
        int cy1 = Math.Min(_main.Height, y1);
        if (ClipRect is { } c)
        {
            cx0 = Math.Max(cx0, c.X);
            cy0 = Math.Max(cy0, c.Y);
            cx1 = Math.Min(cx1, c.Right);
            cy1 = Math.Min(cy1, c.Bottom);
        }
        return (cx0, cy0, cx1, cy1);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint PackPremul(byte r, byte g, byte b, byte a)
    {
        if (a == 255)
        {
            return (255u << 24) | ((uint)r << 16) | ((uint)g << 8) | b;
        }
        float af = a / 255f;
        uint pr = (uint)MathF.Round(r * af);
        uint pg = (uint)MathF.Round(g * af);
        uint pb = (uint)MathF.Round(b * af);
        return ((uint)a << 24) | (pr << 16) | (pg << 8) | pb;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint BlendPremul(uint dst, Rgba8 src, float coverage)
    {
        float sa = (src.A / 255f) * coverage;
        if (sa <= 0.001f) return dst;
        float inv = 1f - sa;
        float da = ((dst >> 24) & 0xFF) / 255f;
        float dr = (dst >> 16) & 0xFF;
        float dg = (dst >> 8) & 0xFF;
        float db = dst & 0xFF;

        uint outA = (uint)MathF.Round(Math.Clamp(sa + da * inv, 0f, 1f) * 255f);
        uint outR = (uint)MathF.Round(Math.Clamp(src.R * sa + dr * inv, 0f, 255f));
        uint outG = (uint)MathF.Round(Math.Clamp(src.G * sa + dg * inv, 0f, 255f));
        uint outB = (uint)MathF.Round(Math.Clamp(src.B * sa + db * inv, 0f, 255f));

        return (outA << 24) | (outR << 16) | (outG << 8) | outB;
    }

    public void Dispose()
    {
        _main.Dispose();
        _textScratch.Dispose();
    }
}
