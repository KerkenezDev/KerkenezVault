using KerkenezVault.Native;

namespace KerkenezVault.Ui;

/// <summary>
/// Fast, zero-dependency screen backdrop luminance sampler (16x16 downsampled StretchBlt before popup show)
/// so Acrylic/glass opacity automatically adapts when dark UI sits over bright white windows or vice versa.
/// </summary>
public static unsafe class BackdropContrastSampler
{
    public const int SampleGridSize = 16;

    public static float? SampleAverageLuminance(TrayRect screenRect)
    {
        if (screenRect.Width <= 0 || screenRect.Height <= 0)
        {
            return null;
        }

        nint screenDc = Win32Methods.GetDC(0);
        if (screenDc == 0)
        {
            return null;
        }

        try
        {
            using var surface = DibSurface.Create(screenDc, SampleGridSize, SampleGridSize);
            if (surface is null)
            {
                return null;
            }

            _ = Win32Methods.SetStretchBltMode(surface.Dc, Win32Methods.HALFTONE);
            bool ok = Win32Methods.StretchBlt(
                surface.Dc,
                0,
                0,
                SampleGridSize,
                SampleGridSize,
                screenDc,
                screenRect.X,
                screenRect.Y,
                screenRect.Width,
                screenRect.Height,
                Win32Methods.SRCCOPY);

            if (!ok)
            {
                return null;
            }

            return ComputeAverageLuminanceFromBgra(surface.Pixels);
        }
        finally
        {
            _ = Win32Methods.ReleaseDC(0, screenDc);
        }
    }

    public static float ComputeAverageLuminanceFromBgra(ReadOnlySpan<uint> pixels)
    {
        if (pixels.IsEmpty)
        {
            return 0.5f;
        }

        double sum = 0.0;
        for (int i = 0; i < pixels.Length; i++)
        {
            uint px = pixels[i];
            byte r = (byte)((px >> 16) & 0xFF);
            byte g = (byte)((px >> 8) & 0xFF);
            byte b = (byte)(px & 0xFF);
            sum += (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255.0;
        }
        return (float)Math.Clamp(sum / pixels.Length, 0.0, 1.0);
    }
}
