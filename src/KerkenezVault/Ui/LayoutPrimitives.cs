namespace KerkenezVault.Ui;

public readonly record struct TrayRect(int X, int Y, int Width, int Height)
{
    public int Right => X + Width;
    public int Bottom => Y + Height;

    public bool Contains(int px, int py) =>
        Width > 0 && Height > 0 && px >= X && px < Right && py >= Y && py < Bottom;

    public bool Intersects(TrayRect other) =>
        Width > 0 && Height > 0 && other.Width > 0 && other.Height > 0 &&
        X < other.Right && Right > other.X && Y < other.Bottom && Bottom > other.Y;
}

public static class LayoutPrimitives
{
    public static int ScaleDip(int dip, int dpi) =>
        (int)Math.Round(dip * (Math.Max(96, dpi) / 96.0));

    public static TrayRect ComputePopupBounds(
        int anchorX,
        int anchorY,
        int widthPx,
        int heightPx,
        TrayRect workArea,
        int marginPx)
    {
        int maxW = Math.Max(1, workArea.Width - marginPx * 2);
        int maxH = Math.Max(1, workArea.Height - marginPx * 2);
        int w = Math.Min(widthPx, maxW);
        int h = Math.Min(heightPx, maxH);

        int minX = workArea.X + marginPx;
        int maxX = Math.Max(minX, workArea.Right - marginPx - w);
        int x = Math.Clamp(anchorX - w / 2, minX, maxX);

        int minY = workArea.Y + marginPx;
        int maxY = Math.Max(minY, workArea.Bottom - marginPx - h);

        int y;
        if (anchorY - marginPx - h >= minY)
        {
            y = Math.Clamp(anchorY - marginPx - h, minY, maxY);
        }
        else if (anchorY + marginPx + h <= workArea.Bottom - marginPx)
        {
            y = Math.Clamp(anchorY + marginPx, minY, maxY);
        }
        else
        {
            y = maxY;
        }

        return new TrayRect(x, y, w, h);
    }
}
