using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace KerkenezVault.Core.Security;

/// <summary>
/// Direct Win32 clipboard writer bypassing managed System.String, attaching all 4 clipboard history/cloud/monitor
/// exclusion formats, and enforcing sequence-number-verified auto-clear.
/// </summary>
public sealed unsafe class HardenedClipboard
{
    public const string FormatExcludeMonitor = "ExcludeClipboardContentFromMonitorProcessing";
    public const string FormatCanIncludeHistory = "CanIncludeInClipboardHistory";
    public const string FormatCanIncludeCloud = "CanIncludeInCloudClipboard";
    public const string FormatViewerIgnore = "Clipboard Viewer Ignore";

    private const uint CF_UNICODETEXT = 13;
    private const uint GMEM_MOVEABLE = 0x0002;

    private readonly object _gate = new();
    private readonly Func<DateTimeOffset> _clock;
    private uint _ownedSequenceNumber;
    private DateTimeOffset _expiresAtUtc;
    private bool _hasActiveSecret;

    public HardenedClipboard(Func<DateTimeOffset>? clock = null)
    {
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public event Action? StateChanged;

    public bool HasActiveSecret
    {
        get
        {
            lock (_gate)
            {
                return _hasActiveSecret && GetClipboardSequenceNumber() == _ownedSequenceNumber;
            }
        }
    }

    public int RemainingSeconds
    {
        get
        {
            lock (_gate)
            {
                if (!_hasActiveSecret || GetClipboardSequenceNumber() != _ownedSequenceNumber)
                {
                    return 0;
                }
                double rem = (_expiresAtUtc - _clock()).TotalSeconds;
                return rem <= 0 ? 0 : (int)Math.Ceiling(rem);
            }
        }
    }

    public bool CopySecret(ReadOnlySpan<char> secretChars, TimeSpan autoClearAfter)
    {
        if (!TryOpenClipboardWithRetries())
        {
            return false;
        }

        uint seqAfter;
        try
        {
            if (!EmptyClipboard())
            {
                return false;
            }

            // Write CF_UNICODETEXT directly from pinned Span<char> + NUL terminator
            if (!SetUnicodeTextClipboardData(secretChars))
            {
                return false;
            }

            // Attach all 4 exclusion formats
            SetDwordExclusionFormat(FormatExcludeMonitor, 0);
            SetDwordExclusionFormat(FormatCanIncludeHistory, 0);
            SetDwordExclusionFormat(FormatCanIncludeCloud, 0);
            SetDwordExclusionFormat(FormatViewerIgnore, 0);
        }
        finally
        {
            _ = CloseClipboard();
            seqAfter = GetClipboardSequenceNumber();
        }

        lock (_gate)
        {
            _ownedSequenceNumber = seqAfter;
            _expiresAtUtc = _clock() + (autoClearAfter > TimeSpan.Zero ? autoClearAfter : TimeSpan.FromSeconds(25));
            _hasActiveSecret = true;
        }

        StateChanged?.Invoke();
        return true;
    }

    public bool ClearIfExpired()
    {
        lock (_gate)
        {
            if (!_hasActiveSecret)
            {
                return false;
            }
            if (_clock() < _expiresAtUtc)
            {
                return false;
            }
        }
        return ClearIfStillOwned();
    }

    public bool ClearIfStillOwned()
    {
        uint targetSeq;
        lock (_gate)
        {
            if (!_hasActiveSecret)
            {
                return false;
            }
            targetSeq = _ownedSequenceNumber;
        }

        uint currentSeq = GetClipboardSequenceNumber();
        if (currentSeq != targetSeq)
        {
            // User copied something else; never clobber their clipboard!
            lock (_gate)
            {
                _hasActiveSecret = false;
                _ownedSequenceNumber = 0;
            }
            StateChanged?.Invoke();
            return false;
        }

        if (!TryOpenClipboardWithRetries())
        {
            return false;
        }

        bool cleared;
        try
        {
            // Re-verify sequence inside the clipboard lock
            if (GetClipboardSequenceNumber() != targetSeq)
            {
                cleared = false;
            }
            else
            {
                cleared = EmptyClipboard();
            }
        }
        finally
        {
            _ = CloseClipboard();
        }

        lock (_gate)
        {
            _hasActiveSecret = false;
            _ownedSequenceNumber = 0;
        }

        StateChanged?.Invoke();
        return cleared;
    }

    /// <summary>
    /// Reads CF_UNICODETEXT directly into a caller span callback without allocating a managed System.String.
    /// </summary>
    public static bool TryReadTextDirect(Action<ReadOnlySpan<char>> receiver)
    {
        if (!TryOpenClipboardWithRetries())
        {
            return false;
        }

        try
        {
            nint hMem = GetClipboardData(CF_UNICODETEXT);
            if (hMem == 0) return false;

            void* ptr = GlobalLock(hMem);
            if (ptr is null) return false;

            try
            {
                char* cPtr = (char*)ptr;
                int len = 0;
                const int maxChars = 4096;
                while (len < maxChars && cPtr[len] != '\0')
                {
                    len++;
                }
                receiver(new ReadOnlySpan<char>(cPtr, len));
                return true;
            }
            finally
            {
                _ = GlobalUnlock(hMem);
            }
        }
        finally
        {
            _ = CloseClipboard();
        }
    }

    private static void SetDwordExclusionFormat(string formatName, uint value)
    {
        uint fmt = RegisterClipboardFormatW(formatName);
        if (fmt == 0) return;

        _ = SetGlobalClipboardData(fmt, sizeof(uint), dst =>
        {
            MemoryMarshal.Write(dst, in value);
        });
    }

    private static bool SetUnicodeTextClipboardData(ReadOnlySpan<char> secretChars)
    {
        nuint byteCount = checked((nuint)(secretChars.Length + 1) * sizeof(char));
        nint hMem = GlobalAlloc(GMEM_MOVEABLE, byteCount);
        if (hMem == 0)
        {
            return false;
        }

        void* ptr = GlobalLock(hMem);
        if (ptr is null)
        {
            _ = GlobalFree(hMem);
            return false;
        }

        try
        {
            var span = new Span<char>(ptr, secretChars.Length + 1);
            secretChars.CopyTo(span);
            span[secretChars.Length] = '\0';
        }
        finally
        {
            _ = GlobalUnlock(hMem);
        }

        if (SetClipboardData(CF_UNICODETEXT, hMem) == 0)
        {
            _ = GlobalFree(hMem);
            return false;
        }

        return true;
    }

    private static bool SetGlobalClipboardData(uint format, nuint byteCount, Action<Span<byte>> writer)
    {
        nint hMem = GlobalAlloc(GMEM_MOVEABLE, byteCount);
        if (hMem == 0)
        {
            return false;
        }

        void* ptr = GlobalLock(hMem);
        if (ptr is null)
        {
            _ = GlobalFree(hMem);
            return false;
        }

        try
        {
            var span = new Span<byte>(ptr, checked((int)byteCount));
            span.Clear();
            writer(span);
        }
        finally
        {
            _ = GlobalUnlock(hMem);
        }

        if (SetClipboardData(format, hMem) == 0)
        {
            _ = GlobalFree(hMem);
            return false;
        }

        // Clipboard now owns hMem
        return true;
    }

    private static bool TryOpenClipboardWithRetries()
    {
        for (int attempt = 0; attempt < 12; attempt++)
        {
            if (OpenClipboard(0))
            {
                return true;
            }
            Thread.Sleep(15);
        }
        return false;
    }

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenClipboard(nint hWndNewOwner);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EmptyClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern nint SetClipboardData(uint uFormat, nint hMem);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern nint GetClipboardData(uint uFormat);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint RegisterClipboardFormatW(string lpszFormat);

    [DllImport("user32.dll")]
    internal static extern uint GetClipboardSequenceNumber();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint GlobalAlloc(uint uFlags, nuint dwBytes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern void* GlobalLock(nint hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalUnlock(nint hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint GlobalFree(nint hMem);
}
