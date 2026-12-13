using System.Runtime.InteropServices;
using KerkenezVault.Core.Security;
using Xunit;

namespace KerkenezVault.Tests;

[CollectionDefinition("Clipboard", DisableParallelization = true)]
public sealed class ClipboardCollectionDefinition { }

[Collection("Clipboard")]
public sealed unsafe class ClipboardTests
{
    private const uint CF_UNICODETEXT = 13;
    private const uint GMEM_MOVEABLE = 0x0002;

    [Fact]
    public void HardenedClipboard_Attaches_All4_ExclusionFormats_And_SequenceGates_AutoClear()
    {
        DateTimeOffset now = new(2026, 12, 13, 12, 0, 0, TimeSpan.Zero);
        var clipboard = new HardenedClipboard(() => now);

        bool copied = clipboard.CopySecret("SuperSecret!42".AsSpan(), TimeSpan.FromSeconds(25));
        Assert.True(copied);
        Assert.True(clipboard.HasActiveSecret);
        Assert.Equal(25, clipboard.RemainingSeconds);

        // Verify CF_UNICODETEXT + all 4 exclusion formats are present with DWORD 0
        Assert.True(TryOpenClipboard());
        try
        {
            Assert.True(IsClipboardFormatAvailable(CF_UNICODETEXT));
            foreach (string fmtName in new[]
            {
                HardenedClipboard.FormatExcludeMonitor,
                HardenedClipboard.FormatCanIncludeHistory,
                HardenedClipboard.FormatCanIncludeCloud,
                HardenedClipboard.FormatViewerIgnore
            })
            {
                uint fmt = RegisterClipboardFormatW(fmtName);
                Assert.NotEqual(0u, fmt);
                Assert.True(IsClipboardFormatAvailable(fmt), $"Missing format {fmtName}");

                nint handle = GetClipboardData(fmt);
                Assert.NotEqual(nint.Zero, handle);
                void* p = GlobalLock(handle);
                Assert.True(p is not null);
                try
                {
                    uint val = *(uint*)p;
                    Assert.Equal(0u, val);
                }
                finally
                {
                    _ = GlobalUnlock(handle);
                }
            }
        }
        finally
        {
            _ = CloseClipboard();
        }

        // Before expiry, ClearIfExpired does nothing
        now = now.AddSeconds(10);
        Assert.False(clipboard.ClearIfExpired());
        Assert.True(clipboard.HasActiveSecret);

        // After expiry, ClearIfExpired clears Vault-owned entry
        now = now.AddSeconds(20);
        Assert.True(clipboard.ClearIfExpired());
        Assert.False(clipboard.HasActiveSecret);
        Assert.False(IsClipboardFormatAvailable(CF_UNICODETEXT));

        // Now copy a Vault secret, then overwrite externally -> ClearIfStillOwned MUST NOT clobber external text
        Assert.True(clipboard.CopySecret("VaultOwnedSecret".AsSpan(), TimeSpan.FromSeconds(25)));
        WriteExternalPlaintext("UserCopiedSomethingElse");
        Assert.False(clipboard.HasActiveSecret);
        Assert.False(clipboard.ClearIfStillOwned());
        Assert.True(IsClipboardFormatAvailable(CF_UNICODETEXT));

        // Clean up test clipboard
        if (TryOpenClipboard())
        {
            _ = EmptyClipboard();
            _ = CloseClipboard();
        }
    }

    private static void WriteExternalPlaintext(string text)
    {
        Assert.True(TryOpenClipboard());
        try
        {
            _ = EmptyClipboard();
            nuint bytes = (nuint)((text.Length + 1) * sizeof(char));
            nint hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            void* ptr = GlobalLock(hMem);
            var span = new Span<char>(ptr, text.Length + 1);
            text.AsSpan().CopyTo(span);
            span[text.Length] = '\0';
            _ = GlobalUnlock(hMem);
            _ = SetClipboardData(CF_UNICODETEXT, hMem);
        }
        finally
        {
            _ = CloseClipboard();
        }
    }

    private static bool TryOpenClipboard()
    {
        for (int i = 0; i < 15; i++)
        {
            if (OpenClipboard(0)) return true;
            Thread.Sleep(20);
        }
        return false;
    }

    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool OpenClipboard(nint hWnd);
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool EmptyClipboard();
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseClipboard();
    [DllImport("user32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IsClipboardFormatAvailable(uint format);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern uint RegisterClipboardFormatW(string lpszFormat);
    [DllImport("user32.dll")] private static extern nint GetClipboardData(uint uFormat);
    [DllImport("user32.dll")] private static extern nint SetClipboardData(uint uFormat, nint hMem);
    [DllImport("kernel32.dll")] private static extern nint GlobalAlloc(uint uFlags, nuint dwBytes);
    [DllImport("kernel32.dll")] private static extern void* GlobalLock(nint hMem);
    [DllImport("kernel32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GlobalUnlock(nint hMem);
}
