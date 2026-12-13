namespace KerkenezVault.Core.AutoType;

public sealed record TargetWindowInfo(
    nint Hwnd,
    uint ProcessId,
    string ProcessName,
    string WindowTitle,
    bool IsElevated);

public interface IAutoTypePlatform
{
    TargetWindowInfo? CaptureForegroundTarget();
    bool IsCurrentProcessElevated();
    bool RestoreFocusAndVerify(nint targetHwnd, int settleDelayMs);
    bool IsForegroundStillTarget(nint targetHwnd);
    bool WaitForModifiersReleased(int timeoutMs);
    bool SendUnicodeChar(char ch);
    bool SendScanCodeChar(char ch);
    bool SendSpecialKey(ushort vk);
    void SleepMs(int delayMs);
}
