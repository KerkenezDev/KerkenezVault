using System.Text;
using KerkenezVault.Core.AutoType;
using KerkenezVault.Core.Providers;
using KerkenezVault.Core.Security;
using Xunit;

namespace KerkenezVault.Tests;

public sealed class AutoTypeTests
{
    private sealed class FakeAutoTypePlatform : IAutoTypePlatform
    {
        public bool CurrentElevated { get; set; }
        public bool RestoreResult { get; set; } = true;
        public int FailForegroundAfterCharCount { get; set; } = int.MaxValue;
        public bool ModifiersReleased { get; private set; }
        public List<(string Mode, char Char)> SentChars { get; } = new();
        public List<ushort> SentVirtualKeys { get; } = new();
        public List<int> Delays { get; } = new();

        public TargetWindowInfo? CaptureForegroundTarget() => null;

        public bool IsCurrentProcessElevated() => CurrentElevated;

        public bool RestoreFocusAndVerify(nint targetHwnd, int settleDelayMs) => RestoreResult;

        public bool IsForegroundStillTarget(nint targetHwnd) => SentChars.Count < FailForegroundAfterCharCount;

        public bool WaitForModifiersReleased(int timeoutMs)
        {
            ModifiersReleased = true;
            return true;
        }

        public bool SendUnicodeChar(char ch)
        {
            SentChars.Add(("Unicode", ch));
            return true;
        }

        public bool SendScanCodeChar(char ch)
        {
            SentChars.Add(("ScanCode", ch));
            return true;
        }

        public bool SendSpecialKey(ushort vk)
        {
            SentVirtualKeys.Add(vk);
            return true;
        }

        public void SleepMs(int delayMs) => Delays.Add(delayMs);
    }

    [Fact]
    public void SequenceParser_Parses_BuiltIn_Tokens_Delays_And_Literals()
    {
        var tokens = AutoTypeSequenceParser.Parse("{USERNAME}{TAB}{DELAY 125}{PASSWORD}{TOTP}{ENTER}!!{{ok}}");
        Assert.Collection(tokens,
            t => Assert.Equal(AutoTypeTokenKind.Username, t.Kind),
            t => Assert.Equal(AutoTypeTokenKind.Tab, t.Kind),
            t =>
            {
                Assert.Equal(AutoTypeTokenKind.DelayMs, t.Kind);
                Assert.Equal(125, t.DelayMs);
            },
            t => Assert.Equal(AutoTypeTokenKind.Password, t.Kind),
            t => Assert.Equal(AutoTypeTokenKind.Totp, t.Kind),
            t => Assert.Equal(AutoTypeTokenKind.Enter, t.Kind),
            t =>
            {
                Assert.Equal(AutoTypeTokenKind.Literal, t.Kind);
                Assert.Equal("!!{ok}", t.LiteralText);
            });

        var def = AutoTypeSequenceParser.Parse(null);
        Assert.Equal(4, def.Count);
        Assert.Equal(AutoTypeTokenKind.Username, def[0].Kind);
        Assert.Equal(AutoTypeTokenKind.Tab, def[1].Kind);
        Assert.Equal(AutoTypeTokenKind.Password, def[2].Kind);
        Assert.Equal(AutoTypeTokenKind.Enter, def[3].Kind);
    }

    [Fact]
    public void AutoTypeEngine_Executes_Full_Sequence_In_Unicode_And_ScanCode_Modes()
    {
        var platform = new FakeAutoTypePlatform();
        var engine = new AutoTypeEngine(platform);
        var target = new TargetWindowInfo(0x1234, 42, "firefox.exe", "Sign in", IsElevated: false);

        string copied = string.Empty;
        var res = engine.Execute(
            target,
            AutoTypeSequenceParser.DefaultSequence,
            AutoTypeInjectionMode.Unicode,
            kind => kind == SecretFieldKind.Username
                ? new SecretReadResult(true, SecretBuffer.FromChars("alice"), 0, 0, string.Empty)
                : new SecretReadResult(true, SecretBuffer.FromChars("P@ss!"), 0, 0, string.Empty),
            span => copied = new string(span),
            settleDelayMs: 0);

        Assert.Equal(AutoTypeOutcome.Succeeded, res.Outcome);
        Assert.True(platform.ModifiersReleased);
        Assert.Equal(12, res.CharactersSent);
        Assert.Equal(string.Empty, copied);
        Assert.Equal(new ushort[] { 0x09, 0x0D }, platform.SentVirtualKeys);
        Assert.All(platform.SentChars, c => Assert.Equal("Unicode", c.Mode));
        Assert.Equal("aliceP@ss!", string.Concat(platform.SentChars.Select(c => c.Char)));

        var scPlatform = new FakeAutoTypePlatform();
        var scEngine = new AutoTypeEngine(scPlatform);
        var scRes = scEngine.Execute(
            target,
            AutoTypeSequenceParser.PasswordOnlySequence,
            AutoTypeInjectionMode.ScanCodeFallback,
            _ => new SecretReadResult(true, SecretBuffer.FromChars("Ab1"), 0, 0, string.Empty),
            _ => { },
            settleDelayMs: 0);

        Assert.Equal(AutoTypeOutcome.Succeeded, scRes.Outcome);
        Assert.All(scPlatform.SentChars, c => Assert.Equal("ScanCode", c.Mode));
        Assert.Equal("Ab1", string.Concat(scPlatform.SentChars.Select(c => c.Char)));
    }

    [Fact]
    public void AutoTypeEngine_Aborts_Immediately_On_Focus_Mismatch_Or_MidSequence_Switch()
    {
        var target = new TargetWindowInfo(0x1234, 42, "chrome.exe", "Login", IsElevated: false);

        // Pre-keystroke focus restore failed
        var failRestore = new FakeAutoTypePlatform { RestoreResult = false };
        var engine1 = new AutoTypeEngine(failRestore);
        var res1 = engine1.Execute(
            target,
            "{USERNAME}{PASSWORD}",
            AutoTypeInjectionMode.Unicode,
            _ => new SecretReadResult(true, SecretBuffer.FromChars("secret"), 0, 0, string.Empty),
            _ => { },
            settleDelayMs: 0);
        Assert.Equal(AutoTypeOutcome.AbortedFocusChanged, res1.Outcome);
        Assert.Empty(failRestore.SentChars);

        // Mid-sequence focus change after 2 characters
        var midSwitch = new FakeAutoTypePlatform { FailForegroundAfterCharCount = 2 };
        var engine2 = new AutoTypeEngine(midSwitch);
        var res2 = engine2.Execute(
            target,
            "{USERNAME}{TAB}{PASSWORD}",
            AutoTypeInjectionMode.Unicode,
            kind => kind == SecretFieldKind.Username
                ? new SecretReadResult(true, SecretBuffer.FromChars("alice"), 0, 0, string.Empty)
                : new SecretReadResult(true, SecretBuffer.FromChars("secret"), 0, 0, string.Empty),
            _ => { },
            settleDelayMs: 0);
        Assert.Equal(AutoTypeOutcome.AbortedFocusChanged, res2.Outcome);
        Assert.Equal(2, midSwitch.SentChars.Count);
        Assert.Empty(midSwitch.SentVirtualKeys);
    }

    [Fact]
    public void AutoTypeEngine_Uipi_Elevation_Falls_Back_To_Clipboard_With_Zero_Keystrokes()
    {
        var platform = new FakeAutoTypePlatform { CurrentElevated = false };
        var engine = new AutoTypeEngine(platform);
        var elevatedTarget = new TargetWindowInfo(0x5555, 99, "cmd.exe", "Administrator: Command Prompt", IsElevated: true);

        string fallbackText = string.Empty;
        var res = engine.Execute(
            elevatedTarget,
            AutoTypeSequenceParser.DefaultSequence,
            AutoTypeInjectionMode.Unicode,
            kind => kind == SecretFieldKind.Password
                ? new SecretReadResult(true, SecretBuffer.FromChars("Elev@ted99"), 0, 0, string.Empty)
                : new SecretReadResult(true, SecretBuffer.FromChars("admin"), 0, 0, string.Empty),
            span => fallbackText = new string(span),
            settleDelayMs: 0);

        Assert.Equal(AutoTypeOutcome.FallbackClipboardElevated, res.Outcome);
        Assert.Contains("elevated", res.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("Elev@ted99", fallbackText);
        Assert.Empty(platform.SentChars);
        Assert.Empty(platform.SentVirtualKeys);
    }
}
