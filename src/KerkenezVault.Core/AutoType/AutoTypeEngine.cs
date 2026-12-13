using KerkenezVault.Core.Providers;

namespace KerkenezVault.Core.AutoType;

public enum AutoTypeOutcome
{
    Succeeded = 0,
    AbortedNoTarget = 1,
    AbortedFocusChanged = 2,
    FallbackClipboardElevated = 3,
    AbortedSecretUnavailable = 4,
    InjectionFailed = 5
}

public sealed record AutoTypeResult(
    AutoTypeOutcome Outcome,
    string Message,
    int CharactersSent);

/// <summary>
/// Focus-verified, UIPI-aware, zero-string desktop Auto-Type engine.
/// </summary>
public sealed class AutoTypeEngine
{
    private const ushort VK_TAB = 0x09;
    private const ushort VK_RETURN = 0x0D;
    private readonly IAutoTypePlatform _platform;

    public AutoTypeEngine(IAutoTypePlatform platform)
    {
        _platform = platform;
    }

    public AutoTypeResult Execute(
        TargetWindowInfo? target,
        string sequenceTemplate,
        AutoTypeInjectionMode mode,
        Func<SecretFieldKind, SecretReadResult> resolveSecret,
        Action<ReadOnlySpan<char>> clipboardFallback,
        int settleDelayMs = 90)
    {
        if (target is null || target.Hwnd == 0)
        {
            return new AutoTypeResult(AutoTypeOutcome.AbortedNoTarget, "No target window captured for Auto-Type.", 0);
        }

        IReadOnlyList<AutoTypeToken> tokens = AutoTypeSequenceParser.Parse(sequenceTemplate);

        // UIPI elevation guard: never silently drop keystrokes into an elevated window
        if (target.IsElevated && !_platform.IsCurrentProcessElevated())
        {
            SecretFieldKind fallbackField = SecretFieldKind.Password;
            bool hasPassword = false;
            bool hasTotp = false;
            bool hasUser = false;
            foreach (var tok in tokens)
            {
                if (tok.Kind == AutoTypeTokenKind.Password) hasPassword = true;
                else if (tok.Kind == AutoTypeTokenKind.Totp) hasTotp = true;
                else if (tok.Kind == AutoTypeTokenKind.Username) hasUser = true;
            }
            if (!hasPassword)
            {
                fallbackField = hasTotp ? SecretFieldKind.TotpCode : (hasUser ? SecretFieldKind.Username : SecretFieldKind.Password);
            }

            var sec = resolveSecret(fallbackField);
            if (!sec.Succeeded || sec.ValueChars is null)
            {
                return new AutoTypeResult(AutoTypeOutcome.AbortedSecretUnavailable, sec.ErrorMessage, 0);
            }
            using (sec.ValueChars)
            {
                clipboardFallback(sec.ValueChars.AsReadOnlyCharSpan());
            }
            return new AutoTypeResult(
                AutoTypeOutcome.FallbackClipboardElevated,
                "Target window is elevated — copied to clipboard instead",
                0);
        }

        if (!_platform.RestoreFocusAndVerify(target.Hwnd, settleDelayMs))
        {
            return new AutoTypeResult(
                AutoTypeOutcome.AbortedFocusChanged,
                $"Auto-Type aborted: focus did not return to {target.ProcessName}.",
                0);
        }

        _ = _platform.WaitForModifiersReleased(250);

        int sent = 0;
        foreach (var tok in tokens)
        {
            if (!_platform.IsForegroundStillTarget(target.Hwnd))
            {
                return new AutoTypeResult(
                    AutoTypeOutcome.AbortedFocusChanged,
                    "Auto-Type aborted: foreground window changed mid-sequence.",
                    sent);
            }

            switch (tok.Kind)
            {
                case AutoTypeTokenKind.Literal:
                    if (!string.IsNullOrEmpty(tok.LiteralText))
                    {
                        if (!InjectSpan(target.Hwnd, tok.LiteralText.AsSpan(), mode, ref sent))
                        {
                            return new AutoTypeResult(AutoTypeOutcome.AbortedFocusChanged, "Auto-Type aborted: focus changed mid-sequence.", sent);
                        }
                    }
                    break;

                case AutoTypeTokenKind.Username:
                case AutoTypeTokenKind.Password:
                case AutoTypeTokenKind.Totp:
                {
                    SecretFieldKind kind = tok.Kind switch
                    {
                        AutoTypeTokenKind.Username => SecretFieldKind.Username,
                        AutoTypeTokenKind.Totp => SecretFieldKind.TotpCode,
                        _ => SecretFieldKind.Password
                    };
                    var read = resolveSecret(kind);
                    if (!read.Succeeded || read.ValueChars is null)
                    {
                        return new AutoTypeResult(
                            AutoTypeOutcome.AbortedSecretUnavailable,
                            string.IsNullOrEmpty(read.ErrorMessage) ? $"{kind} unavailable." : read.ErrorMessage,
                            sent);
                    }
                    using (read.ValueChars)
                    {
                        if (!InjectSpan(target.Hwnd, read.ValueChars.AsReadOnlyCharSpan(), mode, ref sent))
                        {
                            return new AutoTypeResult(AutoTypeOutcome.AbortedFocusChanged, "Auto-Type aborted: focus changed mid-sequence.", sent);
                        }
                    }
                    break;
                }

                case AutoTypeTokenKind.Tab:
                    if (!_platform.SendSpecialKey(VK_TAB))
                    {
                        return new AutoTypeResult(AutoTypeOutcome.InjectionFailed, "SendInput failed for TAB.", sent);
                    }
                    sent++;
                    break;

                case AutoTypeTokenKind.Enter:
                    if (!_platform.SendSpecialKey(VK_RETURN))
                    {
                        return new AutoTypeResult(AutoTypeOutcome.InjectionFailed, "SendInput failed for ENTER.", sent);
                    }
                    sent++;
                    break;

                case AutoTypeTokenKind.DelayMs:
                    _platform.SleepMs(tok.DelayMs);
                    break;
            }
        }

        return new AutoTypeResult(AutoTypeOutcome.Succeeded, $"Auto-Typed into {target.ProcessName}.", sent);
    }

    private bool InjectSpan(nint targetHwnd, ReadOnlySpan<char> chars, AutoTypeInjectionMode mode, ref int sent)
    {
        for (int i = 0; i < chars.Length; i++)
        {
            if (!_platform.IsForegroundStillTarget(targetHwnd))
            {
                return false;
            }

            char ch = chars[i];
            if (ch == '\r') continue;
            if (ch == '\n')
            {
                if (!_platform.SendSpecialKey(VK_RETURN)) return false;
                sent++;
                continue;
            }
            if (ch == '\t')
            {
                if (!_platform.SendSpecialKey(VK_TAB)) return false;
                sent++;
                continue;
            }

            bool ok = mode == AutoTypeInjectionMode.ScanCodeFallback
                ? _platform.SendScanCodeChar(ch)
                : _platform.SendUnicodeChar(ch);
            if (!ok) return false;
            sent++;
        }
        return true;
    }
}
