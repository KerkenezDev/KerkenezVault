using System.Text;

namespace KerkenezVault.Core.AutoType;

public enum AutoTypeTokenKind
{
    Literal = 0,
    Username = 1,
    Password = 2,
    Totp = 3,
    Tab = 4,
    Enter = 5,
    DelayMs = 6
}

public readonly record struct AutoTypeToken(
    AutoTypeTokenKind Kind,
    string? LiteralText = null,
    int DelayMs = 0);

public enum AutoTypeInjectionMode
{
    Unicode = 0,
    ScanCodeFallback = 1
}

/// <summary>
/// Parses Auto-Type sequences supporting {USERNAME}, {PASSWORD}, {TOTP}, {TAB}, {ENTER}, {DELAY &lt;ms&gt;},
/// escaped {{ / }}, and arbitrary literal segments.
/// </summary>
public static class AutoTypeSequenceParser
{
    public const string DefaultSequence = "{USERNAME}{TAB}{PASSWORD}{ENTER}";
    public const string PasswordEnterSequence = "{PASSWORD}{ENTER}";
    public const string PasswordOnlySequence = "{PASSWORD}";

    public static IReadOnlyList<AutoTypeToken> Parse(string? sequence)
    {
        if (string.IsNullOrEmpty(sequence))
        {
            sequence = DefaultSequence;
        }

        var tokens = new List<AutoTypeToken>();
        var lit = new StringBuilder();

        void FlushLiteral()
        {
            if (lit.Length > 0)
            {
                tokens.Add(new AutoTypeToken(AutoTypeTokenKind.Literal, lit.ToString()));
                lit.Clear();
            }
        }

        for (int i = 0; i < sequence.Length; i++)
        {
            char ch = sequence[i];
            if (ch == '{')
            {
                if (i + 1 < sequence.Length && sequence[i + 1] == '{')
                {
                    lit.Append('{');
                    i++;
                    continue;
                }

                int closeIdx = sequence.IndexOf('}', i + 1);
                if (closeIdx > i + 1)
                {
                    string tag = sequence.Substring(i + 1, closeIdx - i - 1).Trim();
                    if (TryParseTag(tag, out var token))
                    {
                        FlushLiteral();
                        tokens.Add(token);
                        i = closeIdx;
                        continue;
                    }
                }
            }
            else if (ch == '}' && i + 1 < sequence.Length && sequence[i + 1] == '}')
            {
                lit.Append('}');
                i++;
                continue;
            }

            lit.Append(ch);
        }

        FlushLiteral();
        return tokens;
    }

    private static bool TryParseTag(string tag, out AutoTypeToken token)
    {
        if (tag.Equals("USERNAME", StringComparison.OrdinalIgnoreCase))
        {
            token = new AutoTypeToken(AutoTypeTokenKind.Username);
            return true;
        }
        if (tag.Equals("PASSWORD", StringComparison.OrdinalIgnoreCase))
        {
            token = new AutoTypeToken(AutoTypeTokenKind.Password);
            return true;
        }
        if (tag.Equals("TOTP", StringComparison.OrdinalIgnoreCase))
        {
            token = new AutoTypeToken(AutoTypeTokenKind.Totp);
            return true;
        }
        if (tag.Equals("TAB", StringComparison.OrdinalIgnoreCase))
        {
            token = new AutoTypeToken(AutoTypeTokenKind.Tab);
            return true;
        }
        if (tag.Equals("ENTER", StringComparison.OrdinalIgnoreCase))
        {
            token = new AutoTypeToken(AutoTypeTokenKind.Enter);
            return true;
        }
        if (tag.StartsWith("DELAY", StringComparison.OrdinalIgnoreCase))
        {
            string rest = tag["DELAY".Length..].Trim();
            if (int.TryParse(rest, out int ms))
            {
                token = new AutoTypeToken(AutoTypeTokenKind.DelayMs, DelayMs: Math.Clamp(ms, 0, 5000));
                return true;
            }
        }

        token = default;
        return false;
    }
}
