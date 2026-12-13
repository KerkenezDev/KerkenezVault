using System.Buffers.Binary;
using System.Security.Cryptography;
using KerkenezVault.Core.Security;

namespace KerkenezVault.Core.Generators;

public enum TotpAlgorithm
{
    Sha1 = 0,
    Sha256 = 1,
    Sha512 = 2
}

public sealed record TotpParameters(
    int Digits = 6,
    int PeriodSeconds = 30,
    TotpAlgorithm Algorithm = TotpAlgorithm.Sha1,
    bool IsSteam = false,
    string Issuer = "",
    string AccountName = "");

/// <summary>
/// RFC 6238 TOTP generator supporting raw Base32, otpauth://totp/... URIs, and steam://... URIs without heap-string secret retention.
/// </summary>
public static class TotpGenerator
{
    private const string SteamAlphabet = "23456789BCDFGHJKMNPQRTVWXY";

    public static bool TryParseInput(
        ReadOnlySpan<char> input,
        out SecretBuffer? rawSecretBytes,
        out TotpParameters parameters,
        out string error)
    {
        rawSecretBytes = null;
        parameters = new TotpParameters();
        error = string.Empty;

        ReadOnlySpan<char> trimmed = input.Trim();
        if (trimmed.IsEmpty)
        {
            error = "TOTP secret is empty.";
            return false;
        }

        if (trimmed.StartsWith("steam://", StringComparison.OrdinalIgnoreCase))
        {
            ReadOnlySpan<char> rest = trimmed["steam://".Length..];
            if (rest.StartsWith("open/", StringComparison.OrdinalIgnoreCase))
            {
                rest = rest["open/".Length..];
            }
            if (!TryDecodeBase32(rest, out rawSecretBytes))
            {
                error = "Invalid Base32 secret in Steam TOTP URI.";
                return false;
            }
            parameters = new TotpParameters(Digits: 5, PeriodSeconds: 30, Algorithm: TotpAlgorithm.Sha1, IsSteam: true, Issuer: "Steam");
            return true;
        }

        if (trimmed.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseOtpAuthUri(trimmed, out rawSecretBytes, out parameters, out error);
        }

        if (!TryDecodeBase32(trimmed, out rawSecretBytes))
        {
            error = "Invalid Base32 TOTP secret.";
            return false;
        }

        return true;
    }

    private static bool TryParseOtpAuthUri(
        ReadOnlySpan<char> uriSpan,
        out SecretBuffer? rawSecretBytes,
        out TotpParameters parameters,
        out string error)
    {
        rawSecretBytes = null;
        parameters = new TotpParameters();
        error = string.Empty;

        int qIdx = uriSpan.IndexOf('?');
        ReadOnlySpan<char> beforeQuery = qIdx >= 0 ? uriSpan[..qIdx] : uriSpan;
        ReadOnlySpan<char> query = qIdx >= 0 ? uriSpan[(qIdx + 1)..] : ReadOnlySpan<char>.Empty;

        ReadOnlySpan<char> afterScheme = beforeQuery["otpauth://".Length..];
        int slashIdx = afterScheme.IndexOf('/');
        ReadOnlySpan<char> kind = slashIdx >= 0 ? afterScheme[..slashIdx] : afterScheme;
        if (!kind.Equals("totp", StringComparison.OrdinalIgnoreCase))
        {
            error = "Only otpauth://totp/ URIs are supported.";
            return false;
        }

        string labelIssuer = string.Empty;
        string accountName = string.Empty;
        if (slashIdx >= 0)
        {
            ReadOnlySpan<char> labelRaw = afterScheme[(slashIdx + 1)..];
            string label = Uri.UnescapeDataString(labelRaw.ToString());
            int colon = label.IndexOf(':');
            if (colon >= 0)
            {
                labelIssuer = label[..colon].Trim();
                accountName = label[(colon + 1)..].Trim();
            }
            else
            {
                accountName = label.Trim();
            }
        }

        int digits = 6;
        int period = 30;
        var alg = TotpAlgorithm.Sha1;
        bool isSteam = false;
        string issuer = labelIssuer;
        ReadOnlySpan<char> secretPart = ReadOnlySpan<char>.Empty;

        while (!query.IsEmpty)
        {
            int amp = query.IndexOf('&');
            ReadOnlySpan<char> pair = amp >= 0 ? query[..amp] : query;
            query = amp >= 0 ? query[(amp + 1)..] : ReadOnlySpan<char>.Empty;

            int eq = pair.IndexOf('=');
            if (eq <= 0) continue;

            ReadOnlySpan<char> k = pair[..eq];
            ReadOnlySpan<char> v = pair[(eq + 1)..];

            if (k.Equals("secret", StringComparison.OrdinalIgnoreCase))
            {
                secretPart = v;
            }
            else if (k.Equals("digits", StringComparison.OrdinalIgnoreCase) && int.TryParse(v, out int d))
            {
                if (d is 5 or 6 or 7 or 8) digits = d;
            }
            else if (k.Equals("period", StringComparison.OrdinalIgnoreCase) && int.TryParse(v, out int p))
            {
                if (p > 0 && p <= 300) period = p;
            }
            else if (k.Equals("algorithm", StringComparison.OrdinalIgnoreCase))
            {
                if (v.Equals("SHA256", StringComparison.OrdinalIgnoreCase)) alg = TotpAlgorithm.Sha256;
                else if (v.Equals("SHA512", StringComparison.OrdinalIgnoreCase)) alg = TotpAlgorithm.Sha512;
                else if (v.Equals("SHA1", StringComparison.OrdinalIgnoreCase)) alg = TotpAlgorithm.Sha1;
                else
                {
                    error = "Unsupported TOTP algorithm.";
                    return false;
                }
            }
            else if (k.Equals("issuer", StringComparison.OrdinalIgnoreCase))
            {
                issuer = Uri.UnescapeDataString(v.ToString());
                if (issuer.Equals("Steam", StringComparison.OrdinalIgnoreCase))
                {
                    isSteam = true;
                    digits = 5;
                }
            }
            else if (k.Equals("encoder", StringComparison.OrdinalIgnoreCase) && v.Equals("steam", StringComparison.OrdinalIgnoreCase))
            {
                isSteam = true;
                digits = 5;
            }
        }

        if (secretPart.IsEmpty)
        {
            error = "Missing 'secret' parameter in otpauth URI.";
            return false;
        }

        if (!TryDecodeBase32(secretPart, out rawSecretBytes))
        {
            error = "Invalid Base32 'secret' parameter in otpauth URI.";
            return false;
        }

        parameters = new TotpParameters(digits, period, alg, isSteam, issuer, accountName);
        return true;
    }

    public static bool TryDecodeBase32(ReadOnlySpan<char> base32, out SecretBuffer? output)
    {
        output = null;
        int validChars = 0;
        for (int i = 0; i < base32.Length; i++)
        {
            char c = base32[i];
            if (char.IsWhiteSpace(c) || c == '-' || c == '=') continue;
            if (Base32Val(c) < 0) return false;
            validChars++;
        }

        if (validChars == 0) return false;

        int maxBytes = (validChars * 5) / 8;
        if (maxBytes == 0) return false;

        var buf = new SecretBuffer(maxBytes);
        Span<byte> dst = buf.AsSpan();
        int bitBuffer = 0;
        int bitsLeft = 0;
        int outIdx = 0;

        for (int i = 0; i < base32.Length; i++)
        {
            char c = base32[i];
            if (char.IsWhiteSpace(c) || c == '-' || c == '=') continue;
            int val = Base32Val(c);
            bitBuffer = (bitBuffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                bitsLeft -= 8;
                if (outIdx < dst.Length)
                {
                    dst[outIdx++] = (byte)((bitBuffer >> bitsLeft) & 0xFF);
                }
            }
        }

        if (outIdx == dst.Length)
        {
            output = buf;
            return true;
        }

        output = SecretBuffer.FromBytes(dst[..outIdx]);
        buf.Dispose();
        return true;
    }

    private static int Base32Val(char c)
    {
        if (c is >= 'A' and <= 'Z') return c - 'A';
        if (c is >= 'a' and <= 'z') return c - 'a';
        if (c is >= '2' and <= '7') return (c - '2') + 26;
        return -1;
    }

    public static int ComputeCode(
        ReadOnlySpan<byte> secretBytes,
        TotpParameters parameters,
        DateTimeOffset utcNow,
        Span<char> destination,
        out int remainingSeconds,
        out double progressFraction)
    {
        int period = parameters.PeriodSeconds > 0 ? parameters.PeriodSeconds : 30;
        int digits = parameters.IsSteam ? 5 : Math.Clamp(parameters.Digits, 6, 8);
        if (destination.Length < digits)
        {
            throw new ArgumentException("Destination char span too small.", nameof(destination));
        }

        long unixSeconds = utcNow.ToUnixTimeSeconds();
        long counter = unixSeconds >= 0 ? unixSeconds / period : (unixSeconds - period + 1) / period;
        long elapsedInPeriod = unixSeconds - (counter * period);
        remainingSeconds = (int)(period - elapsedInPeriod);
        progressFraction = (double)remainingSeconds / period;

        Span<byte> counterBytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counterBytes, counter);

        Span<byte> hash = stackalloc byte[64];
        int hashLen;
        try
        {
            switch (parameters.Algorithm)
            {
                case TotpAlgorithm.Sha256:
                    hashLen = 32;
                    HMACSHA256.HashData(secretBytes, counterBytes, hash[..hashLen]);
                    break;
                case TotpAlgorithm.Sha512:
                    hashLen = 64;
                    HMACSHA512.HashData(secretBytes, counterBytes, hash[..hashLen]);
                    break;
                default:
                    hashLen = 20;
                    HMACSHA1.HashData(secretBytes, counterBytes, hash[..hashLen]);
                    break;
            }

            int offset = hash[hashLen - 1] & 0x0F;
            uint binaryCode =
                ((uint)(hash[offset] & 0x7F) << 24) |
                ((uint)hash[offset + 1] << 16) |
                ((uint)hash[offset + 2] << 8) |
                hash[offset + 3];

            if (parameters.IsSteam)
            {
                uint steamCode = binaryCode;
                for (int i = 0; i < 5; i++)
                {
                    destination[i] = SteamAlphabet[(int)(steamCode % (uint)SteamAlphabet.Length)];
                    steamCode /= (uint)SteamAlphabet.Length;
                }
                return 5;
            }

            uint mod = digits switch
            {
                6 => 1_000_000u,
                7 => 10_000_000u,
                8 => 100_000_000u,
                _ => 1_000_000u
            };
            uint otp = binaryCode % mod;
            for (int i = digits - 1; i >= 0; i--)
            {
                destination[i] = (char)('0' + (otp % 10));
                otp /= 10;
            }
            return digits;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(counterBytes);
        }
    }
}
