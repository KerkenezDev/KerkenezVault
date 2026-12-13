using KerkenezVault.Core.Generators;
using Xunit;

namespace KerkenezVault.Tests;

public sealed class GeneratorAndTotpTests
{
    [Fact]
    public void PasswordGenerator_Enforces_Length_Classes_And_ExcludeAmbiguous()
    {
        var opts = new PasswordOptions(
            Length: 24,
            IncludeUpper: true,
            IncludeLower: true,
            IncludeDigits: true,
            IncludeSymbols: true,
            ExcludeAmbiguous: true);

        using var buf = PasswordGenerator.Generate(opts);
        string pwd = new string(buf.AsReadOnlyCharSpan());
        Assert.Equal(24, pwd.Length);
        Assert.Contains(pwd, char.IsUpper);
        Assert.Contains(pwd, char.IsLower);
        Assert.Contains(pwd, char.IsDigit);
        Assert.Contains(pwd, c => !char.IsLetterOrDigit(c));
        Assert.DoesNotContain(pwd, c => "0O1lI".Contains(c));
        Assert.True(PasswordGenerator.EstimateEntropyBits(opts) > 120);
    }

    [Fact]
    public void PassphraseGenerator_Produces_Expected_WordCount_And_Options()
    {
        var opts = new PassphraseOptions(WordCount: 5, Separator: '-', Capitalize: true, IncludeNumber: true);
        using var buf = PassphraseGenerator.Generate(opts);
        string phrase = new string(buf.AsReadOnlyCharSpan());
        string[] parts = phrase.Split('-');
        Assert.Equal(5, parts.Length);
        Assert.All(parts, p => Assert.True(char.IsUpper(p[0])));
        Assert.Contains(phrase, char.IsDigit);
        Assert.True(PassphraseGenerator.EstimateEntropyBits(opts) > 45);
    }

    // Official RFC 6238 Appendix B test vectors (8 digits, period 30)
    [Theory]
    [InlineData(TotpAlgorithm.Sha1, "12345678901234567890", 59L, "94287082")]
    [InlineData(TotpAlgorithm.Sha1, "12345678901234567890", 1111111109L, "07081804")]
    [InlineData(TotpAlgorithm.Sha1, "12345678901234567890", 1111111111L, "14050471")]
    [InlineData(TotpAlgorithm.Sha1, "12345678901234567890", 1234567890L, "89005924")]
    [InlineData(TotpAlgorithm.Sha1, "12345678901234567890", 2000000000L, "69279037")]
    [InlineData(TotpAlgorithm.Sha256, "12345678901234567890123456789012", 59L, "46119246")]
    [InlineData(TotpAlgorithm.Sha256, "12345678901234567890123456789012", 1111111109L, "68084774")]
    [InlineData(TotpAlgorithm.Sha512, "1234567890123456789012345678901234567890123456789012345678901234", 59L, "90693936")]
    [InlineData(TotpAlgorithm.Sha512, "1234567890123456789012345678901234567890123456789012345678901234", 1234567890L, "93441116")]
    public void TotpGenerator_Matches_Rfc6238_TestVectors(TotpAlgorithm alg, string asciiSecret, long unixTime, string expected8)
    {
        byte[] secretBytes = System.Text.Encoding.ASCII.GetBytes(asciiSecret);
        Span<char> dest = stackalloc char[8];
        int len = TotpGenerator.ComputeCode(
            secretBytes,
            new TotpParameters(Digits: 8, PeriodSeconds: 30, Algorithm: alg),
            DateTimeOffset.FromUnixTimeSeconds(unixTime),
            dest,
            out _,
            out _);

        Assert.Equal(8, len);
        Assert.Equal(expected8, new string(dest[..len]));
    }

    [Fact]
    public void TotpGenerator_Parses_Base32_OtpAuth_And_Steam()
    {
        // Base32 with spaces/lowercase
        Assert.True(TotpGenerator.TryParseInput("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", out var raw1, out var p1, out _));
        Assert.NotNull(raw1);
        using (raw1!)
        {
            Assert.Equal("12345678901234567890", System.Text.Encoding.ASCII.GetString(raw1.AsReadOnlySpan()));
            Assert.Equal(6, p1.Digits);
        }

        // otpauth://totp/... URI with SHA256 and 8 digits
        string uri = "otpauth://totp/Acme:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme&algorithm=SHA256&digits=8&period=30";
        Assert.True(TotpGenerator.TryParseInput(uri, out var raw2, out var p2, out _));
        using (raw2!)
        {
            Assert.Equal(TotpAlgorithm.Sha256, p2.Algorithm);
            Assert.Equal(8, p2.Digits);
            Assert.Equal("Acme", p2.Issuer);
        }

        // steam:// URI
        Assert.True(TotpGenerator.TryParseInput("steam://GEZDGNBVGY3TQOJQ", out var raw3, out var p3, out _));
        Assert.NotNull(raw3);
        using (raw3!)
        {
            Assert.True(p3.IsSteam);
            Assert.Equal(5, p3.Digits);
            Span<char> steamCode = stackalloc char[5];
            int sLen = TotpGenerator.ComputeCode(raw3.AsReadOnlySpan(), p3, DateTimeOffset.FromUnixTimeSeconds(59), steamCode, out _, out _);
            Assert.Equal(5, sLen);
        }
    }
}
