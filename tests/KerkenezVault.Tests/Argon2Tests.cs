using System.Text;
using KerkenezVault.Core.Security;
using Xunit;

namespace KerkenezVault.Tests;

public sealed class Argon2Tests
{
    // Official RFC 9106 §5.1 / §5.2 / §5.3 test vectors:
    // t=3, m=32 KiB, p=4, T=32, pwd=01..01 (32 bytes), salt=02..02 (16 bytes), secret=03..03 (8 bytes), ad=04..04 (12 bytes)
    private static byte[] RepeatByte(byte b, int len)
    {
        var arr = new byte[len];
        Array.Fill(arr, b);
        return arr;
    }

    [Fact]
    public void Argon2d_Matches_Rfc9106_Section5_1_Vector()
    {
        byte[] output = new byte[32];
        Argon2.DeriveKey(
            Argon2Type.Argon2d,
            RepeatByte(0x01, 32),
            RepeatByte(0x02, 16),
            memoryKiB: 32,
            iterations: 3,
            parallelism: 4,
            output,
            secret: RepeatByte(0x03, 8),
            associatedData: RepeatByte(0x04, 12));

        Assert.Equal("512B391B6F1162975371D30919734294F868E3BE3984F3C1A13A4DB9FABE4ACB", Convert.ToHexString(output));
    }

    [Fact]
    public void Argon2i_Matches_Rfc9106_Section5_2_Vector()
    {
        byte[] output = new byte[32];
        Argon2.DeriveKey(
            Argon2Type.Argon2i,
            RepeatByte(0x01, 32),
            RepeatByte(0x02, 16),
            memoryKiB: 32,
            iterations: 3,
            parallelism: 4,
            output,
            secret: RepeatByte(0x03, 8),
            associatedData: RepeatByte(0x04, 12));

        Assert.Equal("C814D9D1DC7F37AA13F0D77F2494BDA1C8DE6B016DD388D29952A4C4672B6CE8", Convert.ToHexString(output));
    }

    [Fact]
    public void Argon2id_Matches_Rfc9106_Section5_3_Vector()
    {
        byte[] output = new byte[32];
        Argon2.DeriveKey(
            Argon2Type.Argon2id,
            RepeatByte(0x01, 32),
            RepeatByte(0x02, 16),
            memoryKiB: 32,
            iterations: 3,
            parallelism: 4,
            output,
            secret: RepeatByte(0x03, 8),
            associatedData: RepeatByte(0x04, 12));

        Assert.Equal("0D640DF58D78766C08C037A34A8B53C9D01EF0452D75B65EB52520E96B01E659", Convert.ToHexString(output));
    }
}
