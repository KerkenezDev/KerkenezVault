using System.Security.Cryptography;
using KerkenezVault.Core.Security;

namespace KerkenezVault.Core.Generators;

public sealed record PasswordOptions(
    int Length = 20,
    bool IncludeUpper = true,
    bool IncludeLower = true,
    bool IncludeDigits = true,
    bool IncludeSymbols = true,
    bool ExcludeAmbiguous = false);

public static class PasswordGenerator
{
    private const string UpperAll = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string UpperClear = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string LowerAll = "abcdefghijklmnopqrstuvwxyz";
    private const string LowerClear = "abcdefghijkmnopqrstuvwxyz";
    private const string DigitsAll = "0123456789";
    private const string DigitsClear = "23456789";
    private const string SymbolsAll = "!@#$%^&*()-_=+[]{}:;,.?/";
    private const string SymbolsClear = "!@#$%^&*-_=+?";

    public static SecretBuffer Generate(PasswordOptions options)
    {
        int length = Math.Clamp(options.Length, 8, 128);

        string[] activePools = new string[4];
        int poolCount = 0;
        if (options.IncludeUpper) activePools[poolCount++] = options.ExcludeAmbiguous ? UpperClear : UpperAll;
        if (options.IncludeLower) activePools[poolCount++] = options.ExcludeAmbiguous ? LowerClear : LowerAll;
        if (options.IncludeDigits) activePools[poolCount++] = options.ExcludeAmbiguous ? DigitsClear : DigitsAll;
        if (options.IncludeSymbols) activePools[poolCount++] = options.ExcludeAmbiguous ? SymbolsClear : SymbolsAll;

        if (poolCount == 0)
        {
            activePools[poolCount++] = options.ExcludeAmbiguous ? LowerClear : LowerAll;
        }

        int totalPoolChars = 0;
        for (int i = 0; i < poolCount; i++)
        {
            totalPoolChars += activePools[i].Length;
        }

        Span<char> combinedPool = stackalloc char[totalPoolChars];
        int offset = 0;
        for (int i = 0; i < poolCount; i++)
        {
            activePools[i].AsSpan().CopyTo(combinedPool.Slice(offset));
            offset += activePools[i].Length;
        }

        var buffer = new SecretBuffer(checked(length * sizeof(char)));
        Span<char> chars = buffer.AsCharSpan();

        // Guarantee at least one character from each selected character class
        int guaranteed = Math.Min(poolCount, length);
        for (int i = 0; i < guaranteed; i++)
        {
            string pool = activePools[i];
            chars[i] = pool[RandomNumberGenerator.GetInt32(pool.Length)];
        }

        for (int i = guaranteed; i < length; i++)
        {
            chars[i] = combinedPool[RandomNumberGenerator.GetInt32(combinedPool.Length)];
        }

        // CSPRNG Fisher-Yates shuffle
        for (int i = length - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        return buffer;
    }

    public static double EstimateEntropyBits(PasswordOptions options)
    {
        int length = Math.Clamp(options.Length, 8, 128);
        int poolSize = 0;
        if (options.IncludeUpper) poolSize += (options.ExcludeAmbiguous ? UpperClear : UpperAll).Length;
        if (options.IncludeLower) poolSize += (options.ExcludeAmbiguous ? LowerClear : LowerAll).Length;
        if (options.IncludeDigits) poolSize += (options.ExcludeAmbiguous ? DigitsClear : DigitsAll).Length;
        if (options.IncludeSymbols) poolSize += (options.ExcludeAmbiguous ? SymbolsClear : SymbolsAll).Length;
        if (poolSize <= 1) poolSize = (options.ExcludeAmbiguous ? LowerClear : LowerAll).Length;

        return length * Math.Log2(poolSize);
    }
}
