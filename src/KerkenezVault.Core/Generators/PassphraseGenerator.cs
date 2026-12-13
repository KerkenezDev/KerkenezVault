using System.Security.Cryptography;
using KerkenezVault.Core.Security;

namespace KerkenezVault.Core.Generators;

public sealed record PassphraseOptions(
    int WordCount = 5,
    char Separator = '-',
    bool Capitalize = true,
    bool IncludeNumber = true);

public static class PassphraseGenerator
{
    public static SecretBuffer Generate(PassphraseOptions options)
    {
        int wordCount = Math.Clamp(options.WordCount, 3, 10);
        string[] words = Wordlist.Words;
        int numberWordIndex = options.IncludeNumber ? RandomNumberGenerator.GetInt32(wordCount) : -1;
        int numberDigit = options.IncludeNumber ? RandomNumberGenerator.GetInt32(10) : 0;

        // Worst-case length: each word <= 16 chars + separator + 1 digit
        Span<char> scratch = stackalloc char[wordCount * 18];
        int pos = 0;

        for (int i = 0; i < wordCount; i++)
        {
            if (i > 0 && options.Separator != '\0')
            {
                scratch[pos++] = options.Separator;
            }

            string word = words[RandomNumberGenerator.GetInt32(words.Length)];
            if (options.Capitalize)
            {
                scratch[pos++] = char.ToUpperInvariant(word[0]);
                word.AsSpan(1).CopyTo(scratch.Slice(pos));
                pos += word.Length - 1;
            }
            else
            {
                word.AsSpan().CopyTo(scratch.Slice(pos));
                pos += word.Length;
            }

            if (i == numberWordIndex)
            {
                scratch[pos++] = (char)('0' + numberDigit);
            }
        }

        try
        {
            return SecretBuffer.FromChars(scratch[..pos]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(scratch));
        }
    }

    public static double EstimateEntropyBits(PassphraseOptions options)
    {
        int wordCount = Math.Clamp(options.WordCount, 3, 10);
        double bits = wordCount * Math.Log2(Wordlist.Words.Length);
        if (options.IncludeNumber)
        {
            bits += Math.Log2(wordCount * 10);
        }
        return bits;
    }
}
