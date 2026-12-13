using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace KerkenezVault.Core.Security;

/// <summary>
/// Pure C# RFC 8439 ChaCha20 stream cipher (32-byte key, 12-byte nonce, 32-bit block counter).
/// Supports continuous streaming across multiple Process / XorInPlace calls and zeroes state on Dispose.
/// </summary>
public sealed class ChaCha20Cipher : IDisposable
{
    private readonly uint[] _state = new uint[16];
    private readonly uint[] _working = new uint[16];
    private readonly byte[] _keystream = new byte[64];
    private int _keystreamPos = 64;
    private bool _disposed;

    public ChaCha20Cipher(ReadOnlySpan<byte> key32, ReadOnlySpan<byte> nonce12, uint initialCounter = 0)
    {
        if (key32.Length != 32)
        {
            throw new ArgumentException("ChaCha20 requires a 32-byte key.", nameof(key32));
        }
        if (nonce12.Length != 12)
        {
            throw new ArgumentException("ChaCha20 requires a 12-byte nonce.", nameof(nonce12));
        }

        _state[0] = 0x61707865;
        _state[1] = 0x3320646e;
        _state[2] = 0x79622d32;
        _state[3] = 0x6b206574;

        for (int i = 0; i < 8; i++)
        {
            _state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key32.Slice(i * 4, 4));
        }

        _state[12] = initialCounter;
        _state[13] = BinaryPrimitives.ReadUInt32LittleEndian(nonce12.Slice(0, 4));
        _state[14] = BinaryPrimitives.ReadUInt32LittleEndian(nonce12.Slice(4, 4));
        _state[15] = BinaryPrimitives.ReadUInt32LittleEndian(nonce12.Slice(8, 4));
    }

    public void XorInPlace(Span<byte> buffer) => Process(buffer, buffer);

    public void Process(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (output.Length < input.Length)
        {
            throw new ArgumentException("Output span is smaller than input span.", nameof(output));
        }

        int offset = 0;
        while (offset < input.Length)
        {
            if (_keystreamPos >= 64)
            {
                GenerateBlock();
                _keystreamPos = 0;
            }

            int take = Math.Min(input.Length - offset, 64 - _keystreamPos);
            for (int i = 0; i < take; i++)
            {
                output[offset + i] = (byte)(input[offset + i] ^ _keystream[_keystreamPos + i]);
            }
            _keystreamPos += take;
            offset += take;
        }
    }

    private void GenerateBlock()
    {
        Array.Copy(_state, _working, 16);

        for (int i = 0; i < 10; i++)
        {
            QuarterRound(ref _working[0], ref _working[4], ref _working[8], ref _working[12]);
            QuarterRound(ref _working[1], ref _working[5], ref _working[9], ref _working[13]);
            QuarterRound(ref _working[2], ref _working[6], ref _working[10], ref _working[14]);
            QuarterRound(ref _working[3], ref _working[7], ref _working[11], ref _working[15]);

            QuarterRound(ref _working[0], ref _working[5], ref _working[10], ref _working[15]);
            QuarterRound(ref _working[1], ref _working[6], ref _working[11], ref _working[12]);
            QuarterRound(ref _working[2], ref _working[7], ref _working[8], ref _working[13]);
            QuarterRound(ref _working[3], ref _working[4], ref _working[9], ref _working[14]);
        }

        for (int i = 0; i < 16; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(_keystream.AsSpan(i * 4, 4), unchecked(_working[i] + _state[i]));
        }

        _state[12] = unchecked(_state[12] + 1);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void QuarterRound(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        a = unchecked(a + b); d = BitOperations.RotateLeft(d ^ a, 16);
        c = unchecked(c + d); b = BitOperations.RotateLeft(b ^ c, 12);
        a = unchecked(a + b); d = BitOperations.RotateLeft(d ^ a, 8);
        c = unchecked(c + d); b = BitOperations.RotateLeft(b ^ c, 7);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Array.Clear(_state);
        Array.Clear(_working);
        CryptographicOperations.ZeroMemory(_keystream);
    }
}

/// <summary>
/// Pure C# Salsa20/20 stream cipher (32-byte key, 8-byte nonce, 64-bit block counter).
/// Used for KDBX inner random stream ID 2 compatibility.
/// </summary>
public sealed class Salsa20Cipher : IDisposable
{
    private readonly uint[] _state = new uint[16];
    private readonly uint[] _working = new uint[16];
    private readonly byte[] _keystream = new byte[64];
    private int _keystreamPos = 64;
    private bool _disposed;

    public Salsa20Cipher(ReadOnlySpan<byte> key32, ReadOnlySpan<byte> nonce8, ulong initialCounter = 0)
    {
        if (key32.Length != 32)
        {
            throw new ArgumentException("Salsa20 requires a 32-byte key.", nameof(key32));
        }
        if (nonce8.Length != 8)
        {
            throw new ArgumentException("Salsa20 requires an 8-byte nonce.", nameof(nonce8));
        }

        _state[0] = 0x61707865;
        _state[1] = BinaryPrimitives.ReadUInt32LittleEndian(key32.Slice(0, 4));
        _state[2] = BinaryPrimitives.ReadUInt32LittleEndian(key32.Slice(4, 4));
        _state[3] = BinaryPrimitives.ReadUInt32LittleEndian(key32.Slice(8, 4));
        _state[4] = BinaryPrimitives.ReadUInt32LittleEndian(key32.Slice(12, 4));
        _state[5] = 0x3320646e;
        _state[6] = BinaryPrimitives.ReadUInt32LittleEndian(nonce8.Slice(0, 4));
        _state[7] = BinaryPrimitives.ReadUInt32LittleEndian(nonce8.Slice(4, 4));
        _state[8] = (uint)(initialCounter & 0xFFFF_FFFFUL);
        _state[9] = (uint)(initialCounter >> 32);
        _state[10] = 0x79622d32;
        _state[11] = BinaryPrimitives.ReadUInt32LittleEndian(key32.Slice(16, 4));
        _state[12] = BinaryPrimitives.ReadUInt32LittleEndian(key32.Slice(20, 4));
        _state[13] = BinaryPrimitives.ReadUInt32LittleEndian(key32.Slice(24, 4));
        _state[14] = BinaryPrimitives.ReadUInt32LittleEndian(key32.Slice(28, 4));
        _state[15] = 0x6b206574;
    }

    public void XorInPlace(Span<byte> buffer) => Process(buffer, buffer);

    public void Process(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (output.Length < input.Length)
        {
            throw new ArgumentException("Output span is smaller than input span.", nameof(output));
        }

        int offset = 0;
        while (offset < input.Length)
        {
            if (_keystreamPos >= 64)
            {
                GenerateBlock();
                _keystreamPos = 0;
            }

            int take = Math.Min(input.Length - offset, 64 - _keystreamPos);
            for (int i = 0; i < take; i++)
            {
                output[offset + i] = (byte)(input[offset + i] ^ _keystream[_keystreamPos + i]);
            }
            _keystreamPos += take;
            offset += take;
        }
    }

    private void GenerateBlock()
    {
        Array.Copy(_state, _working, 16);

        for (int i = 0; i < 10; i++)
        {
            // Column rounds
            QuarterRound(ref _working[0], ref _working[4], ref _working[8], ref _working[12]);
            QuarterRound(ref _working[5], ref _working[9], ref _working[13], ref _working[1]);
            QuarterRound(ref _working[10], ref _working[14], ref _working[2], ref _working[6]);
            QuarterRound(ref _working[15], ref _working[3], ref _working[7], ref _working[11]);

            // Row rounds
            QuarterRound(ref _working[0], ref _working[1], ref _working[2], ref _working[3]);
            QuarterRound(ref _working[5], ref _working[6], ref _working[7], ref _working[4]);
            QuarterRound(ref _working[10], ref _working[11], ref _working[8], ref _working[9]);
            QuarterRound(ref _working[15], ref _working[12], ref _working[13], ref _working[14]);
        }

        for (int i = 0; i < 16; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(_keystream.AsSpan(i * 4, 4), unchecked(_working[i] + _state[i]));
        }

        ulong ctr = ((ulong)_state[9] << 32) | _state[8];
        ctr = unchecked(ctr + 1);
        _state[8] = (uint)(ctr & 0xFFFF_FFFFUL);
        _state[9] = (uint)(ctr >> 32);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void QuarterRound(ref uint y0, ref uint y1, ref uint y2, ref uint y3)
    {
        y1 ^= BitOperations.RotateLeft(unchecked(y0 + y3), 7);
        y2 ^= BitOperations.RotateLeft(unchecked(y1 + y0), 9);
        y3 ^= BitOperations.RotateLeft(unchecked(y2 + y1), 13);
        y0 ^= BitOperations.RotateLeft(unchecked(y3 + y2), 18);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Array.Clear(_state);
        Array.Clear(_working);
        CryptographicOperations.ZeroMemory(_keystream);
    }
}
