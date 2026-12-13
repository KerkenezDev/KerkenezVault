using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace KerkenezVault.Core.Security;

/// <summary>
/// RFC 7693 BLAKE2b hash and RFC 9106 §3.3 Blake2bLong (H') implementation with stack/buffer zeroization.
/// </summary>
public static class Blake2b
{
    private static ReadOnlySpan<ulong> Iv =>
    [
        0x6a09e667f3bcc908UL, 0xbb67ae8584caa73bUL,
        0x3c6ef372fe94f82bUL, 0xa54ff53a5f1d36f1UL,
        0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL,
        0x1f83d9abfb41bd6bUL, 0x5be0cd19137e2179UL
    ];

    private static ReadOnlySpan<byte> Sigma =>
    [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
        11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
        7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
        9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
        2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
        12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
        13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
        6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
        10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3
    ];

    public ref struct Incremental
    {
        private unsafe fixed ulong _h[8];
        private unsafe fixed byte _buf[128];
        private int _bufLen;
        private ulong _t0;
        private ulong _t1;
        private int _outLen;

        public void Initialize(int outLen, ReadOnlySpan<byte> key = default)
        {
            if (outLen is < 1 or > 64)
            {
                throw new ArgumentOutOfRangeException(nameof(outLen), "BLAKE2b output length must be 1..64.");
            }
            if (key.Length > 64)
            {
                throw new ArgumentOutOfRangeException(nameof(key), "BLAKE2b key length must be 0..64.");
            }

            _outLen = outLen;
            _bufLen = 0;
            _t0 = 0;
            _t1 = 0;

            unsafe
            {
                for (int i = 0; i < 8; i++)
                {
                    _h[i] = Iv[i];
                }
                _h[0] ^= 0x01010000UL ^ ((ulong)(uint)key.Length << 8) ^ (uint)outLen;
                fixed (byte* pBuf = _buf)
                {
                    new Span<byte>(pBuf, 128).Clear();
                }
            }

            if (key.Length > 0)
            {
                Span<byte> keyBlock = stackalloc byte[128];
                keyBlock.Clear();
                key.CopyTo(keyBlock);
                Update(keyBlock);
                CryptographicOperations.ZeroMemory(keyBlock);
            }
        }

        public unsafe void Update(scoped ReadOnlySpan<byte> input)
        {
            int offset = 0;
            while (offset < input.Length)
            {
                if (_bufLen == 128)
                {
                    AddCounter(128);
                    fixed (byte* pBuf = _buf)
                    {
                        Compress(new ReadOnlySpan<byte>(pBuf, 128), isLast: false);
                    }
                    _bufLen = 0;
                }

                int take = Math.Min(128 - _bufLen, input.Length - offset);
                fixed (byte* pBuf = _buf)
                {
                    input.Slice(offset, take).CopyTo(new Span<byte>(pBuf + _bufLen, take));
                }
                _bufLen += take;
                offset += take;
            }
        }

        public unsafe void Final(scoped Span<byte> output)
        {
            if (output.Length < _outLen)
            {
                throw new ArgumentException("Output span too small.", nameof(output));
            }

            try
            {
                AddCounter((ulong)_bufLen);
                fixed (byte* pBuf = _buf)
                {
                    if (_bufLen < 128)
                    {
                        new Span<byte>(pBuf + _bufLen, 128 - _bufLen).Clear();
                    }
                    Compress(new ReadOnlySpan<byte>(pBuf, 128), isLast: true);
                }

                Span<byte> full = stackalloc byte[64];
                for (int i = 0; i < 8; i++)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(full.Slice(i * 8, 8), _h[i]);
                }
                full[.._outLen].CopyTo(output);
                CryptographicOperations.ZeroMemory(full);
            }
            finally
            {
                ZeroState();
            }
        }

        public unsafe void ZeroState()
        {
            fixed (ulong* ph = _h)
            {
                CryptographicOperations.ZeroMemory(new Span<byte>(ph, 64));
            }
            fixed (byte* pBuf = _buf)
            {
                CryptographicOperations.ZeroMemory(new Span<byte>(pBuf, 128));
            }
            _bufLen = 0;
            _t0 = 0;
            _t1 = 0;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void AddCounter(ulong inc)
        {
            _t0 += inc;
            if (_t0 < inc)
            {
                _t1++;
            }
        }

        private unsafe void Compress(scoped ReadOnlySpan<byte> block, bool isLast)
        {
            ulong* v = stackalloc ulong[16];
            ulong* m = stackalloc ulong[16];

            for (int i = 0; i < 8; i++)
            {
                v[i] = _h[i];
                v[i + 8] = Iv[i];
            }

            v[12] ^= _t0;
            v[13] ^= _t1;
            if (isLast)
            {
                v[14] = ~v[14];
            }

            for (int i = 0; i < 16; i++)
            {
                m[i] = BinaryPrimitives.ReadUInt64LittleEndian(block.Slice(i * 8, 8));
            }

            ReadOnlySpan<byte> sigma = Sigma;
            for (int r = 0; r < 12; r++)
            {
                int sBase = r * 16;
                G(v, 0, 4, 8, 12, m[sigma[sBase + 0]], m[sigma[sBase + 1]]);
                G(v, 1, 5, 9, 13, m[sigma[sBase + 2]], m[sigma[sBase + 3]]);
                G(v, 2, 6, 10, 14, m[sigma[sBase + 4]], m[sigma[sBase + 5]]);
                G(v, 3, 7, 11, 15, m[sigma[sBase + 6]], m[sigma[sBase + 7]]);
                G(v, 0, 5, 10, 15, m[sigma[sBase + 8]], m[sigma[sBase + 9]]);
                G(v, 1, 6, 11, 12, m[sigma[sBase + 10]], m[sigma[sBase + 11]]);
                G(v, 2, 7, 8, 13, m[sigma[sBase + 12]], m[sigma[sBase + 13]]);
                G(v, 3, 4, 9, 14, m[sigma[sBase + 14]], m[sigma[sBase + 15]]);
            }

            for (int i = 0; i < 8; i++)
            {
                _h[i] ^= v[i] ^ v[i + 8];
            }

            CryptographicOperations.ZeroMemory(new Span<byte>(v, 16 * sizeof(ulong)));
            CryptographicOperations.ZeroMemory(new Span<byte>(m, 16 * sizeof(ulong)));
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static unsafe void G(ulong* v, int a, int b, int c, int d, ulong x, ulong y)
        {
            v[a] = v[a] + v[b] + x;
            v[d] = BitOperations.RotateRight(v[d] ^ v[a], 32);
            v[c] = v[c] + v[d];
            v[b] = BitOperations.RotateRight(v[b] ^ v[c], 24);
            v[a] = v[a] + v[b] + y;
            v[d] = BitOperations.RotateRight(v[d] ^ v[a], 16);
            v[c] = v[c] + v[d];
            v[b] = BitOperations.RotateRight(v[b] ^ v[c], 63);
        }
    }

    public static void Hash(ReadOnlySpan<byte> input, Span<byte> output, ReadOnlySpan<byte> key = default)
    {
        var state = new Incremental();
        state.Initialize(output.Length, key);
        state.Update(input);
        state.Final(output);
    }

    /// <summary>
    /// RFC 9106 §3.3 variable-length hash H'(T, X) where T = output.Length.
    /// </summary>
    public static void HashLong(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (output.IsEmpty)
        {
            return;
        }

        Span<byte> lenPrefix = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(lenPrefix, (uint)output.Length);

        if (output.Length <= 64)
        {
            var state = new Incremental();
            state.Initialize(output.Length);
            state.Update(lenPrefix);
            state.Update(input);
            state.Final(output);
            return;
        }

        Span<byte> v = stackalloc byte[64];
        try
        {
            var first = new Incremental();
            first.Initialize(64);
            first.Update(lenPrefix);
            first.Update(input);
            first.Final(v);

            v[..32].CopyTo(output);
            int pos = 32;
            int remaining = output.Length - 32;

            while (remaining > 64)
            {
                Hash(v, v);
                v[..32].CopyTo(output.Slice(pos, 32));
                pos += 32;
                remaining -= 32;
            }

            Hash(v, output.Slice(pos, remaining));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(v);
        }
    }
}
