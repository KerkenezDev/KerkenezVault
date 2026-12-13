using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace KerkenezVault.Core.Security;

public enum Argon2Type
{
    Argon2d = 0,
    Argon2i = 1,
    Argon2id = 2
}

/// <summary>
/// Pure C# RFC 9106 Argon2 (Argon2d, Argon2i, Argon2id, version 0x13) using unmanaged NativeMemory blocks.
/// </summary>
public static unsafe class Argon2
{
    private const uint Version13 = 0x13;
    private const int SyncPoints = 4;
    private const int BlockBytes = 1024;
    private const int BlockQwords = 128;

    public static void DeriveKey(
        Argon2Type type,
        ReadOnlySpan<byte> password,
        ReadOnlySpan<byte> salt,
        int memoryKiB,
        int iterations,
        int parallelism,
        Span<byte> output,
        ReadOnlySpan<byte> secret = default,
        ReadOnlySpan<byte> associatedData = default)
    {
        if (parallelism < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(parallelism));
        }
        if (iterations < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(iterations));
        }
        if (output.Length < 4)
        {
            throw new ArgumentOutOfRangeException(nameof(output), "Argon2 output must be at least 4 bytes.");
        }
        if (salt.Length < 8)
        {
            throw new ArgumentOutOfRangeException(nameof(salt), "Argon2 salt must be at least 8 bytes.");
        }

        uint lanes = (uint)parallelism;
        uint minBlocks = 8 * lanes;
        uint memoryBlocks = Math.Max((uint)memoryKiB, minBlocks);
        uint segmentLength = memoryBlocks / (lanes * SyncPoints);
        uint laneLength = segmentLength * SyncPoints;
        memoryBlocks = laneLength * lanes;

        ulong* memory = null;
        Span<byte> h0 = stackalloc byte[64];
        Span<byte> firstBlockSeed = stackalloc byte[72];
        Span<byte> blockBytes = stackalloc byte[BlockBytes];

        try
        {
            ComputeH0(type, lanes, (uint)output.Length, (uint)memoryKiB, (uint)iterations, password, salt, secret, associatedData, h0);

            nuint totalBytes = checked((nuint)memoryBlocks * BlockBytes);
            memory = (ulong*)NativeMemory.AllocZeroed(totalBytes);

            h0.CopyTo(firstBlockSeed[..64]);

            for (uint lane = 0; lane < lanes; lane++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(firstBlockSeed.Slice(68, 4), lane);

                BinaryPrimitives.WriteUInt32LittleEndian(firstBlockSeed.Slice(64, 4), 0);
                Blake2b.HashLong(firstBlockSeed, blockBytes);
                LoadBlock(blockBytes, memory + (nuint)(lane * laneLength) * BlockQwords);

                BinaryPrimitives.WriteUInt32LittleEndian(firstBlockSeed.Slice(64, 4), 1);
                Blake2b.HashLong(firstBlockSeed, blockBytes);
                LoadBlock(blockBytes, memory + (nuint)(lane * laneLength + 1) * BlockQwords);
            }

            CryptographicOperations.ZeroMemory(blockBytes);
            CryptographicOperations.ZeroMemory(firstBlockSeed);
            CryptographicOperations.ZeroMemory(h0);

            for (uint pass = 0; pass < (uint)iterations; pass++)
            {
                for (uint slice = 0; slice < SyncPoints; slice++)
                {
                    if (lanes == 1)
                    {
                        FillSegment(type, memory, pass, 0, slice, (uint)iterations, laneLength, segmentLength, lanes, memoryBlocks);
                    }
                    else
                    {
                        uint p = pass;
                        uint sl = slice;
                        uint it = (uint)iterations;
                        Parallel.For(0, (int)lanes, l =>
                        {
                            FillSegment(type, memory, p, (uint)l, sl, it, laneLength, segmentLength, lanes, memoryBlocks);
                        });
                    }
                }
            }

            ulong* finalBlock = stackalloc ulong[BlockQwords];
            Span<byte> finalBlockBytes = new(finalBlock, BlockBytes);
            finalBlockBytes.Clear();

            for (uint lane = 0; lane < lanes; lane++)
            {
                ulong* lastInLane = memory + (nuint)(lane * laneLength + (laneLength - 1)) * BlockQwords;
                for (int i = 0; i < BlockQwords; i++)
                {
                    finalBlock[i] ^= lastInLane[i];
                }
            }

            // Ensure little-endian representation in finalBlockBytes
            if (!BitConverter.IsLittleEndian)
            {
                for (int i = 0; i < BlockQwords; i++)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(finalBlockBytes.Slice(i * 8, 8), finalBlock[i]);
                }
            }

            Blake2b.HashLong(finalBlockBytes, output);
            CryptographicOperations.ZeroMemory(finalBlockBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(h0);
            CryptographicOperations.ZeroMemory(firstBlockSeed);
            CryptographicOperations.ZeroMemory(blockBytes);
            if (memory is not null)
            {
                nuint totalQwords = (nuint)memoryBlocks * BlockQwords;
                // Zero in chunks to avoid int.MaxValue overflow on huge allocations
                nuint offset = 0;
                while (offset < totalQwords)
                {
                    int chunkQwords = (int)Math.Min(totalQwords - offset, 1_048_576);
                    CryptographicOperations.ZeroMemory(new Span<byte>(memory + offset, chunkQwords * sizeof(ulong)));
                    offset += (nuint)chunkQwords;
                }
                NativeMemory.Free(memory);
            }
        }
    }

    private static void ComputeH0(
        Argon2Type type,
        uint lanes,
        uint tagLen,
        uint memoryKiB,
        uint iterations,
        ReadOnlySpan<byte> password,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> secret,
        ReadOnlySpan<byte> associatedData,
        Span<byte> h0)
    {
        Span<byte> intBuf = stackalloc byte[4];
        var blake = new Blake2b.Incremental();
        blake.Initialize(64);

        WriteUInt32(ref blake, lanes, intBuf);
        WriteUInt32(ref blake, tagLen, intBuf);
        WriteUInt32(ref blake, memoryKiB, intBuf);
        WriteUInt32(ref blake, iterations, intBuf);
        WriteUInt32(ref blake, Version13, intBuf);
        WriteUInt32(ref blake, (uint)type, intBuf);

        WriteUInt32(ref blake, (uint)password.Length, intBuf);
        blake.Update(password);

        WriteUInt32(ref blake, (uint)salt.Length, intBuf);
        blake.Update(salt);

        WriteUInt32(ref blake, (uint)secret.Length, intBuf);
        if (!secret.IsEmpty)
        {
            blake.Update(secret);
        }

        WriteUInt32(ref blake, (uint)associatedData.Length, intBuf);
        if (!associatedData.IsEmpty)
        {
            blake.Update(associatedData);
        }

        blake.Final(h0);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteUInt32(ref Blake2b.Incremental blake, uint value, scoped Span<byte> tmp)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(tmp, value);
        blake.Update(tmp);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void LoadBlock(ReadOnlySpan<byte> src, ulong* dst)
    {
        for (int i = 0; i < BlockQwords; i++)
        {
            dst[i] = BinaryPrimitives.ReadUInt64LittleEndian(src.Slice(i * 8, 8));
        }
    }

    private static void FillSegment(
        Argon2Type type,
        ulong* memory,
        uint pass,
        uint lane,
        uint slice,
        uint iterations,
        uint laneLength,
        uint segmentLength,
        uint lanes,
        uint memoryBlocks)
    {
        bool dataIndependent = type == Argon2Type.Argon2i ||
                               (type == Argon2Type.Argon2id && pass == 0 && slice < SyncPoints / 2);

        ulong* addressBlock = stackalloc ulong[BlockQwords];
        ulong* inputBlock = stackalloc ulong[BlockQwords];
        ulong* zeroBlock = stackalloc ulong[BlockQwords];

        if (dataIndependent)
        {
            new Span<byte>(zeroBlock, BlockBytes).Clear();
            new Span<byte>(inputBlock, BlockBytes).Clear();
            inputBlock[0] = pass;
            inputBlock[1] = lane;
            inputBlock[2] = slice;
            inputBlock[3] = memoryBlocks;
            inputBlock[4] = iterations;
            inputBlock[5] = (uint)type;
            inputBlock[6] = 0;
        }

        uint startIndex = (pass == 0 && slice == 0) ? 2u : 0u;
        uint currOffset = lane * laneLength + slice * segmentLength + startIndex;
        uint prevOffset = (currOffset % laneLength == 0) ? currOffset + laneLength - 1 : currOffset - 1;

        for (uint i = startIndex; i < segmentLength; i++)
        {
            if (currOffset % laneLength == 1)
            {
                prevOffset = currOffset - 1;
            }

            ulong pseudoRand;
            if (dataIndependent)
            {
                if (i % BlockQwords == 0)
                {
                    inputBlock[6]++;
                    FillBlock(zeroBlock, inputBlock, addressBlock, withXor: false);
                    FillBlock(zeroBlock, addressBlock, addressBlock, withXor: false);
                }
                pseudoRand = addressBlock[i % BlockQwords];
            }
            else
            {
                pseudoRand = memory[(nuint)prevOffset * BlockQwords];
            }

            uint refLane = (uint)(pseudoRand >> 32) % lanes;
            if (pass == 0 && slice == 0)
            {
                refLane = lane;
            }

            uint refIndex = IndexAlpha(pass, lane, slice, i, refLane == lane, pseudoRand & 0xFFFF_FFFFu, laneLength, segmentLength);
            ulong* refBlock = memory + (nuint)(refLane * laneLength + refIndex) * BlockQwords;
            ulong* prevBlock = memory + (nuint)prevOffset * BlockQwords;
            ulong* currBlock = memory + (nuint)currOffset * BlockQwords;

            FillBlock(prevBlock, refBlock, currBlock, withXor: pass != 0);

            prevOffset = currOffset;
            currOffset++;
        }

        CryptographicOperations.ZeroMemory(new Span<byte>(addressBlock, BlockBytes));
        CryptographicOperations.ZeroMemory(new Span<byte>(inputBlock, BlockBytes));
    }

    private static uint IndexAlpha(
        uint pass,
        uint lane,
        uint slice,
        uint index,
        bool sameLane,
        ulong pseudoRand,
        uint laneLength,
        uint segmentLength)
    {
        uint referenceAreaSize;
        if (pass == 0)
        {
            if (slice == 0)
            {
                referenceAreaSize = index - 1;
            }
            else if (sameLane)
            {
                referenceAreaSize = slice * segmentLength + index - 1;
            }
            else
            {
                referenceAreaSize = slice * segmentLength - (index == 0 ? 1u : 0u);
            }
        }
        else if (sameLane)
        {
            referenceAreaSize = laneLength - segmentLength + index - 1;
        }
        else
        {
            referenceAreaSize = laneLength - segmentLength - (index == 0 ? 1u : 0u);
        }

        ulong relativePosition = pseudoRand;
        relativePosition = (relativePosition * relativePosition) >> 32;
        relativePosition = referenceAreaSize - 1 - ((referenceAreaSize * relativePosition) >> 32);

        uint startPosition = 0;
        if (pass != 0)
        {
            startPosition = (slice == SyncPoints - 1) ? 0 : (slice + 1) * segmentLength;
        }

        return (startPosition + (uint)relativePosition) % laneLength;
    }

    private static void FillBlock(ulong* prevBlock, ulong* refBlock, ulong* nextBlock, bool withXor)
    {
        ulong* blockR = stackalloc ulong[BlockQwords];
        ulong* blockTmp = stackalloc ulong[BlockQwords];

        for (int i = 0; i < BlockQwords; i++)
        {
            ulong r = refBlock[i] ^ prevBlock[i];
            blockR[i] = r;
            blockTmp[i] = withXor ? (r ^ nextBlock[i]) : r;
        }

        // Row-wise Blake2b round function P
        for (int i = 0; i < 8; i++)
        {
            int b = i * 16;
            BlaMkaRound(
                ref blockR[b + 0], ref blockR[b + 1], ref blockR[b + 2], ref blockR[b + 3],
                ref blockR[b + 4], ref blockR[b + 5], ref blockR[b + 6], ref blockR[b + 7],
                ref blockR[b + 8], ref blockR[b + 9], ref blockR[b + 10], ref blockR[b + 11],
                ref blockR[b + 12], ref blockR[b + 13], ref blockR[b + 14], ref blockR[b + 15]);
        }

        // Column-wise Blake2b round function P
        for (int i = 0; i < 8; i++)
        {
            int b = i * 2;
            BlaMkaRound(
                ref blockR[b + 0], ref blockR[b + 1], ref blockR[b + 16], ref blockR[b + 17],
                ref blockR[b + 32], ref blockR[b + 33], ref blockR[b + 48], ref blockR[b + 49],
                ref blockR[b + 64], ref blockR[b + 65], ref blockR[b + 80], ref blockR[b + 81],
                ref blockR[b + 96], ref blockR[b + 97], ref blockR[b + 112], ref blockR[b + 113]);
        }

        for (int i = 0; i < BlockQwords; i++)
        {
            nextBlock[i] = blockTmp[i] ^ blockR[i];
        }

        CryptographicOperations.ZeroMemory(new Span<byte>(blockR, BlockBytes));
        CryptographicOperations.ZeroMemory(new Span<byte>(blockTmp, BlockBytes));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void BlaMkaRound(
        ref ulong v0, ref ulong v1, ref ulong v2, ref ulong v3,
        ref ulong v4, ref ulong v5, ref ulong v6, ref ulong v7,
        ref ulong v8, ref ulong v9, ref ulong v10, ref ulong v11,
        ref ulong v12, ref ulong v13, ref ulong v14, ref ulong v15)
    {
        G(ref v0, ref v4, ref v8, ref v12);
        G(ref v1, ref v5, ref v9, ref v13);
        G(ref v2, ref v6, ref v10, ref v14);
        G(ref v3, ref v7, ref v11, ref v15);
        G(ref v0, ref v5, ref v10, ref v15);
        G(ref v1, ref v6, ref v11, ref v12);
        G(ref v2, ref v7, ref v8, ref v13);
        G(ref v3, ref v4, ref v9, ref v14);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void G(ref ulong a, ref ulong b, ref ulong c, ref ulong d)
    {
        a = a + b + 2UL * (uint)a * (uint)b;
        d = BitOperations.RotateRight(d ^ a, 32);
        c = c + d + 2UL * (uint)c * (uint)d;
        b = BitOperations.RotateRight(b ^ c, 24);
        a = a + b + 2UL * (uint)a * (uint)b;
        d = BitOperations.RotateRight(d ^ a, 16);
        c = c + d + 2UL * (uint)c * (uint)d;
        b = BitOperations.RotateRight(b ^ c, 63);
    }
}
