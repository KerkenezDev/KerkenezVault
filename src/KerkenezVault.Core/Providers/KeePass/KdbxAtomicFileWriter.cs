using System.Security.Cryptography;
using KerkenezVault.Core.Config;
using KerkenezVault.Core.Security;

namespace KerkenezVault.Core.Providers.KeePass;

public sealed record KdbxAtomicWriteResult(
    bool Succeeded,
    bool ConflictDetected,
    byte[] NewFileSha256,
    DateTimeOffset NewLastWriteUtc,
    string Message);

/// <summary>
/// Crash-safe atomic writer for .kdbx files:
/// 1. Pre-save SHA-256 conflict check against on-disk file.
/// 2. Write to sibling temp file + FlushFileBuffers.
/// 3. Read back and verify Header SHA-256, Header HMAC-SHA256, and every payload HMAC block.
/// 4. Atomic replace via File.Replace (with optional .bak) or MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH).
/// </summary>
public static class KdbxAtomicFileWriter
{
    public static byte[] ComputeFileSha256(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return SHA256.HashData(fs);
    }

    public static string BuildConflictFilePath(string originalPath, DateTimeOffset utcNow)
    {
        string dir = Path.GetDirectoryName(originalPath) ?? string.Empty;
        string stem = Path.GetFileNameWithoutExtension(originalPath);
        string ext = Path.GetExtension(originalPath);
        if (string.IsNullOrEmpty(ext)) ext = ".kdbx";
        string stamp = utcNow.ToUniversalTime().ToString("yyyyMMdd-HHmmss");
        return Path.Combine(dir, $"{stem}.conflict-{stamp}{ext}");
    }

    public static KdbxAtomicWriteResult WriteAndVerifyAtomic(
        string targetPath,
        byte[] kdbxBytes,
        ReadOnlySpan<byte> transformedKey32,
        bool createBackup,
        ReadOnlySpan<byte> expectedOnDiskSha256,
        KdbxSaveConflictMode conflictMode)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            return new KdbxAtomicWriteResult(false, false, Array.Empty<byte>(), default, "Target .kdbx path is empty.");
        }

        string? dir = Path.GetDirectoryName(targetPath);
        bool isAppDataLocal = IsInsideDefaultDataDirectory(targetPath);
        if (!string.IsNullOrEmpty(dir))
        {
            if (isAppDataLocal)
            {
                ProcessHardening.EnsureUserOnlyDirectory(dir);
            }
            else
            {
                Directory.CreateDirectory(dir);
            }
        }

        bool targetExists = File.Exists(targetPath);
        if (targetExists && conflictMode == KdbxSaveConflictMode.AbortOnConflict && !expectedOnDiskSha256.IsEmpty)
        {
            byte[] currentDiskHash;
            try
            {
                currentDiskHash = ComputeFileSha256(targetPath);
            }
            catch (Exception ex)
            {
                return new KdbxAtomicWriteResult(false, true, Array.Empty<byte>(), default, $"Could not verify on-disk .kdbx before saving: {ex.Message}");
            }

            if (!CryptographicOperations.FixedTimeEquals(currentDiskHash, expectedOnDiskSha256))
            {
                return new KdbxAtomicWriteResult(
                    false,
                    true,
                    currentDiskHash,
                    File.GetLastWriteTimeUtc(targetPath),
                    "External change detected on disk (Syncthing/Nextcloud/other device). Blind overwrite aborted.");
            }
        }

        string tempPath = $"{targetPath}.tmp.{Guid.NewGuid():N}";
        try
        {
            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(kdbxBytes, 0, kdbxBytes.Length);
                fs.Flush(flushToDisk: true);
            }

            byte[] readBack = File.ReadAllBytes(tempPath);
            if (!Kdbx4Codec.VerifyFileIntegrity(readBack, transformedKey32, out string verifyErr))
            {
                TryDeleteQuietly(tempPath);
                return new KdbxAtomicWriteResult(false, false, Array.Empty<byte>(), default, $"Post-write verification failed: {verifyErr}");
            }

            byte[] newHash = SHA256.HashData(readBack);

            if (targetExists && createBackup)
            {
                string bakPath = targetPath + ".bak";
                try
                {
                    File.Replace(tempPath, targetPath, bakPath, ignoreMetadataErrors: true);
                }
                catch
                {
                    // Fallback on SMB/sync filesystems where File.Replace can fail
                    try { File.Copy(targetPath, bakPath, overwrite: true); } catch { }
                    if (!NativeSecurityApi.TryMoveFileReplaceWriteThrough(tempPath, targetPath))
                    {
                        File.Move(tempPath, targetPath, overwrite: true);
                    }
                }
            }
            else
            {
                if (!NativeSecurityApi.TryMoveFileReplaceWriteThrough(tempPath, targetPath))
                {
                    File.Move(tempPath, targetPath, overwrite: true);
                }
            }

            if (isAppDataLocal)
            {
                ProcessHardening.ApplyUserOnlyFileAcl(targetPath);
            }
            DateTimeOffset mtime = File.GetLastWriteTimeUtc(targetPath);
            return new KdbxAtomicWriteResult(true, false, newHash, mtime, "Saved .kdbx atomically.");
        }
        catch (Exception ex)
        {
            TryDeleteQuietly(tempPath);
            return new KdbxAtomicWriteResult(false, false, Array.Empty<byte>(), default, $"Atomic save failed: {ex.Message}");
        }
    }

    private static bool IsInsideDefaultDataDirectory(string path)
    {
        try
        {
            string fullTarget = Path.GetFullPath(path);
            string fullAppData = Path.GetFullPath(VaultPaths.DefaultDataDirectory)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            return fullTarget.StartsWith(fullAppData, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static void TryDeleteQuietly(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // Ignore cleanup errors
        }
    }
}
