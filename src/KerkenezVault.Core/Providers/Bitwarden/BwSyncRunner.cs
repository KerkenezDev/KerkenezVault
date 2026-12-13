using System.Diagnostics;

namespace KerkenezVault.Core.Providers.Bitwarden;

/// <summary>
/// Strictly runs `bw sync` in the background (never `bw serve`, never called on flyout open/search/copy).
/// Single-flight coalesced, timeout-bounded, and cooldown-throttled for session unlock.
/// </summary>
public sealed class BwSyncRunner
{
    private readonly SemaphoreSlim _syncLock = new(1, 1);
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<string, CancellationToken, Task<(int ExitCode, string StdOut, string StdErr)>> _processRunner;
    private DateTimeOffset _lastAutoSyncUtc = DateTimeOffset.MinValue;

    public BwSyncRunner(
        Func<DateTimeOffset>? clock = null,
        Func<string, CancellationToken, Task<(int ExitCode, string StdOut, string StdErr)>>? processRunner = null)
    {
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _processRunner = processRunner ?? RunBwProcessAsync;
    }

    public static bool IsBwCliAvailable()
    {
        string? pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(pathEnv)) return false;

        foreach (string dir in pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            try
            {
                if (File.Exists(Path.Combine(dir, "bw.exe")) || File.Exists(Path.Combine(dir, "bw.cmd")))
                {
                    return true;
                }
            }
            catch
            {
                // Ignore malformed PATH entry
            }
        }
        return false;
    }

    public async Task<SyncResult> SyncNowAsync(string dataJsonPath, bool isAutoUnlockTrigger = false, CancellationToken cancellationToken = default)
    {
        if (!await _syncLock.WaitAsync(0, cancellationToken).ConfigureAwait(false))
        {
            return new SyncResult(false, false, _clock(), "Sync already in progress.");
        }

        try
        {
            if (isAutoUnlockTrigger && _clock() - _lastAutoSyncUtc < TimeSpan.FromMinutes(5))
            {
                return new SyncResult(true, false, _clock(), "Auto-sync skipped (cooldown active).");
            }

            if (!IsBwCliAvailable() && _processRunner == RunBwProcessAsync)
            {
                return new SyncResult(
                    false,
                    false,
                    _clock(),
                    "Bitwarden CLI ('bw') not found on PATH. Offline browsing of cached data.json still works.");
            }

            string beforeHash = ComputeFileHashOrEmpty(dataJsonPath);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(45));

            var (exitCode, stdOut, stdErr) = await _processRunner("sync", timeoutCts.Token).ConfigureAwait(false);
            if (exitCode != 0)
            {
                string reason = !string.IsNullOrWhiteSpace(stdErr) ? stdErr.Trim() : stdOut.Trim();
                if (string.IsNullOrWhiteSpace(reason)) reason = $"bw sync exited with code {exitCode}.";
                return new SyncResult(false, false, _clock(), reason);
            }

            if (isAutoUnlockTrigger)
            {
                _lastAutoSyncUtc = _clock();
            }

            string afterHash = ComputeFileHashOrEmpty(dataJsonPath);
            bool changed = !string.Equals(beforeHash, afterHash, StringComparison.Ordinal);
            return new SyncResult(true, changed, _clock(), changed ? "Vault synced (updated)." : "Vault synced (up to date).");
        }
        catch (OperationCanceledException)
        {
            return new SyncResult(false, false, _clock(), "bw sync timed out or was cancelled.");
        }
        catch (Exception ex)
        {
            return new SyncResult(false, false, _clock(), $"bw sync failed: {ex.Message}");
        }
        finally
        {
            _syncLock.Release();
        }
    }

    private static string ComputeFileHashOrEmpty(string path)
    {
        if (!File.Exists(path)) return string.Empty;
        try
        {
            using var fs = File.OpenRead(path);
            byte[] hash = System.Security.Cryptography.SHA256.HashData(fs);
            return Convert.ToHexString(hash);
        }
        catch
        {
            return string.Empty;
        }
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunBwProcessAsync(string args, CancellationToken ct)
    {
        // Never run `bw serve`; strictly `bw sync`
        if (!string.Equals(args, "sync", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Only 'bw sync' is permitted.");
        }

        var psi = new ProcessStartInfo
        {
            FileName = "bw",
            Arguments = "sync",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Could not start bw process.");
        Task<string> outTask = proc.StandardOutput.ReadToEndAsync(ct);
        Task<string> errTask = proc.StandardError.ReadToEndAsync(ct);

        try
        {
            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            throw;
        }

        return (proc.ExitCode, await outTask.ConfigureAwait(false), await errTask.ConfigureAwait(false));
    }
}
