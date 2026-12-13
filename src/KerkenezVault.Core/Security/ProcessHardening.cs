using System.Runtime.CompilerServices;

namespace KerkenezVault.Core.Security;

public sealed record ProcessHardeningReport(
    bool ExtensionPointDisabled,
    bool ImageLoadHardened,
    bool StrictHandleCheckEnabled,
    bool DynamicCodeAcgEnabled,
    bool DynamicCodeSkippedForJit);

/// <summary>
/// Applies NativeAOT-compatible Win32 process mitigation policies and user-only NTFS ACLs.
/// </summary>
public static unsafe class ProcessHardening
{
    public static ProcessHardeningReport ApplyStartupMitigations()
    {
        // 1. Disable legacy extension point DLLs (AppInit_DLLs, WinEvent hooks, etc.)
        uint extPolicy = 1; // DisableExtensionPoints = 1
        bool extOk = NativeSecurityApi.SetMitigationPolicy(
            NativeSecurityApi.ProcessExtensionPointDisablePolicy,
            &extPolicy,
            sizeof(uint));

        // 2. Block remote/UNC and low-integrity image loads (never MicrosoftSignedOnly so IME/GPU hooks work)
        uint imageLoadPolicy = (1u << 0) /* NoRemoteImages */ | (1u << 1) /* NoLowMandatoryLabelImages */;
        bool imgOk = NativeSecurityApi.SetMitigationPolicy(
            NativeSecurityApi.ProcessImageLoadPolicy,
            &imageLoadPolicy,
            sizeof(uint));

        // 3. Strict handle check
        uint strictHandle = (1u << 0) /* RaiseExceptionOnInvalidHandleReference */ | (1u << 1) /* HandleExceptionsPermanentlyEnabled */;
        bool handleOk = NativeSecurityApi.SetMitigationPolicy(
            NativeSecurityApi.ProcessStrictHandleCheckPolicy,
            &strictHandle,
            sizeof(uint));

        // 4. Arbitrary Code Guard (ACG): only safe when JIT/dynamic code is not used (NativeAOT)
        bool acgOk = false;
        bool skippedForJit = RuntimeFeature.IsDynamicCodeSupported;
        if (!skippedForJit)
        {
            uint dynamicCodePolicy = 1u; // ProhibitDynamicCode = 1
            acgOk = NativeSecurityApi.SetMitigationPolicy(
                NativeSecurityApi.ProcessDynamicCodePolicy,
                &dynamicCodePolicy,
                sizeof(uint));
        }

        return new ProcessHardeningReport(extOk, imgOk, handleOk, acgOk, skippedForJit);
    }

    public static bool EnsureUserOnlyDirectory(string directoryPath)
    {
        Directory.CreateDirectory(directoryPath);
        return NativeSecurityApi.TrySetUserOnlyAcl(directoryPath);
    }

    public static bool ApplyUserOnlyFileAcl(string filePath)
    {
        return File.Exists(filePath) && NativeSecurityApi.TrySetUserOnlyAcl(filePath);
    }
}
