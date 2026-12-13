using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace KerkenezVault.Core.Security;

/// <summary>
/// Lazy-loaded Win32 security, memory, NCrypt TPM/Hello, WinRT UserConsentVerifier, and ACL primitives.
/// </summary>
internal static unsafe class NativeSecurityApi
{
    public const uint CRYPTPROTECT_UI_FORBIDDEN = 0x1;
    public const uint CRYPTPROTECTMEMORY_SAME_PROCESS = 0x0;
    public const uint CRYPTPROTECTMEMORY_BLOCK_SIZE = 16;

    public const uint BCRYPT_PAD_OAEP = 0x00000004;
    public const uint NCRYPT_OVERWRITE_KEY_FLAG = 0x00000080;
    public const uint NCRYPT_SILENT_FLAG = 0x00000040;

    public const int ProcessDEPPolicy = 0;
    public const int ProcessDynamicCodePolicy = 2;
    public const int ProcessStrictHandleCheckPolicy = 3;
    public const int ProcessExtensionPointDisablePolicy = 6;
    public const int ProcessImageLoadPolicy = 10;

    public const uint SE_FILE_OBJECT = 1;
    public const uint DACL_SECURITY_INFORMATION = 0x00000004;
    public const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;

    [StructLayout(LayoutKind.Sequential)]
    public struct DATA_BLOB
    {
        public uint cbData;
        public byte* pbData;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct BCRYPT_OAEP_PADDING_INFO
    {
        public char* pszAlgId;
        public byte* pbLabel;
        public uint cbLabel;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct HSTRING_HEADER
    {
        private fixed byte _reserved[24];
    }

    private static nint GetExport(string dll, string proc, bool alreadyLoaded = false)
    {
        nint mod = 0;
        if (alreadyLoaded)
        {
            if (!NativeLibrary.TryLoad(dll, out mod))
            {
                return 0;
            }
        }
        else if (!NativeLibrary.TryLoad(dll, out mod))
        {
            return 0;
        }

        return NativeLibrary.TryGetExport(mod, proc, out nint addr) ? addr : 0;
    }

    // ---------------- kernel32.dll ----------------
    private static readonly Lazy<nint> FnVirtualLock = new(() => GetExport("kernel32.dll", "VirtualLock", true));
    private static readonly Lazy<nint> FnVirtualUnlock = new(() => GetExport("kernel32.dll", "VirtualUnlock", true));
    private static readonly Lazy<nint> FnLocalFree = new(() => GetExport("kernel32.dll", "LocalFree", true));
    private static readonly Lazy<nint> FnSetProcessMitigationPolicy = new(() => GetExport("kernel32.dll", "SetProcessMitigationPolicy", true));
    private static readonly Lazy<nint> FnGetCurrentProcess = new(() => GetExport("kernel32.dll", "GetCurrentProcess", true));
    private static readonly Lazy<nint> FnMoveFileExW = new(() => GetExport("kernel32.dll", "MoveFileExW", true));

    public const uint MOVEFILE_REPLACE_EXISTING = 0x0000_0001;
    public const uint MOVEFILE_WRITE_THROUGH = 0x0000_0008;

    public static bool TryMoveFileReplaceWriteThrough(string sourcePath, string destinationPath)
    {
        if (FnMoveFileExW.Value == 0 || string.IsNullOrEmpty(sourcePath) || string.IsNullOrEmpty(destinationPath))
        {
            return false;
        }
        var fn = (delegate* unmanaged[Stdcall]<char*, char*, uint, int>)FnMoveFileExW.Value;
        fixed (char* pSrc = sourcePath)
        fixed (char* pDst = destinationPath)
        {
            return fn(pSrc, pDst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
        }
    }

    public static bool TryVirtualLock(void* addr, nuint size)
    {
        if (addr is null || size == 0 || FnVirtualLock.Value == 0)
        {
            return false;
        }
        var f = (delegate* unmanaged[Stdcall]<void*, nuint, int>)FnVirtualLock.Value;
        return f(addr, size) != 0;
    }

    public static bool TryVirtualUnlock(void* addr, nuint size)
    {
        if (addr is null || size == 0 || FnVirtualUnlock.Value == 0)
        {
            return false;
        }
        var f = (delegate* unmanaged[Stdcall]<void*, nuint, int>)FnVirtualUnlock.Value;
        return f(addr, size) != 0;
    }

    public static void LocalFreeSafe(void* ptr)
    {
        if (ptr is not null && FnLocalFree.Value != 0)
        {
            var f = (delegate* unmanaged[Stdcall]<void*, void*>)FnLocalFree.Value;
            _ = f(ptr);
        }
    }

    public static bool SetMitigationPolicy(int policy, void* buffer, nuint size)
    {
        if (FnSetProcessMitigationPolicy.Value == 0)
        {
            return false;
        }
        var f = (delegate* unmanaged[Stdcall]<int, void*, nuint, int>)FnSetProcessMitigationPolicy.Value;
        return f(policy, buffer, size) != 0;
    }

    public static nint GetCurrentProcessHandle()
    {
        if (FnGetCurrentProcess.Value == 0)
        {
            return -1;
        }
        var f = (delegate* unmanaged[Stdcall]<nint>)FnGetCurrentProcess.Value;
        return f();
    }

    // ---------------- crypt32.dll ----------------
    private static readonly Lazy<nint> FnCryptProtectData = new(() => GetExport("crypt32.dll", "CryptProtectData"));
    private static readonly Lazy<nint> FnCryptUnprotectData = new(() => GetExport("crypt32.dll", "CryptUnprotectData"));
    private static readonly Lazy<nint> FnCryptProtectMemory = new(() => GetExport("crypt32.dll", "CryptProtectMemory"));
    private static readonly Lazy<nint> FnCryptUnprotectMemory = new(() => GetExport("crypt32.dll", "CryptUnprotectMemory"));

    public static byte[] DpapiProtect(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> optionalEntropy = default)
    {
        if (FnCryptProtectData.Value == 0)
        {
            throw new PlatformNotSupportedException("CryptProtectData unavailable.");
        }

        var fn = (delegate* unmanaged[Stdcall]<DATA_BLOB*, char*, DATA_BLOB*, void*, void*, uint, DATA_BLOB*, int>)FnCryptProtectData.Value;
        DATA_BLOB outBlob = default;
        fixed (byte* pIn = plaintext)
        fixed (byte* pEnt = optionalEntropy)
        {
            var inBlob = new DATA_BLOB { cbData = (uint)plaintext.Length, pbData = pIn };
            var entBlob = new DATA_BLOB { cbData = (uint)optionalEntropy.Length, pbData = pEnt };
            DATA_BLOB* pEntBlob = optionalEntropy.IsEmpty ? null : &entBlob;

            int ok = fn(&inBlob, null, pEntBlob, null, null, CRYPTPROTECT_UI_FORBIDDEN, &outBlob);
            if (ok == 0 || outBlob.pbData is null)
            {
                throw new CryptographicException($"CryptProtectData failed (Win32={Marshal.GetLastPInvokeError()}).");
            }

            try
            {
                var result = new byte[outBlob.cbData];
                new ReadOnlySpan<byte>(outBlob.pbData, (int)outBlob.cbData).CopyTo(result);
                return result;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(new Span<byte>(outBlob.pbData, (int)outBlob.cbData));
                LocalFreeSafe(outBlob.pbData);
            }
        }
    }

    public static bool TryDpapiUnprotect(
        ReadOnlySpan<byte> protectedData,
        ReadOnlySpan<byte> optionalEntropy,
        out SecretBuffer? plaintext)
    {
        plaintext = null;
        if (FnCryptUnprotectData.Value == 0 || protectedData.IsEmpty)
        {
            return false;
        }

        var fn = (delegate* unmanaged[Stdcall]<DATA_BLOB*, char**, DATA_BLOB*, void*, void*, uint, DATA_BLOB*, int>)FnCryptUnprotectData.Value;
        DATA_BLOB outBlob = default;
        fixed (byte* pIn = protectedData)
        fixed (byte* pEnt = optionalEntropy)
        {
            var inBlob = new DATA_BLOB { cbData = (uint)protectedData.Length, pbData = pIn };
            var entBlob = new DATA_BLOB { cbData = (uint)optionalEntropy.Length, pbData = pEnt };
            DATA_BLOB* pEntBlob = optionalEntropy.IsEmpty ? null : &entBlob;

            int ok = fn(&inBlob, null, pEntBlob, null, null, CRYPTPROTECT_UI_FORBIDDEN, &outBlob);
            if (ok == 0 || outBlob.pbData is null)
            {
                return false;
            }

            try
            {
                plaintext = SecretBuffer.FromBytes(new ReadOnlySpan<byte>(outBlob.pbData, (int)outBlob.cbData), pinInRam: true);
                return true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(new Span<byte>(outBlob.pbData, (int)outBlob.cbData));
                LocalFreeSafe(outBlob.pbData);
            }
        }
    }

    public static bool ProtectMemory(Span<byte> data)
    {
        if (data.IsEmpty)
        {
            return true;
        }
        if (data.Length % CRYPTPROTECTMEMORY_BLOCK_SIZE != 0 || FnCryptProtectMemory.Value == 0)
        {
            return false;
        }
        var fn = (delegate* unmanaged[Stdcall]<void*, uint, uint, int>)FnCryptProtectMemory.Value;
        fixed (byte* p = data)
        {
            return fn(p, (uint)data.Length, CRYPTPROTECTMEMORY_SAME_PROCESS) != 0;
        }
    }

    public static bool UnprotectMemory(Span<byte> data)
    {
        if (data.IsEmpty)
        {
            return true;
        }
        if (data.Length % CRYPTPROTECTMEMORY_BLOCK_SIZE != 0 || FnCryptUnprotectMemory.Value == 0)
        {
            return false;
        }
        var fn = (delegate* unmanaged[Stdcall]<void*, uint, uint, int>)FnCryptUnprotectMemory.Value;
        fixed (byte* p = data)
        {
            return fn(p, (uint)data.Length, CRYPTPROTECTMEMORY_SAME_PROCESS) != 0;
        }
    }

    // ---------------- ncrypt.dll ----------------
    private sealed class NCryptApi
    {
        public readonly delegate* unmanaged[Stdcall]<nint*, char*, uint, int> OpenStorageProvider;
        public readonly delegate* unmanaged[Stdcall]<nint, nint*, char*, char*, uint, uint, int> CreatePersistedKey;
        public readonly delegate* unmanaged[Stdcall]<nint, nint*, char*, uint, uint, int> OpenKey;
        public readonly delegate* unmanaged[Stdcall]<nint, uint, int> FinalizeKey;
        public readonly delegate* unmanaged[Stdcall]<nint, char*, void*, uint, uint, int> SetProperty;
        public readonly delegate* unmanaged[Stdcall]<nint, byte*, uint, void*, byte*, uint, uint*, uint, int> Encrypt;
        public readonly delegate* unmanaged[Stdcall]<nint, byte*, uint, void*, byte*, uint, uint*, uint, int> Decrypt;
        public readonly delegate* unmanaged[Stdcall]<nint, uint, int> DeleteKey;
        public readonly delegate* unmanaged[Stdcall]<nint, int> FreeObject;

        public NCryptApi()
        {
            OpenStorageProvider = (delegate* unmanaged[Stdcall]<nint*, char*, uint, int>)GetExport("ncrypt.dll", "NCryptOpenStorageProvider");
            CreatePersistedKey = (delegate* unmanaged[Stdcall]<nint, nint*, char*, char*, uint, uint, int>)GetExport("ncrypt.dll", "NCryptCreatePersistedKey");
            OpenKey = (delegate* unmanaged[Stdcall]<nint, nint*, char*, uint, uint, int>)GetExport("ncrypt.dll", "NCryptOpenKey");
            FinalizeKey = (delegate* unmanaged[Stdcall]<nint, uint, int>)GetExport("ncrypt.dll", "NCryptFinalizeKey");
            SetProperty = (delegate* unmanaged[Stdcall]<nint, char*, void*, uint, uint, int>)GetExport("ncrypt.dll", "NCryptSetProperty");
            Encrypt = (delegate* unmanaged[Stdcall]<nint, byte*, uint, void*, byte*, uint, uint*, uint, int>)GetExport("ncrypt.dll", "NCryptEncrypt");
            Decrypt = (delegate* unmanaged[Stdcall]<nint, byte*, uint, void*, byte*, uint, uint*, uint, int>)GetExport("ncrypt.dll", "NCryptDecrypt");
            DeleteKey = (delegate* unmanaged[Stdcall]<nint, uint, int>)GetExport("ncrypt.dll", "NCryptDeleteKey");
            FreeObject = (delegate* unmanaged[Stdcall]<nint, int>)GetExport("ncrypt.dll", "NCryptFreeObject");
        }

        public bool IsValid =>
            OpenStorageProvider != null && CreatePersistedKey != null && OpenKey != null &&
            FinalizeKey != null && SetProperty != null && Encrypt != null &&
            Decrypt != null && DeleteKey != null && FreeObject != null;
    }

    private static readonly Lazy<NCryptApi> NCrypt = new(() => new NCryptApi());

    public static bool TryNCryptProtect(
        string providerName,
        string keyName,
        ReadOnlySpan<byte> plaintext,
        out byte[] ciphertext,
        out int securityStatus)
    {
        ciphertext = Array.Empty<byte>();
        securityStatus = -1;
        var api = NCrypt.Value;
        if (!api.IsValid)
        {
            return false;
        }

        nint hProv = 0;
        nint hKey = 0;
        try
        {
            fixed (char* pProv = providerName)
            fixed (char* pKey = keyName)
            fixed (char* pAlg = "RSA")
            fixed (char* pLenProp = "Length")
            fixed (char* pHashAlg = "SHA256")
            {
                securityStatus = api.OpenStorageProvider(&hProv, pProv, 0);
                if (securityStatus != 0)
                {
                    return false;
                }

                // Reuse existing key or create a new RSA-2048 persisted key
                securityStatus = api.OpenKey(hProv, &hKey, pKey, 0, NCRYPT_SILENT_FLAG);
                if (securityStatus != 0)
                {
                    securityStatus = api.CreatePersistedKey(hProv, &hKey, pAlg, pKey, 0, NCRYPT_OVERWRITE_KEY_FLAG);
                    if (securityStatus != 0)
                    {
                        return false;
                    }
                    uint keyBits = 2048;
                    _ = api.SetProperty(hKey, pLenProp, &keyBits, sizeof(uint), 0);
                    securityStatus = api.FinalizeKey(hKey, 0);
                    if (securityStatus != 0)
                    {
                        return false;
                    }
                }

                var pad = new BCRYPT_OAEP_PADDING_INFO { pszAlgId = pHashAlg, pbLabel = null, cbLabel = 0 };
                uint cbOut = 0;
                fixed (byte* pIn = plaintext)
                {
                    securityStatus = api.Encrypt(hKey, pIn, (uint)plaintext.Length, &pad, null, 0, &cbOut, BCRYPT_PAD_OAEP);
                    if (securityStatus != 0 || cbOut == 0)
                    {
                        return false;
                    }

                    byte[] outBuf = new byte[cbOut];
                    fixed (byte* pOut = outBuf)
                    {
                        securityStatus = api.Encrypt(hKey, pIn, (uint)plaintext.Length, &pad, pOut, cbOut, &cbOut, BCRYPT_PAD_OAEP);
                    }
                    if (securityStatus != 0)
                    {
                        return false;
                    }
                    ciphertext = outBuf.Length == cbOut ? outBuf : outBuf[..(int)cbOut];
                    return true;
                }
            }
        }
        finally
        {
            if (hKey != 0) _ = api.FreeObject(hKey);
            if (hProv != 0) _ = api.FreeObject(hProv);
        }
    }

    public static bool TryNCryptUnprotect(
        string providerName,
        string keyName,
        ReadOnlySpan<byte> ciphertext,
        out SecretBuffer? plaintext,
        out int securityStatus)
    {
        plaintext = null;
        securityStatus = -1;
        var api = NCrypt.Value;
        if (!api.IsValid)
        {
            return false;
        }

        nint hProv = 0;
        nint hKey = 0;
        try
        {
            fixed (char* pProv = providerName)
            fixed (char* pKey = keyName)
            fixed (char* pHashAlg = "SHA256")
            {
                securityStatus = api.OpenStorageProvider(&hProv, pProv, 0);
                if (securityStatus != 0)
                {
                    return false;
                }

                securityStatus = api.OpenKey(hProv, &hKey, pKey, 0, 0);
                if (securityStatus != 0)
                {
                    return false;
                }

                var pad = new BCRYPT_OAEP_PADDING_INFO { pszAlgId = pHashAlg, pbLabel = null, cbLabel = 0 };
                uint cbOut = 0;
                fixed (byte* pIn = ciphertext)
                {
                    securityStatus = api.Decrypt(hKey, pIn, (uint)ciphertext.Length, &pad, null, 0, &cbOut, BCRYPT_PAD_OAEP);
                    if (securityStatus != 0 || cbOut == 0)
                    {
                        return false;
                    }

                    var outBuf = new SecretBuffer((int)cbOut, pinInRam: true);
                    fixed (byte* pOut = outBuf.AsSpan())
                    {
                        securityStatus = api.Decrypt(hKey, pIn, (uint)ciphertext.Length, &pad, pOut, cbOut, &cbOut, BCRYPT_PAD_OAEP);
                    }
                    if (securityStatus != 0)
                    {
                        outBuf.Dispose();
                        return false;
                    }
                    if ((int)cbOut != outBuf.ByteLength)
                    {
                        var trimmed = SecretBuffer.FromBytes(outBuf.AsReadOnlySpan()[..(int)cbOut], pinInRam: true);
                        outBuf.Dispose();
                        plaintext = trimmed;
                    }
                    else
                    {
                        plaintext = outBuf;
                    }
                    return true;
                }
            }
        }
        finally
        {
            if (hKey != 0) _ = api.FreeObject(hKey);
            if (hProv != 0) _ = api.FreeObject(hProv);
        }
    }

    public static void TryDeleteNCryptKey(string providerName, string keyName)
    {
        var api = NCrypt.Value;
        if (!api.IsValid) return;

        nint hProv = 0;
        nint hKey = 0;
        try
        {
            fixed (char* pProv = providerName)
            fixed (char* pKey = keyName)
            {
                if (api.OpenStorageProvider(&hProv, pProv, 0) == 0 &&
                    api.OpenKey(hProv, &hKey, pKey, 0, NCRYPT_SILENT_FLAG) == 0)
                {
                    _ = api.DeleteKey(hKey, 0);
                    hKey = 0; // NCryptDeleteKey frees the key handle
                }
            }
        }
        finally
        {
            if (hKey != 0) _ = api.FreeObject(hKey);
            if (hProv != 0) _ = api.FreeObject(hProv);
        }
    }

    // ---------------- WinRT UserConsentVerifier (combase.dll) ----------------
    private static readonly Lazy<nint> FnRoGetActivationFactory = new(() => GetExport("combase.dll", "RoGetActivationFactory"));
    private static readonly Lazy<nint> FnWindowsCreateStringReference = new(() => GetExport("combase.dll", "WindowsCreateStringReference"));
    private static readonly Lazy<nint> FnRoInitialize = new(() => GetExport("combase.dll", "RoInitialize"));

    public static UserConsentResult RequestWindowsHelloVerification(string message, nint ownerHwnd)
    {
        if (FnRoGetActivationFactory.Value == 0 || FnWindowsCreateStringReference.Value == 0)
        {
            return UserConsentResult.Unavailable;
        }

        if (FnRoInitialize.Value != 0)
        {
            var roInit = (delegate* unmanaged[Stdcall]<int, int>)FnRoInitialize.Value;
            _ = roInit(0); // RO_INIT_SINGLETHREADED (ignore RPC_E_CHANGED_MODE)
        }

        var createStrRef = (delegate* unmanaged[Stdcall]<char*, uint, HSTRING_HEADER*, nint*, int>)FnWindowsCreateStringReference.Value;
        var getFactory = (delegate* unmanaged[Stdcall]<nint, Guid*, nint*, int>)FnRoGetActivationFactory.Value;

        const string classId = "Windows.Security.Credentials.UI.UserConsentVerifier";
        HSTRING_HEADER clsHeader = default;
        nint hCls = 0;
        nint factory = 0;

        try
        {
            fixed (char* pCls = classId)
            {
                if (createStrRef(pCls, (uint)classId.Length, &clsHeader, &hCls) < 0)
                {
                    return UserConsentResult.Unavailable;
                }
            }

            HSTRING_HEADER msgHeader = default;
            nint hMsg = 0;
            fixed (char* pMsg = message)
            {
                if (createStrRef(pMsg, (uint)message.Length, &msgHeader, &hMsg) < 0)
                {
                    return UserConsentResult.Unavailable;
                }

                nint asyncOp = 0;
                if (ownerHwnd != 0)
                {
                    var iidInterop = new Guid("39E050C3-4E74-441A-8DC0-B81104DF949C");
                    if (getFactory(hCls, &iidInterop, &factory) >= 0 && factory != 0)
                    {
                        var vtbl = *(nint**)factory;
                        // IInspectable (0..5), RequestVerificationForWindowAsync(HWND, HSTRING, REFIID, void**) is slot 6
                        var reqForWindow = (delegate* unmanaged[Stdcall]<nint, nint, nint, Guid*, nint*, int>)vtbl[6];
                        var iidAsync = new Guid("FD596FFD-2318-558F-9DBE-D21DF43764A5"); // IAsyncOperation<UserConsentVerificationResult>
                        int hr = reqForWindow(factory, ownerHwnd, hMsg, &iidAsync, &asyncOp);
                        if (hr >= 0 && asyncOp != 0)
                        {
                            return WaitForConsentAsyncOp(asyncOp);
                        }
                        ReleaseCom(factory);
                        factory = 0;
                    }
                }

                var iidStatics = new Guid("AF4F3F91-564C-4DDC-B8B5-973447627C65");
                if (getFactory(hCls, &iidStatics, &factory) < 0 || factory == 0)
                {
                    return UserConsentResult.Unavailable;
                }

                var svtbl = *(nint**)factory;
                // CheckAvailabilityAsync is slot 6, RequestVerificationAsync is slot 7
                var reqAsync = (delegate* unmanaged[Stdcall]<nint, nint, nint*, int>)svtbl[7];
                if (reqAsync(factory, hMsg, &asyncOp) < 0 || asyncOp == 0)
                {
                    return UserConsentResult.Unavailable;
                }
                return WaitForConsentAsyncOp(asyncOp);
            }
        }
        finally
        {
            if (factory != 0)
            {
                ReleaseCom(factory);
            }
        }
    }

    private static UserConsentResult WaitForConsentAsyncOp(nint asyncOp)
    {
        try
        {
            // Query IAsyncInfo (00000036-0000-0000-C000-000000000046)
            var vtbl = *(nint**)asyncOp;
            var qi = (delegate* unmanaged[Stdcall]<nint, Guid*, nint*, int>)vtbl[0];
            var iidAsyncInfo = new Guid("00000036-0000-0000-C000-000000000046");
            nint asyncInfo = 0;
            if (qi(asyncOp, &iidAsyncInfo, &asyncInfo) < 0 || asyncInfo == 0)
            {
                return UserConsentResult.Failed;
            }

            try
            {
                var infoVtbl = *(nint**)asyncInfo;
                // IAsyncInfo: QI(0),AddRef(1),Release(2),GetIids(3),GetRuntimeClassName(4),GetTrustLevel(5),get_Id(6),get_Status(7)
                var getStatus = (delegate* unmanaged[Stdcall]<nint, int*, int>)infoVtbl[7];
                int status = 0;
                long start = Environment.TickCount64;
                while (Environment.TickCount64 - start < 120_000)
                {
                    if (getStatus(asyncInfo, &status) < 0)
                    {
                        return UserConsentResult.Failed;
                    }
                    if (status != 0) // 0 = Started, 1 = Completed, 2 = Canceled, 3 = Error
                    {
                        break;
                    }
                    Thread.Sleep(25);
                }

                if (status == 2) return UserConsentResult.Cancelled;
                if (status != 1) return UserConsentResult.Failed;

                // IAsyncOperation<T>: QI(0)..GetTrustLevel(5), put_Completed(6), get_Completed(7), GetResults(8)
                var getResults = (delegate* unmanaged[Stdcall]<nint, int*, int>)vtbl[8];
                int verificationResult = -1;
                if (getResults(asyncOp, &verificationResult) < 0)
                {
                    return UserConsentResult.Failed;
                }

                // Windows.Security.Credentials.UI.UserConsentVerificationResult:
                // 0=Verified, 1=DeviceNotPresent, 2=NotConfiguredForUser, 3=DisabledByPolicy, 4=DeviceBusy, 5=RetriesExhausted, 6=Canceled
                return verificationResult switch
                {
                    0 => UserConsentResult.Verified,
                    6 => UserConsentResult.Cancelled,
                    1 or 2 or 3 => UserConsentResult.Unavailable,
                    _ => UserConsentResult.Failed
                };
            }
            finally
            {
                ReleaseCom(asyncInfo);
            }
        }
        finally
        {
            ReleaseCom(asyncOp);
        }
    }

    private static void ReleaseCom(nint ptr)
    {
        if (ptr == 0) return;
        var vtbl = *(nint**)ptr;
        var release = (delegate* unmanaged[Stdcall]<nint, uint>)vtbl[2];
        _ = release(ptr);
    }

    // ---------------- advapi32.dll (User-only NTFS ACL) ----------------
    private static readonly Lazy<nint> FnConvertSddl = new(() => GetExport("advapi32.dll", "ConvertStringSecurityDescriptorToSecurityDescriptorW"));
    private static readonly Lazy<nint> FnGetDacl = new(() => GetExport("advapi32.dll", "GetSecurityDescriptorDacl"));
    private static readonly Lazy<nint> FnSetNamedSecurityInfoW = new(() => GetExport("advapi32.dll", "SetNamedSecurityInfoW"));

    public static bool TrySetUserOnlyAcl(string path)
    {
        if (FnConvertSddl.Value == 0 || FnGetDacl.Value == 0 || FnSetNamedSecurityInfoW.Value == 0)
        {
            return false;
        }

        // Protected DACL granting Full Control strictly to Owner Rights (OW), SYSTEM, and Current User via CO/OW
        const string sddl = "D:PAI(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)";
        var convertSddl = (delegate* unmanaged[Stdcall]<char*, uint, nint*, uint*, int>)FnConvertSddl.Value;
        var getDacl = (delegate* unmanaged[Stdcall]<nint, int*, nint*, int*, int>)FnGetDacl.Value;
        var setNamed = (delegate* unmanaged[Stdcall]<char*, uint, uint, void*, void*, nint, void*, uint>)FnSetNamedSecurityInfoW.Value;

        nint sd = 0;
        try
        {
            fixed (char* pSddl = sddl)
            fixed (char* pPath = path)
            {
                if (convertSddl(pSddl, 1 /* SDDL_REVISION_1 */, &sd, null) == 0 || sd == 0)
                {
                    return false;
                }

                int daclPresent = 0;
                int daclDefaulted = 0;
                nint dacl = 0;
                if (getDacl(sd, &daclPresent, &dacl, &daclDefaulted) == 0 || daclPresent == 0)
                {
                    return false;
                }

                uint err = setNamed(
                    pPath,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null,
                    null,
                    dacl,
                    null);
                return err == 0;
            }
        }
        finally
        {
            if (sd != 0)
            {
                LocalFreeSafe((void*)sd);
            }
        }
    }
}
