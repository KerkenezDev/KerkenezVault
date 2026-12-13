# KerkenezVault

Single-process, sub-MB-idle native Windows system-tray password vault built with C# / .NET 10 NativeAOT, Win32 P/Invoke + premultiplied DIB + Windhawk TintedGlass Acrylic UI, TPM/CNG & Argon2id-DPAPI key sealing, hardened native clipboard hygiene, and native Bitwarden / Vaultwarden `data.json` decryption.

## Building & Testing

```powershell
dotnet test -c Release
dotnet publish src/KerkenezVault/KerkenezVault.csproj -c Release -r win-x64
```
