# KerkenezVault

Single-process native Windows system-tray password vault built with C# / .NET 10 NativeAOT, pure Win32 P/Invoke + premultiplied DIB rendering, Fluent Acrylic backdrop with adaptive contrast tuning, and zero cloud telemetry.

## Features

- **Vault Backends & Multi-Vault Profiles:**
  - **Bitwarden / Vaultwarden:** Native REST sync (`PBKDF2-SHA256` / `Argon2id` KDF, RSA-OAEP org keys, cipher create/edit/soft-delete), LAN TLS pinning/self-signed option, `data.json` offline cache, and optional `bw` CLI fallback.
  - **KeePass (`.kdbx 4.x`):** Standalone local read/write (`ChaCha20-Poly1305` / `AES-CBC`, Argon2d/Argon2id, optional XML/hex/64-byte keyfiles), atomic writes, and debounced `FileSystemWatcher` conflict detection for Syncthing / Nextcloud workflows.
  - **Demo Vault:** Built-in mock vault (`demo`) for offline UI evaluation.
- **Unlock & Key Sealing:**
  - **Windows Hello:** CNG TPM / Microsoft Passport KSP hardware key wrapping with optional DPAPI + `UserConsentVerifier` fallback and inline Master Password / App PIN fallback.
  - **App PIN:** `Argon2id` + DPAPI sealing with a 5-strike lock/wipe counter.
  - **Master Password** or **Zero-Prompt** mode.
- **Desktop Integration & UI:**
  - Windows 11–style **Fluent Reveal** cursor-tracking spotlights & borders, **Dark / System / Light** themes, adaptive Acrylic opacity over light/dark backgrounds, sub-item smooth scrolling, animated dropdowns/drawers, and slide-in item editor.
  - Global hotkey (`Ctrl+Shift+Space` / `Ctrl+Shift+L`), Auto-Type (`Ctrl+Shift+Enter`), password/passphrase/TOTP generators, and hardened clipboard (`ExcludeClipboardContentFromMonitorProcessing` & `CanIncludeInClipboardHistory = 0`) with auto-clear.

## Security & Hardening

- **In-RAM Protection:** Sensitive keys and plaintext buffers reside in unmanaged `VirtualLock`-pinned zeroed memory (`SecretBuffer`) and `CryptProtectMemory` encrypted vault storage (`SecretVaultMemory`), cleared automatically on lock, sleep, or session lock.
- **Process Mitigations:** Startup enables DEP, extension point disable, image load hardening, strict handle checks, and Arbitrary Code Guard (ACG) when dynamic code is unsupported (NativeAOT); validated via `--self-check`.

## Building, Testing & Packaging

Requirements: .NET 10 SDK with NativeAOT desktop C++ build tools on Windows x64.

```powershell
# Run full unit test suite
dotnet test KerkenezVault.slnx -c Release

# Full release build: test + NativeAOT publish + --self-check + dist/ zip & SHA256SUMS.txt
.\build.ps1 -Config Release -Clean -Test -SelfCheck -Package
```

The standalone executable is written to `publish/win-x64/KerkenezVault.exe`, and the distributable archive (`KerkenezVault-win-x64.zip`) and `SHA256SUMS.txt` are generated under `dist/`.

## Download

Prebuilt Windows x64 NativeAOT binaries (`KerkenezVault-win-x64.zip` and `SHA256SUMS.txt`) are available on [GitHub Releases](https://github.com/KerkenezDev/KerkenezVault/releases).

## License

[MIT](LICENSE)
