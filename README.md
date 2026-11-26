<div align="center">

<img src="assets/icon.png" alt="OpenKey Logo" width="96" height="96" />

# OpenKey

**A native, offline-first password manager written in Rust.**  
Instant startup · Minimal RAM · Hardware-backed YubiKey 2FA · Tamper-evident single-file vault

[![Rust](https://img.shields.io/badge/Rust-2024_Edition-f74c00?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows_11_%7C_Linux-0078D6?logo=windows11&logoColor=white)](#download--install)
[![Crypto](https://img.shields.io/badge/Crypto-Argon2id_%2B_XChaCha20--Poly1305-2ea44f?logo=letsencrypt&logoColor=white)](#cryptography--algorithms)
[![Hardware 2FA](https://img.shields.io/badge/Hardware_2FA-YubiKey_Slot_1%2F2-82c91e?logo=yubico&logoColor=white)](#optional-yubikey-setup)
[![Network](https://img.shields.io/badge/Mode-100%25_Offline-6e40c9)](#security-hardening--threat-model)
[![Version](https://img.shields.io/badge/Version-0.1.0-f5b335)](#download--install)

[Download & Install](#-download--install) · [Features](#-features) · [How to Use](#-how-to-use) · [Cryptography](#-cryptography--algorithms) · [Security](#-security-hardening--threat-model) · [Build from Source](#-building--packaging-from-source)

</div>

---

## ✨ Features

| Area | What OpenKey Does |
| :--- | :--- |
| 🔒 **Single-File Offline Vault** | Everything lives locally in one authenticated binary file (`vault.ivlt`). Zero cloud sync, zero accounts, zero background traffic. |
| 🔑 **Universal YubiKey 2FA** | Optional hardware binding for any USB YubiKey supporting OTP HMAC-SHA1 Challenge-Response (YubiKey 4, 5, 5C, Nano, Bio) on **Slot 1** or **Slot 2**. |
| ⚡ **Instant Saves & Smooth UI** | Argon2id and YubiKey touches run on background threads. Normal edits reuse the encrypted DEK header prefix—no lag or extra touches on save. |
| 🗂️ **Logins, Notes & 2FA Codes** | Store **Logins**, **Secure Notes**, and **Recovery Codes** with multiline notes, inline editing, quick-add (`site - password`), presets, and a 24-char generator. |
| 📊 **Live Strength Meter** | Local `zxcvbn` entropy bar & offline crack-time estimate on vault creation, add, and edit—penalizing passwords containing your site or username. |
| 🛡️ **Hygiene Audit + HIBP Check** | Instant offline check for reused, weak (`score 0–1`), and >365-day-old passwords (flagging Banking/Email as high priority), plus an **opt-in** HIBP k-Anonymity check. |
| ⌨️ **Two-Channel Auto-Type** | Minimizes OpenKey and splits passwords into random 1–3 char chunks, alternating unpredictably between keystrokes (`enigo`) and `Win+V`-excluded `Ctrl+V` pastes. |
| 🚀 **Global Quick-Search** | Press `Ctrl+Alt+P` from any app to jump straight to search; press `Enter` to auto-type the top match and minimize immediately. |
| 🧾 **24-Word Emergency Recovery** | Encodes your 32-byte DEK into a **24-word BIP-39 Paper Key** with printable HTML export. Recover from the Lock Screen even if your YubiKey or password is lost. |
| 🚨 **Tamper & Bot Detection** | Watches `vault.ivlt` in real time, catches sub-400ms scripted brute-force attempts with progressive lockouts, logs to `security_alerts.log`, and sends OS alerts. |

---

## 📦 Download & Install

### 🪟 Windows 11
1. Download **`OpenKey-Setup-0.1.0.exe`** (and optional `.sha256` checksum) from the **Releases** page.
2. Double-click the installer and click through the wizard:
   - Installs per-user into `%LOCALAPPDATA%\Programs\OpenKey` *(no admin/UAC prompt required)*.
   - Creates a **Start Menu** entry and optional **Desktop shortcut** with the OpenKey icon.
   - Registers cleanly in **Settings → Apps → Installed apps**.

> [!NOTE]
> Because releases are not yet signed with a commercial code-signing certificate, Windows SmartScreen may show *"Windows protected your PC"*. Click **More info → Run anyway** to proceed.

> [!IMPORTANT]
> **Your vault is never deleted on upgrade or uninstall.** Your encrypted data stays safely separated in `%LOCALAPPDATA%\OpenKey\vault.ivlt`.

### 🐧 Linux
1. Download **`openkey-0.1.0-linux-x86_64.tar.gz`** from the **Releases** page.
2. Extract and run the per-user installer *(no `sudo` required)*:
   ```bash
   tar -xzf openkey-0.1.0-linux-x86_64.tar.gz
   cd openkey-0.1.0-linux-x86_64
   ./install.sh
   ```
   Installs to `~/.local/bin/openkey`, adds the icon, and creates your app launcher & Desktop shortcut. Run `./uninstall.sh` anytime to remove the app while keeping `~/.local/share/OpenKey/vault.ivlt`.

---

## 🧭 How to Use

1. **Create Your Vault** — Choose whether to bind a **YubiKey** (Slot 2 recommended), enter a strong **Master Password** (watch the live `zxcvbn` bar), and click **Create Vault**.
2. **Add Credentials** — Use **Add Password** for **Login**, **Secure Note**, or **Recovery Codes**, use **Generate 24-char**, or type `site - password` in **Quick Add**.
3. **Copy or Auto-Type** — On any card in **Vault**, click **Copy** *(auto-clears in 20s, excluded from Windows `Win+V`)* or **Auto-Type** *(Two-Channel Auto-Type into the previous window)*. Press `Ctrl+Alt+P` anywhere for quick search.
4. **Audit Your Passwords** — Open the **Audit** tab to review reused, weak, or old (>365 days) passwords offline. Optionally click **Check Breaches Online (k-Anonymity)** to query Have I Been Pwned safely.
5. **Print Your Recovery Kit** — Open the **Recovery Kit** tab, export the printable HTML sheet, print it onto paper for a physical safe, and **delete the HTML file immediately**.

> [!WARNING]
> **Guard your 24-word Recovery Kit carefully.** Anyone with both your 24 words **and** your `vault.ivlt` file can decrypt your vault without your Master Password or YubiKey.

<details>
<summary><b>🔑 Optional YubiKey Setup (click to expand)</b></summary>

Works with any USB YubiKey supporting OTP HMAC-SHA1 Challenge-Response (**YubiKey 4, 5, 5C, Nano, Bio**). FIDO-only *"Security Key"* models do not have OTP slots. Existing passkeys/FIDO2 logins are unaffected.

1. Install **YubiKey Manager (`ykman`)**:
   - **Windows 11:** `winget install Yubico.YubiKeyManager`
   - **Arch Linux:** `sudo pacman -S yubikey-manager`
   - **Ubuntu / Debian:** `sudo apt install yubikey-manager`
2. Check free slots and program **Slot 2** requiring a physical touch:
   ```bash
   ykman otp info
   ykman otp chalresp --generate --touch 2
   ```
   *(Save the generated hex secret offline if you plan to program a spare backup YubiKey.)*

</details>

### 📂 Vault & Log Locations
- **Windows 11:** `%LOCALAPPDATA%\OpenKey\vault.ivlt` & `security_alerts.log`
- **Linux:** `~/.local/share/OpenKey/vault.ivlt` & `security_alerts.log`

---

## 🔐 Cryptography & Algorithms

OpenKey uses audited RustCrypto and standard security crates—**zero custom crypto primitives**.

### Key Hierarchy (KEK / DEK)

```mermaid
flowchart LR
    MP["Master Password + 32B Salt"] --> A2["Argon2id (64 MiB, t=3, p=1)"]
    YK["YubiKey Slot 1/2 (Optional 20B HMAC-SHA1)"] --> HKDF["HKDF-SHA256 (ironvault kek v1)"]
    A2 --> HKDF
    HKDF --> KEK["32B KEK"]
    KEK -->|"XChaCha20-Poly1305 (82B Header AAD)"| EDEK["48B Encrypted DEK"]
    EDEK -.->|"Unwraps in RAM"| DEK["32B Random DEK"]
    DEK -->|"XChaCha20-Poly1305 (178B Full Header AAD)"| PAY["Encrypted Vault Payload (JSON)"]
```

### Algorithms & Crates Reference

| Component | Algorithm / Primitive | Parameters & Details | Crate |
| :--- | :--- | :--- | :--- |
| **Password KDF** | **Argon2id** (`v0x13`) | 64 MiB RAM (`65536 KiB`), `t = 3`, `p = 1`, 32-byte random salt | `argon2` (`zeroize`) |
| **Key Mixing** | **HKDF-SHA256** | Optional 20-byte YubiKey HMAC as salt, Argon2id output as IKM, domain info `"ironvault kek v1"` | `hkdf`, `sha2` |
| **Vault Encryption** | **XChaCha20-Poly1305** | 256-bit keys, 192-bit random nonces, 128-bit Poly1305 tags, full header authenticated as AAD | `chacha20poly1305` |
| **Hardware 2FA** | **HMAC-SHA1 Challenge-Response** | 32-byte random challenge piped over `stdin` to `ykman`; strictly validated 20-byte response | `ykman` |
| **Randomness** | **OS CSPRNG** | `BCryptGenRandom` (Windows) / `getrandom` (Linux) for salts, DEK, nonces, passwords, & chunks | `getrandom` |
| **Password Generator** | **Rejection Sampling** | 80-char ASCII charset; discards bytes `>= (256 / 80) * 80` to eliminate modulo bias | `src/crypto.rs` |
| **Memory Hygiene** | **Volatile Zeroization** | `Zeroize` / `ZeroizeOnDrop` / `Zeroizing<T>` across keys, entries, notes, hashes, & UI buffers | `zeroize` |
| **Paper Recovery** | **BIP-39 Mnemonic** | Direct reversible 256-bit entropy encoding of the 32-byte DEK into 24 English words + checksum | `bip39` |
| **Strength Meter** | **zxcvbn** | Local entropy & crack-time estimation penalizing matches against `site` and `username` | `zxcvbn` |
| **Breach Check** | **HIBP k-Anonymity** | Opt-in only; sends 5-char uppercase `SHA-1` prefix over HTTPS-only TLS (`rustls` + `ring`) + `Add-Padding: true` | `sha1`, `ureq` |

<details>
<summary><b>📄 Binary Vault Format (<code>.ivlt</code> 178-Byte Header Layout)</b></summary>

| Offset | Size | Field | Authenticated By |
| :--- | :--- | :--- | :--- |
| `0..4` | 4 B | Magic bytes (`IVLT`) | DEK AAD & Payload AAD |
| `4` | 1 B | Format Version (`1`) | DEK AAD & Payload AAD |
| `5` | 1 B | Flags (`bit 0` = YubiKey enabled, `bit 1` = Slot 1; `0` = Slot 2) | DEK AAD & Payload AAD |
| `6..18` | 12 B | Argon2id `m_cost`, `t_cost`, `p_cost` (`u32` little-endian) | DEK AAD & Payload AAD |
| `18..50` | 32 B | Argon2id `salt` | DEK AAD & Payload AAD |
| `50..82` | 32 B | YubiKey `yk_challenge` | DEK AAD & Payload AAD |
| `82..106` | 24 B | `dek_nonce` | Payload AAD |
| `106..154` | 48 B | `encrypted_dek` (32 B DEK + 16 B Poly1305 tag) | Payload AAD |
| `154..178` | 24 B | `payload_nonce` *(rotated on every save)* | Payload AAD |
| `178..EOF` | var | `ciphertext` (JSON `VaultData` + 16 B Poly1305 tag) | Poly1305 AEAD |

</details>

---

## 🛡️ Security Hardening & Threat Model

* **Full-Header AEAD Authentication:** Flipping even 1 bit in the magic bytes, flags, KDF params, salt, nonces, or ciphertext immediately fails Poly1305 verification.
* **KDF & File-Size DoS Caps:** Enforces strict bounds on `m_cost` (`19 MiB–1 GiB`), `t_cost` (`1–10`), `p_cost` (`1–4`), and vault size (`64 MiB` max) before allocation.
* **`PATH`-Hijack Resistant `ykman` Lookup:** Checks admin/root-owned install paths (`C:\Program Files\Yubico\...`, `/usr/bin/ykman`) **before** `PATH`, ignores relative `PATH` entries, and spawns with `CREATE_NO_WINDOW` on Windows.
* **Atomic, Symlink-Safe Writes:** Creates `vault.ivlt.tmp` exclusively (`create_new`, `0600` on Unix), `fsync`s, registers the SHA-256 hash with the watcher, and atomically renames over `vault.ivlt`. Refuses symlinks on `.bak` and exported recovery HTML files.
* **Anti-Botting & Progressive Lockout:** Detects sub-400ms automated unlock retries (measured against failure timing even when Argon2 is slow) and enforces monotonic progressive lockouts (`60s` bot lockout / up to `300s`).
* **Clipboard Hygiene:** Excludes secrets from Windows `Win+V` history, tracks copied content via SHA-256 only, auto-clears after 20s, and wipes immediately on **Lock Now**, idle lock, or window close.
* **Hardened HIBP Client:** Enforces HTTPS-only TLS (`rustls` + `ring`), a 15-second global timeout, and a 2 MiB body cap against hostile proxies.

> [!TIP]
> **Threat Model Honesty:** No user-space password manager can defeat an active kernel-level rootkit or privileged memory dumper on an already-compromised OS while the vault is unlocked. OpenKey is engineered to protect your vault strongly at rest, minimize secret lifetime in RAM and clipboard, block common user-space attack tricks, and alert you immediately to external file tampering or automated brute-forcing.

---

## 🛠️ Building & Packaging from Source

<details>
<summary><b>⚙️ Prerequisites, Tests, Release Binary & Installers (click to expand)</b></summary>

### Prerequisites
1. **Rust 1.85+** (Rust 2024 edition): [rustup.rs](https://rustup.rs/)
2. **Windows 11:** Visual Studio C++ Build Tools (*Desktop development with C++*) + Inno Setup 6 (`winget install JRSoftware.InnoSetup`) for the `.exe` installer.
3. **Linux:**
   ```bash
   # Arch Linux
   sudo pacman -S libxkbcommon wayland libxcb pkgconf

   # Ubuntu / Debian
   sudo apt install libxkbcommon-dev libwayland-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev pkg-config
   ```

### Build & Verify
```bash
cargo test                           # Run all 15 crypto, tamper, audit, recovery & security tests
cargo clippy --all-targets -- -D warnings
cargo build --release                # Output: target/release/openkey(.exe)
```

### Build Distributable Installers *(reads version automatically from `Cargo.toml`)*
* **Windows 11 (`dist\OpenKey-Setup-<version>.exe` + `.sha256`):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\installer\windows\build-installer.ps1
  ```
* **Linux (`dist/openkey-<version>-linux-x86_64.tar.gz` + `.sha256`):**
  ```bash
  ./installer/linux/build-package.sh
  ```

</details>

---

## 📁 Project Structure

```text
OpenKey/
├── Cargo.toml                  # Single source of truth for version & dependencies
├── build.rs                    # Embeds Windows icon & file metadata into openkey.exe
├── assets/                     # 256×256 PNG & multi-size ICO app icons
├── installer/
│   ├── windows/                # Inno Setup 6 script (openkey.iss) & PowerShell packager
│   └── linux/                  # Per-user install.sh, uninstall.sh, .desktop & tar.gz packager
└── src/
    ├── main.rs                 # egui UI, worker threads, Ctrl+Alt+P hotkey, idle & clipboard lock
    ├── crypto.rs               # Argon2id, HKDF-SHA256, XChaCha20-Poly1305, unbiased CSPRNG
    ├── vault.rs                # .ivlt binary format, atomic symlink-safe saves, JSON schema
    ├── yubikey.rs              # Hardened ykman Slot 1/2 HMAC-SHA1 challenge-response
    ├── security.rs             # Filesystem watcher, anti-bot monotonic lockout, OS alerts
    ├── audit.rs                # zxcvbn strength meter, offline audit, HTTPS-only HIBP k-Anonymity
    ├── autotype.rs             # Two-Channel Auto-Type (keystrokes + Win+V-excluded paste)
    └── recovery.rs             # 24-word BIP-39 Emergency Recovery Kit & printable HTML export
```
