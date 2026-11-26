# OpenKey

**OpenKey** is a native, offline-first password manager written in Rust (`eframe`/`egui`). It is built for instant startup, low RAM usage, zero cloud dependencies, hardware-backed 2FA with YubiKey, and practical defense-in-depth on **Windows 11** and **Linux**.

---

## Table of Contents
1. [Features](#features)
2. [Download & Install (End Users)](#download--install-end-users)
3. [How to Use OpenKey](#how-to-use-openkey)
4. [Cryptography & Algorithms](#cryptography--algorithms)
5. [Vault File Format (`.ivlt`)](#vault-file-format-ivlt)
6. [Security Hardening & Threat Model](#security-hardening--threat-model)
7. [Building & Packaging from Source](#building--packaging-from-source)
8. [Project Structure](#project-structure)

---

## Features

* **100% Offline, Single-File Encrypted Vault:** All credentials, secure notes, and recovery codes live in a single authenticated binary file (`vault.ivlt`) stored locally on your machine. No accounts, telemetry, or background network calls.
* **Universal YubiKey Hardware Binding (Optional):** Works with any YubiKey supporting OTP HMAC-SHA1 Challenge-Response (YubiKey 4, 5, 5C, Nano, Bio) on **Slot 1** or **Slot 2**.
* **Fast Saves & Non-Blocking UI:** Argon2id key derivation and YubiKey touches run on background threads. Normal edits reuse the encrypted DEK header prefix and only re-encrypt the JSON payload with a fresh 192-bit nonce—no Argon2 wait or YubiKey touch on every edit.
* **Logins, Secure Notes & Recovery Codes:** Store website logins, multiline 2FA backup codes, license keys, and Wi-Fi passwords with instant search, inline editing, quick-add (`site - password`), common site presets, and an unbiased 24-character cryptographic password generator.
* **Local Password Strength Meter (`zxcvbn`):** Live entropy bar and offline crack-time estimate when creating a vault, adding entries, or editing entries—penalizing passwords that contain the site name or username.
* **Password Hygiene Auditor & Optional HIBP Check:**
  * **Instant Offline Audit:** Detects reused passwords, weak passwords (`zxcvbn` score 0–1), and passwords older than 365 days (highlighting Banking/Email accounts as high priority).
  * **Opt-In Breach Check (k-Anonymity):** Triggered *only* when you click *"Check Breaches Online (k-Anonymity)"*. Sends only the first 5 hex characters of each password's SHA-1 hash over HTTPS with `Add-Padding: true`, compares suffixes locally, and wipes all hashes from RAM.
* **Two-Channel Auto-Type & Global Quick-Search (`Ctrl+Alt+P`):**
  * **Two-Channel Auto-Type:** Minimizes OpenKey, splits the password into random 1–3 character chunks, and unpredictably alternates between simulated keystrokes (`enigo`) and clipboard pastes (`Ctrl+V`, excluded from Windows `Win+V` history), restoring/clearing the clipboard immediately afterward.
  * **Global Quick-Search (`Ctrl+Alt+P`):** Brings OpenKey to the foreground and focuses the search bar; pressing `Enter` auto-types the top match and minimizes the window.
* **Emergency Recovery Kit (24-Word BIP-39 Paper Key):** Encodes the vault's 32-byte DEK into a 24-word English BIP-39 mnemonic with a printer-friendly HTML export. If your Master Password or YubiKey is ever lost, you can unlock `vault.ivlt` from the Lock Screen using the 24 words and immediately re-key it with new credentials.
* **Memory, Clipboard & Tamper Protection:**
  * Zeroizes keys, passwords, notes, and UI input buffers on drop, manual lock, window close, and 3-minute inactivity auto-lock.
  * Excludes copied secrets from Windows 11 `Win+V` clipboard history, auto-clears after 20 seconds, and clears immediately on lock or app exit.
  * Watches `vault.ivlt` in real time for external tampering, detects rapid (<400ms) or repeated failed unlock attempts, logs alerts to `security_alerts.log`, and sends OS notifications.

---

## Download & Install (End Users)

### Windows 11
1. Download **`OpenKey-Setup-<version>.exe`** (and optional `.sha256` checksum) from the Releases page or website.
2. Double-click **`OpenKey-Setup-<version>.exe`** to run the installer.
   * *(If Windows SmartScreen appears for an unsigned release, click **More info → Run anyway**.)*
3. Follow the wizard:
   * Installs per-user into `%LOCALAPPDATA%\Programs\OpenKey` (no administrator/UAC prompt required).
   * Creates a **Start Menu** shortcut and an optional **Desktop** shortcut with the OpenKey icon.
   * Registers cleanly in **Settings → Apps → Installed apps** for easy uninstalling.
   * **Safe Upgrades & Uninstalls:** Uninstalling or upgrading OpenKey never deletes your encrypted `%LOCALAPPDATA%\OpenKey\vault.ivlt` file.

### Linux
1. Download **`openkey-<version>-linux-x86_64.tar.gz`** from the Releases page or website.
2. Extract and run the per-user installer (no `sudo` required):
   ```bash
   tar -xzf openkey-0.1.0-linux-x86_64.tar.gz
   cd openkey-0.1.0-linux-x86_64
   ./install.sh
   ```
   This installs:
   * Binary: `~/.local/bin/openkey`
   * Icon: `~/.local/share/icons/hicolor/256x256/apps/openkey.png`
   * App launcher & Desktop shortcut: `~/.local/share/applications/openkey.desktop` (and `~/Desktop/openkey.desktop` if present)
3. To uninstall later (without deleting your vault), run `./uninstall.sh`.

---

## How to Use OpenKey

### 1. First Launch — Create Your Vault
* Choose whether to bind a **YubiKey** (and pick **Slot 2** or **Slot 1**; Slot 2 is recommended so Slot 1 remains untouched).
* Enter a strong **Master Password** (minimum 8 characters; aim for **Strong** or **Very Strong** on the live `zxcvbn` meter) and click **Create Vault**.
* If YubiKey binding is enabled, touch your YubiKey when prompted.

### 2. Optional YubiKey Setup
> Works with any USB YubiKey supporting OTP HMAC-SHA1 Challenge-Response (YubiKey 4, 5, 5C, Nano, Bio). FIDO-only "Security Key" models do not include OTP slots. Existing FIDO2/WebAuthn passkeys are unaffected.

1. Install YubiKey Manager (`ykman`):
   * **Windows 11:** `winget install Yubico.YubiKeyManager`
   * **Arch Linux:** `sudo pacman -S yubikey-manager`
   * **Ubuntu / Debian:** `sudo apt install yubikey-manager`
2. Check free slots and program Slot 2 with touch required:
   ```bash
   ykman otp info
   ykman otp chalresp --generate --touch 2
   ```
   *(Save the generated secret offline if you plan to program a backup YubiKey.)*

### 3. Daily Usage
* **Add Entries (`Add Password` tab):** Pick **Login**, **Secure Note**, or **Recovery Codes**, use the **24-char** generator or **Quick Add** (`example.com - mypassword`), and click **Save Entry**.
* **Manage Entries (`Vault` tab):** Filter with **Search**, toggle **Show/Hide**, **Copy** (auto-clears in 20s and stays out of `Win+V`), **Auto-Type** (Two-Channel Auto-Type into the previous window), **Edit** inline, or **Delete**.
* **Global Quick-Search (`Ctrl+Alt+P`):** Press `Ctrl+Alt+P` from any app to bring OpenKey to the front and focus the search bar; type to filter and press `Enter` to auto-type the top match and minimize OpenKey.
* **Audit Hygiene (`Audit` tab):** Review reused, weak, and >365-day-old passwords offline. Optionally click **Check Breaches Online (k-Anonymity)** to query Have I Been Pwned safely.
* **Print Your Backup (`Recovery Kit` tab):** View your **24-word BIP-39 Recovery Key** or click **Export Printable HTML**, print it onto paper, store the paper in a physical safe, and **delete the HTML file immediately**.
* **Emergency Recovery:** If you lose your YubiKey or forget your Master Password, click **Recover with 24-Word Key** on the Lock Screen, enter the 24 words, and immediately set a new Master Password (and optional new YubiKey).

### Vault & Log Locations
* **Windows 11:** `%LOCALAPPDATA%\OpenKey\vault.ivlt` and `security_alerts.log`
* **Linux:** `~/.local/share/OpenKey/vault.ivlt` and `security_alerts.log`

---

## Cryptography & Algorithms

OpenKey uses audited RustCrypto and standard security libraries—zero custom crypto primitives:

| Purpose | Algorithm / Construction | Parameters / Details | Crate |
| :--- | :--- | :--- | :--- |
| **Password KDF** | **Argon2id** (`v0x13`) | 64 MiB RAM (`m = 65536 KiB`), `t = 3`, `p = 1`, 32-byte random salt | `argon2` (`zeroize`) |
| **Key Derivation / Mixing** | **HKDF-SHA256** | `salt = YubiKey 20-byte HMAC` (optional), `ikm = Argon2id output`, `info = "ironvault kek v1"` | `hkdf`, `sha2` |
| **Authenticated Encryption** | **XChaCha20-Poly1305** (AEAD) | 256-bit keys, 192-bit random nonces, 128-bit Poly1305 tags, full header as AAD | `chacha20poly1305` |
| **Hardware 2FA** | **HMAC-SHA1 Challenge-Response** | 32-byte random challenge piped via `stdin` to `ykman`, validated 20-byte response | `ykman` |
| **CSPRNG** | **OS Entropy** (`BCryptGenRandom` / `getrandom`) | Used for salts, challenges, DEK, nonces, rejection-sampled password generation, and Auto-Type chunking | `getrandom` |
| **Password Generator** | **Unbiased Rejection Sampling** | 80-char ASCII charset, discards bytes `>= (256 / 80) * 80` to eliminate modulo bias | `crypto.rs` |
| **Memory Zeroization** | **Volatile Zero-Overwrite** | `Zeroize` / `ZeroizeOnDrop` / `Zeroizing<T>` on keys, entries, notes, hashes, chunks, and UI buffers | `zeroize` |
| **Emergency Recovery** | **BIP-39 Mnemonic** (256-bit entropy) | Direct reversible encoding of the 32-byte DEK into 24 English words with 8-bit checksum | `bip39` |
| **Password Strength** | **zxcvbn** | Local entropy & pattern analysis using entry `site` and `username` as custom dictionary inputs | `zxcvbn` |
| **Breach Check (Opt-in)** | **HIBP k-Anonymity** (`SHA-1`) | Sends 5-char uppercase SHA-1 prefix over HTTPS-only TLS (`rustls` + `ring`) with `Add-Padding: true` | `sha1`, `ureq` |

### Key Hierarchy (KEK / DEK)
1. **Master Password + 32-byte Salt** → `Argon2id` → 32-byte intermediate key.
2. **Intermediate Key + Optional 20-byte YubiKey HMAC-SHA1 Response** → `HKDF-SHA256` → 32-byte **Key Encryption Key (KEK)**.
3. A randomly generated 32-byte **Data Encryption Key (DEK)** encrypts the vault JSON payload.
4. The DEK is encrypted by the KEK (`XChaCha20-Poly1305`) and stored in the header. Normal edits reuse the 154-byte header prefix and only rotate the 24-byte payload nonce.

---

## Vault File Format (`.ivlt`)

`vault.ivlt` is a compact, authenticated binary container:

| Byte Offset | Size | Field | Authenticated By |
| :--- | :--- | :--- | :--- |
| `0..4` | 4 B | Magic (`IVLT`) | DEK AAD & Payload AAD |
| `4` | 1 B | Format Version (`1`) | DEK AAD & Payload AAD |
| `5` | 1 B | Flags (`bit 0` = YubiKey enabled, `bit 1` = Slot 1; `0` = Slot 2) | DEK AAD & Payload AAD |
| `6..18` | 12 B | Argon2id `m_cost`, `t_cost`, `p_cost` (`u32` little-endian) | DEK AAD & Payload AAD |
| `18..50` | 32 B | Argon2id `salt` | DEK AAD & Payload AAD |
| `50..82` | 32 B | YubiKey `yk_challenge` | DEK AAD & Payload AAD |
| `82..106` | 24 B | `dek_nonce` | Payload AAD |
| `106..154` | 48 B | `encrypted_dek` (32 B DEK + 16 B Poly1305 tag) | Payload AAD |
| `154..178` | 24 B | `payload_nonce` (fresh per save) | Payload AAD |
| `178..EOF` | var | `ciphertext` (JSON `VaultData` + 16 B Poly1305 tag) | Poly1305 AEAD |

---

## Security Hardening & Threat Model

### User-Space Protections Built In
* **AEAD + Full-Header AAD:** Flipping a single bit anywhere in the 178-byte header, flags, nonces, or ciphertext immediately fails Poly1305 authentication.
* **KDF & File-Size DoS Bounds:** Enforces strict bounds on `m_cost` (19 MiB–1 GiB), `t_cost` (1–10), `p_cost` (1–4), and vault file size (64 MiB cap) so tampered/sparse files cannot exhaust RAM.
* **Trusted `ykman` Resolution (`PATH`-Hijack Resistant):** Checks admin/root-owned install directories (`C:\Program Files\Yubico\...`, `/usr/bin/ykman`) *before* `PATH`, ignores relative `PATH` entries, and spawns `ykman` with `CREATE_NO_WINDOW` on Windows.
* **Atomic Symlink-Safe Writes:** Removes stale/symlinked temp files, creates `vault.ivlt.tmp` exclusively (`create_new`, `0600` on Unix), calls `fsync`, registers the expected SHA-256 hash with the watcher, and atomically renames over `vault.ivlt`. Refuses to follow symlinks on `.bak` and exported recovery HTML files.
* **Anti-Botting & Progressive Lockout:** Tracks submission timing relative to previous failures so sub-400ms automated attempts trigger a 60-second `CRITICAL` lockout (even when Argon2 takes >400ms), and monotonic lockout tracking guarantees shorter penalties never override longer active lockouts.
* **Clipboard Hygiene:** Compares clipboard content via SHA-256 hash (avoiding extra plaintext copies), excludes secrets from Windows `Win+V` history, clears automatically after 20s, and wipes immediately on manual lock, idle lock, or app close (`Drop`).
* **Hardened HIBP Client:** Enforces HTTPS-only TLS (`rustls` + `ring`), a 15-second global timeout, and a 2 MiB body cap against hanging or hostile proxies.

### Threat Model Honesty
No user-space password manager can defeat an active kernel-level rootkit, malicious OS driver, or privileged memory dumper on an already-compromised machine while the vault is unlocked. OpenKey is engineered to protect your vault strongly at rest, minimize secret lifetime in RAM and clipboard, harden against common user-space tricks (keyloggers, clipboard sniffers, `PATH` hijacking, symlink redirection, file tampering, and automated UI brute-forcing), and alert you immediately when anomalies occur.

---

## Building & Packaging from Source

### Prerequisites
1. **Rust 1.85+** (Rust 2024 edition): [rustup.rs](https://rustup.rs/)
2. **Windows 11:** Visual Studio C++ Build Tools (*Desktop development with C++* workload) + [Inno Setup 6](https://jrsoftware.org/isinfo.php) (`winget install JRSoftware.InnoSetup`) to build the installer.
3. **Linux:**
   ```bash
   # Arch Linux
   sudo pacman -S libxkbcommon wayland libxcb pkgconf

   # Ubuntu / Debian
   sudo apt install libxkbcommon-dev libwayland-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev pkg-config
   ```

### Test & Build Commands
```bash
# Run all unit, crypto, tamper, audit, recovery, and security tests
cargo test

# Run linter across all targets
cargo clippy --all-targets

# Build optimized release binary
cargo build --release
```

### Build Distributable Installers
* **Windows 11 (`dist\OpenKey-Setup-0.1.0.exe` + `.sha256`):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\installer\windows\build-installer.ps1
  ```
* **Linux (`dist/openkey-0.1.0-linux-x86_64.tar.gz` + `.sha256`):**
  ```bash
  ./installer/linux/build-package.sh
  ```

---

## Project Structure

```text
OpenKey/
├── Cargo.toml                  # Dependencies & release optimization profile
├── build.rs                    # Embeds Windows .ico and version metadata
├── assets/
│   ├── icon.png                # 256x256 app & window icon
│   └── icon.ico                # Multi-size Windows icon (16..256px)
├── installer/
│   ├── windows/
│   │   ├── openkey.iss         # Inno Setup 6 per-user Windows installer
│   │   └── build-installer.ps1 # One-command Windows installer builder
│   └── linux/
│       ├── openkey.desktop     # FreeDesktop launcher entry
│       ├── install.sh          # Per-user Linux installer (no sudo)
│       ├── uninstall.sh        # Uninstaller (preserves vault.ivlt)
│       └── build-package.sh    # Linux .tar.gz release packager
└── src/
    ├── main.rs                 # egui UI, worker threads, global hotkey, idle lock
    ├── crypto.rs               # Argon2id, HKDF-SHA256, XChaCha20-Poly1305, CSPRNG
    ├── vault.rs                # .ivlt binary format, atomic saves, JSON schema
    ├── yubikey.rs              # Hardened ykman Slot 1/2 HMAC-SHA1 integration
    ├── security.rs             # File watcher, anti-bot lockout, OS alert notifications
    ├── audit.rs                # zxcvbn strength meter, offline audit, HIBP k-Anonymity
    ├── autotype.rs             # Two-Channel Auto-Type (keystrokes + Win+V-excluded paste)
    └── recovery.rs             # 24-word BIP-39 Emergency Recovery Kit & HTML export
```
