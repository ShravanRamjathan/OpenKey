use crate::crypto::{
    DEFAULT_M_COST_KIB, DEFAULT_P_COST, DEFAULT_T_COST, MAX_M_COST_KIB, MAX_P_COST, MAX_T_COST,
    MIN_M_COST_KIB, decrypt_aead, derive_kek, encrypt_aead, fill_random, sha256_hex,
};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

const MAGIC: &[u8; 4] = b"IVLT";
const FORMAT_VERSION: u8 = 1;
const FLAG_YUBIKEY: u8 = 0b0000_0001;
// Bit 1 unset (0) = Slot 2 (default, backwards-compatible with existing vaults).
// Bit 1 set (1)   = Slot 1.
const FLAG_YUBIKEY_SLOT1: u8 = 0b0000_0010;

// Header layout:
// 4 (magic) + 1 (version) + 1 (flags) + 12 (kdf m/t/p) + 32 (salt) + 32 (yk_challenge) = 82 (DEK AAD)
// + 24 (dek_nonce) + 48 (encrypted_dek: 32 + 16 tag) = 154 (reusable header prefix)
// + 24 (payload_nonce) = 178 (full header / payload AAD)
const DEK_AAD_LEN: usize = 82;
const HEADER_PREFIX_LEN: usize = 154;
const FULL_HEADER_LEN: usize = 178;
// Safety cap against memory exhaustion if a tampered or sparse file replaces vault.ivlt.
const MAX_VAULT_FILE_BYTES: u64 = 64 * 1024 * 1024;

pub const COMMON_SITES: &[&str] = &[
    "Google",
    "GitHub",
    "Microsoft",
    "Amazon",
    "Banking",
    "Steam",
    "Discord",
    "Proton",
    "Cloudflare",
    "Reddit",
];

pub fn app_data_dir() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("OpenKey");
    let _ = fs::create_dir_all(&dir);
    dir
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryType {
    #[default]
    Login,
    SecureNote,
    RecoveryCodes,
}

impl EntryType {
    pub fn label(self) -> &'static str {
        match self {
            EntryType::Login => "Login",
            EntryType::SecureNote => "Secure Note",
            EntryType::RecoveryCodes => "Recovery Codes",
        }
    }
}

impl Zeroize for EntryType {
    fn zeroize(&mut self) {
        *self = EntryType::Login;
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultEntry {
    pub site: String,
    pub username: String,
    pub password: String,
    pub updated_at: String,
    #[serde(default)]
    pub entry_type: EntryType,
    #[serde(default)]
    pub notes: String,
}

#[derive(Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultData {
    pub entries: Vec<VaultEntry>,
}

pub struct VaultHeader {
    pub use_yubikey: bool,
    pub yubikey_slot: u8,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; 32],
    pub yk_challenge: [u8; 32],
    pub dek_nonce: [u8; 24],
    pub encrypted_dek: [u8; 48],
    pub payload_nonce: [u8; 24],
}

pub struct UnlockedVault {
    pub data: VaultData,
    pub dek: Zeroizing<[u8; 32]>,
    pub header_prefix: [u8; HEADER_PREFIX_LEN],
    pub use_yubikey: bool,
    pub yubikey_slot: u8,
}

impl VaultData {
    pub fn add_or_update(&mut self, site: String, username: String, password: String) {
        self.add_or_update_entry(site, username, password, EntryType::Login, String::new());
    }

    pub fn add_or_update_entry(
        &mut self,
        site: String,
        username: String,
        password: String,
        entry_type: EntryType,
        notes: String,
    ) {
        let now = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        if let Some(existing) = self.entries.iter_mut().find(|e| {
            e.entry_type == entry_type
                && e.site.eq_ignore_ascii_case(&site)
                && e.username == username
        }) {
            existing.password.zeroize();
            existing.notes.zeroize();
            existing.password = password;
            existing.entry_type = entry_type;
            existing.notes = notes;
            existing.updated_at = now;
        } else {
            self.entries.push(VaultEntry {
                site,
                username,
                password,
                updated_at: now,
                entry_type,
                notes,
            });
        }
    }

    pub fn update_entry(
        &mut self,
        index: usize,
        site: String,
        username: String,
        password: String,
        entry_type: EntryType,
        notes: String,
    ) -> bool {
        let Some(existing) = self.entries.get_mut(index) else {
            return false;
        };
        existing.password.zeroize();
        existing.notes.zeroize();
        existing.site = site;
        existing.username = username;
        existing.password = password;
        existing.entry_type = entry_type;
        existing.notes = notes;
        existing.updated_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        true
    }
}

pub fn parse_quick_entry(input: &str) -> Option<(String, String)> {
    let (site, pass) = input.split_once(" - ")?;
    let site = site.trim();
    let pass = pass.trim();
    if site.is_empty() || pass.is_empty() {
        return None;
    }
    Some((site.to_string(), pass.to_string()))
}

fn read_vault_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("Failed to read vault metadata: {e}"))?;
    if meta.len() > MAX_VAULT_FILE_BYTES {
        return Err("Vault file exceeds maximum safe size (64 MiB)".to_string());
    }
    fs::read(path).map_err(|e| format!("Failed to read vault: {e}"))
}

pub fn peek_header(path: &Path) -> Result<VaultHeader, String> {
    let bytes = read_vault_bounded(path)?;
    parse_header(&bytes)
}

pub fn create_new_vault(
    path: &Path,
    master_password: &str,
    use_yubikey: bool,
    yubikey_slot: u8,
    yk_responder: impl Fn(u8, &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, String>,
    on_before_rename: impl FnOnce(String),
) -> Result<UnlockedVault, String> {
    let mut dek = Zeroizing::new([0u8; 32]);
    fill_random(dek.as_mut())?;

    let normalized_slot = if yubikey_slot == 1 { 1 } else { 2 };

    let mut unlocked = UnlockedVault {
        data: VaultData::default(),
        dek,
        header_prefix: [0u8; HEADER_PREFIX_LEN],
        use_yubikey,
        yubikey_slot: normalized_slot,
    };

    save_vault_rekey(
        path,
        &mut unlocked,
        master_password,
        yk_responder,
        on_before_rename,
    )?;
    Ok(unlocked)
}

pub fn unlock_vault(
    path: &Path,
    master_password: &str,
    yk_responder: impl Fn(u8, &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, String>,
) -> Result<UnlockedVault, String> {
    let bytes = read_vault_bounded(path)?;
    let header = parse_header(&bytes)?;

    let yk_resp = if header.use_yubikey {
        Some(yk_responder(header.yubikey_slot, &header.yk_challenge)?)
    } else {
        None
    };

    let kek = derive_kek(
        master_password,
        yk_resp.as_ref().map(|v| v.as_slice()),
        &header.salt,
        header.m_cost,
        header.t_cost,
        header.p_cost,
    )?;

    let dek_bytes = decrypt_aead(
        &kek,
        &header.dek_nonce,
        &header.encrypted_dek,
        &bytes[..DEK_AAD_LEN],
    )?;

    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&dek_bytes);

    let plaintext = decrypt_aead(
        &dek,
        &header.payload_nonce,
        &bytes[FULL_HEADER_LEN..],
        &bytes[..FULL_HEADER_LEN],
    )?;

    let data: VaultData = serde_json::from_slice(&plaintext)
        .map_err(|_| "Vault payload corrupted after decryption".to_string())?;

    let mut header_prefix = [0u8; HEADER_PREFIX_LEN];
    header_prefix.copy_from_slice(&bytes[..HEADER_PREFIX_LEN]);

    Ok(UnlockedVault {
        data,
        dek,
        header_prefix,
        use_yubikey: header.use_yubikey,
        yubikey_slot: header.yubikey_slot,
    })
}

/// Emergency recovery unlock: decrypts `vault.ivlt` directly using the 32-byte DEK
/// decoded from the 24-word BIP-39 Recovery Kit (bypassing lost master password / YubiKey).
pub fn unlock_vault_with_dek(
    path: &Path,
    dek: Zeroizing<[u8; 32]>,
) -> Result<UnlockedVault, String> {
    let bytes = read_vault_bounded(path)?;
    let header = parse_header(&bytes)?;

    let plaintext = decrypt_aead(
        &dek,
        &header.payload_nonce,
        &bytes[FULL_HEADER_LEN..],
        &bytes[..FULL_HEADER_LEN],
    )?;

    let data: VaultData = serde_json::from_slice(&plaintext)
        .map_err(|_| "Vault payload corrupted after decryption".to_string())?;

    let mut header_prefix = [0u8; HEADER_PREFIX_LEN];
    header_prefix.copy_from_slice(&bytes[..HEADER_PREFIX_LEN]);

    Ok(UnlockedVault {
        data,
        dek,
        header_prefix,
        use_yubikey: header.use_yubikey,
        yubikey_slot: header.yubikey_slot,
    })
}

/// Instant save: reuses the existing encrypted DEK prefix, generates a fresh payload nonce,
/// and re-encrypts the payload with the in-memory DEK.
pub fn save_vault_fast(
    path: &Path,
    vault: &UnlockedVault,
    on_before_rename: impl FnOnce(String),
) -> Result<(), String> {
    let mut payload_nonce = [0u8; 24];
    fill_random(&mut payload_nonce)?;

    let mut file_buf = Vec::with_capacity(FULL_HEADER_LEN + 1024);
    file_buf.extend_from_slice(&vault.header_prefix);
    file_buf.extend_from_slice(&payload_nonce);

    let json_bytes = Zeroizing::new(
        serde_json::to_vec(&vault.data).map_err(|e| format!("Serialization error: {e}"))?,
    );
    let ciphertext = encrypt_aead(&vault.dek, &payload_nonce, &json_bytes, &file_buf)?;
    file_buf.extend_from_slice(&ciphertext);

    if path.exists() {
        let backup = path.with_extension("ivlt.bak");
        // Refuse to follow a pre-planted symlink at the backup path.
        let backup_is_symlink = fs::symlink_metadata(&backup)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        if !backup_is_symlink {
            let _ = fs::copy(path, backup);
        }
    }

    atomic_write_vault(path, &file_buf, on_before_rename)
}

/// Full re-key save: rotates salt, YubiKey challenge, and encrypted DEK.
/// Deletes any old .bak file so leaked previous passwords cannot decrypt old backups.
pub fn save_vault_rekey(
    path: &Path,
    vault: &mut UnlockedVault,
    master_password: &str,
    yk_responder: impl Fn(u8, &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, String>,
    on_before_rename: impl FnOnce(String),
) -> Result<(), String> {
    let mut salt = [0u8; 32];
    let mut yk_challenge = [0u8; 32];
    let mut dek_nonce = [0u8; 24];
    let mut payload_nonce = [0u8; 24];

    fill_random(&mut salt)?;
    fill_random(&mut yk_challenge)?;
    fill_random(&mut dek_nonce)?;
    fill_random(&mut payload_nonce)?;

    let yk_resp = if vault.use_yubikey {
        Some(yk_responder(vault.yubikey_slot, &yk_challenge)?)
    } else {
        None
    };

    let kek = derive_kek(
        master_password,
        yk_resp.as_ref().map(|v| v.as_slice()),
        &salt,
        DEFAULT_M_COST_KIB,
        DEFAULT_T_COST,
        DEFAULT_P_COST,
    )?;

    let mut flags = 0u8;
    if vault.use_yubikey {
        flags |= FLAG_YUBIKEY;
        if vault.yubikey_slot == 1 {
            flags |= FLAG_YUBIKEY_SLOT1;
        }
    }

    let mut file_buf = Vec::with_capacity(FULL_HEADER_LEN + 1024);
    file_buf.extend_from_slice(MAGIC);
    file_buf.push(FORMAT_VERSION);
    file_buf.push(flags);
    file_buf.extend_from_slice(&DEFAULT_M_COST_KIB.to_le_bytes());
    file_buf.extend_from_slice(&DEFAULT_T_COST.to_le_bytes());
    file_buf.extend_from_slice(&DEFAULT_P_COST.to_le_bytes());
    file_buf.extend_from_slice(&salt);
    file_buf.extend_from_slice(&yk_challenge);

    let encrypted_dek = encrypt_aead(&kek, &dek_nonce, vault.dek.as_slice(), &file_buf)?;
    file_buf.extend_from_slice(&dek_nonce);
    file_buf.extend_from_slice(&encrypted_dek);

    vault
        .header_prefix
        .copy_from_slice(&file_buf[..HEADER_PREFIX_LEN]);

    file_buf.extend_from_slice(&payload_nonce);

    let json_bytes = Zeroizing::new(
        serde_json::to_vec(&vault.data).map_err(|e| format!("Serialization error: {e}"))?,
    );
    let ciphertext = encrypt_aead(&vault.dek, &payload_nonce, &json_bytes, &file_buf)?;
    file_buf.extend_from_slice(&ciphertext);

    let backup = path.with_extension("ivlt.bak");
    if backup.exists() {
        let _ = fs::remove_file(backup);
    }

    atomic_write_vault(path, &file_buf, on_before_rename)
}

fn atomic_write_vault(
    path: &Path,
    file_buf: &[u8],
    on_before_rename: impl FnOnce(String),
) -> Result<(), String> {
    let temp_path = path.with_extension("ivlt.tmp");
    // Remove any stale temp file or pre-planted symlink before creating a fresh temp file.
    if fs::symlink_metadata(&temp_path).is_ok() {
        fs::remove_file(&temp_path)
            .map_err(|e| format!("Failed to clear stale temp vault file: {e}"))?;
    }
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);

        let mut temp_file = opts
            .open(&temp_path)
            .map_err(|e| format!("Failed to create temp vault: {e}"))?;
        temp_file
            .write_all(file_buf)
            .map_err(|e| format!("Failed to write temp vault: {e}"))?;
        temp_file
            .sync_all()
            .map_err(|e| format!("Failed to fsync temp vault: {e}"))?;
    }

    // Register expected hash BEFORE rename to prevent watcher race condition
    on_before_rename(sha256_hex(file_buf));

    fs::rename(&temp_path, path).map_err(|e| format!("Atomic vault replace failed: {e}"))?;
    Ok(())
}

fn parse_header(bytes: &[u8]) -> Result<VaultHeader, String> {
    if bytes.len() < FULL_HEADER_LEN + 16 {
        return Err("Vault file is truncated or corrupted".to_string());
    }
    if &bytes[0..4] != MAGIC {
        return Err("Invalid vault magic bytes".to_string());
    }
    if bytes[4] != FORMAT_VERSION {
        return Err(format!("Unsupported vault version: {}", bytes[4]));
    }

    let flags = bytes[5];
    let m_cost = u32::from_le_bytes(bytes[6..10].try_into().unwrap());
    let t_cost = u32::from_le_bytes(bytes[10..14].try_into().unwrap());
    let p_cost = u32::from_le_bytes(bytes[14..18].try_into().unwrap());

    if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&m_cost)
        || !(1..=MAX_T_COST).contains(&t_cost)
        || !(1..=MAX_P_COST).contains(&p_cost)
    {
        return Err("Vault KDF parameters out of safe bounds".to_string());
    }

    let mut salt = [0u8; 32];
    salt.copy_from_slice(&bytes[18..50]);

    let mut yk_challenge = [0u8; 32];
    yk_challenge.copy_from_slice(&bytes[50..82]);

    let mut dek_nonce = [0u8; 24];
    dek_nonce.copy_from_slice(&bytes[82..106]);

    let mut encrypted_dek = [0u8; 48];
    encrypted_dek.copy_from_slice(&bytes[106..154]);

    let mut payload_nonce = [0u8; 24];
    payload_nonce.copy_from_slice(&bytes[154..178]);

    let use_yubikey = (flags & FLAG_YUBIKEY) != 0;
    let yubikey_slot = if (flags & FLAG_YUBIKEY_SLOT1) != 0 {
        1
    } else {
        2
    };

    Ok(VaultHeader {
        use_yubikey,
        yubikey_slot,
        m_cost,
        t_cost,
        p_cost,
        salt,
        yk_challenge,
        dek_nonce,
        encrypted_dek,
        payload_nonce,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::{dek_to_mnemonic_words, mnemonic_phrase_to_dek};
    use std::cell::Cell;

    fn mock_yubikey(slot: u8, challenge: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut resp = challenge[..20].to_vec();
        resp[0] ^= slot;
        Ok(Zeroizing::new(resp))
    }

    #[test]
    fn roundtrip_and_comprehensive_tamper_rejection() {
        let path = std::env::temp_dir().join("openkey_test_roundtrip.ivlt");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("ivlt.bak"));

        let mut vault =
            create_new_vault(&path, "StrongMaster!123", true, 2, mock_yubikey, |_| {}).unwrap();
        vault
            .data
            .add_or_update("GitHub".into(), "dev".into(), "gh_secret_pass".into());
        save_vault_fast(&path, &vault, |_| {}).unwrap();

        let loaded = unlock_vault(&path, "StrongMaster!123", mock_yubikey).unwrap();
        assert_eq!(loaded.data.entries.len(), 1);
        assert_eq!(loaded.data.entries[0].password, "gh_secret_pass");

        assert!(unlock_vault(&path, "WrongPassword", mock_yubikey).is_err());

        let original = fs::read(&path).unwrap();

        // 1. Flip unused flag bit (0x80) - same KEK, must fail AAD
        let mut t1 = original.clone();
        t1[5] ^= 0x80;
        fs::write(&path, &t1).unwrap();
        assert!(unlock_vault(&path, "StrongMaster!123", mock_yubikey).is_err());

        // 2. Flip byte in encrypted_dek
        let mut t2 = original.clone();
        t2[120] ^= 0x01;
        fs::write(&path, &t2).unwrap();
        assert!(unlock_vault(&path, "StrongMaster!123", mock_yubikey).is_err());

        // 3. Flip byte in payload_nonce
        let mut t3 = original.clone();
        t3[160] ^= 0x01;
        fs::write(&path, &t3).unwrap();
        assert!(unlock_vault(&path, "StrongMaster!123", mock_yubikey).is_err());

        // 4. Flip byte in payload ciphertext
        let mut t4 = original.clone();
        let last = t4.len() - 1;
        t4[last] ^= 0x01;
        fs::write(&path, &t4).unwrap();
        assert!(unlock_vault(&path, "StrongMaster!123", mock_yubikey).is_err());

        // 5. Truncated file
        fs::write(&path, &original[..100]).unwrap();
        assert!(unlock_vault(&path, "StrongMaster!123", mock_yubikey).is_err());

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("ivlt.bak"));
    }

    #[test]
    fn legacy_slot2_flag_unlocks_edits_and_saves_cleanly() {
        let path = std::env::temp_dir().join("openkey_test_legacy_slot2.ivlt");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("ivlt.bak"));

        // Create a vault using Slot 2 and assert the raw header flags byte is 0b0000_0001
        let mut vault =
            create_new_vault(&path, "LegacyPass!456", true, 2, mock_yubikey, |_| {}).unwrap();
        let raw_bytes = fs::read(&path).unwrap();
        assert_eq!(raw_bytes[5], 0b0000_0001);

        vault
            .data
            .add_or_update("Proton".into(), "alice".into(), "old_pass".into());
        save_vault_fast(&path, &vault, |_| {}).unwrap();

        // Unlock and verify responder is invoked with Slot 2
        let seen_slot = Cell::new(0u8);
        let mut unlocked = unlock_vault(&path, "LegacyPass!456", |slot, ch| {
            seen_slot.set(slot);
            mock_yubikey(slot, ch)
        })
        .unwrap();
        assert_eq!(seen_slot.get(), 2);
        assert_eq!(unlocked.yubikey_slot, 2);

        // Edit the existing entry and persist via save_vault_fast
        assert!(unlocked.data.update_entry(
            0,
            "Proton Mail".into(),
            "alice@proton.me".into(),
            "new_strong_pass".into(),
            EntryType::Login,
            "2FA backup: 1234-5678".into(),
        ));
        save_vault_fast(&path, &unlocked, |_| {}).unwrap();

        // Re-unlock and confirm edited values and preserved legacy flags byte
        let raw_after_edit = fs::read(&path).unwrap();
        assert_eq!(raw_after_edit[5], 0b0000_0001);

        let reloaded = unlock_vault(&path, "LegacyPass!456", mock_yubikey).unwrap();
        assert_eq!(reloaded.data.entries.len(), 1);
        assert_eq!(reloaded.data.entries[0].site, "Proton Mail");
        assert_eq!(reloaded.data.entries[0].username, "alice@proton.me");
        assert_eq!(reloaded.data.entries[0].password, "new_strong_pass");
        assert_eq!(reloaded.data.entries[0].notes, "2FA backup: 1234-5678");

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("ivlt.bak"));
    }

    #[test]
    fn slot1_flag_roundtrip() {
        let path = std::env::temp_dir().join("openkey_test_slot1.ivlt");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("ivlt.bak"));

        let _vault =
            create_new_vault(&path, "Slot1Pass!789", true, 1, mock_yubikey, |_| {}).unwrap();
        let raw_bytes = fs::read(&path).unwrap();
        assert_eq!(raw_bytes[5], FLAG_YUBIKEY | FLAG_YUBIKEY_SLOT1);

        let seen_slot = Cell::new(0u8);
        let unlocked = unlock_vault(&path, "Slot1Pass!789", |slot, ch| {
            seen_slot.set(slot);
            mock_yubikey(slot, ch)
        })
        .unwrap();
        assert_eq!(seen_slot.get(), 1);
        assert_eq!(unlocked.yubikey_slot, 1);

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("ivlt.bak"));
    }

    #[test]
    fn legacy_json_entry_deserializes_with_defaults() {
        let legacy_json = r#"{
            "entries": [
                {
                    "site": "GitHub",
                    "username": "octocat",
                    "password": "secret-value",
                    "updated_at": "2026-01-15 10:00:00"
                }
            ]
        }"#;

        let parsed: VaultData = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].site, "GitHub");
        assert_eq!(parsed.entries[0].username, "octocat");
        assert_eq!(parsed.entries[0].password, "secret-value");
        assert_eq!(parsed.entries[0].entry_type, EntryType::Login);
        assert!(parsed.entries[0].notes.is_empty());
    }

    #[test]
    fn recovery_dek_unlock_and_rekey() {
        let path = std::env::temp_dir().join("openkey_test_recovery.ivlt");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("ivlt.bak"));

        let mut original =
            create_new_vault(&path, "LostPassword!99", true, 2, mock_yubikey, |_| {}).unwrap();
        original.data.add_or_update_entry(
            "Banking".into(),
            "user".into(),
            "bank_secret".into(),
            EntryType::RecoveryCodes,
            "CODE-1111\nCODE-2222".into(),
        );
        save_vault_fast(&path, &original, |_| {}).unwrap();

        // Export 24-word recovery phrase from the original vault's DEK
        let words = dek_to_mnemonic_words(&original.dek).unwrap();
        assert_eq!(words.len(), 24);
        let phrase: String = words
            .iter()
            .map(|w| w.as_str())
            .collect::<Vec<_>>()
            .join(" ");

        // Recover vault without master password or YubiKey
        let recovered_dek = mnemonic_phrase_to_dek(&phrase).unwrap();
        let mut recovered = unlock_vault_with_dek(&path, recovered_dek).unwrap();
        assert_eq!(recovered.data.entries.len(), 1);
        assert_eq!(recovered.data.entries[0].password, "bank_secret");
        assert_eq!(recovered.data.entries[0].notes, "CODE-1111\nCODE-2222");

        // Re-key with a brand new master password (and no YubiKey)
        recovered.use_yubikey = false;
        save_vault_rekey(&path, &mut recovered, "BrandNewMaster!2026", mock_yubikey, |_| {})
            .unwrap();

        // Verify the new master password unlocks the vault
        let reopened = unlock_vault(&path, "BrandNewMaster!2026", mock_yubikey).unwrap();
        assert_eq!(reopened.data.entries[0].password, "bank_secret");

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("ivlt.bak"));
    }

    #[test]
    fn different_entry_types_for_same_site_do_not_overwrite() {
        let mut data = VaultData::default();
        data.add_or_update_entry(
            "GitHub".into(),
            String::new(),
            "login_pass".into(),
            EntryType::Login,
            String::new(),
        );
        data.add_or_update_entry(
            "GitHub".into(),
            String::new(),
            String::new(),
            EntryType::RecoveryCodes,
            "CODE-1111\nCODE-2222".into(),
        );
        assert_eq!(data.entries.len(), 2);
        assert_eq!(data.entries[0].entry_type, EntryType::Login);
        assert_eq!(data.entries[1].entry_type, EntryType::RecoveryCodes);
    }
}
