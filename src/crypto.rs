use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const DEFAULT_M_COST_KIB: u32 = 65_536; // 64 MiB
pub const DEFAULT_T_COST: u32 = 3;
pub const DEFAULT_P_COST: u32 = 1;

pub const MIN_M_COST_KIB: u32 = 19_456; // 19 MiB
pub const MAX_M_COST_KIB: u32 = 1_048_576; // 1 GiB
pub const MAX_T_COST: u32 = 10;
pub const MAX_P_COST: u32 = 4;

// Preserved for v1 `.ivlt` vault format compatibility.
const KEK_INFO: &[u8] = b"ironvault kek v1";

pub fn fill_random(dest: &mut [u8]) -> Result<(), String> {
    getrandom::getrandom(dest).map_err(|e| format!("OS CSPRNG failure: {e}"))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn derive_kek(
    master_password: &str,
    yubikey_response: Option<&[u8]>,
    salt: &[u8; 32],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| format!("Invalid Argon2 params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut argon_out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(master_password.as_bytes(), salt, argon_out.as_mut())
        .map_err(|e| format!("Argon2 derivation failed: {e}"))?;

    // Domain-separated KEK derivation combining Argon2id output and YubiKey HMAC response
    let hk = Hkdf::<Sha256>::new(yubikey_response, argon_out.as_slice());
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(KEK_INFO, kek.as_mut())
        .map_err(|_| "HKDF expansion failed".to_string())?;

    Ok(kek)
}

pub fn encrypt_aead(
    key: &[u8; 32],
    nonce_bytes: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let nonce = XNonce::from_slice(nonce_bytes);
    cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| "AEAD encryption failed".to_string())
}

pub fn decrypt_aead(
    key: &[u8; 32],
    nonce_bytes: &[u8; 24],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let nonce = XNonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad })
        .map_err(|_| "Decryption failed: invalid credentials or corrupted vault".to_string())?;
    Ok(Zeroizing::new(plaintext))
}

pub fn generate_password(length: usize) -> Result<Zeroizing<String>, String> {
    const CHARSET: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{}";

    let mut password = Zeroizing::new(String::with_capacity(length));
    let mut byte = [0u8; 1];
    let max_valid = (256 / CHARSET.len()) * CHARSET.len();

    while password.len() < length {
        fill_random(&mut byte)?;
        if (byte[0] as usize) < max_valid {
            let idx = (byte[0] as usize) % CHARSET.len();
            password.push(CHARSET[idx] as char);
        }
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_roundtrip_and_aad_tamper_rejection() {
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 24];
        fill_random(&mut key).unwrap();
        fill_random(&mut nonce).unwrap();

        let aad = b"vault-header-v1";
        let secret = b"super-secret-payload";

        let ct = encrypt_aead(&key, &nonce, secret, aad).unwrap();
        let pt = decrypt_aead(&key, &nonce, &ct, aad).unwrap();
        assert_eq!(pt.as_slice(), secret);

        assert!(decrypt_aead(&key, &nonce, &ct, b"vault-header-v2").is_err());

        let mut tampered_ct = ct.clone();
        tampered_ct[0] ^= 0x01;
        assert!(decrypt_aead(&key, &nonce, &tampered_ct, aad).is_err());
    }

    #[test]
    fn kdf_changes_with_yubikey_response() {
        let salt = [7u8; 32];
        let k1 = derive_kek("master", None, &salt, MIN_M_COST_KIB, 1, 1).unwrap();
        let k2 = derive_kek("master", Some(&[0xAB; 20]), &salt, MIN_M_COST_KIB, 1, 1).unwrap();
        assert_ne!(k1.as_slice(), k2.as_slice());
    }
}
