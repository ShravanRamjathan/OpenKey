use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn resolve_ykman_path() -> Option<PathBuf> {
    // 1. Check trusted, admin/root-owned standard install locations FIRST to prevent
    //    PATH-hijacking by user-writable directories.
    #[cfg(windows)]
    let trusted_paths = [
        r"C:\Program Files\Yubico\YubiKey Manager\ykman.exe",
        r"C:\Program Files (x86)\Yubico\YubiKey Manager\ykman.exe",
    ];
    #[cfg(not(windows))]
    let trusted_paths = [
        "/usr/bin/ykman",
        "/usr/local/bin/ykman",
        "/opt/homebrew/bin/ykman",
    ];

    for path in trusted_paths {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    // 2. Fall back to absolute directories in PATH (skipping relative/current-dir entries).
    #[cfg(windows)]
    let binary_name = "ykman.exe";
    #[cfg(not(windows))]
    let binary_name = "ykman";

    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            if !dir.is_absolute() {
                continue;
            }
            let candidate = dir.join(binary_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

fn classify_ykman_error(slot: u8, stderr: &str) -> String {
    let trimmed = stderr.trim();
    let lower = trimmed.to_lowercase();

    if lower.contains("no yubikey")
        || lower.contains("no device")
        || lower.contains("failed to connect")
        || lower.contains("no smart card")
        || lower.contains("cannot open")
    {
        return "No YubiKey detected. Plug in your YubiKey and try again.".to_string();
    }

    if lower.contains("not configured")
        || lower.contains("not programmed")
        || lower.contains("challenge-response")
        || lower.contains("failed to calculate")
        || lower.contains("cannot be used")
        || lower.contains("empty")
    {
        return format!(
            "YubiKey Slot {slot} is not programmed for HMAC-SHA1 challenge-response. Configure it with `ykman otp chalresp --generate --touch {slot}`."
        );
    }

    if trimmed.is_empty() {
        format!("YubiKey operation failed on Slot {slot}.")
    } else {
        format!("YubiKey error (Slot {slot}): {trimmed}")
    }
}

/// Sends a 32-byte challenge to the specified YubiKey OTP slot (1 or 2) via `ykman` stdin.
/// Validates that the HMAC-SHA1 response is exactly 20 bytes.
pub fn challenge_response(slot: u8, challenge: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, String> {
    if slot != 1 && slot != 2 {
        return Err(format!("Invalid YubiKey OTP slot: {slot} (expected 1 or 2)"));
    }

    let ykman_path = resolve_ykman_path().ok_or_else(|| {
        "YubiKey Manager (ykman) is not installed or not found in PATH. Install it from Yubico or via your package manager.".to_string()
    })?;

    let challenge_hex = hex::encode(challenge);
    let slot_arg = slot.to_string();
    let mut cmd = Command::new(&ykman_path);
    cmd.args(["otp", "calculate", &slot_arg])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            "YubiKey Manager (ykman) is not installed or not found in PATH. Install it from Yubico or via your package manager.".to_string()
        } else {
            format!("Failed to launch YubiKey Manager (ykman): {e}")
        }
    })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(format!("{challenge_hex}\n").as_bytes())
            .map_err(|e| format!("Failed to send challenge to YubiKey: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("YubiKey operation failed: {e}"))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(classify_ykman_error(slot, &err));
    }

    let stdout = Zeroizing::new(String::from_utf8_lossy(&output.stdout).trim().to_string());
    let response_hex = stdout
        .lines()
        .last()
        .ok_or_else(|| format!("Empty response from YubiKey Slot {slot}"))?
        .trim();

    let raw_bytes = hex::decode(response_hex)
        .map_err(|_| format!("Invalid hex response from YubiKey Slot {slot}"))?;

    if raw_bytes.len() != 20 {
        return Err(format!(
            "Unexpected YubiKey HMAC-SHA1 length on Slot {slot}: expected 20 bytes, got {}",
            raw_bytes.len()
        ));
    }

    Ok(Zeroizing::new(raw_bytes))
}
