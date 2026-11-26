use crate::vault::app_data_dir;
use bip39::{Language, Mnemonic};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

/// Converts the vault's 32-byte Data Encryption Key (DEK) into 24 zeroizing BIP-39 words.
pub fn dek_to_mnemonic_words(dek: &[u8; 32]) -> Result<Vec<Zeroizing<String>>, String> {
    let mnemonic = Mnemonic::from_entropy_in(Language::English, dek)
        .map_err(|e| format!("Failed to encode 24-word recovery key: {e}"))?;

    let mut words = Vec::with_capacity(24);
    for word in mnemonic.words() {
        words.push(Zeroizing::new(word.to_string()));
    }
    Ok(words)
}

/// Decodes a 24-word BIP-39 phrase back into the 32-byte Data Encryption Key (DEK).
pub fn mnemonic_phrase_to_dek(phrase: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let cleaned = phrase.trim();
    if cleaned.is_empty() {
        return Err("Enter your 24-word recovery phrase.".to_string());
    }

    let mnemonic = Mnemonic::parse_in_normalized(Language::English, cleaned)
        .map_err(|e| format!("Invalid 24-word recovery phrase: {e}"))?;

    let entropy = Zeroizing::new(mnemonic.to_entropy());
    if entropy.len() != 32 {
        return Err(format!(
            "Recovery phrase must be 24 words (32 bytes), got {} bytes.",
            entropy.len()
        ));
    }

    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&entropy);
    Ok(dek)
}

/// Returns a sensible default path for saving the printable HTML recovery sheet.
pub fn default_recovery_html_path() -> PathBuf {
    let folder = dirs::desktop_dir().unwrap_or_else(app_data_dir);
    folder.join("openkey-recovery-kit.html")
}

/// Builds a clean, printer-friendly HTML page containing the 24 numbered recovery words.
pub fn build_printable_html(words: &[Zeroizing<String>]) -> Zeroizing<String> {
    let mut grid_items = Zeroizing::new(String::new());
    for (idx, word) in words.iter().enumerate() {
        let number = idx + 1;
        let line = Zeroizing::new(format!(
            "      <div class=\"word-box\"><span class=\"num\">{number:02}.</span> <span class=\"word\">{}</span></div>\n",
            word.as_str()
        ));
        grid_items.push_str(&line);
    }

    Zeroizing::new(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>OpenKey Emergency Recovery Kit</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      color: #111;
      max-width: 760px;
      margin: 32px auto;
      padding: 0 20px;
      line-height: 1.5;
    }}
    h1 {{ margin-bottom: 4px; }}
    .warning {{
      border: 2px solid #b91c1c;
      background: #fef2f2;
      padding: 12px 16px;
      margin: 16px 0 24px 0;
      border-radius: 6px;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 10px;
      margin: 20px 0 28px 0;
    }}
    .word-box {{
      border: 1px solid #444;
      border-radius: 4px;
      padding: 8px 10px;
      font-family: Consolas, "Courier New", monospace;
      font-size: 15px;
    }}
    .num {{ color: #555; font-weight: bold; }}
    .word {{ font-weight: bold; }}
    ol {{ padding-left: 20px; }}
    @media print {{
      body {{ margin: 12px; }}
    }}
  </style>
</head>
<body>
  <h1>OpenKey Emergency Recovery Kit</h1>
  <p>Store this printed sheet in a locked physical safe. <strong>Delete this HTML file from your computer immediately after printing.</strong></p>

  <div class="warning">
    <strong>CRITICAL SECURITY WARNING:</strong> Anyone who has these 24 words AND your
    <code>vault.ivlt</code> file can decrypt your vault without your Master Password or YubiKey.
    Never upload this file to cloud storage, email, or chat apps.
  </div>

  <h2>24-Word Paper Recovery Key</h2>
  <div class="grid">
{}  </div>

  <h2>How to Recover Your Vault</h2>
  <ol>
    <li>Open <strong>OpenKey</strong> with your <code>vault.ivlt</code> file in place.</li>
    <li>On the Lock Screen, click <strong>Recover with 24-Word Key</strong>.</li>
    <li>Type all 24 words above in order, separated by spaces.</li>
    <li>Once unlocked, immediately set a new Master Password (and optionally bind a new YubiKey).</li>
  </ol>
</body>
</html>
"#,
        grid_items.as_str()
    ))
}

/// Writes the printable HTML recovery sheet to `path` (owner-only `0600` on Unix).
/// Refuses to overwrite a symlink to prevent symlink redirection attacks.
pub fn export_printable_html(path: &Path, dek: &[u8; 32]) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err("Refusing to write Recovery Kit to a symbolic link.".to_string());
    }

    let words = dek_to_mnemonic_words(dek)?;
    let html = build_printable_html(&words);

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let mut file = opts
        .open(path)
        .map_err(|e| format!("Failed to create recovery HTML: {e}"))?;
    file.write_all(html.as_bytes())
        .map_err(|e| format!("Failed to write recovery HTML: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("Failed to flush recovery HTML: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip39_roundtrip_and_invalid_phrase_rejected() {
        let dek = [0x42u8; 32];
        let words = dek_to_mnemonic_words(&dek).unwrap();
        assert_eq!(words.len(), 24);

        let phrase: String = words
            .iter()
            .map(|w| w.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let decoded = mnemonic_phrase_to_dek(&phrase).unwrap();
        assert_eq!(decoded.as_slice(), &dek);

        assert!(mnemonic_phrase_to_dek("not a valid bip39 phrase").is_err());
    }

    #[test]
    fn printable_html_contains_all_24_words() {
        let dek = [0x17u8; 32];
        let words = dek_to_mnemonic_words(&dek).unwrap();
        let html = build_printable_html(&words);
        for word in &words {
            assert!(html.contains(word.as_str()));
        }
        assert!(html.contains("OpenKey Emergency Recovery Kit"));
    }
}
