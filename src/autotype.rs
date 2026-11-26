use crate::crypto::fill_random;
use arboard::Clipboard;
#[cfg(target_os = "windows")]
use arboard::SetExtWindows;
use enigo::{Direction, Enigo, Key, Keyboard, Settings};
use std::thread;
use std::time::Duration;
use zeroize::Zeroizing;

/// Splits a secret string into small random chunks of 1 to 3 characters.
/// Every chunk is wrapped in `Zeroizing<String>` so unused chunks are wiped on early error.
pub fn split_into_random_chunks(secret: &str) -> Result<Vec<Zeroizing<String>>, String> {
    let chars: Vec<char> = secret.chars().collect();
    let mut chunks = Vec::new();
    let mut idx = 0;
    let mut rand_byte = [0u8; 1];

    while idx < chars.len() {
        fill_random(&mut rand_byte)?;
        // Choose a chunk length of 1, 2, or 3 characters
        let chunk_len = ((rand_byte[0] % 3) as usize) + 1;
        let end = (idx + chunk_len).min(chars.len());
        let chunk: String = chars[idx..end].iter().collect();
        chunks.push(Zeroizing::new(chunk));
        idx = end;
    }

    Ok(chunks)
}

/// Sends a password into the previously focused window using Two-Channel Auto-Type:
/// 1. Waits 300ms so the target window regains focus after OpenKey minimizes.
/// 2. Splits the password into small random chunks (1-3 chars).
/// 3. For each chunk, randomly chooses between:
///    - Channel A: typing directly via simulated keystrokes (`enigo`).
///    - Channel B: pasting via clipboard (`Ctrl+V` / `Cmd+V`), then immediately clearing it.
/// 4. Restores (without adding to Win+V history) or clears the clipboard when finished.
pub fn two_channel_autotype(secret: Zeroizing<String>) -> Result<(), String> {
    if secret.is_empty() {
        return Err("Nothing to auto-type: password is empty.".to_string());
    }

    // Give the OS 350ms to restore focus to the previous window after minimizing OpenKey.
    thread::sleep(Duration::from_millis(350));

    let chunks = split_into_random_chunks(&secret)?;
    let mut enigo =
        Enigo::new(&Settings::default()).map_err(|e| format!("Auto-Type init failed: {e}"))?;

    // Release common modifier keys in case the user just released Ctrl+Alt+P / Enter.
    let _ = enigo.key(Key::Control, Direction::Release);
    let _ = enigo.key(Key::Alt, Direction::Release);
    let _ = enigo.key(Key::Shift, Direction::Release);

    let mut clipboard = Clipboard::new().ok();

    // Save the user's previous clipboard text (if any) so we can restore it afterward.
    let previous_clipboard = clipboard
        .as_mut()
        .and_then(|cb| cb.get_text().ok())
        .map(Zeroizing::new);

    let mut coin = [0u8; 1];
    let mut send_error: Option<String> = None;

    for chunk in chunks {
        if let Err(e) = fill_random(&mut coin) {
            send_error = Some(e);
            break;
        }

        let use_clipboard = (coin[0] & 1) == 1 && clipboard.is_some();

        if use_clipboard {
            if let Some(ref mut cb) = clipboard {
                if let Err(e) = set_clipboard_excluded(cb, &chunk) {
                    send_error = Some(e);
                    break;
                }
                if let Err(e) = send_paste_shortcut(&mut enigo) {
                    let _ = cb.clear();
                    send_error = Some(e);
                    break;
                }
                // Brief pause so the target application reads the clipboard before we wipe it.
                thread::sleep(Duration::from_millis(40));
                let _ = cb.clear();
            }
        } else if let Err(e) = enigo.text(&chunk) {
            send_error = Some(format!("Auto-Type keystroke failed: {e}"));
            break;
        }

        // Small jitter between chunks
        thread::sleep(Duration::from_millis(15));
    }

    // Always restore (excluding from Win+V history) or completely clear the clipboard.
    if let Some(ref mut cb) = clipboard {
        if let Some(prev) = previous_clipboard {
            let _ = set_clipboard_excluded(cb, &prev);
        } else {
            let _ = cb.clear();
        }
    }

    if let Some(err) = send_error {
        return Err(err);
    }

    Ok(())
}

fn set_clipboard_excluded(cb: &mut Clipboard, text: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    let res = cb
        .set()
        .exclude_from_history()
        .text(text.to_string());

    #[cfg(not(target_os = "windows"))]
    let res = cb.set_text(text.to_string());

    res.map_err(|e| format!("Clipboard set failed during Auto-Type: {e}"))
}

fn send_paste_shortcut(enigo: &mut Enigo) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let modifier = Key::Meta;
    #[cfg(not(target_os = "macos"))]
    let modifier = Key::Control;

    enigo
        .key(modifier, Direction::Press)
        .map_err(|e| format!("Auto-Type modifier press failed: {e}"))?;
    let click_res = enigo.key(Key::Unicode('v'), Direction::Click);
    let release_res = enigo.key(modifier, Direction::Release);

    click_res.map_err(|e| format!("Auto-Type paste key failed: {e}"))?;
    release_res.map_err(|e| format!("Auto-Type modifier release failed: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_chunks_preserve_exact_secret() {
        let secret = "P@ssw0rd!_2026_🔐_é";
        let chunks = split_into_random_chunks(secret).unwrap();
        assert!(!chunks.is_empty());
        let joined: String = chunks.iter().map(|c| c.as_str()).collect();
        assert_eq!(joined, secret);
    }
}
