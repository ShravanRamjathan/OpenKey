#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod audit;
mod autotype;
mod crypto;
mod recovery;
mod security;
mod vault;
mod yubikey;

use arboard::Clipboard;
#[cfg(target_os = "windows")]
use arboard::SetExtWindows;
use audit::{
    HibpResult, LocalAuditReport, check_hibp_breaches, evaluate_password_strength, run_local_audit,
};
use eframe::egui;
use global_hotkey::hotkey::{Code, HotKey, Modifiers};
use global_hotkey::{GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState};
use recovery::{
    default_recovery_html_path, dek_to_mnemonic_words, export_printable_html,
    mnemonic_phrase_to_dek,
};
use security::SecurityMonitor;
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use vault::{
    COMMON_SITES, EntryType, UnlockedVault, app_data_dir, create_new_vault, parse_quick_entry,
    peek_header, save_vault_fast, save_vault_rekey, unlock_vault, unlock_vault_with_dek,
};
use zeroize::{Zeroize, Zeroizing};

const IDLE_LOCK_SECONDS: u64 = 180;
const CLIPBOARD_CLEAR_SECONDS: u64 = 20;
const MAX_CONTENT_WIDTH: f32 = 900.0;

#[derive(PartialEq)]
enum Tab {
    Vault,
    AddEntry,
    Audit,
    RecoveryKit,
    Alerts,
}

enum WorkerEvent {
    Unlocked(Result<UnlockedVault, String>),
    Created(Result<UnlockedVault, String>),
    Recovered(Result<UnlockedVault, String>),
    Rekeyed(UnlockedVault, Result<(), String>),
    HibpChecked(Result<Vec<HibpResult>, String>),
    AutoTypeDone(Result<(), String>),
}

struct PendingEdit {
    index: usize,
    entry_type: EntryType,
    site: String,
    username: String,
    password: Zeroizing<String>,
    notes: Zeroizing<String>,
}

struct OpenKeyApp {
    vault_path: PathBuf,
    vault_exists: bool,
    cached_needs_yubikey: bool,
    cached_yubikey_slot: u8,
    unlocked: Option<UnlockedVault>,

    // Lock screen & recovery state
    master_input: String,
    use_yubikey_on_create: bool,
    yubikey_slot_on_create: u8,
    recovery_mode: bool,
    recovery_phrase_input: String,
    needs_recovery_rekey: bool,
    rekey_password_input: String,
    rekey_use_yubikey: bool,
    rekey_yubikey_slot: u8,

    // Background worker state
    busy: bool,
    hibp_busy: bool,
    worker_rx: Option<mpsc::Receiver<WorkerEvent>>,
    hibp_rx: Option<mpsc::Receiver<WorkerEvent>>,
    autotype_rx: Option<mpsc::Receiver<WorkerEvent>>,
    status_message: String,

    // Vault & search state
    search_query: String,
    focus_search_next_frame: bool,
    revealed_index: Option<usize>,
    revealed_notes_index: Option<usize>,

    // Add entry state
    quick_add_input: String,
    new_entry_type: EntryType,
    new_site: String,
    new_user: String,
    new_pass: String,
    new_notes: String,

    // Edit entry state
    editing_index: Option<usize>,
    edit_entry_type: EntryType,
    edit_site: String,
    edit_user: String,
    edit_pass: String,
    edit_notes: String,
    edit_show_pass: bool,

    // Cached Audit & Recovery Kit state
    cached_audit: Option<LocalAuditReport>,
    hibp_results: Option<Vec<HibpResult>>,
    cached_recovery_words: Option<Vec<Zeroizing<String>>>,
    recovery_export_path: String,

    // App chrome, hotkey, security monitor, clipboard
    active_tab: Tab,
    last_activity: Instant,
    monitor: SecurityMonitor,
    clipboard: Option<Clipboard>,
    last_copied_hash: Option<String>,
    _hotkey_manager: Option<GlobalHotKeyManager>,
    quick_search_hotkey_id: Option<u32>,
}

impl Drop for OpenKeyApp {
    fn drop(&mut self) {
        self.clear_clipboard_if_ours();
        self.master_input.zeroize();
        self.recovery_phrase_input.zeroize();
        self.rekey_password_input.zeroize();
        self.new_pass.zeroize();
        self.new_notes.zeroize();
        self.quick_add_input.zeroize();
        self.edit_site.zeroize();
        self.edit_user.zeroize();
        self.edit_pass.zeroize();
        self.edit_notes.zeroize();
        self.cached_recovery_words = None;
    }
}

impl OpenKeyApp {
    fn new() -> Self {
        let data_dir = app_data_dir();
        let vault_path = data_dir.join("vault.ivlt");
        let alert_log_path = data_dir.join("security_alerts.log");

        let vault_exists = vault_path.exists();
        let (cached_needs_yubikey, cached_yubikey_slot) = if vault_exists {
            peek_header(&vault_path)
                .map(|h| (h.use_yubikey, h.yubikey_slot))
                .unwrap_or((false, 2))
        } else {
            (false, 2)
        };

        let monitor = SecurityMonitor::new(&vault_path, alert_log_path);

        // Register global Ctrl+Alt+P shortcut (fail gracefully on Wayland or restricted sessions)
        let mut status_message = String::new();
        let mut hotkey_manager = None;
        let mut quick_search_hotkey_id = None;

        match GlobalHotKeyManager::new() {
            Ok(manager) => {
                let hotkey = HotKey::new(Some(Modifiers::CONTROL | Modifiers::ALT), Code::KeyP);
                match manager.register(hotkey) {
                    Ok(()) => {
                        quick_search_hotkey_id = Some(hotkey.id());
                        hotkey_manager = Some(manager);
                    }
                    Err(e) => {
                        status_message =
                            format!("Note: Global shortcut Ctrl+Alt+P unavailable ({e}).");
                    }
                }
            }
            Err(e) => {
                status_message = format!("Note: Global shortcut Ctrl+Alt+P unavailable ({e}).");
            }
        }

        let recovery_export_path = default_recovery_html_path().to_string_lossy().to_string();

        Self {
            vault_path,
            vault_exists,
            cached_needs_yubikey,
            cached_yubikey_slot,
            unlocked: None,
            master_input: String::new(),
            use_yubikey_on_create: true,
            yubikey_slot_on_create: 2,
            recovery_mode: false,
            recovery_phrase_input: String::new(),
            needs_recovery_rekey: false,
            rekey_password_input: String::new(),
            rekey_use_yubikey: false,
            rekey_yubikey_slot: 2,
            busy: false,
            hibp_busy: false,
            worker_rx: None,
            hibp_rx: None,
            autotype_rx: None,
            status_message,
            search_query: String::new(),
            focus_search_next_frame: false,
            revealed_index: None,
            revealed_notes_index: None,
            quick_add_input: String::new(),
            new_entry_type: EntryType::Login,
            new_site: String::new(),
            new_user: String::new(),
            new_pass: String::new(),
            new_notes: String::new(),
            editing_index: None,
            edit_entry_type: EntryType::Login,
            edit_site: String::new(),
            edit_user: String::new(),
            edit_pass: String::new(),
            edit_notes: String::new(),
            edit_show_pass: false,
            cached_audit: None,
            hibp_results: None,
            cached_recovery_words: None,
            recovery_export_path,
            active_tab: Tab::Vault,
            last_activity: Instant::now(),
            monitor,
            clipboard: Clipboard::new().ok(),
            last_copied_hash: None,
            _hotkey_manager: hotkey_manager,
            quick_search_hotkey_id,
        }
    }

    /// Clears the OS clipboard immediately if it still holds the last secret OpenKey copied.
    fn clear_clipboard_if_ours(&mut self) {
        let Some(expected_hash) = self.last_copied_hash.take() else {
            return;
        };
        if let Some(ref mut cb) = self.clipboard
            && let Ok(current) = cb.get_text()
            && crypto::sha256_hex(current.as_bytes()) == expected_hash
        {
            let _ = cb.clear();
        }
    }

    fn clear_edit_state(&mut self) {
        self.editing_index = None;
        self.edit_entry_type = EntryType::Login;
        self.edit_site.zeroize();
        self.edit_user.zeroize();
        self.edit_pass.zeroize();
        self.edit_notes.zeroize();
        self.edit_show_pass = false;
    }

    fn lock_vault(&mut self) {
        self.clear_clipboard_if_ours();
        self.unlocked = None;
        self.master_input.zeroize();
        self.recovery_phrase_input.zeroize();
        self.rekey_password_input.zeroize();
        self.new_pass.zeroize();
        self.new_notes.zeroize();
        self.quick_add_input.zeroize();
        self.revealed_index = None;
        self.revealed_notes_index = None;
        self.cached_recovery_words = None;
        self.needs_recovery_rekey = false;
        self.recovery_mode = false;
        self.cached_audit = None;
        self.hibp_results = None;
        self.clear_edit_state();
        self.status_message = "Vault locked and secrets wiped from memory.".to_string();
    }

    fn persist_changes(&mut self) {
        // Invalidate cached audit report whenever vault entries change.
        self.cached_audit = None;

        let Some(ref vault) = self.unlocked else {
            return;
        };
        let result = save_vault_fast(&self.vault_path, vault, |hash| {
            self.monitor.register_expected_hash(hash);
        });
        match result {
            Ok(()) => self.status_message = "Vault saved securely.".to_string(),
            Err(e) => self.status_message = format!("Save failed: {e}"),
        }
    }

    fn copy_with_auto_clear(&mut self, secret: &str) {
        if self.clipboard.is_none() {
            self.clipboard = Clipboard::new().ok();
        }

        let Some(ref mut cb) = self.clipboard else {
            self.status_message = "Clipboard unavailable.".to_string();
            return;
        };

        #[cfg(target_os = "windows")]
        let set_res = cb
            .set()
            // Exclude secret from Windows Win+V clipboard history.
            .exclude_from_history()
            .text(secret.to_string());

        #[cfg(not(target_os = "windows"))]
        let set_res = cb.set_text(secret.to_string());

        match set_res {
            Ok(()) => {
                let secret_hash = crypto::sha256_hex(secret.as_bytes());
                self.last_copied_hash = Some(secret_hash.clone());
                self.status_message =
                    format!("Copied. Clipboard will auto-clear in {CLIPBOARD_CLEAR_SECONDS}s.");
                thread::spawn(move || {
                    thread::sleep(Duration::from_secs(CLIPBOARD_CLEAR_SECONDS));
                    if let Ok(mut bg_cb) = Clipboard::new()
                        && let Ok(current) = bg_cb.get_text()
                        && crypto::sha256_hex(current.as_bytes()) == secret_hash
                    {
                        let _ = bg_cb.clear();
                    }
                });
            }
            Err(e) => self.status_message = format!("Clipboard error: {e}"),
        }
    }

    fn trigger_autotype(&mut self, ctx: &egui::Context, secret: Zeroizing<String>) {
        // Minimize OpenKey immediately so the previous application regains focus.
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));

        let (tx, rx) = mpsc::channel();
        self.autotype_rx = Some(rx);
        self.status_message = "Two-Channel Auto-Type running...".to_string();

        thread::spawn(move || {
            let res = autotype::two_channel_autotype(secret);
            let _ = tx.send(WorkerEvent::AutoTypeDone(res));
        });
    }

    fn start_unlock(&mut self) {
        if self.monitor.is_locked_out().is_some() {
            return;
        }
        self.monitor.record_unlock_started();

        let path = self.vault_path.clone();
        let password = Zeroizing::new(self.master_input.clone());
        self.master_input.zeroize();

        let (tx, rx) = mpsc::channel();
        self.worker_rx = Some(rx);
        self.busy = true;
        self.status_message = if self.cached_needs_yubikey {
            format!(
                "Touch your YubiKey (Slot {}) and wait for Argon2...",
                self.cached_yubikey_slot
            )
        } else {
            "Unlocking vault...".to_string()
        };

        thread::spawn(move || {
            let res = unlock_vault(&path, &password, yubikey::challenge_response);
            let _ = tx.send(WorkerEvent::Unlocked(res));
        });
    }

    fn start_create(&mut self) {
        let path = self.vault_path.clone();
        let password = Zeroizing::new(self.master_input.clone());
        let use_yk = self.use_yubikey_on_create;
        let slot = self.yubikey_slot_on_create;
        let hash_ref = Arc::clone(&self.monitor.expected_vault_hash);
        self.master_input.zeroize();

        let (tx, rx) = mpsc::channel();
        self.worker_rx = Some(rx);
        self.busy = true;
        self.status_message = if use_yk {
            format!("Touch your YubiKey (Slot {slot}) to bind new vault...")
        } else {
            "Creating vault...".to_string()
        };

        thread::spawn(move || {
            let res = create_new_vault(
                &path,
                &password,
                use_yk,
                slot,
                yubikey::challenge_response,
                |hash| {
                    if let Ok(mut guard) = hash_ref.lock() {
                        *guard = Some(hash);
                    }
                },
            );
            let _ = tx.send(WorkerEvent::Created(res));
        });
    }

    fn start_recovery_unlock(&mut self) {
        if self.monitor.is_locked_out().is_some() {
            return;
        }
        self.monitor.record_unlock_started();

        let path = self.vault_path.clone();
        let phrase = Zeroizing::new(self.recovery_phrase_input.clone());
        self.recovery_phrase_input.zeroize();

        let (tx, rx) = mpsc::channel();
        self.worker_rx = Some(rx);
        self.busy = true;
        self.status_message = "Decrypting vault with 24-word recovery key...".to_string();

        thread::spawn(move || {
            let res = mnemonic_phrase_to_dek(&phrase)
                .and_then(|dek| unlock_vault_with_dek(&path, dek));
            let _ = tx.send(WorkerEvent::Recovered(res));
        });
    }

    fn start_recovery_rekey(&mut self) {
        let Some(mut vault) = self.unlocked.take() else {
            return;
        };
        let path = self.vault_path.clone();
        let new_password = Zeroizing::new(self.rekey_password_input.clone());
        self.rekey_password_input.zeroize();

        let prev_use_yk = vault.use_yubikey;
        let prev_slot = vault.yubikey_slot;
        vault.use_yubikey = self.rekey_use_yubikey;
        vault.yubikey_slot = self.rekey_yubikey_slot;

        let hash_ref = Arc::clone(&self.monitor.expected_vault_hash);
        let (tx, rx) = mpsc::channel();
        self.worker_rx = Some(rx);
        self.busy = true;
        self.status_message = if vault.use_yubikey {
            format!(
                "Touch your YubiKey (Slot {}) to re-key recovered vault...",
                vault.yubikey_slot
            )
        } else {
            "Re-keying recovered vault with new master password...".to_string()
        };

        thread::spawn(move || {
            let res = save_vault_rekey(
                &path,
                &mut vault,
                &new_password,
                yubikey::challenge_response,
                |hash| {
                    if let Ok(mut guard) = hash_ref.lock() {
                        *guard = Some(hash);
                    }
                },
            );
            if res.is_err() {
                vault.use_yubikey = prev_use_yk;
                vault.yubikey_slot = prev_slot;
            }
            // Always return the vault so a failed re-key never drops it from memory.
            let _ = tx.send(WorkerEvent::Rekeyed(vault, res));
        });
    }

    fn start_hibp_check(&mut self) {
        let Some(ref vault) = self.unlocked else {
            return;
        };

        let mut items: Vec<(String, Zeroizing<String>)> = Vec::new();
        for entry in &vault.data.entries {
            if entry.password.is_empty() {
                continue;
            }
            let label = if entry.username.is_empty() {
                entry.site.clone()
            } else {
                format!("{} ({})", entry.site, entry.username)
            };
            items.push((label, Zeroizing::new(entry.password.clone())));
        }

        if items.is_empty() {
            self.hibp_results = Some(Vec::new());
            self.status_message = "No passwords to check.".to_string();
            return;
        }

        let (tx, rx) = mpsc::channel();
        self.hibp_rx = Some(rx);
        self.hibp_busy = true;
        self.status_message =
            "Checking password prefixes against Have I Been Pwned (k-Anonymity)...".to_string();

        thread::spawn(move || {
            let res = check_hibp_breaches(items);
            let _ = tx.send(WorkerEvent::HibpChecked(res));
        });
    }

    fn poll_workers(&mut self) {
        if let Some(ref rx) = self.worker_rx
            && let Ok(event) = rx.try_recv()
        {
            self.busy = false;
            self.worker_rx = None;
            match event {
                WorkerEvent::Unlocked(Ok(v)) => {
                    self.monitor.record_successful_unlock();
                    self.cached_needs_yubikey = v.use_yubikey;
                    self.cached_yubikey_slot = v.yubikey_slot;
                    self.cached_audit = None;
                    self.unlocked = Some(v);
                    self.last_activity = Instant::now();
                    self.status_message = "Vault unlocked.".into();
                }
                WorkerEvent::Unlocked(Err(e)) => {
                    self.monitor.record_failed_unlock();
                    self.status_message = e;
                }
                WorkerEvent::Created(Ok(v)) => {
                    self.vault_exists = true;
                    self.cached_needs_yubikey = v.use_yubikey;
                    self.cached_yubikey_slot = v.yubikey_slot;
                    self.cached_audit = None;
                    self.unlocked = Some(v);
                    self.last_activity = Instant::now();
                    self.status_message = "New vault created.".into();
                }
                WorkerEvent::Created(Err(e)) => {
                    self.status_message = e;
                }
                WorkerEvent::Recovered(Ok(v)) => {
                    self.monitor.record_successful_unlock();
                    self.recovery_mode = false;
                    self.needs_recovery_rekey = true;
                    self.rekey_use_yubikey = v.use_yubikey;
                    self.rekey_yubikey_slot = v.yubikey_slot;
                    self.cached_audit = None;
                    self.unlocked = Some(v);
                    self.last_activity = Instant::now();
                    self.status_message =
                        "Vault decrypted with 24-word key! Set a new master password now.".into();
                }
                WorkerEvent::Recovered(Err(e)) => {
                    self.monitor.record_failed_unlock();
                    self.status_message = e;
                }
                WorkerEvent::Rekeyed(v, Ok(())) => {
                    self.cached_needs_yubikey = v.use_yubikey;
                    self.cached_yubikey_slot = v.yubikey_slot;
                    self.needs_recovery_rekey = false;
                    self.unlocked = Some(v);
                    self.last_activity = Instant::now();
                    self.status_message =
                        "Vault re-keyed with new credentials and unlocked.".into();
                }
                WorkerEvent::Rekeyed(v, Err(e)) => {
                    // Restore the unlocked vault so the user can fix the issue and retry immediately.
                    self.unlocked = Some(v);
                    self.needs_recovery_rekey = true;
                    self.last_activity = Instant::now();
                    self.status_message = format!("Re-key failed (please retry): {e}");
                }
                _ => {}
            }
        }

        if let Some(ref rx) = self.hibp_rx
            && let Ok(WorkerEvent::HibpChecked(res)) = rx.try_recv()
        {
            self.hibp_busy = false;
            self.hibp_rx = None;
            match res {
                Ok(results) => {
                    let breached_count = results.iter().filter(|r| r.breach_count > 0).count();
                    self.hibp_results = Some(results);
                    self.status_message = if breached_count == 0 {
                        "HIBP check complete: all checked passwords are clean.".to_string()
                    } else {
                        format!(
                            "HIBP check complete: {breached_count} breached password(s) found!"
                        )
                    };
                }
                Err(e) => {
                    self.status_message = e;
                }
            }
        }

        if let Some(ref rx) = self.autotype_rx
            && let Ok(WorkerEvent::AutoTypeDone(res)) = rx.try_recv()
        {
            self.autotype_rx = None;
            match res {
                Ok(()) => {
                    self.status_message = "Two-Channel Auto-Type complete.".to_string();
                }
                Err(e) => {
                    self.status_message = e;
                }
            }
        }
    }

    fn poll_global_hotkey(&mut self, ctx: &egui::Context) {
        let Some(target_id) = self.quick_search_hotkey_id else {
            return;
        };

        while let Ok(event) = GlobalHotKeyEvent::receiver().try_recv() {
            if event.id == target_id && event.state == HotKeyState::Pressed {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                if self.unlocked.is_some() && !self.needs_recovery_rekey {
                    self.active_tab = Tab::Vault;
                    self.focus_search_next_frame = true;
                    self.last_activity = Instant::now();
                }
                ctx.request_repaint();
            }
        }
    }

    fn draw_lock_screen(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("OpenKey");
        ui.separator();

        if let Some(secs) = self.monitor.is_locked_out() {
            ui.colored_label(
                egui::Color32::RED,
                format!("Too many failed attempts. Locked out for {secs}s."),
            );
            ctx.request_repaint_after(Duration::from_secs(1));
            return;
        }

        if self.busy {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(&self.status_message);
            });
            ctx.request_repaint_after(Duration::from_millis(50));
            return;
        }

        if self.vault_exists && self.recovery_mode {
            ui.strong("Recover Vault with 24-Word Paper Key");
            ui.label(
                "Enter all 24 words from your Emergency Recovery Kit, separated by spaces:",
            );
            ui.add_space(6.0);
            ui.add(
                egui::TextEdit::multiline(&mut self.recovery_phrase_input)
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .hint_text("word1 word2 word3 ... word24"),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Unlock with 24-Word Key").clicked() {
                    self.start_recovery_unlock();
                }
                if ui.button("Back to Normal Unlock").clicked() {
                    self.recovery_phrase_input.zeroize();
                    self.recovery_mode = false;
                }
            });
        } else if self.vault_exists {
            ui.label(if self.cached_needs_yubikey {
                format!(
                    "Unlock existing vault (Master Password + YubiKey Slot {} required)",
                    self.cached_yubikey_slot
                )
            } else {
                "Unlock existing vault (Master Password)".to_string()
            });

            ui.add_space(8.0);
            let mut submit = false;
            ui.horizontal(|ui| {
                ui.label("Master Password:");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Unlock").clicked() {
                        submit = true;
                    }
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.master_input)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit = true;
                    }
                });
            });

            if submit {
                if self.master_input.len() < 8 {
                    self.status_message =
                        "Use at least 8 characters for the master password.".into();
                } else {
                    self.start_unlock();
                }
            }

            ui.add_space(12.0);
            if ui.button("Recover with 24-Word Key").clicked() {
                self.master_input.zeroize();
                self.recovery_mode = true;
            }
        } else {
            ui.label("No vault found. Create a new encrypted vault:");
            ui.checkbox(
                &mut self.use_yubikey_on_create,
                "Bind to YubiKey (HMAC-SHA1 Challenge-Response)",
            );
            if self.use_yubikey_on_create {
                ui.horizontal(|ui| {
                    ui.label("YubiKey OTP Slot:");
                    ui.radio_value(
                        &mut self.yubikey_slot_on_create,
                        2,
                        "Slot 2 (Recommended)",
                    );
                    ui.radio_value(&mut self.yubikey_slot_on_create, 1, "Slot 1");
                });
            }

            ui.add_space(8.0);
            let mut submit = false;
            ui.horizontal(|ui| {
                ui.label("Master Password:");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Create Vault").clicked() {
                        submit = true;
                    }
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.master_input)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit = true;
                    }
                });
            });

            draw_strength_meter(ui, &self.master_input, "", "");

            if submit {
                if self.master_input.len() < 8 {
                    self.status_message =
                        "Use at least 8 characters for the master password.".into();
                } else {
                    self.start_create();
                }
            }
        }

        ui.add_space(10.0);
        if !self.status_message.is_empty() {
            ui.colored_label(egui::Color32::YELLOW, &self.status_message);
        }
    }

    fn draw_recovery_rekey_screen(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("OpenKey — Set New Master Credentials");
        ui.separator();

        if self.busy {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(&self.status_message);
            });
            ctx.request_repaint_after(Duration::from_millis(50));
            return;
        }

        ui.label(
            "Your vault was unlocked using your 24-word Emergency Recovery Key. \
             Set a new Master Password (and optionally bind a new YubiKey) to re-secure vault.ivlt.",
        );
        ui.add_space(8.0);

        ui.checkbox(
            &mut self.rekey_use_yubikey,
            "Bind to YubiKey (HMAC-SHA1 Challenge-Response)",
        );
        if self.rekey_use_yubikey {
            ui.horizontal(|ui| {
                ui.label("YubiKey OTP Slot:");
                ui.radio_value(&mut self.rekey_yubikey_slot, 2, "Slot 2 (Recommended)");
                ui.radio_value(&mut self.rekey_yubikey_slot, 1, "Slot 1");
            });
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("New Master Password:");
            ui.add(
                egui::TextEdit::singleline(&mut self.rekey_password_input)
                    .password(true)
                    .desired_width(f32::INFINITY),
            );
        });

        draw_strength_meter(ui, &self.rekey_password_input, "", "");

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Save New Master Password").clicked() {
                if self.rekey_password_input.len() < 8 {
                    self.status_message =
                        "Use at least 8 characters for the new master password.".into();
                } else {
                    self.start_recovery_rekey();
                }
            }
            if ui.button("Skip for Now (Open Vault)").clicked() {
                self.rekey_password_input.zeroize();
                self.needs_recovery_rekey = false;
            }
        });

        ui.add_space(10.0);
        if !self.status_message.is_empty() {
            ui.colored_label(egui::Color32::YELLOW, &self.status_message);
        }
    }

    fn draw_main_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let alert_count = self.monitor.alerts.lock().map(|a| a.len()).unwrap_or(0);

        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.active_tab, Tab::Vault, "Vault");
            ui.selectable_value(&mut self.active_tab, Tab::AddEntry, "Add Password");
            ui.selectable_value(&mut self.active_tab, Tab::Audit, "Audit");
            ui.selectable_value(&mut self.active_tab, Tab::RecoveryKit, "Recovery Kit");
            let alert_label = if alert_count > 0 {
                format!("Security Alerts ({alert_count})")
            } else {
                "Security Alerts".to_string()
            };
            ui.selectable_value(&mut self.active_tab, Tab::Alerts, alert_label);

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Lock Now").clicked() {
                    self.lock_vault();
                }
            });
        });

        ui.separator();

        match self.active_tab {
            Tab::Vault => self.draw_vault_tab(ui, ctx),
            Tab::AddEntry => self.draw_add_tab(ui),
            Tab::Audit => self.draw_audit_tab(ui, ctx),
            Tab::RecoveryKit => self.draw_recovery_kit_tab(ui),
            Tab::Alerts => self.draw_alerts_tab(ui),
        }

        if !self.status_message.is_empty() {
            ui.separator();
            ui.label(&self.status_message);
        }
    }

    fn draw_vault_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut search_enter_pressed = false;
        ui.horizontal(|ui| {
            ui.label("Search:");
            let search_resp = ui.add(
                egui::TextEdit::singleline(&mut self.search_query)
                    .hint_text(
                        "Filter entries... (Enter to Auto-Type top match, Ctrl+Alt+P anywhere)",
                    )
                    .desired_width(f32::INFINITY),
            );
            if self.focus_search_next_frame {
                search_resp.request_focus();
                self.focus_search_next_frame = false;
            }
            if search_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                search_enter_pressed = true;
            }
        });
        ui.add_space(6.0);

        let mut copy_secret: Option<Zeroizing<String>> = None;
        let mut autotype_secret: Option<Zeroizing<String>> = None;
        let mut delete_index: Option<usize> = None;
        let mut pending_edit: Option<PendingEdit> = None;
        let mut save_edit = false;
        let mut cancel_edit = false;

        if let Some(ref vault) = self.unlocked {
            let query = self.search_query.to_lowercase();

            // If user pressed Enter in the search box, auto-type the top matching entry.
            if search_enter_pressed {
                for entry in &vault.data.entries {
                    let matches = query.is_empty()
                        || entry.site.to_lowercase().contains(&query)
                        || entry.username.to_lowercase().contains(&query);
                    if matches && !entry.password.is_empty() {
                        autotype_secret = Some(Zeroizing::new(entry.password.clone()));
                        break;
                    }
                }
            }

            egui::ScrollArea::vertical().show(ui, |ui| {
                for (idx, entry) in vault.data.entries.iter().enumerate() {
                    if !query.is_empty()
                        && !entry.site.to_lowercase().contains(&query)
                        && !entry.username.to_lowercase().contains(&query)
                    {
                        continue;
                    }

                    ui.group(|ui| {
                        ui.set_width(ui.available_width());

                        if self.editing_index == Some(idx) {
                            ui.strong(format!("Editing: {}", entry.site));
                            ui.add_space(4.0);

                            ui.horizontal(|ui| {
                                ui.label("Type:");
                                ui.radio_value(
                                    &mut self.edit_entry_type,
                                    EntryType::Login,
                                    EntryType::Login.label(),
                                );
                                ui.radio_value(
                                    &mut self.edit_entry_type,
                                    EntryType::SecureNote,
                                    EntryType::SecureNote.label(),
                                );
                                ui.radio_value(
                                    &mut self.edit_entry_type,
                                    EntryType::RecoveryCodes,
                                    EntryType::RecoveryCodes.label(),
                                );
                            });

                            egui::Grid::new(format!("edit_entry_grid_{idx}"))
                                .num_columns(2)
                                .spacing([12.0, 6.0])
                                .show(ui, |ui| {
                                    ui.label("Site / Title:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.edit_site)
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.end_row();

                                    ui.label("Username:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.edit_user)
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.end_row();

                                    ui.label("Password:");
                                    ui.horizontal(|ui| {
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui.button("Generate 24-char").clicked()
                                                    && let Ok(generated) =
                                                        crypto::generate_password(24)
                                                {
                                                    self.edit_pass.zeroize();
                                                    self.edit_pass = generated.to_string();
                                                }
                                                if ui
                                                    .button(if self.edit_show_pass {
                                                        "Hide"
                                                    } else {
                                                        "Show"
                                                    })
                                                    .clicked()
                                                {
                                                    self.edit_show_pass = !self.edit_show_pass;
                                                }
                                                ui.add(
                                                    egui::TextEdit::singleline(&mut self.edit_pass)
                                                        .password(!self.edit_show_pass)
                                                        .desired_width(f32::INFINITY),
                                                );
                                            },
                                        );
                                    });
                                    ui.end_row();

                                    ui.label("Notes:");
                                    ui.add(
                                        egui::TextEdit::multiline(&mut self.edit_notes)
                                            .desired_rows(3)
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.end_row();
                                });

                            draw_strength_meter(
                                ui,
                                &self.edit_pass,
                                &self.edit_site,
                                &self.edit_user,
                            );

                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                if ui.button("Save").clicked() {
                                    save_edit = true;
                                }
                                if ui.button("Cancel").clicked() {
                                    cancel_edit = true;
                                }
                            });
                        } else {
                            ui.horizontal(|ui| {
                                ui.strong(&entry.site);
                                if entry.entry_type != EntryType::Login {
                                    ui.colored_label(
                                        egui::Color32::LIGHT_BLUE,
                                        format!("[{}]", entry.entry_type.label()),
                                    );
                                }
                                if !entry.username.is_empty() {
                                    ui.label(format!("({})", entry.username));
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.small(format!("Updated: {}", entry.updated_at));
                                    },
                                );
                            });

                            ui.horizontal(|ui| {
                                if !entry.password.is_empty() {
                                    let is_shown = self.revealed_index == Some(idx);
                                    if is_shown {
                                        ui.monospace(&entry.password);
                                    } else {
                                        ui.monospace("••••••••••••••••");
                                    }

                                    if ui.button(if is_shown { "Hide" } else { "Show" }).clicked() {
                                        self.revealed_index =
                                            if is_shown { None } else { Some(idx) };
                                    }
                                    if ui.button("Copy").clicked() {
                                        copy_secret = Some(Zeroizing::new(entry.password.clone()));
                                    }
                                    if entry.entry_type == EntryType::Login
                                        && ui.button("Auto-Type").clicked()
                                    {
                                        autotype_secret =
                                            Some(Zeroizing::new(entry.password.clone()));
                                    }
                                }

                                if ui.button("Edit").clicked() {
                                    pending_edit = Some(PendingEdit {
                                        index: idx,
                                        entry_type: entry.entry_type,
                                        site: entry.site.clone(),
                                        username: entry.username.clone(),
                                        password: Zeroizing::new(entry.password.clone()),
                                        notes: Zeroizing::new(entry.notes.clone()),
                                    });
                                }
                                if ui.button("Delete").clicked() {
                                    delete_index = Some(idx);
                                }
                            });

                            if !entry.notes.is_empty() {
                                let notes_shown = self.revealed_notes_index == Some(idx);
                                ui.horizontal(|ui| {
                                    ui.small("Notes:");
                                    if ui
                                        .small_button(if notes_shown {
                                            "Hide Notes"
                                        } else {
                                            "Show Notes"
                                        })
                                        .clicked()
                                    {
                                        self.revealed_notes_index =
                                            if notes_shown { None } else { Some(idx) };
                                    }
                                    if ui.small_button("Copy Notes").clicked() {
                                        copy_secret = Some(Zeroizing::new(entry.notes.clone()));
                                    }
                                });
                                if notes_shown {
                                    ui.monospace(&entry.notes);
                                }
                            }
                        }
                    });
                }
            });
        }

        if let Some(edit) = pending_edit {
            self.clear_edit_state();
            self.editing_index = Some(edit.index);
            self.edit_entry_type = edit.entry_type;
            self.edit_site = edit.site;
            self.edit_user = edit.username;
            self.edit_pass = edit.password.to_string();
            self.edit_notes = edit.notes.to_string();
        }
        if cancel_edit {
            self.clear_edit_state();
            self.status_message = "Edit cancelled.".to_string();
        }
        if save_edit && let Some(idx) = self.editing_index {
            let site = self.edit_site.trim().to_string();
            let user = self.edit_user.trim().to_string();
            let missing_secret = match self.edit_entry_type {
                EntryType::Login => self.edit_pass.is_empty(),
                EntryType::SecureNote | EntryType::RecoveryCodes => {
                    self.edit_pass.is_empty() && self.edit_notes.trim().is_empty()
                }
            };
            if site.is_empty() || missing_secret {
                self.status_message = if self.edit_entry_type == EntryType::Login {
                    "Site and password are required for Login entries.".into()
                } else {
                    "Title and either notes or password are required.".into()
                };
            } else {
                let pass = std::mem::take(&mut self.edit_pass);
                let notes = std::mem::take(&mut self.edit_notes);
                let entry_type = self.edit_entry_type;
                if let Some(ref mut vault) = self.unlocked {
                    vault
                        .data
                        .update_entry(idx, site, user, pass, entry_type, notes);
                }
                self.clear_edit_state();
                self.persist_changes();
            }
        }
        if let Some(secret) = copy_secret {
            self.copy_with_auto_clear(&secret);
        }
        if let Some(secret) = autotype_secret {
            self.trigger_autotype(ctx, secret);
        }
        if let Some(idx) = delete_index {
            if let Some(ref mut vault) = self.unlocked {
                vault.data.entries.remove(idx);
            }
            self.revealed_index = None;
            self.revealed_notes_index = None;
            self.clear_edit_state();
            self.persist_changes();
        }
    }

    fn draw_add_tab(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.label("Common Websites (click to prefill):");
            ui.horizontal_wrapped(|ui| {
                for site in COMMON_SITES {
                    if ui.button(*site).clicked() {
                        self.new_site = (*site).to_string();
                    }
                }
            });

            ui.separator();
            ui.label("Quick Add (format: site - password, masked):");
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Quick Add").clicked() {
                        if let Some((site, pass)) = parse_quick_entry(&self.quick_add_input) {
                            if let Some(ref mut vault) = self.unlocked {
                                vault.data.add_or_update(site, String::new(), pass);
                            }
                            self.quick_add_input.zeroize();
                            self.persist_changes();
                            self.active_tab = Tab::Vault;
                        } else {
                            self.status_message = "Use format: example.com - mypassword".into();
                        }
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.quick_add_input)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                });
            });

            ui.separator();
            ui.label("Detailed Entry:");
            ui.horizontal(|ui| {
                ui.label("Entry Type:");
                ui.radio_value(
                    &mut self.new_entry_type,
                    EntryType::Login,
                    EntryType::Login.label(),
                );
                ui.radio_value(
                    &mut self.new_entry_type,
                    EntryType::SecureNote,
                    EntryType::SecureNote.label(),
                );
                ui.radio_value(
                    &mut self.new_entry_type,
                    EntryType::RecoveryCodes,
                    EntryType::RecoveryCodes.label(),
                );
            });

            egui::Grid::new("detailed_entry_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label("Site / Title:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_site)
                            .desired_width(f32::INFINITY),
                    );
                    ui.end_row();

                    ui.label("Username:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_user)
                            .desired_width(f32::INFINITY),
                    );
                    ui.end_row();

                    ui.label("Password:");
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Generate 24-char").clicked()
                                && let Ok(generated) = crypto::generate_password(24)
                            {
                                self.new_pass.zeroize();
                                self.new_pass = generated.to_string();
                            }
                            ui.add(
                                egui::TextEdit::singleline(&mut self.new_pass)
                                    .password(true)
                                    .desired_width(f32::INFINITY),
                            );
                        });
                    });
                    ui.end_row();

                    ui.label("Notes:");
                    ui.add(
                        egui::TextEdit::multiline(&mut self.new_notes)
                            .desired_rows(4)
                            .hint_text("2FA backup codes, license keys, Wi-Fi passwords, etc.")
                            .desired_width(f32::INFINITY),
                    );
                    ui.end_row();
                });

            draw_strength_meter(ui, &self.new_pass, &self.new_site, &self.new_user);

            ui.add_space(6.0);
            if ui.button("Save Entry").clicked() {
                let site = self.new_site.trim().to_string();
                let user = self.new_user.trim().to_string();
                let missing_secret = match self.new_entry_type {
                    EntryType::Login => self.new_pass.is_empty(),
                    EntryType::SecureNote | EntryType::RecoveryCodes => {
                        self.new_pass.is_empty() && self.new_notes.trim().is_empty()
                    }
                };
                if site.is_empty() || missing_secret {
                    self.status_message = if self.new_entry_type == EntryType::Login {
                        "Site and password are required for Login entries.".into()
                    } else {
                        "Title and either notes or password are required.".into()
                    };
                } else {
                    let pass = std::mem::take(&mut self.new_pass);
                    let notes = std::mem::take(&mut self.new_notes);
                    let entry_type = self.new_entry_type;
                    if let Some(ref mut vault) = self.unlocked {
                        vault
                            .data
                            .add_or_update_entry(site, user, pass, entry_type, notes);
                    }
                    self.new_site.clear();
                    self.new_user.clear();
                    self.new_entry_type = EntryType::Login;
                    self.persist_changes();
                    self.active_tab = Tab::Vault;
                }
            }
        });
    }

    fn draw_audit_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        // Compute local audit only once until entries change (avoids running zxcvbn every frame).
        if self.cached_audit.is_none()
            && let Some(ref vault) = self.unlocked
        {
            self.cached_audit = Some(run_local_audit(&vault.data.entries));
        }

        let Some(ref report) = self.cached_audit else {
            return;
        };

        let mut start_hibp = false;

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.strong("1. Local Offline Audit (100% in-memory)");
            ui.add_space(4.0);

            // Reused passwords
            ui.group(|ui| {
                ui.set_width(ui.available_width());
                ui.strong(format!("Reused Passwords ({})", report.reused.len()));
                if report.reused.is_empty() {
                    ui.colored_label(egui::Color32::LIGHT_GREEN, "No reused passwords found.");
                } else {
                    for group in &report.reused {
                        ui.colored_label(
                            egui::Color32::LIGHT_RED,
                            format!("Shared password: {}", group.sites.join(", ")),
                        );
                    }
                }
            });

            // Old passwords
            ui.group(|ui| {
                ui.set_width(ui.available_width());
                ui.strong(format!("Old Passwords (> 365 days) ({})", report.old.len()));
                if report.old.is_empty() {
                    ui.colored_label(
                        egui::Color32::LIGHT_GREEN,
                        "All passwords updated within 365 days.",
                    );
                } else {
                    for item in &report.old {
                        let priority = if item.high_priority {
                            "[HIGH PRIORITY] "
                        } else {
                            ""
                        };
                        let color = if item.high_priority {
                            egui::Color32::RED
                        } else {
                            egui::Color32::YELLOW
                        };
                        let user_part = if item.username.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", item.username)
                        };
                        ui.colored_label(
                            color,
                            format!(
                                "{priority}{}{user_part} — {} days old",
                                item.site, item.age_days
                            ),
                        );
                    }
                }
            });

            // Weak passwords
            ui.group(|ui| {
                ui.set_width(ui.available_width());
                ui.strong(format!(
                    "Weak Passwords (zxcvbn score 0–1) ({})",
                    report.weak.len()
                ));
                if report.weak.is_empty() {
                    ui.colored_label(egui::Color32::LIGHT_GREEN, "No weak passwords found.");
                } else {
                    for item in &report.weak {
                        let user_part = if item.username.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", item.username)
                        };
                        ui.colored_label(
                            egui::Color32::LIGHT_RED,
                            format!(
                                "{}{user_part} — {} (score {}/4)",
                                item.site, item.label, item.score
                            ),
                        );
                    }
                }
            });

            ui.add_space(10.0);
            ui.separator();
            ui.strong("2. Optional Have I Been Pwned Breach Check (k-Anonymity)");
            ui.label(
                "Only sends the first 5 characters of each password's SHA-1 hash with Add-Padding. \
                 Your actual passwords never leave your device.",
            );
            ui.add_space(6.0);

            if self.hibp_busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Checking breaches online...");
                });
                ctx.request_repaint_after(Duration::from_millis(50));
            } else if ui.button("Check Breaches Online (k-Anonymity)").clicked() {
                start_hibp = true;
            }

            if let Some(ref results) = self.hibp_results {
                ui.add_space(6.0);
                for item in results {
                    if item.breach_count > 0 {
                        ui.colored_label(
                            egui::Color32::LIGHT_RED,
                            format!(
                                "{}: BREACHED (seen {} times in known leaks)",
                                item.label, item.breach_count
                            ),
                        );
                    } else {
                        ui.colored_label(
                            egui::Color32::LIGHT_GREEN,
                            format!("{}: Clean", item.label),
                        );
                    }
                }
            }
        });

        if start_hibp {
            self.start_hibp_check();
        }
    }

    fn draw_recovery_kit_tab(&mut self, ui: &mut egui::Ui) {
        ui.strong("Emergency Recovery Kit (24-Word Paper Key)");
        ui.add_space(4.0);
        ui.colored_label(
            egui::Color32::LIGHT_RED,
            "Print this on paper and store it in a physical safe. Anyone with these 24 words + your vault.ivlt file can decrypt your vault without your YubiKey.",
        );
        ui.add_space(8.0);

        let is_shown = self.cached_recovery_words.is_some();
        if ui
            .button(if is_shown {
                "Hide 24-Word Key"
            } else {
                "Show 24-Word Key"
            })
            .clicked()
        {
            if is_shown {
                // Drops and zeroizes all 24 recovery words from memory immediately.
                self.cached_recovery_words = None;
            } else if let Some(ref vault) = self.unlocked {
                match dek_to_mnemonic_words(&vault.dek) {
                    Ok(words) => self.cached_recovery_words = Some(words),
                    Err(e) => self.status_message = e,
                }
            }
        }

        if let Some(ref words) = self.cached_recovery_words {
            ui.add_space(6.0);
            ui.group(|ui| {
                ui.set_width(ui.available_width());
                egui::Grid::new("recovery_words_grid")
                    .num_columns(3)
                    .spacing([20.0, 6.0])
                    .show(ui, |ui| {
                        for (idx, word) in words.iter().enumerate() {
                            ui.monospace(format!("{:02}. {}", idx + 1, word.as_str()));
                            if (idx + 1) % 3 == 0 {
                                ui.end_row();
                            }
                        }
                    });
            });
        }

        ui.add_space(10.0);
        ui.separator();
        ui.label("Export Printable HTML Sheet:");
        ui.horizontal(|ui| {
            ui.label("Output File:");
            ui.add(
                egui::TextEdit::singleline(&mut self.recovery_export_path)
                    .desired_width(f32::INFINITY),
            );
        });
        ui.add_space(4.0);
        if ui.button("Export Printable HTML").clicked()
            && let Some(ref vault) = self.unlocked
        {
            let target = PathBuf::from(self.recovery_export_path.trim());
            match export_printable_html(&target, &vault.dek) {
                Ok(()) => {
                    self.status_message = format!(
                        "Recovery sheet exported to {}. Print it and delete the HTML file immediately!",
                        target.display()
                    );
                }
                Err(e) => {
                    self.status_message = e;
                }
            }
        }
        ui.small("Reminder: Delete the exported HTML file immediately after printing.");
    }

    fn draw_alerts_tab(&mut self, ui: &mut egui::Ui) {
        ui.label("Tamper and botting alerts (saved to security_alerts.log):");
        ui.separator();

        if let Ok(alerts) = self.monitor.alerts.lock() {
            if alerts.is_empty() {
                ui.label("No security alerts recorded.");
            } else {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for alert in alerts.iter().rev() {
                        ui.colored_label(
                            egui::Color32::LIGHT_RED,
                            format!("[{}] [{}] {}", alert.timestamp, alert.severity, alert.message),
                        );
                    }
                });
            }
        }
    }
}

fn draw_strength_meter(ui: &mut egui::Ui, password: &str, site: &str, username: &str) {
    if password.is_empty() {
        return;
    }

    let strength = evaluate_password_strength(password, site, username);
    let fraction = (strength.score as f32 + 1.0) / 5.0;
    let color = match strength.score {
        0 => egui::Color32::from_rgb(220, 38, 38),
        1 => egui::Color32::from_rgb(234, 88, 12),
        2 => egui::Color32::from_rgb(202, 138, 4),
        3 => egui::Color32::from_rgb(101, 163, 13),
        _ => egui::Color32::from_rgb(22, 163, 74),
    };

    ui.add_space(4.0);
    ui.add(
        egui::ProgressBar::new(fraction)
            .fill(color)
            .text(format!(
                "{} — est. crack time: {}",
                strength.label, strength.crack_time
            )),
    );
}

impl eframe::App for OpenKeyApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_workers();
        self.poll_global_hotkey(ctx);

        // Keep polling periodically when global hotkey is registered so Ctrl+Alt+P wakes the UI.
        if self.quick_search_hotkey_id.is_some() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }

        // Check idle timeout BEFORE recording new activity
        if self.unlocked.is_some() {
            if self.last_activity.elapsed() >= Duration::from_secs(IDLE_LOCK_SECONDS) {
                self.lock_vault();
            } else {
                ctx.request_repaint_after(Duration::from_secs(1));
                if ctx.input(|i| i.pointer.any_pressed() || !i.keys_down.is_empty()) {
                    self.last_activity = Instant::now();
                }
            }
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            let available = ui.available_size();
            let content_width = available.x.min(MAX_CONTENT_WIDTH);
            let side_pad = ((available.x - content_width) * 0.5).max(0.0);

            ui.horizontal(|ui| {
                if side_pad > 0.0 {
                    ui.add_space(side_pad);
                }
                ui.allocate_ui_with_layout(
                    egui::vec2(content_width, available.y),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_width(content_width);
                        if self.unlocked.is_none() {
                            self.draw_lock_screen(ui, ctx);
                        } else if self.needs_recovery_rekey {
                            self.draw_recovery_rekey_screen(ui, ctx);
                        } else {
                            self.draw_main_ui(ui, ctx);
                        }
                    },
                );
            });
        });
    }
}

fn main() -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([720.0, 540.0])
        .with_min_inner_size([560.0, 420.0]);

    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")) {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "OpenKey",
        options,
        Box::new(|_cc| Ok(Box::new(OpenKeyApp::new()))),
    )
}
