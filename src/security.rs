use crate::crypto::sha256_hex;
use chrono::Local;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use notify_rust::Notification;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// Maximum vault size read by the file watcher (64 MiB) to prevent memory DoS via huge files.
const MAX_WATCHED_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct SecurityAlert {
    pub timestamp: String,
    pub severity: String,
    pub message: String,
}

pub struct SecurityMonitor {
    pub alerts: Arc<Mutex<Vec<SecurityAlert>>>,
    pub expected_vault_hash: Arc<Mutex<Option<String>>>,
    alert_log_path: PathBuf,
    _watcher: Option<RecommendedWatcher>,
    failed_attempts: Vec<Instant>,
    last_failure_at: Option<Instant>,
    last_attempt_started_at: Option<Instant>,
    pub lockout_until: Option<Instant>,
}

impl SecurityMonitor {
    pub fn new(vault_path: &Path, alert_log_path: PathBuf) -> Self {
        let alerts = Arc::new(Mutex::new(load_existing_alerts(&alert_log_path)));
        let initial_hash = hash_file(vault_path).ok();
        let expected_vault_hash = Arc::new(Mutex::new(initial_hash));

        let mut monitor = Self {
            alerts,
            expected_vault_hash,
            alert_log_path,
            _watcher: None,
            failed_attempts: Vec::new(),
            last_failure_at: None,
            last_attempt_started_at: None,
            lockout_until: None,
        };

        monitor.start_file_watcher(vault_path);
        monitor
    }

    pub fn register_expected_hash(&self, hash: String) {
        if let Ok(mut guard) = self.expected_vault_hash.lock() {
            *guard = Some(hash);
        }
    }

    pub fn raise_alert(&self, severity: &str, message: &str) {
        record_alert(&self.alerts, &self.alert_log_path, severity, message);
    }

    pub fn is_locked_out(&self) -> Option<u64> {
        if let Some(until) = self.lockout_until {
            let now = Instant::now();
            if now < until {
                return Some((until - now).as_secs() + 1);
            }
        }
        None
    }

    /// Extends the lockout deadline without ever shortening an active longer lockout.
    fn extend_lockout(&mut self, candidate: Instant) {
        self.lockout_until = Some(match self.lockout_until {
            Some(existing) if existing > candidate => existing,
            _ => candidate,
        });
    }

    /// Records the moment a user submits an unlock attempt (before Argon2 runs),
    /// so sub-400ms automated re-submission after a failure is caught even when Argon2 is slow.
    pub fn record_unlock_started(&mut self) {
        self.last_attempt_started_at = Some(Instant::now());
    }

    pub fn record_failed_unlock(&mut self) {
        let now = Instant::now();
        let submitted_at = self.last_attempt_started_at.unwrap_or(now);

        if let Some(prev_failure) = self.last_failure_at {
            let gap_from_prev_failure = submitted_at.saturating_duration_since(prev_failure);
            let gap_between_failures = now.saturating_duration_since(prev_failure);
            if gap_from_prev_failure < Duration::from_millis(400)
                || gap_between_failures < Duration::from_millis(400)
            {
                self.raise_alert(
                    "CRITICAL",
                    "Automated botting detected: sub-400ms unlock attempts. Disconnect internet immediately.",
                );
                self.extend_lockout(now + Duration::from_secs(60));
            }
        }
        self.last_failure_at = Some(now);

        self.failed_attempts
            .retain(|t| now.duration_since(*t) < Duration::from_secs(30));
        self.failed_attempts.push(now);

        if self.failed_attempts.len() >= 3 {
            let penalty = (15 * (self.failed_attempts.len() as u64 - 2)).min(300);
            self.extend_lockout(now + Duration::from_secs(penalty));
            self.raise_alert(
                "CRITICAL",
                &format!(
                    "Brute-force/botting pattern: {} failed unlocks in 30s. Locked for {}s.",
                    self.failed_attempts.len(),
                    penalty
                ),
            );
        }
    }

    pub fn record_successful_unlock(&mut self) {
        self.failed_attempts.clear();
        self.last_failure_at = None;
        self.last_attempt_started_at = None;
        self.lockout_until = None;
    }

    fn start_file_watcher(&mut self, vault_path: &Path) {
        let target_name = vault_path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_default();
        let watch_dir = vault_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();

        let target_full = vault_path.to_path_buf();
        let alerts_ref = Arc::clone(&self.alerts);
        let hash_ref = Arc::clone(&self.expected_vault_hash);
        let log_path = self.alert_log_path.clone();

        let watcher_result = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
            let Ok(event) = res else { return };
            let touches_vault = event
                .paths
                .iter()
                .any(|p| p.file_name().map(|n| n == target_name).unwrap_or(false));

            if !touches_vault {
                return;
            }

            match event.kind {
                EventKind::Modify(_) | EventKind::Remove(_) | EventKind::Create(_) => {
                    let expected = hash_ref.lock().ok().and_then(|g| g.clone());
                    let actual = hash_file(&target_full).ok();

                    if expected.is_some() && actual != expected {
                        record_alert(
                            &alerts_ref,
                            &log_path,
                            "CRITICAL",
                            "External process modified or deleted vault.ivlt! Disconnect internet immediately.",
                        );
                    }
                }
                _ => {}
            }
        });

        if let Ok(mut watcher) = watcher_result
            && watcher.watch(&watch_dir, RecursiveMode::NonRecursive).is_ok()
        {
            self._watcher = Some(watcher);
        }
    }
}

pub fn hash_file(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_WATCHED_FILE_BYTES {
        return Err("File exceeds safe size limit".to_string());
    }
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    Ok(sha256_hex(&bytes))
}

fn record_alert(
    alerts: &Arc<Mutex<Vec<SecurityAlert>>>,
    log_path: &Path,
    severity: &str,
    message: &str,
) {
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let alert = SecurityAlert {
        timestamp: timestamp.clone(),
        severity: severity.to_string(),
        message: message.to_string(),
    };

    if let Ok(mut list) = alerts.lock() {
        list.push(alert);
    }

    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(file, "[{timestamp}] [{severity}] {message}");
    }

    let _ = Notification::new()
        .summary(&format!("OpenKey Security Alert ({severity})"))
        .body(message)
        .show();
}

fn load_existing_alerts(log_path: &Path) -> Vec<SecurityAlert> {
    let Ok(content) = fs::read_to_string(log_path) else {
        return Vec::new();
    };
    content
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix('[')?;
            let (ts, rest) = rest.split_once("] [")?;
            let (sev, msg) = rest.split_once("] ")?;
            Some(SecurityAlert {
                timestamp: ts.to_string(),
                severity: sev.to_string(),
                message: msg.to_string(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bot_lockout_is_never_shortened_by_three_attempt_penalty() {
        let tmp_vault = std::env::temp_dir().join("openkey_test_sec_vault.ivlt");
        let tmp_log = std::env::temp_dir().join("openkey_test_sec_alerts.log");
        let _ = fs::remove_file(&tmp_log);

        let mut monitor = SecurityMonitor::new(&tmp_vault, tmp_log.clone());

        // Three rapid sub-400ms failures: attempt 2 sets 60s lockout, attempt 3 must keep >= 55s (not 15s)
        monitor.record_unlock_started();
        monitor.record_failed_unlock();
        monitor.record_unlock_started();
        monitor.record_failed_unlock();
        monitor.record_unlock_started();
        monitor.record_failed_unlock();

        let remaining = monitor.is_locked_out().expect("should be locked out");
        assert!(
            remaining >= 55,
            "60s anti-bot lockout was shortened to {remaining}s"
        );

        let _ = fs::remove_file(&tmp_log);
    }
}
