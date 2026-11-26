use crate::vault::VaultEntry;
use chrono::{Local, NaiveDateTime};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
pub struct PasswordStrength {
    pub score: u8,
    pub label: &'static str,
    pub crack_time: String,
}

#[derive(Clone, Debug)]
pub struct ReusedPasswordGroup {
    pub sites: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct OldPasswordFinding {
    pub site: String,
    pub username: String,
    pub age_days: i64,
    pub high_priority: bool,
}

#[derive(Clone, Debug)]
pub struct WeakPasswordFinding {
    pub site: String,
    pub username: String,
    pub score: u8,
    pub label: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct LocalAuditReport {
    pub reused: Vec<ReusedPasswordGroup>,
    pub old: Vec<OldPasswordFinding>,
    pub weak: Vec<WeakPasswordFinding>,
}

#[derive(Clone, Debug)]
pub struct HibpResult {
    pub label: String,
    pub breach_count: u64,
}

/// Evaluates a password locally using `zxcvbn`, penalizing passwords that contain
/// the entry's site name or username.
pub fn evaluate_password_strength(
    password: &str,
    site: &str,
    username: &str,
) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength {
            score: 0,
            label: "Very Weak",
            crack_time: "instant".to_string(),
        };
    }

    let mut user_inputs: Vec<&str> = Vec::new();
    let site_trimmed = site.trim();
    let user_trimmed = username.trim();
    if !site_trimmed.is_empty() {
        user_inputs.push(site_trimmed);
    }
    if !user_trimmed.is_empty() {
        user_inputs.push(user_trimmed);
    }

    let estimate = zxcvbn::zxcvbn(password, &user_inputs);
    let score = u8::from(estimate.score());
    let label = score_label(score);
    let crack_time = estimate
        .crack_times()
        .offline_slow_hashing_1e4_per_second()
        .to_string();

    PasswordStrength {
        score,
        label,
        crack_time,
    }
}

pub fn score_label(score: u8) -> &'static str {
    match score {
        0 => "Very Weak",
        1 => "Weak",
        2 => "Fair",
        3 => "Strong",
        _ => "Very Strong",
    }
}

fn is_high_priority_site(site: &str) -> bool {
    let lower = site.to_lowercase();
    let keywords = [
        "bank", "email", "mail", "gmail", "proton", "outlook", "yahoo", "icloud",
    ];
    for keyword in keywords {
        if lower.contains(keyword) {
            return true;
        }
    }
    false
}

/// Runs a 100% offline, in-memory password hygiene audit across all vault entries.
pub fn run_local_audit(entries: &[VaultEntry]) -> LocalAuditReport {
    let now = Local::now().naive_local();
    run_local_audit_at(entries, now)
}

fn run_local_audit_at(entries: &[VaultEntry], now: NaiveDateTime) -> LocalAuditReport {
    let mut report = LocalAuditReport::default();

    // 1. Reused passwords
    let mut by_password: HashMap<&str, Vec<String>> = HashMap::new();
    for entry in entries {
        if entry.password.is_empty() {
            continue;
        }
        let display = if entry.username.is_empty() {
            entry.site.clone()
        } else {
            format!("{} ({})", entry.site, entry.username)
        };
        by_password
            .entry(entry.password.as_str())
            .or_default()
            .push(display);
    }

    for sites in by_password.into_values() {
        if sites.len() > 1 {
            report.reused.push(ReusedPasswordGroup { sites });
        }
    }

    // 2. Old passwords (> 365 days) and 3. Weak passwords (zxcvbn score 0 or 1)
    for entry in entries {
        if entry.password.is_empty() {
            continue;
        }

        if let Ok(updated) = NaiveDateTime::parse_from_str(&entry.updated_at, "%Y-%m-%d %H:%M:%S") {
            let age_days = (now - updated).num_days();
            if age_days > 365 {
                report.old.push(OldPasswordFinding {
                    site: entry.site.clone(),
                    username: entry.username.clone(),
                    age_days,
                    high_priority: is_high_priority_site(&entry.site),
                });
            }
        }

        let strength = evaluate_password_strength(&entry.password, &entry.site, &entry.username);
        if strength.score <= 1 {
            report.weak.push(WeakPasswordFinding {
                site: entry.site.clone(),
                username: entry.username.clone(),
                score: strength.score,
                label: strength.label,
            });
        }
    }

    // Sort high-priority old passwords to the top so Banking/Email stand out
    report.old.sort_by(|a, b| {
        b.high_priority
            .cmp(&a.high_priority)
            .then_with(|| b.age_days.cmp(&a.age_days))
    });

    report
}

/// Computes uppercase hex SHA-1 of `password` inside a `Zeroizing<String>`.
fn sha1_upper_hex(password: &str) -> Zeroizing<String> {
    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    let digest = hasher.finalize();
    Zeroizing::new(hex::encode_upper(digest))
}

/// Parses the response body from `https://api.pwnedpasswords.com/range/{prefix}`
/// and returns the breach count for `suffix` (or 0 if not found).
pub fn parse_hibp_range_response(body: &str, suffix: &str) -> u64 {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some((candidate_suffix, count_str)) = trimmed.split_once(':')
            && candidate_suffix.eq_ignore_ascii_case(suffix)
        {
            return count_str.trim().parse::<u64>().unwrap_or(0);
        }
    }
    0
}

/// Checks unique passwords against Have I Been Pwned using k-Anonymity.
/// Only the first 5 characters of each SHA-1 hash are ever sent over HTTPS.
pub fn check_hibp_breaches(
    items: Vec<(String, Zeroizing<String>)>,
) -> Result<Vec<HibpResult>, String> {
    // Enforce HTTPS-only connections and a 15-second timeout so a hanging proxy cannot stall forever.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(std::time::Duration::from_secs(15)))
        .build()
        .into();

    // Cap HIBP response body at 2 MiB to protect against memory exhaustion from a malicious proxy.
    const MAX_HIBP_BODY_BYTES: u64 = 2 * 1024 * 1024;

    // Cache results by SHA-1 hash (stored in Zeroizing<String> so every hash is wiped on drop).
    let mut cache: Vec<(Zeroizing<String>, u64)> = Vec::new();
    let mut results = Vec::with_capacity(items.len());

    for (label, password) in items {
        if password.is_empty() {
            continue;
        }

        let hash_hex = sha1_upper_hex(&password);

        if let Some((_, cached_count)) = cache.iter().find(|(h, _)| h.as_str() == hash_hex.as_str())
        {
            results.push(HibpResult {
                label,
                breach_count: *cached_count,
            });
            continue;
        }

        let prefix = &hash_hex[..5];
        let suffix = &hash_hex[5..];

        let url = format!("https://api.pwnedpasswords.com/range/{prefix}");
        let mut response = agent
            .get(&url)
            .header("Add-Padding", "true")
            .header("User-Agent", "OpenKey-Password-Manager")
            .call()
            .map_err(|e| format!("HIBP network request failed: {e}"))?;

        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_HIBP_BODY_BYTES)
            .read_to_string()
            .map_err(|e| format!("Failed to read HIBP response: {e}"))?;

        let count = parse_hibp_range_response(&body, suffix);

        cache.push((hash_hex, count));
        results.push(HibpResult {
            label,
            breach_count: count,
        });
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::EntryType;

    #[test]
    fn zxcvbn_penalizes_site_and_username() {
        let generic = evaluate_password_strength("openkey2026", "", "");
        let matching = evaluate_password_strength("openkey2026", "openkey", "");
        assert!(matching.score <= generic.score);
        assert!(matching.score <= 1);
    }

    #[test]
    fn local_audit_flags_reused_old_and_weak() {
        let entries = vec![
            VaultEntry {
                site: "Banking".into(),
                username: "alice".into(),
                password: "password123".into(),
                updated_at: "2024-01-01 00:00:00".into(),
                entry_type: EntryType::Login,
                notes: String::new(),
            },
            VaultEntry {
                site: "Forum".into(),
                username: "alice".into(),
                password: "password123".into(),
                updated_at: "2026-10-01 00:00:00".into(),
                entry_type: EntryType::Login,
                notes: String::new(),
            },
            VaultEntry {
                site: "GitHub".into(),
                username: "dev".into(),
                password: "K9$vL2#pQ8!mX4@nR7&wZ5*b".into(),
                updated_at: "2026-10-01 00:00:00".into(),
                entry_type: EntryType::Login,
                notes: String::new(),
            },
        ];

        let now = NaiveDateTime::parse_from_str("2026-11-25 12:00:00", "%Y-%m-%d %H:%M:%S").unwrap();
        let report = run_local_audit_at(&entries, now);

        assert_eq!(report.reused.len(), 1);
        assert_eq!(report.reused[0].sites.len(), 2);

        assert_eq!(report.old.len(), 1);
        assert_eq!(report.old[0].site, "Banking");
        assert!(report.old[0].high_priority);

        assert_eq!(report.weak.len(), 2);
    }

    #[test]
    fn hibp_response_parser_handles_matches_and_padding() {
        let sample = "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n\
                      1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n\
                      FFFFFF00000000000000000000000000000:0\r\n";

        assert_eq!(
            parse_hibp_range_response(sample, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"),
            3_861_493
        );
        assert_eq!(
            parse_hibp_range_response(sample, "0018A45C4D1DEF81644B54AB7F969B88D65"),
            0
        );
        assert_eq!(
            parse_hibp_range_response(sample, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            0
        );
    }
}
