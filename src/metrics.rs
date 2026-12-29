use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const MAX_TRACKED_MODELS: usize = 64;

#[derive(Debug, Default, Clone, Serialize)]
pub struct ModelCounters {
    pub routed_200: u64,
    pub retry_429: u64,
    pub retry_403: u64,
    pub retry_5xx: u64,
    pub err_400: u64,
    pub prelude_rotations: u64,
}

#[derive(Debug, Serialize)]
pub struct MetricsSnapshot {
    pub routed_200: u64,
    pub retry_429: u64,
    pub retry_403: u64,
    pub retry_5xx: u64,
    pub err_400: u64,
    pub total_attempts: u64,
    pub prelude_rotations: u64,
    pub per_model: BTreeMap<String, ModelCounters>,
}

#[derive(Default)]
pub struct Metrics {
    routed_200: AtomicU64,
    retry_429: AtomicU64,
    retry_403: AtomicU64,
    retry_5xx: AtomicU64,
    err_400: AtomicU64,
    total_attempts: AtomicU64,
    prelude_rotations: AtomicU64,
    per_model: Mutex<BTreeMap<String, ModelCounters>>,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    fn with_model(&self, model: &str, f: impl FnOnce(&mut ModelCounters)) {
        if model.is_empty() {
            return;
        }
        let mut map = self.per_model.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(model) {
            f(entry);
            return;
        }
        if map.len() < MAX_TRACKED_MODELS {
            let mut entry = ModelCounters::default();
            f(&mut entry);
            map.insert(model.to_string(), entry);
        }
    }

    pub fn inc_attempt(&self) {
        self.total_attempts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_routed_200(&self, model: &str) {
        self.routed_200.fetch_add(1, Ordering::Relaxed);
        self.with_model(model, |m| m.routed_200 += 1);
    }

    pub fn inc_retry_429(&self, model: &str) {
        self.retry_429.fetch_add(1, Ordering::Relaxed);
        self.with_model(model, |m| m.retry_429 += 1);
    }

    pub fn inc_retry_403(&self, model: &str) {
        self.retry_403.fetch_add(1, Ordering::Relaxed);
        self.with_model(model, |m| m.retry_403 += 1);
    }

    pub fn inc_retry_5xx(&self, model: &str) {
        self.retry_5xx.fetch_add(1, Ordering::Relaxed);
        self.with_model(model, |m| m.retry_5xx += 1);
    }

    pub fn inc_err_400(&self, model: &str) {
        self.err_400.fetch_add(1, Ordering::Relaxed);
        self.with_model(model, |m| m.err_400 += 1);
    }

    pub fn inc_prelude_rotation(&self, model: &str) {
        self.prelude_rotations.fetch_add(1, Ordering::Relaxed);
        self.with_model(model, |m| m.prelude_rotations += 1);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let per_model = self
            .per_model
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        MetricsSnapshot {
            routed_200: self.routed_200.load(Ordering::Relaxed),
            retry_429: self.retry_429.load(Ordering::Relaxed),
            retry_403: self.retry_403.load(Ordering::Relaxed),
            retry_5xx: self.retry_5xx.load(Ordering::Relaxed),
            err_400: self.err_400.load(Ordering::Relaxed),
            total_attempts: self.total_attempts.load(Ordering::Relaxed),
            prelude_rotations: self.prelude_rotations.load(Ordering::Relaxed),
            per_model,
        }
    }
}

/// Scrubs `sk-*` tokens and `scheme://user:pass@host` credentials from error strings
/// before writing them to logs (zero allocation when clean).
pub fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        // Check for URL userinfo: "://... @" before next whitespace/'/'/'?'
        if let Some(pos) = rest.find("://") {
            let after_scheme = &rest[pos + 3..];
            let delim = after_scheme
                .find(|c: char| c.is_whitespace() || c == '/' || c == '?' || c == '"' || c == '\'')
                .unwrap_or(after_scheme.len());
            let authority = &after_scheme[..delim];
            if let Some(at) = authority.rfind('@') {
                if authority[..at].contains(':') {
                    out.push_str(&rest[..pos + 3]);
                    out.push_str("[REDACTED]@");
                    out.push_str(&authority[at + 1..]);
                    rest = &after_scheme[delim..];
                    continue;
                }
            }
            out.push_str(&rest[..pos + 3]);
            rest = after_scheme;
            continue;
        }
        out.push_str(rest);
        break;
    }

    // Scrub `sk-<token>` API keys.
    if !out.contains("sk-") {
        return out;
    }
    let mut final_out = String::with_capacity(out.len());
    let mut cur = out.as_str();
    while let Some(pos) = cur.find("sk-") {
        let before_ok = pos == 0
            || !cur.as_bytes()[pos - 1].is_ascii_alphanumeric();
        final_out.push_str(&cur[..pos]);
        if before_ok {
            let after = &cur[pos + 3..];
            let tok_len = after
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .unwrap_or(after.len());
            if tok_len >= 8 {
                final_out.push_str("sk-[REDACTED]");
                cur = &after[tok_len..];
                continue;
            }
        }
        final_out.push_str("sk-");
        cur = &cur[pos + 3..];
    }
    final_out.push_str(cur);
    final_out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_tracks_global_and_per_model_counters() {
        let m = Metrics::new();
        m.inc_attempt();
        m.inc_attempt();
        m.inc_retry_429("deepseek-v4.1-flash-free");
        m.inc_routed_200("deepseek-v4.1-flash-free");
        m.inc_retry_403("muse-ember-1.1-free");
        m.inc_retry_5xx("muse-ember-1.1-free");
        m.inc_err_400("muse-ember-1.1-free");
        m.inc_prelude_rotation("deepseek-v4.1-flash-free");

        let snap = m.snapshot();
        assert_eq!(snap.total_attempts, 2);
        assert_eq!(snap.routed_200, 1);
        assert_eq!(snap.retry_429, 1);
        assert_eq!(snap.retry_403, 1);
        assert_eq!(snap.retry_5xx, 1);
        assert_eq!(snap.err_400, 1);
        assert_eq!(snap.prelude_rotations, 1);
        let ds = snap.per_model.get("deepseek-v4.1-flash-free").unwrap();
        assert_eq!(ds.routed_200, 1);
        assert_eq!(ds.retry_429, 1);
        assert_eq!(ds.prelude_rotations, 1);
    }

    #[test]
    fn secret_redactor_scrubs_sk_keys_and_url_userinfo() {
        let raw = "connect socks5://alice:s3cr3tpass@127.0.0.1:1080 failed with key sk-proj1234567890abcdef";
        let clean = redact_secrets(raw);
        assert!(!clean.contains("s3cr3tpass"));
        assert!(!clean.contains("1234567890abcdef"));
        assert!(clean.contains("[REDACTED]@127.0.0.1:1080"));
        assert!(clean.contains("sk-[REDACTED]"));
        assert_eq!(redact_secrets("task-status ok"), "task-status ok");
    }
}
