use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default)]
    pub server_keys: Vec<String>,
    #[serde(default)]
    pub zen_keys: Vec<String>,
    #[serde(default)]
    pub go_keys: Vec<String>,
    #[serde(default = "default_true")]
    pub anonymous: bool,
    #[serde(default)]
    pub warp: WarpConfig,
    #[serde(default)]
    pub proxies: Vec<String>,
    #[serde(default)]
    pub proxyfile: String,
    #[serde(default)]
    pub upstream: UpstreamConfig,
    #[serde(default)]
    pub retry: RetryConfig,
    #[serde(default)]
    pub performance: PerformanceConfig,
    #[serde(default)]
    pub models: ModelsConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub reasoning: ReasoningConfig,
}

fn default_listen() -> String {
    "127.0.0.1:20129".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WarpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    #[serde(default = "default_preload_cap")]
    pub preload_cap: usize,
    #[serde(default = "default_max_refill_workers")]
    pub max_refill_workers: usize,
    #[serde(default = "default_stack")]
    pub stack: String,
    #[serde(default)]
    pub proxy_fallback: bool,
    #[serde(default)]
    pub source_ipv6: String,
    #[serde(default)]
    pub register_proxy_file: String,
    #[serde(default)]
    pub udp_proxy_file: String,
    #[serde(default)]
    pub bun_relay_url: String,
    #[serde(default)]
    pub cache_file: String,
}

impl Default for WarpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pool_size: default_pool_size(),
            preload_cap: default_preload_cap(),
            max_refill_workers: default_max_refill_workers(),
            stack: default_stack(),
            proxy_fallback: false,
            source_ipv6: String::new(),
            register_proxy_file: String::new(),
            udp_proxy_file: String::new(),
            bun_relay_url: String::new(),
            cache_file: String::new(),
        }
    }
}

fn default_pool_size() -> usize {
    2
}
fn default_preload_cap() -> usize {
    64
}
fn default_max_refill_workers() -> usize {
    8
}
fn default_stack() -> String {
    "ipv6".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpstreamConfig {
    #[serde(default = "default_zen_base")]
    pub zen: String,
    #[serde(default = "default_go_base")]
    pub go: String,
    #[serde(default = "default_anon_base")]
    pub anonymous: String,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            zen: default_zen_base(),
            go: default_go_base(),
            anonymous: default_anon_base(),
        }
    }
}

fn default_zen_base() -> String {
    "https://opencode.ai/zen".to_string()
}
fn default_go_base() -> String {
    "https://opencode.ai/zen/go".to_string()
}
fn default_anon_base() -> String {
    "https://opencode.ai/inference".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RetryConfig {
    #[serde(default = "default_max_attempts")]
    pub max_attempts: usize,
    #[serde(default = "default_timeout_secs")]
    pub timeout_seconds: u64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: default_max_attempts(),
            timeout_seconds: default_timeout_secs(),
        }
    }
}

fn default_max_attempts() -> usize {
    6
}
fn default_timeout_secs() -> u64 {
    180
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PerformanceConfig {
    #[serde(default = "default_max_idle_conns")]
    pub max_idle_conns: usize,
    #[serde(default = "default_max_idle_per_host")]
    pub max_idle_conns_per_host: usize,
    #[serde(default = "default_idle_timeout")]
    pub idle_conn_timeout_seconds: u64,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_seconds: u64,
    #[serde(default = "default_attempt_timeout")]
    pub attempt_timeout_seconds: u64,
    #[serde(default = "default_first_event_timeout")]
    pub first_event_timeout_seconds: u64,
    #[serde(default = "default_stream_idle_timeout")]
    pub stream_idle_timeout_seconds: u64,
    #[serde(default = "default_stream_max_seconds")]
    pub stream_max_seconds: u64,
    #[serde(default = "default_max_concurrent_requests")]
    pub max_concurrent_requests: usize,
    #[serde(default = "default_max_concurrent_uploads")]
    pub max_concurrent_uploads: usize,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            max_idle_conns: default_max_idle_conns(),
            max_idle_conns_per_host: default_max_idle_per_host(),
            idle_conn_timeout_seconds: default_idle_timeout(),
            connect_timeout_seconds: default_connect_timeout(),
            attempt_timeout_seconds: default_attempt_timeout(),
            first_event_timeout_seconds: default_first_event_timeout(),
            stream_idle_timeout_seconds: default_stream_idle_timeout(),
            stream_max_seconds: default_stream_max_seconds(),
            max_concurrent_requests: default_max_concurrent_requests(),
            max_concurrent_uploads: default_max_concurrent_uploads(),
        }
    }
}

fn default_max_idle_conns() -> usize {
    64
}
fn default_max_idle_per_host() -> usize {
    16
}
fn default_idle_timeout() -> u64 {
    90
}
fn default_connect_timeout() -> u64 {
    8
}
fn default_attempt_timeout() -> u64 {
    60
}
fn default_first_event_timeout() -> u64 {
    60
}
fn default_stream_idle_timeout() -> u64 {
    120
}
fn default_stream_max_seconds() -> u64 {
    300
}
fn default_max_concurrent_requests() -> usize {
    64
}
fn default_max_concurrent_uploads() -> usize {
    16
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ModelsConfig {
    #[serde(default = "default_refresh_secs")]
    pub refresh_seconds: u64,
    #[serde(default = "default_true")]
    pub free_only: bool,
}

impl Default for ModelsConfig {
    fn default() -> Self {
        Self {
            refresh_seconds: default_refresh_secs(),
            free_only: true,
        }
    }
}

fn default_refresh_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_ring_size")]
    pub ring_size: usize,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            ring_size: default_ring_size(),
        }
    }
}

fn default_log_level() -> String {
    "info".to_string()
}
fn default_ring_size() -> usize {
    1000
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ReasoningConfig {
    #[serde(default)]
    pub effort: String,
    #[serde(default)]
    pub effort_by_model: HashMap<String, String>,
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let raw = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("failed to read config {:?}: {e}", path.as_ref()))?;
        let mut cfg: Config =
            serde_json::from_str(&raw).map_err(|e| format!("invalid config JSON: {e}"))?;
        cfg.normalize()?;
        Ok(cfg)
    }

    pub fn normalize(&mut self) -> Result<(), String> {
        if self.listen.trim().is_empty() {
            self.listen = default_listen();
        }
        if self.upstream.anonymous.trim().is_empty() {
            self.upstream.anonymous = default_anon_base();
        }
        if self.upstream.zen.trim().is_empty() {
            self.upstream.zen = default_zen_base();
        }
        if self.upstream.go.trim().is_empty() {
            self.upstream.go = default_go_base();
        }
        if self.warp.pool_size == 0 {
            self.warp.pool_size = default_pool_size();
        }
        if self.warp.pool_size > 512 {
            return Err("warp.pool_size must be between 1 and 512".to_string());
        }
        if self.warp.preload_cap == 0 {
            self.warp.preload_cap = default_preload_cap();
        }
        if self.warp.max_refill_workers == 0 {
            self.warp.max_refill_workers = default_max_refill_workers();
        }
        let s = self.warp.stack.trim().to_ascii_lowercase();
        self.warp.stack = match s.as_str() {
            "" | "ipv6" | "v6" => "ipv6".to_string(),
            "ipv4" | "v4" => "ipv4".to_string(),
            "dual" | "both" => "dual".to_string(),
            other => return Err(format!("unsupported warp.stack {other:?}; use ipv6, ipv4, or dual")),
        };
        if !self.warp.source_ipv6.trim().is_empty() {
            let trimmed = self.warp.source_ipv6.trim();
            let (addr_str, bits_str) = trimmed
                .split_once('/')
                .ok_or_else(|| format!("warp.source_ipv6 must be a CIDR prefix, got {trimmed:?}"))?;
            let addr: IpAddr = addr_str
                .parse()
                .map_err(|_| format!("invalid IPv6 address in warp.source_ipv6: {trimmed:?}"))?;
            let bits: u8 = bits_str
                .parse()
                .map_err(|_| format!("invalid prefix length in warp.source_ipv6: {trimmed:?}"))?;
            if !addr.is_ipv6() || bits > 64 {
                return Err("warp.source_ipv6 must be an IPv6 prefix of /64 or shorter".to_string());
            }
        }
        if self.retry.max_attempts == 0 {
            self.retry.max_attempts = 1;
        }
        if self.retry.timeout_seconds == 0 {
            self.retry.timeout_seconds = default_timeout_secs();
        }
        if self.models.refresh_seconds == 0 {
            self.models.refresh_seconds = default_refresh_secs();
        }
        Ok(())
    }

    pub fn effective_preload(&self) -> usize {
        self.warp.pool_size.min(self.warp.preload_cap).max(1)
    }

    pub fn reasoning_effort_for(&self, model: &str) -> Option<&str> {
        let stripped = model.strip_prefix("opencode/").unwrap_or(model);
        if let Some(v) = self.reasoning.effort_by_model.get(model) {
            if !v.trim().is_empty() {
                return Some(v.trim());
            }
        }
        if let Some(v) = self.reasoning.effort_by_model.get(stripped) {
            if !v.trim().is_empty() {
                return Some(v.trim());
            }
        }
        if !self.reasoning.effort.trim().is_empty() {
            Some(self.reasoning.effort.trim())
        } else {
            None
        }
    }

    pub fn is_authorized(&self, bearer: Option<&str>) -> bool {
        if self.server_keys.is_empty() {
            return true;
        }
        let Some(token) = bearer else {
            return false;
        };
        let token = token.trim();
        self.server_keys
            .iter()
            .any(|k| constant_time_eq(k.as_bytes(), token.as_bytes()))
    }

    /// Returns true if `listen` binds to a non-loopback address (0.0.0.0, ::, or LAN IP).
    pub fn is_non_loopback_listen(&self) -> bool {
        match self.listen.parse::<std::net::SocketAddr>() {
            Ok(addr) => !addr.ip().is_loopback(),
            Err(_) => true,
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_stb_style_config_and_caps_preload() {
        let raw = r#"{
            "listen": "127.0.0.1:20129",
            "server_keys": ["free", "sk-opencode-local"],
            "anonymous": true,
            "warp": {
                "enabled": true,
                "pool_size": 512,
                "stack": "ipv6",
                "register_proxy_file": "/etc/opencode2api/vless_proxies.txt"
            },
            "proxies": ["http://10.201.0.1:40001"],
            "reasoning": { "effort": "max" }
        }"#;
        let mut cfg: Config = serde_json::from_str(raw).unwrap();
        cfg.normalize().unwrap();
        assert_eq!(cfg.effective_preload(), 64);
        assert_eq!(cfg.warp.max_refill_workers, 8);
        assert!(cfg.is_authorized(Some("sk-opencode-local")));
        assert!(!cfg.is_authorized(Some("wrong")));
        assert!(!cfg.is_non_loopback_listen());
        assert_eq!(cfg.reasoning_effort_for("muse-ember-1.1-free"), Some("max"));

        cfg.listen = "0.0.0.0:20129".to_string();
        assert!(cfg.is_non_loopback_listen());
    }
}
