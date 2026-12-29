use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelEntry {
    pub id: String,
    #[serde(default = "default_object")]
    pub object: String,
    #[serde(default)]
    pub created: i64,
    #[serde(default = "default_owned_by")]
    pub owned_by: String,
}

fn default_object() -> String {
    "model".to_string()
}

fn default_owned_by() -> String {
    "opencode".to_string()
}

#[derive(Debug, Deserialize)]
struct ModelsEnvelope {
    #[serde(default)]
    data: Vec<ModelEntry>,
}

struct CatalogInner {
    models: Vec<ModelEntry>,
    last_refresh: Option<Instant>,
    last_error: Option<String>,
}

pub struct ModelCatalog {
    client: Client,
    base_url: String,
    free_only: bool,
    refresh_interval: Duration,
    inner: RwLock<CatalogInner>,
}

impl ModelCatalog {
    pub fn new(
        client: Client,
        base_url: String,
        free_only: bool,
        refresh_seconds: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            free_only,
            refresh_interval: Duration::from_secs(refresh_seconds.max(30)),
            inner: RwLock::new(CatalogInner {
                models: Vec::new(),
                last_refresh: None,
                last_error: None,
            }),
        })
    }

    pub async fn refresh(&self) -> Result<usize, String> {
        let url = format!("{}/v1/models", self.base_url);
        let resp = self
            .client
            .get(&url)
            .header("User-Agent", "opencode/2.0/cli")
            .send()
            .await
            .map_err(|e| format!("fetch models from {url}: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let msg = format!("upstream /v1/models returned HTTP {}", status.as_u16());
            let mut inner = self.inner.write().unwrap();
            inner.last_error = Some(msg.clone());
            return Err(msg);
        }
        let env: ModelsEnvelope = resp
            .json()
            .await
            .map_err(|e| format!("decode /v1/models JSON: {e}"))?;
        let mut models = env.data;
        if self.free_only {
            models.retain(|m| is_free_model(&m.id));
        }
        models.sort_by(|a, b| a.id.cmp(&b.id));
        let count = models.len();
        {
            let mut inner = self.inner.write().unwrap();
            inner.models = models;
            inner.last_refresh = Some(Instant::now());
            inner.last_error = None;
        }
        info!(count, free_only = self.free_only, "refreshed model catalog");
        Ok(count)
    }

    pub fn spawn_refresh_loop(self: &Arc<Self>) {
        let catalog = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(e) = catalog.refresh().await {
                warn!(error = %e, "initial model refresh failed");
            }
            let mut ticker = tokio::time::interval(catalog.refresh_interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Err(e) = catalog.refresh().await {
                    warn!(error = %e, "periodic model refresh failed");
                }
            }
        });
    }

    pub fn list(&self) -> Vec<ModelEntry> {
        self.inner.read().unwrap().models.clone()
    }

    pub fn status(&self) -> (usize, Option<String>) {
        let inner = self.inner.read().unwrap();
        (inner.models.len(), inner.last_error.clone())
    }
}

pub fn is_free_model(id: &str) -> bool {
    let lower = id.trim().to_ascii_lowercase();
    lower.ends_with("-free") || lower.contains(":free")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_free_models_correctly() {
        assert!(is_free_model("deepseek-v4.1-flash-free"));
        assert!(is_free_model("muse-ember-1.1-free"));
        assert!(!is_free_model("gpt-4o"));
    }
}
