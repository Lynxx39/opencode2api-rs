mod config;
mod gateway;
mod metrics;
mod models;
mod toolshape;
mod warp;

use config::Config;
use gateway::AppState;
use models::ModelCatalog;
use reqwest::{Client, Proxy};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use warp::pool::WarpPool;
use warp::Stack;

#[derive(Debug)]
struct Args {
    config: String,
    listen: Option<String>,
}

impl Args {
    fn parse_env() -> Self {
        let mut config = "config.json".to_string();
        let mut listen = None;
        let mut it = std::env::args().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--config" | "-config" | "-c" => {
                    if let Some(v) = it.next() {
                        config = v;
                    }
                }
                "--listen" | "-listen" | "-l" => {
                    if let Some(v) = it.next() {
                        listen = Some(v);
                    }
                }
                "--help" | "-h" => {
                    println!("opencode2api-rs --config <path> [--listen <addr:port>]");
                    std::process::exit(0);
                }
                other => {
                    if let Some(v) = other.strip_prefix("--config=") {
                        config = v.to_string();
                    } else if let Some(v) = other.strip_prefix("--listen=") {
                        listen = Some(v.to_string());
                    }
                }
            }
        }
        Self { config, listen }
    }
}

fn build_upstream_client(cfg: &Config) -> Result<Client, String> {
    let mut builder = Client::builder()
        .connect_timeout(Duration::from_secs(cfg.performance.connect_timeout_seconds.max(1)))
        // Do NOT set global .timeout() here: reqwest applies it to the full
        // response body lifetime, which aborts long SSE streaming completions.
        // Header/connect timeouts are enforced per-request with tokio::time::timeout.
        .pool_max_idle_per_host(cfg.performance.max_idle_conns_per_host.max(4))
        .pool_idle_timeout(Duration::from_secs(cfg.performance.idle_conn_timeout_seconds.max(10)));

    if let Some(first_proxy) = cfg.proxies.iter().map(|s| s.trim()).find(|s| !s.is_empty()) {
        let proxy = Proxy::all(first_proxy)
            .map_err(|e| format!("invalid upstream proxy {first_proxy:?}: {e}"))?;
        info!(proxy = %first_proxy, "configured upstream proxy");
        builder = builder.proxy(proxy);
    }

    builder
        .build()
        .map_err(|e| format!("build upstream HTTP client: {e}"))
}

#[tokio::main]
async fn main() {
    let args = Args::parse_env();

    let mut cfg = match Config::load(&args.config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    if let Some(listen_override) = args.listen {
        if !listen_override.trim().is_empty() {
            cfg.listen = listen_override;
        }
    }
    if cfg.server_keys.is_empty() && cfg.is_non_loopback_listen() {
        eprintln!(
            "error: refusing to bind non-loopback address {} with empty server_keys (fail-closed)",
            cfg.listen
        );
        std::process::exit(1);
    }

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(cfg.logging.level.clone()));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .init();

    let client = match build_upstream_client(&cfg) {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "failed to build HTTP client");
            std::process::exit(1);
        }
    };

    let warp_pool = if cfg.warp.enabled {
        let stack = match Stack::parse(&cfg.warp.stack) {
            Ok(s) => s,
            Err(e) => {
                error!(error = %e, "invalid warp.stack");
                std::process::exit(1);
            }
        };
        match WarpPool::new_with_cache(
            cfg.warp.pool_size,
            cfg.warp.preload_cap,
            cfg.warp.max_refill_workers,
            stack,
            &cfg.warp.register_proxy_file,
            &cfg.warp.udp_proxy_file,
            &cfg.warp.cache_file,
        ) {
            Ok(pool) => {
                info!(
                    pool_size = cfg.warp.pool_size,
                    preload_cap = cfg.effective_preload(),
                    max_refill_workers = cfg.warp.max_refill_workers,
                    stack = stack.as_str(),
                    "starting WARP registration pool (Phase 1 MVP)"
                );
                pool.spawn_refill();
                Some(pool)
            }
            Err(e) => {
                warn!(error = %e, "failed to initialize WARP pool; continuing without it");
                None
            }
        }
    } else {
        None
    };

    let catalog = ModelCatalog::new(
        client.clone(),
        cfg.upstream.anonymous.clone(),
        cfg.models.free_only,
        cfg.models.refresh_seconds,
    );
    catalog.spawn_refresh_loop();

    let addr: SocketAddr = match cfg.listen.parse() {
        Ok(a) => a,
        Err(e) => {
            error!(listen = %cfg.listen, error = %e, "invalid listen address");
            std::process::exit(1);
        }
    };

    let max_reqs = cfg.performance.max_concurrent_requests.clamp(1, 256);
    let max_uploads = cfg.performance.max_concurrent_uploads.clamp(1, 64);
    let state = Arc::new(AppState {
        egress: gateway::EgressPool::new(&cfg, client.clone(), warp_pool.clone()),
        metrics: metrics::Metrics::new(),
        req_sem: Arc::new(tokio::sync::Semaphore::new(max_reqs)),
        upload_sem: Arc::new(tokio::sync::Semaphore::new(max_uploads)),
        max_concurrent_requests: max_reqs,
        max_concurrent_uploads: max_uploads,
        cfg,
        catalog,
        warp_pool: warp_pool.clone(),
        started_at: Instant::now(),
    });

    let app = gateway::router(state);
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            error!(address = %addr, error = %e, "failed to bind listener");
            std::process::exit(1);
        }
    };

    info!(address = %addr, version = env!("CARGO_PKG_VERSION"), "opencode2api-rs listening");

    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(warp_pool))
        .await
    {
        error!(error = %e, "server exited with error");
        std::process::exit(1);
    }
}

async fn shutdown_signal(warp_pool: Option<Arc<WarpPool>>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received");
    if let Some(pool) = warp_pool {
        pool.close();
    }
}
