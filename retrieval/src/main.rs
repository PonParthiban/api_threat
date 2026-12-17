#![forbid(unsafe_code)]

use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::signal;

use threatscope_retrieval::config::RetrievalConfig;
use threatscope_retrieval::db::load_pulses_from_pg;
use threatscope_retrieval::index::{IndexStats, RetrieveRequest, SearchIndex};

#[derive(Clone)]
struct AppState {
    index: Arc<RwLock<Arc<SearchIndex>>>,
    database_url: String,
}

#[derive(Serialize)]
struct HealthBody {
    status: &'static str,
    stats: IndexStats,
}

#[tokio::main]
async fn main() {
    let cfg = match RetrievalConfig::load() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("configuration error: {err}");
            std::process::exit(1);
        }
    };

    let initial_pulses = match load_pulses_from_pg(&cfg.database_url).await {
        Ok(p) => p,
        Err(err) => {
            eprintln!("initial PostgreSQL load failed: {err}");
            std::process::exit(1);
        }
    };

    let initial_index = Arc::new(SearchIndex::build(initial_pulses));
    log_index_stats("startup", initial_index.stats());

    let shared_index = Arc::new(RwLock::new(initial_index));
    let state = AppState {
        index: Arc::clone(&shared_index),
        database_url: cfg.database_url.clone(),
    };

    // Background refresh rebuilds the next snapshot offline before swapping the Arc,
    // so concurrent searches never block on database queries or index building.
    let refresh_state = state.clone();
    let refresh_interval = cfg.refresh_interval;
    let refresh_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(refresh_interval);
        interval.tick().await; // Skip immediate first tick (already built at startup).
        loop {
            interval.tick().await;
            match load_pulses_from_pg(&refresh_state.database_url).await {
                Ok(pulses) => {
                    let built = match tokio::task::spawn_blocking(move || {
                        Arc::new(SearchIndex::build(pulses))
                    })
                    .await
                    {
                        Ok(idx) => idx,
                        Err(join_err) => {
                            eprintln!("retrieval refresh build join error: {join_err}");
                            continue;
                        }
                    };
                    let stats = built.stats();
                    if let Ok(mut guard) = refresh_state.index.write() {
                        *guard = built;
                        log_index_stats("refresh", stats);
                    }
                }
                Err(err) => {
                    eprintln!("retrieval refresh failed (keeping previous snapshot): {err}");
                }
            }
        }
    });

    let app = Router::new()
        .route("/health", get(handle_health))
        .route("/retrieve", post(handle_retrieve))
        .with_state(state);

    let listener = match TcpListener::bind(cfg.listen_addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("bind {} failed: {err}", cfg.listen_addr);
            std::process::exit(1);
        }
    };

    eprintln!(
        "ThreatScope Rust retrieval listening on http://{} (refresh interval: {}s)",
        cfg.listen_addr,
        cfg.refresh_interval.as_secs()
    );

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        eprintln!("retrieval HTTP server error: {err}");
        refresh_handle.abort();
        std::process::exit(1);
    }

    refresh_handle.abort();
    let _ = tokio::time::timeout(Duration::from_secs(2), refresh_handle).await;
    eprintln!("ThreatScope Rust retrieval stopped cleanly.");
}

async fn handle_health(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let snapshot = match state.index.read() {
        Ok(guard) => Arc::clone(&guard),
        Err(poisoned) => Arc::clone(&poisoned.into_inner()),
    };
    let stats = snapshot.stats();
    match serde_json::to_value(HealthBody {
        status: "ok",
        stats,
    }) {
        Ok(v) => (StatusCode::OK, Json(v)),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("encode health: {err}") })),
        ),
    }
}

async fn handle_retrieve(
    State(state): State<AppState>,
    Json(req): Json<RetrieveRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    let snapshot = match state.index.read() {
        Ok(guard) => Arc::clone(&guard),
        Err(poisoned) => Arc::clone(&poisoned.into_inner()),
    };

    let result = match tokio::task::spawn_blocking(move || snapshot.search(&req)).await {
        Ok(res) => res,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("search worker failed: {err}") })),
            );
        }
    };

    match result {
        Ok(resp) => match serde_json::to_value(resp) {
            Ok(v) => (StatusCode::OK, Json(v)),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("encode response: {err}") })),
            ),
        },
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        ),
    }
}

fn log_index_stats(phase: &str, stats: IndexStats) {
    let rss_mb = (stats.rss_bytes as f64) / (1024.0 * 1024.0);
    let idx_mb = (stats.estimated_index_bytes as f64) / (1024.0 * 1024.0);
    eprintln!(
        "retrieval index [{phase}]: pulses={} indicators={} build_ms={} est_index_mb={:.2} rss_mb={:.2}",
        stats.pulses_indexed,
        stats.indicators_indexed,
        stats.build_duration_ms,
        idx_mb,
        rss_mb
    );
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = signal::unix::signal(signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
