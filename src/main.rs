mod config;
mod crypto;
mod handlers;
mod oidc;
mod server;

use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::watch;
use tracing::{info, warn};
use tracing_subscriber::{EnvFilter, fmt};

#[tokio::main]
async fn main() -> Result<()> {
    let cfg = config::parse_config().context("reading configuration")?;

    // Initialise tracing.
    let filter = cfg.global.log_filter.as_deref().unwrap_or("info");
    fmt()
        .with_env_filter(EnvFilter::try_new(filter).unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    info!(services = cfg.services.len(), "kanibr starting");

    let crypto = Arc::new(crypto::CryptoKeys::new(&cfg.global.cookie_secret));

    // Discover OIDC providers for all services in parallel.
    let mut discovery_tasks = Vec::new();
    for svc_cfg in cfg.services {
        let crypto = crypto.clone();
        discovery_tasks.push(tokio::spawn(async move {
            oidc::ServiceState::discover(svc_cfg, crypto).await
        }));
    }

    let mut service_states = Vec::new();
    for task in discovery_tasks {
        let state = task
            .await
            .context("discovery task panicked")?
            .context("OIDC discovery failed")?;
        service_states.push(state);
    }

    // Bind one Unix socket per service (fail fast before spawning listeners).
    let mut listeners = Vec::new();
    for state in &service_states {
        let listener = server::bind_unix_listener(&state.config.socket_path)?;
        listeners.push(listener);
    }

    // Shutdown channel.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Spawn a listener task per service.
    let mut tasks = Vec::new();
    for (state, listener) in service_states.into_iter().zip(listeners) {
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(server::run_service(state, listener, rx)));
    }

    // Notify systemd after sockets and handlers are set up
    if let Err(err) = sd_notify::notify(&[sd_notify::NotifyState::Ready]) {
        warn!("Failed to notify systemd: {}", err);
    }

    info!("all services running; waiting for shutdown signal");

    wait_for_signal().await;

    info!("shutdown signal received; stopping services");
    let _ = shutdown_tx.send(true);

    for task in tasks {
        let _ = task.await;
    }

    info!("kanibr stopped");
    Ok(())
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt()).expect("SIGINT handler");
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = sigint.recv() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.expect("Ctrl-C handler");
    }
}
