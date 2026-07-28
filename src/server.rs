//! Per-service Unix-socket HTTP/1.1 listener with graceful shutdown.

use std::fs;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::UnixListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Duration, timeout};
use tracing::{error, info, warn};

use crate::handlers;
use crate::oidc::ServiceState;

/// Bind a Unix socket at `path`.  Removes an existing socket at that path; bails
/// out if a non-socket file is present.
pub fn bind_unix_listener(path: &std::path::Path) -> Result<UnixListener> {
    if path.exists() {
        let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
        use_unix_file_type_check(meta.file_type(), path)?;
        fs::remove_file(path)
            .with_context(|| format!("removing stale socket {}", path.display()))?;
    }
    let listener = UnixListener::bind(path)
        .with_context(|| format!("binding Unix socket {}", path.display()))?;
    set_socket_permissions(path)?;
    Ok(listener)
}

#[cfg(unix)]
fn use_unix_file_type_check(ft: fs::FileType, path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::FileTypeExt;
    if !ft.is_socket() {
        bail!(
            "path {} exists and is not a Unix socket; refusing to overwrite",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn use_unix_file_type_check(_ft: fs::FileType, path: &std::path::Path) -> Result<()> {
    bail!(
        "Unix socket support not available on this platform: {}",
        path.display()
    );
}

fn set_socket_permissions(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))
            .with_context(|| format!("setting permissions on {}", path.display()))?;
    }
    Ok(())
}

/// Serve a single Unix-socket listener until the shutdown channel fires.
/// After the accept loop exits the socket file is removed.
pub async fn run_service(
    state: Arc<ServiceState>,
    listener: UnixListener,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let service_name = state.config.service_name.clone();
    let socket_path = state.config.socket_path.clone();

    info!(service = %service_name, socket = %socket_path.display(), "listening");

    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept() => {
                match result {
                    Ok((stream, _)) => {
                        let state = state.clone();
                        let sn = service_name.clone();
                        connections.spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                let state = state.clone();
                                async move { handlers::handle(req, state).await }
                            });
                            if let Err(e) = http1::Builder::new().serve_connection(io, svc).await {
                                // Closed connection errors are expected and not worth logging.
                                if !is_connection_closed_error(&e) {
                                    warn!(service = %sn, error = %e, "connection error");
                                }
                            }
                        });
                    }
                    Err(e) => {
                        error!(service = %service_name, error = %e, "accept error");
                    }
                }
            }
            result = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(e)) = result {
                    warn!(service = %service_name, error = %e, "connection task failed");
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    let drain_connections = async {
        while let Some(result) = connections.join_next().await {
            if let Err(e) = result {
                warn!(service = %service_name, error = %e, "connection task failed");
            }
        }
    };
    if timeout(Duration::from_secs(10), drain_connections)
        .await
        .is_err()
    {
        warn!(service = %service_name, "aborting connections after shutdown timeout");
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }

    // Remove the socket file on clean shutdown.
    if let Err(e) = fs::remove_file(&socket_path) {
        warn!(socket = %socket_path.display(), error = %e, "could not remove socket on shutdown");
    } else {
        info!(service = %state.config.service_name, "socket removed");
    }
}

fn is_connection_closed_error(e: &hyper::Error) -> bool {
    // Treat "connection reset / closed" errors as non-actionable.
    let s = e.to_string();
    s.contains("connection closed") || s.contains("broken pipe") || s.contains("reset")
}

/// Build a simple `Full<Bytes>` response (used in tests / internal utilities).
pub fn _simple_response(status: hyper::StatusCode, body: &str) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(status)
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap()
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::watch;

    use super::*;

    fn test_socket_dir() -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-sockets");
        std::fs::create_dir_all(&dir).expect("create target/test-sockets");
        dir
    }

    fn socket_path(name: &str) -> PathBuf {
        test_socket_dir().join(format!("{name}.sock"))
    }

    fn test_state(sock: PathBuf) -> Arc<crate::oidc::ServiceState> {
        let crypto = Arc::new(crate::crypto::CryptoKeys::new(&[0xAB; 32]));
        let mut config = crate::config::test_service_config();
        config.socket_path = sock;
        crate::oidc::ServiceState::new_for_test(config, crypto)
    }

    // ── bind_unix_listener ───────────────────────────────────────────────────

    #[test]
    fn test_bind_refuses_to_overwrite_regular_file() {
        let path = socket_path("refuse-regular-file");
        // Remove any leftover socket from a previous run.
        let _ = std::fs::remove_file(&path);
        // Create a regular file at the target path.
        std::fs::write(&path, b"not a socket").unwrap();

        let result = bind_unix_listener(&path);
        assert!(result.is_err(), "expected error when regular file exists");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("not a Unix socket"),
            "unexpected error message: {msg}"
        );

        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn test_bind_removes_stale_socket_and_rebinds() {
        let path = socket_path("rebind-stale-socket");
        let _ = std::fs::remove_file(&path);

        // First bind — creates the socket.
        let listener1 = bind_unix_listener(&path).expect("first bind");
        drop(listener1);
        // Socket file is still present (no shutdown cleanup).
        assert!(path.exists(), "socket should still exist after drop");

        // Second bind — should remove the stale socket and succeed.
        let listener2 = bind_unix_listener(&path).expect("second bind after stale socket");
        drop(listener2);

        std::fs::remove_file(&path).ok();
    }

    // ── run_service ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_unix_socket_serves_real_http_request() {
        let path = socket_path("serves-http");
        let _ = std::fs::remove_file(&path);

        let state = test_state(path.clone());
        let listener = bind_unix_listener(&path).expect("bind");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let server = tokio::spawn(run_service(state, listener, shutdown_rx));

        // Give the accept loop a moment to start.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // Connect via Unix stream and send a minimal HTTP/1.1 request.
        let mut stream = tokio::net::UnixStream::connect(&path)
            .await
            .expect("connect to test socket");
        stream
            .write_all(b"GET /auth HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");
        // Do NOT shutdown the write half here: hyper needs to fully receive the
        // request before it can process and respond.  With `Connection: close`,
        // the server will close the connection after sending the response.

        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read response");
        let response = String::from_utf8_lossy(&buf);

        // Without a session cookie /auth must redirect to login.
        assert!(
            response.starts_with("HTTP/1.1 302"),
            "expected 302, got: {response}"
        );
        assert!(
            response.contains("/_kanidm-auth/login"),
            "expected login redirect in: {response}"
        );

        shutdown_tx.send(true).expect("send shutdown");
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn test_shutdown_waits_for_open_connections() {
        let path = socket_path("drains-connections");
        let _ = std::fs::remove_file(&path);

        let state = test_state(path.clone());
        let listener = bind_unix_listener(&path).expect("bind");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut server = tokio::spawn(run_service(state, listener, shutdown_rx));

        let stream = tokio::net::UnixStream::connect(&path)
            .await
            .expect("connect to test socket");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        shutdown_tx.send(true).expect("send shutdown");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut server)
                .await
                .is_err(),
            "server stopped before its open connection completed"
        );

        drop(stream);
        tokio::time::timeout(std::time::Duration::from_secs(1), server)
            .await
            .expect("server should stop after connection closes")
            .expect("server task");
    }
}
