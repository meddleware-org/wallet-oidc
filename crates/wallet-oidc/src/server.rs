//! Running the provider: the two listeners, the background purge and graceful shutdown.
//!
//! [`serve`] takes already-bound listeners and a shutdown future, so the tests run the real servers on ephemeral ports and stop them
//! deterministically, and the binary passes SIGTERM. On shutdown both listeners stop accepting and finish the requests in flight (a
//! Kubernetes pod gets SIGTERM, then its grace period).
//!
//! The purge deletes expired challenges, codes and assertion ids every minute. It is not the only defence: adding a challenge also
//! deletes that address's expired ones, and every spend is a delete, so a missed purge costs only table size.

use core::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::app::{App, Metrics, Shared};
use crate::config::{Config, ServeSettings};
use crate::routes::{meta, public_router};
use crate::store::{PgStore, Store};

/// How often expired rows are purged.
pub const PURGE_INTERVAL: Duration = Duration::from_secs(60);

/// Removes expired rows once and counts them. A failure is logged (a fixed word) and counted, never fatal: the next run tries again.
pub async fn purge_once<S: Store>(app: &App<S>) {
    match app.store.purge_expired(app.clock.now()).await {
        Ok(purged) => {
            let total = purged.challenges + purged.codes + purged.assertions;
            Metrics::add(&app.metrics.purged, total);
            if total > 0 {
                tracing::info!(
                    challenges = purged.challenges,
                    codes = purged.codes,
                    assertions = purged.assertions,
                    "purged expired rows"
                );
            }
        }
        Err(_) => {
            Metrics::inc(&app.metrics.purge_failures);
            tracing::warn!(reason = "purge_failed", "purge failed");
        }
    }
}

/// Completes when the stop signal is true (or its sender is gone). A function of its own because the guard `wait_for` returns is not
/// `Send`, and must not be held in a future that is spawned: here it is dropped before the function returns.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

/// Purges every [`PURGE_INTERVAL`] until `stop` turns true.
async fn purge_loop<S: Store>(app: Shared<S>, mut stop: watch::Receiver<bool>) {
    let mut ticker = tokio::time::interval(PURGE_INTERVAL);
    loop {
        tokio::select! {
            _ = ticker.tick() => purge_once(&app).await,
            () = stopped(&mut stop) => return,
        }
    }
}

/// Serves the public API on `public` and the metrics on `metrics` until `shutdown` completes, then drains and returns.
///
/// # Errors
///
/// An I/O error from either server.
pub async fn serve<S: Store>(
    app: Shared<S>,
    public: TcpListener,
    metrics: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let (stop_tx, stop_rx) = watch::channel(false);
    // One future turns the caller's shutdown into the signal all three tasks watch.
    let stopper = async move {
        shutdown.await;
        let _ = stop_tx.send(true);
    };
    let wait = |mut rx: watch::Receiver<bool>| async move { stopped(&mut rx).await };
    let public_server = axum::serve(public, public_router(app.clone())).with_graceful_shutdown(wait(stop_rx.clone()));
    let metrics_server =
        axum::serve(metrics, meta::metrics_router(app.clone())).with_graceful_shutdown(wait(stop_rx.clone()));
    let (_, public_result, metrics_result, ()) =
        tokio::join!(stopper, public_server, metrics_server, purge_loop(app, stop_rx));
    public_result?;
    metrics_result
}

/// Completes on Ctrl-C or SIGTERM (Kubernetes stops a pod with SIGTERM).
pub async fn shutdown_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            // If the handler cannot be installed, only Ctrl-C stops the process: wait forever here rather than stop at once.
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! { _ = interrupt => {}, _ = terminate => {} }
}

/// `wallet-oidc serve`: reads the environment, connects (lazily) to PostgreSQL, binds both listeners and serves until `shutdown`.
///
/// # Errors
///
/// A configuration error (named by variable, never by value) or a failure to bind.
pub async fn run_serve(
    get: impl Fn(&str) -> Option<String>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let config = Config::from_env(&get)?;
    let settings = ServeSettings::from_env(&get)?;
    // The pool connects on first use, so the process starts and answers `/healthz` while the database is down.
    let store = PgStore::new(settings.database.lazy_pool(settings.pool_size)?);
    let issuer = config.issuer.clone();
    let app = Arc::new(App::new(config, store));
    let public = TcpListener::bind(settings.listen).await?;
    let metrics = TcpListener::bind(settings.metrics_listen).await?;
    tracing::info!(issuer = %issuer, listen = %settings.listen, metrics = %settings.metrics_listen, tls = settings.database.tls_enabled(), "listening");
    serve(app, public, metrics, shutdown).await?;
    tracing::info!("stopped");
    Ok(())
}

/// `wallet-oidc migrate`: applies the embedded migrations with the credentials in `DATABASE_URL` (the owner role).
///
/// # Errors
///
/// A configuration error or a failed migration.
pub async fn run_migrate(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<()> {
    let settings = crate::config::database_from_env(&get)?;
    // One connection is enough: migrations run one after another.
    PgStore::new(settings.lazy_pool(1)?).migrate().await?;
    Ok(())
}
