use std::{
    error::Error,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pulse_app::{config::Settings, http, mailbox::MailboxStore, relay_auth::RelayAuthStore};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let settings = Settings::from_env()?;
    let relay_auth = RelayAuthStore::open(&settings.database_path)?;
    let mailbox = MailboxStore::open(&settings.database_path)?;
    let mailbox_cleanup = mailbox.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60 * 60));
        loop {
            interval.tick().await;
            let Ok(now_ms) = SystemTime::now().duration_since(UNIX_EPOCH) else {
                continue;
            };
            if mailbox_cleanup
                .purge_expired(now_ms.as_millis() as u64)
                .is_err()
            {
                eprintln!("Pulse mailbox expiry cleanup failed");
            }
        }
    });
    let listener = TcpListener::bind(settings.bind_addr).await?;
    let local_addr = listener.local_addr()?;

    println!("Pulse listening on http://{local_addr}");
    axum::serve(
        listener,
        http::router_with_trusted_proxies(relay_auth, mailbox, settings.trusted_proxy_ips)
            .into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    Ok(())
}

async fn shutdown_signal() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        eprintln!("Failed to listen for shutdown signal: {error}");
    }
}
