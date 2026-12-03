use std::error::Error;

use pulse_app::{config::Settings, http, relay_auth::RelayAuthStore};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let settings = Settings::from_env()?;
    let relay_auth = RelayAuthStore::open(&settings.database_path)?;
    let listener = TcpListener::bind(settings.bind_addr).await?;
    let local_addr = listener.local_addr()?;

    println!("Pulse listening on http://{local_addr}");
    axum::serve(listener, http::router(relay_auth))
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        eprintln!("Failed to listen for shutdown signal: {error}");
    }
}
