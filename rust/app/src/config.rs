use std::{env, net::SocketAddr, str::FromStr};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:3000";

pub struct Settings {
    pub bind_addr: SocketAddr,
}

impl Settings {
    pub fn from_env() -> Result<Self, String> {
        let bind_addr = env::var("PULSE_BIND_ADDR").unwrap_or_else(|_| DEFAULT_BIND_ADDR.into());
        let bind_addr = SocketAddr::from_str(&bind_addr)
            .map_err(|error| format!("invalid PULSE_BIND_ADDR: {error}"))?;

        Ok(Self { bind_addr })
    }
}
