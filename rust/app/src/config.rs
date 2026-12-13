use std::{
    collections::HashSet,
    env,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    str::FromStr,
};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:3000";

pub struct Settings {
    pub bind_addr: SocketAddr,
    pub database_path: PathBuf,
    pub trusted_proxy_ips: HashSet<IpAddr>,
}

impl Settings {
    pub fn from_env() -> Result<Self, String> {
        let bind_addr = env::var("PULSE_BIND_ADDR").unwrap_or_else(|_| DEFAULT_BIND_ADDR.into());
        let bind_addr = SocketAddr::from_str(&bind_addr)
            .map_err(|error| format!("invalid PULSE_BIND_ADDR: {error}"))?;
        if !bind_addr.ip().is_loopback() {
            return Err(
                "PULSE_BIND_ADDR must be loopback; expose Pulse through a TLS reverse proxy".into(),
            );
        }
        let database_path = match env::var_os("PULSE_RELAY_DB") {
            Some(path) => PathBuf::from(path),
            None => default_database_path()?,
        };
        let trusted_proxy_ips = match env::var("PULSE_TRUSTED_PROXY_IPS") {
            Ok(value) if !value.trim().is_empty() => value
                .split(',')
                .map(|part| {
                    IpAddr::from_str(part.trim())
                        .map_err(|error| format!("invalid PULSE_TRUSTED_PROXY_IPS entry: {error}"))
                })
                .collect::<Result<HashSet<_>, _>>()?,
            Ok(_) | Err(env::VarError::NotPresent) => HashSet::new(),
            Err(error) => return Err(format!("invalid PULSE_TRUSTED_PROXY_IPS: {error}")),
        };

        Ok(Self {
            bind_addr,
            database_path,
            trusted_proxy_ips,
        })
    }
}

fn default_database_path() -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    {
        return env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|path| path.join("Pulse").join("relay.sqlite3"))
            .ok_or_else(|| "LOCALAPPDATA is not set; set PULSE_RELAY_DB".into());
    }
    #[cfg(target_os = "macos")]
    {
        return env::var_os("HOME")
            .map(PathBuf::from)
            .map(|path| {
                path.join("Library")
                    .join("Application Support")
                    .join("Pulse")
                    .join("relay.sqlite3")
            })
            .ok_or_else(|| "HOME is not set; set PULSE_RELAY_DB".into());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(path) = env::var_os("XDG_DATA_HOME") {
            return Ok(PathBuf::from(path).join("pulse").join("relay.sqlite3"));
        }
        return env::var_os("HOME")
            .map(PathBuf::from)
            .map(|path| {
                path.join(".local")
                    .join("share")
                    .join("pulse")
                    .join("relay.sqlite3")
            })
            .ok_or_else(|| "HOME is not set; set PULSE_RELAY_DB".into());
    }
    #[allow(unreachable_code)]
    Err("unsupported operating system; set PULSE_RELAY_DB".into())
}
