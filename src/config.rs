use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;

use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub backend: SocketAddr,
    pub database: String,
    pub user: String,
    pub pool_size: usize,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let source = fs::read_to_string(path)?;
        let config: Self = toml::from_str(&source)?;

        if !config.listen.ip().is_loopback() || !config.backend.ip().is_loopback() {
            return Err("listen and backend must both use loopback addresses".into());
        }
        if config.pool_size == 0 {
            return Err("pool_size must be positive".into());
        }
        if config.pool_size > tokio::sync::Semaphore::MAX_PERMITS {
            return Err("pool_size exceeds the supported connection limit".into());
        }
        if config.database.is_empty()
            || config.user.is_empty()
            || config.database.as_bytes().contains(&0)
            || config.user.as_bytes().contains(&0)
        {
            return Err("database and user must be non-empty and contain no NUL bytes".into());
        }

        Ok(config)
    }
}
