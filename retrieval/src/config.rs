use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::time::Duration;

pub const DEFAULT_RETRIEVAL_ADDR: &str = "127.0.0.1:8090";
pub const DEFAULT_REFRESH_INTERVAL_SECS: u64 = 1800; // 30 minutes

#[derive(Clone)]
pub struct RetrievalConfig {
    pub listen_addr: SocketAddr,
    pub database_url: String,
    pub refresh_interval: Duration,
}

impl std::fmt::Debug for RetrievalConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetrievalConfig")
            .field("listen_addr", &self.listen_addr)
            .field("database_url", &"[REDACTED]")
            .field("refresh_interval", &self.refresh_interval)
            .finish()
    }
}

impl RetrievalConfig {
    pub fn load() -> Result<Self, String> {
        let dotenv = load_dotenv_map();
        let get_var = |key: &str| -> Option<String> {
            env::var(key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| dotenv.get(key).cloned().filter(|s| !s.is_empty()))
        };

        let raw_addr =
            get_var("RETRIEVAL_ADDR").unwrap_or_else(|| DEFAULT_RETRIEVAL_ADDR.to_string());

        let listen_addr: SocketAddr = raw_addr
            .parse()
            .map_err(|e| format!("invalid RETRIEVAL_ADDR {raw_addr:?}: {e}"))?;

        if !listen_addr.ip().is_loopback() {
            return Err(format!(
                "RETRIEVAL_ADDR must bind to a loopback address (127.0.0.1 or ::1), got {listen_addr}"
            ));
        }

        let database_url = get_var("RETRIEVAL_DATABASE_URL")
            .or_else(|| get_var("DATABASE_URL"))
            .ok_or_else(|| {
                "missing RETRIEVAL_DATABASE_URL (or fallback DATABASE_URL)".to_string()
            })?;

        let refresh_secs = match get_var("RETRIEVAL_REFRESH_INTERVAL_SECS") {
            Some(raw) => {
                let parsed: u64 = raw
                    .parse()
                    .map_err(|e| format!("invalid RETRIEVAL_REFRESH_INTERVAL_SECS {raw:?}: {e}"))?;
                if parsed == 0 {
                    return Err("RETRIEVAL_REFRESH_INTERVAL_SECS must be > 0".to_string());
                }
                parsed
            }
            None => match get_var("RETRIEVAL_REFRESH_INTERVAL") {
                Some(raw) => parse_duration_secs(&raw)?,
                None => DEFAULT_REFRESH_INTERVAL_SECS,
            },
        };

        Ok(Self {
            listen_addr,
            database_url,
            refresh_interval: Duration::from_secs(refresh_secs),
        })
    }
}

fn parse_duration_secs(raw: &str) -> Result<u64, String> {
    if let Some(mins) = raw.strip_suffix('m') {
        let val: u64 = mins
            .trim()
            .parse()
            .map_err(|e| format!("invalid RETRIEVAL_REFRESH_INTERVAL {raw:?}: {e}"))?;
        if val == 0 {
            return Err("RETRIEVAL_REFRESH_INTERVAL must be > 0".to_string());
        }
        return Ok(val * 60);
    }
    if let Some(secs) = raw.strip_suffix('s') {
        let val: u64 = secs
            .trim()
            .parse()
            .map_err(|e| format!("invalid RETRIEVAL_REFRESH_INTERVAL {raw:?}: {e}"))?;
        if val == 0 {
            return Err("RETRIEVAL_REFRESH_INTERVAL must be > 0".to_string());
        }
        return Ok(val);
    }
    if let Some(hours) = raw.strip_suffix('h') {
        let val: u64 = hours
            .trim()
            .parse()
            .map_err(|e| format!("invalid RETRIEVAL_REFRESH_INTERVAL {raw:?}: {e}"))?;
        if val == 0 {
            return Err("RETRIEVAL_REFRESH_INTERVAL must be > 0".to_string());
        }
        return Ok(val * 3600);
    }
    let val: u64 = raw
        .parse()
        .map_err(|e| format!("invalid RETRIEVAL_REFRESH_INTERVAL {raw:?}: {e}"))?;
    if val == 0 {
        return Err("RETRIEVAL_REFRESH_INTERVAL must be > 0".to_string());
    }
    Ok(val)
}

fn load_dotenv_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    for path in [".env", "../.env"] {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            let mut val = v.trim();
            if ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
                && val.len() >= 2
            {
                val = &val[1..val.len() - 1];
            }
            map.entry(key.to_string()).or_insert_with(|| val.to_string());
        }
        break;
    }
    map
}
