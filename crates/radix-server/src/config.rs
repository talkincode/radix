use radix_store::{Nas, valid_source};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    auth_bind: Vec<SocketAddr>,
    acct_bind: Vec<SocketAddr>,
    database: PathBuf,
    nas: Vec<Registration>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    id: String,
    endpoints: Vec<IpAddr>,
    secret_env: String,
    enabled: bool,
}

pub struct Config {
    pub auth_bind: Vec<SocketAddr>,
    pub acct_bind: Vec<SocketAddr>,
    pub database: PathBuf,
    pub devices: Vec<Nas>,
    sources: HashMap<IpAddr, usize>,
    secrets: Vec<Option<String>>,
}

impl Config {
    pub fn lookup(&self, ip: IpAddr) -> Option<(&str, Option<&[u8]>)> {
        let i = *self.sources.get(&ip)?;
        Some((
            &self.devices[i].id,
            self.secrets[i].as_deref().map(str::as_bytes),
        ))
    }

    pub fn load(path: &Path) -> Result<Self, &'static str> {
        let text = std::fs::read_to_string(path).map_err(|_| "cannot read configuration")?;
        // Do not include TOML fragments, environment names or values in errors.
        let file: File =
            toml::from_str(&text).map_err(|_| "invalid TOML or configuration fields")?;
        if file.auth_bind.is_empty()
            || file.acct_bind.is_empty()
            || file.nas.is_empty()
            || file.database.as_os_str().is_empty()
        {
            return Err("missing listeners, database or NAS");
        }
        let mut binds = HashSet::new();
        for &addr in file.auth_bind.iter().chain(&file.acct_bind) {
            if addr.port() == 0
                || !valid_source(addr.ip())
                || !binds.insert(addr)
                || matches!(addr,SocketAddr::V6(a) if a.scope_id()!=0)
            {
                return Err("invalid or duplicate listener");
            }
        }
        let mut ids = HashSet::new();
        let mut sources = HashMap::new();
        let mut devices = Vec::new();
        let mut secrets = Vec::new();
        for (i, nas) in file.nas.into_iter().enumerate() {
            if nas.id.is_empty()
                || nas.id.len() > 64
                || !nas
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
                || !ids.insert(nas.id.clone())
                || nas.endpoints.is_empty()
            {
                return Err("invalid or duplicate NAS");
            }
            for &ip in &nas.endpoints {
                if !valid_source(ip) || sources.insert(ip, i).is_some() {
                    return Err("invalid or ambiguous NAS endpoint");
                }
            }
            if nas.secret_env.is_empty()
                || !nas
                    .secret_env
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err("invalid secret reference");
            }
            let secret = if nas.enabled {
                let value = std::env::var(nas.secret_env).map_err(|_| "missing NAS secret")?;
                if value.trim().len() < 16 {
                    return Err("NAS secret must be at least 16 bytes");
                }
                Some(value)
            } else {
                None
            };
            secrets.push(secret);
            devices.push(Nas {
                id: nas.id,
                enabled: nas.enabled,
                endpoints: nas.endpoints,
            });
        }
        Ok(Self {
            auth_bind: file.auth_bind,
            acct_bind: file.acct_bind,
            database: path.parent().unwrap_or(Path::new(".")).join(file.database),
            devices,
            sources,
            secrets,
        })
    }
}
