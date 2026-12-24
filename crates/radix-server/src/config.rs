use radix_store::{Nas, valid_source};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(item) => vec![item],
            Self::Many(items) => items,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    require_tls_approval: bool,
    auth_bind: Vec<SocketAddr>,
    acct_bind: Vec<SocketAddr>,
    database: PathBuf,
    nas: Vec<Registration>,
    eap_tls: Option<EapConfig>,
    radsec: Option<RadSecConfig>,
    enrollment: Option<EnrollmentConfig>,
    management: Option<MutualTlsConfig>,
    console: Option<ConsoleConfig>,
    udp_disconnect: Option<OneOrMany<UdpDisconnectConfig>>,
    radsec_disconnect: Option<OneOrMany<RadSecDisconnectConfig>>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RadSecDisconnectConfig {
    pub nas: String,
    pub nas_identifier: String,
    pub socket: PathBuf,
    #[serde(default)]
    #[allow(dead_code)] // Also built into the receive-only examples.
    pub require_accounting_selectors: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UdpDisconnectConfig {
    pub nas: String,
    pub nas_identifier: String,
    pub bind: SocketAddr,
    pub endpoint: SocketAddr,
    #[serde(default)]
    #[allow(dead_code)] // Shared with receive-only examples.
    pub require_accounting_selectors: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentConfig {
    pub bind: Vec<SocketAddr>,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub issuer_file: PathBuf,
    pub issuer_key_file: PathBuf,
    #[serde(default = "preferred")]
    pub post_quantum: String,
}

pub type RadSecConfig = MutualTlsConfig;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleConfig {
    pub origins: Vec<String>,
    #[serde(default)]
    pub bind: Vec<SocketAddr>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    #[serde(default = "preferred")]
    pub post_quantum: String,
    pub rp_id: Option<String>,
}

impl ConsoleConfig {
    pub(crate) fn managed(&self) -> bool {
        !self.bind.is_empty()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutualTlsConfig {
    pub bind: Vec<SocketAddr>,
    pub ca_file: PathBuf,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    #[serde(default = "preferred")]
    pub post_quantum: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EapConfig {
    pub ca_file: PathBuf,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    #[serde(default = "preferred")]
    pub post_quantum: String,
    #[serde(default = "default_size")]
    pub fragment_size: usize,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn preferred() -> String {
    "preferred".to_owned()
}
fn default_size() -> usize {
    900
}
fn default_timeout() -> u64 {
    30
}

fn resolve_tls<const N: usize>(
    base: &Path,
    mode: &str,
    files: [&mut PathBuf; N],
    error: &'static str,
) -> Result<(), &'static str> {
    if !matches!(mode, "preferred" | "required" | "disabled") {
        return Err(error);
    }
    for file in files {
        if file.as_os_str().is_empty() {
            return Err(error);
        }
        *file = base.join(&*file);
    }
    Ok(())
}

fn validate_binds<'a>(addresses: impl Iterator<Item = &'a SocketAddr>) -> Result<(), &'static str> {
    let mut binds = HashSet::new();
    for &addr in addresses {
        if addr.port() == 0
            || !valid_source(addr.ip())
            || !binds.insert(addr)
            || matches!(addr, SocketAddr::V6(a) if a.scope_id() != 0)
        {
            return Err("invalid or duplicate listener");
        }
    }
    Ok(())
}

pub(crate) fn hex32(bytes: &[u8]) -> Option<[u8; 32]> {
    if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut value = [0; 32];
    for (out, pair) in value.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *out = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(value)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    id: String,
    endpoints: Vec<IpAddr>,
    secret_env: String,
    enabled: bool,
    radsec_fingerprint: Option<String>,
}

pub struct Config {
    pub require_tls_approval: bool,
    pub auth_bind: Vec<SocketAddr>,
    pub acct_bind: Vec<SocketAddr>,
    pub database: PathBuf,
    pub devices: Vec<Nas>,
    pub eap_tls: Option<EapConfig>,
    pub radsec: Option<RadSecConfig>,
    pub enrollment: Option<EnrollmentConfig>,
    pub management: Option<MutualTlsConfig>,
    pub console: Option<ConsoleConfig>,
    pub radsec_pins: HashMap<[u8; 32], String>,
    pub(crate) radsec_disconnect: Vec<RadSecDisconnectConfig>,
    sources: HashMap<IpAddr, usize>,
    secrets: HashMap<String, String>,
}

impl Config {
    pub fn lookup(&self, ip: IpAddr) -> Option<(&str, Option<&[u8]>)> {
        let i = *self.sources.get(&ip)?;
        let id = &self.devices[i].id;
        Some((id, self.nas_secret(id)))
    }

    /// Per-NAS secret for UDP integrity and local session digests.
    pub fn nas_secret(&self, id: &str) -> Option<&[u8]> {
        self.secrets.get(id).map(String::as_bytes)
    }

    pub fn load(path: &Path) -> Result<Self, &'static str> {
        Self::load_with_disconnect(path).map(|(config, _)| config)
    }

    pub(crate) fn load_with_disconnect(
        path: &Path,
    ) -> Result<(Self, Vec<UdpDisconnectConfig>), &'static str> {
        let text = std::fs::read_to_string(path).map_err(|_| "cannot read configuration")?;
        Self::parse(&text, path.parent().unwrap_or(Path::new(".")), |key| {
            std::env::var(key).ok()
        })
    }

    fn parse(
        text: &str,
        base: &Path,
        secret_value: impl Fn(&str) -> Option<String>,
    ) -> Result<(Self, Vec<UdpDisconnectConfig>), &'static str> {
        // Do not include TOML fragments, environment names or values in errors.
        let mut file: File =
            toml::from_str(text).map_err(|_| "invalid TOML or configuration fields")?;
        let udp = !file.auth_bind.is_empty();
        if file.auth_bind.is_empty() != file.acct_bind.is_empty()
            || (!udp && file.radsec.is_none())
            || file.nas.is_empty()
            || file.database.as_os_str().is_empty()
        {
            return Err("missing listeners, database or NAS");
        }
        validate_binds(file.auth_bind.iter().chain(&file.acct_bind))?;
        // TCP and UDP can occupy the same numeric port independently.
        for (settings, missing, invalid) in [
            (
                &mut file.radsec,
                "missing RadSec listener",
                "invalid RadSec settings",
            ),
            (
                &mut file.management,
                "missing management listener",
                "invalid management settings",
            ),
        ] {
            let Some(opts) = settings else { continue };
            if opts.bind.is_empty() {
                return Err(missing);
            }
            resolve_tls(
                base,
                &opts.post_quantum,
                [&mut opts.ca_file, &mut opts.cert_file, &mut opts.key_file],
                invalid,
            )?;
        }
        if let Some(opts) = &mut file.enrollment {
            if opts.bind.is_empty() || file.eap_tls.is_none() {
                return Err("enrollment requires a listener and EAP-TLS");
            }
            resolve_tls(
                base,
                &opts.post_quantum,
                [
                    &mut opts.cert_file,
                    &mut opts.key_file,
                    &mut opts.issuer_file,
                    &mut opts.issuer_key_file,
                ],
                "invalid enrollment settings",
            )?;
        }
        validate_binds(
            file.radsec
                .iter()
                .chain(&file.management)
                .flat_map(|r| &r.bind)
                .chain(file.enrollment.iter().flat_map(|e| &e.bind))
                .chain(file.console.iter().flat_map(|c| &c.bind)),
        )?;
        if let Some(console) = &mut file.console {
            if !(1..=16).contains(&console.origins.len())
                || console.origins.iter().collect::<HashSet<_>>().len() != console.origins.len()
                || !console
                    .origins
                    .iter()
                    .all(|origin| crate::console::valid_origin(origin))
            {
                return Err("invalid console origins");
            }
            if console.managed() {
                match (&mut console.cert_file, &mut console.key_file) {
                    (Some(cert), Some(key)) => resolve_tls(
                        base,
                        &console.post_quantum,
                        [cert, key],
                        "invalid console TLS settings",
                    )?,
                    _ => return Err("console HTTPS requires a certificate and key"),
                }
                if console.rp_id.is_some() && console.origins.len() != 1 {
                    return Err("console Passkeys require one canonical HTTPS origin");
                }
            } else if file.management.is_none()
                || console.cert_file.is_some()
                || console.key_file.is_some()
                || console.rp_id.is_some()
            {
                return Err("configure a console HTTPS listener or use the management listener");
            }
        }
        if let Some(opts) = &mut file.eap_tls {
            if !(256..=1200).contains(&opts.fragment_size)
                || !(1..=300).contains(&opts.timeout_secs)
            {
                return Err("invalid EAP-TLS settings");
            }
            resolve_tls(
                base,
                &opts.post_quantum,
                [&mut opts.ca_file, &mut opts.cert_file, &mut opts.key_file],
                "invalid EAP-TLS settings",
            )?;
        }
        let mut ids = HashSet::new();
        let mut sources = HashMap::new();
        let mut devices = Vec::new();
        let mut secrets = HashMap::new();
        let mut all_pins = HashSet::new();
        let mut radsec_pins = HashMap::new();
        for (i, nas) in file.nas.into_iter().enumerate() {
            if nas.id.is_empty()
                || nas.id.len() > 64
                || !nas
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
                || !ids.insert(nas.id.clone())
                || (nas.endpoints.is_empty() && nas.radsec_fingerprint.is_none())
            {
                return Err("invalid or duplicate NAS");
            }
            if !udp && !nas.endpoints.is_empty() {
                return Err("UDP source requires UDP listeners");
            }
            if let Some(hex) = nas.radsec_fingerprint {
                if file.radsec.is_none() {
                    return Err("RadSec fingerprint requires RadSec listener");
                }
                let pin = hex32(hex.as_bytes()).ok_or("invalid RadSec fingerprint")?;
                if !all_pins.insert(pin) {
                    return Err("duplicate RadSec fingerprint");
                }
                if nas.enabled {
                    radsec_pins.insert(pin, nas.id.clone());
                }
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
            if nas.enabled {
                let value = secret_value(&nas.secret_env).ok_or("missing NAS secret")?;
                if value.trim().len() < 16 {
                    return Err("NAS secret must be at least 16 bytes");
                }
                secrets.insert(nas.id.clone(), value);
            }
            devices.push(Nas {
                id: nas.id,
                enabled: nas.enabled,
                endpoints: nas.endpoints,
            });
        }
        if file.radsec.is_some() && radsec_pins.is_empty() {
            return Err("RadSec requires an enabled pinned NAS");
        }
        let udp_disconnect = file
            .udp_disconnect
            .map(OneOrMany::into_vec)
            .unwrap_or_default();
        let mut udp_disconnect_nas = HashSet::new();
        for opts in &udp_disconnect {
            let registered = sources
                .get(&opts.endpoint.ip())
                .is_some_and(|&i| devices[i].id == opts.nas && devices[i].enabled);
            if !registered
                || !udp_disconnect_nas.insert(opts.nas.as_str())
                || !valid_source(opts.bind.ip())
                || opts.endpoint.port() == 0
                || opts.endpoint == opts.bind
                || opts.endpoint.is_ipv4() != opts.bind.is_ipv4()
                || [opts.bind, opts.endpoint]
                    .iter()
                    .any(|addr| matches!(addr, SocketAddr::V6(a) if a.scope_id() != 0))
                || !(1..=253).contains(&opts.nas_identifier.len())
                || opts.nas_identifier.chars().any(char::is_control)
            {
                return Err("invalid UDP Disconnect settings");
            }
        }
        let mut radsec_disconnect = file
            .radsec_disconnect
            .map(OneOrMany::into_vec)
            .unwrap_or_default();
        let mut radsec_disconnect_nas = HashSet::new();
        let mut radsec_disconnect_sockets = HashSet::new();
        for opts in &mut radsec_disconnect {
            if !cfg!(unix)
                || !radsec_pins.values().any(|nas| nas == &opts.nas)
                || !radsec_disconnect_nas.insert(opts.nas.as_str())
                || !(1..=253).contains(&opts.nas_identifier.len())
                || opts.nas_identifier.chars().any(char::is_control)
                || opts.socket.file_name().is_none()
            {
                return Err("invalid RadSec Disconnect settings");
            }
            opts.socket = base.join(&opts.socket);
            // Compare absolute spellings so `lab/a.sock` and `/srv/lab/a.sock`
            // cannot bind the same control socket twice.
            let key = std::path::absolute(&opts.socket)
                .map(|path| lexical_path(&path))
                .unwrap_or_else(|_| lexical_path(&opts.socket));
            if !radsec_disconnect_sockets.insert(key) {
                return Err("invalid RadSec Disconnect settings");
            }
        }
        let config = Self {
            require_tls_approval: file.require_tls_approval,
            eap_tls: file.eap_tls,
            radsec: file.radsec,
            enrollment: file.enrollment,
            management: file.management,
            console: file.console,
            radsec_pins,
            radsec_disconnect,
            auth_bind: file.auth_bind,
            acct_bind: file.acct_bind,
            database: base.join(file.database),
            devices,
            sources,
            secrets,
        };
        Ok((config, udp_disconnect))
    }
}

/// Normalize `.` and `..` components without touching the filesystem, so two
/// spellings of one RadSec Disconnect socket are detected as duplicates.
fn lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut parts: Vec<Component<'_>> = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => {
                    parts.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => parts.push(component),
            },
            other => parts.push(other),
        }
    }
    parts.iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "abababababababababababababababababababababababababababababababab";
    const RADSEC: &str = r#"
database = "state.db"
auth_bind = []
acct_bind = []
[radsec]
bind = ["[::1]:2083"]
ca_file = "trust.pem"
cert_file = "server.pem"
key_file = "server.key"
[[nas]]
id = "pinned"
enabled = true
endpoints = []
secret_env = "TEST_SECRET"
radsec_fingerprint = "abababababababababababababababababababababababababababababababab"
"#;
    const MANAGEMENT: &str = r#"
[management]
bind = ["[::1]:9443"]
ca_file = "operators.pem"
cert_file = "web.pem"
key_file = "web.key"
"#;

    fn parse(text: &str) -> Result<Config, &'static str> {
        parse_with_disconnect(text).map(|(config, _)| config)
    }

    fn parse_with_disconnect(
        text: &str,
    ) -> Result<(Config, Vec<UdpDisconnectConfig>), &'static str> {
        Config::parse(text, Path::new("lab"), |name| {
            (name == "TEST_SECRET").then(|| "synthetic-lab-value".to_string())
        })
    }

    #[test]
    fn radsec_only_has_no_udp_source_and_ignores_disabled_peers() {
        let mut text = RADSEC.to_owned();
        text.push_str(
            r#"
[[nas]]
id = "disabled"
enabled = false
endpoints = []
secret_env = "ABSENT"
radsec_fingerprint = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
"#,
        );
        let c = parse(&text).unwrap();
        assert!(c.auth_bind.is_empty() && c.acct_bind.is_empty());
        assert!(c.lookup("::1".parse().unwrap()).is_none());
        assert_eq!(c.radsec_pins.len(), 1);
        assert_eq!(c.radsec_pins[&[0xab; 32]], "pinned");
        assert!(c.nas_secret("pinned").is_some());
        assert!(c.nas_secret("disabled").is_none());
        assert!(c.nas_secret("unknown").is_none());
        let opts = c.radsec.unwrap();
        assert_eq!(opts.post_quantum, "preferred");
        assert_eq!(opts.ca_file, Path::new("lab/trust.pem"));
        assert_eq!(opts.cert_file, Path::new("lab/server.pem"));
        assert_eq!(opts.key_file, Path::new("lab/server.key"));
    }

    #[test]
    fn transports_share_ports_without_sharing_identity_rules() {
        let text = RADSEC
            .replace("auth_bind = []", r#"auth_bind = ["[::1]:2083"]"#)
            .replace("acct_bind = []", r#"acct_bind = ["[::1]:1813"]"#)
            .replace("endpoints = []", r#"endpoints = ["::1","127.0.0.1"]"#)
            .replace("[radsec]", "[radsec]\npost_quantum = 'required'")
            .replace(PIN, &PIN.to_uppercase());
        let c = parse(&text).unwrap();
        assert_eq!(c.radsec.as_ref().unwrap().post_quantum, "required");
        for source in ["::1", "127.0.0.1"] {
            let (id, secret) = c.lookup(source.parse().unwrap()).unwrap();
            assert_eq!(id, c.radsec_pins[&[0xab; 32]]);
            assert_eq!(secret, c.nas_secret(id));
        }
        let udp =
            include_str!("../../../radix.example.toml").replace("RADIX_LAB_SECRET", "TEST_SECRET");
        let legacy = parse(&udp).unwrap();
        assert!(legacy.radsec.is_none() && legacy.radsec_pins.is_empty());
        assert!(legacy.lookup("::1".parse().unwrap()).unwrap().1.is_some());
    }

    #[test]
    fn disconnect_requires_a_concrete_endpoint_for_the_configured_enabled_nas() {
        let udp =
            include_str!("../../../radix.example.toml").replace("RADIX_LAB_SECRET", "TEST_SECRET");
        assert!(parse_with_disconnect(&udp).unwrap().1.is_empty());
        let valid = format!(
            "{udp}\n[udp_disconnect]\nnas='lab'\nnas_identifier='Router'\nbind='[::1]:0'\nendpoint='[::1]:3799'"
        );
        let controls = parse_with_disconnect(&valid).unwrap().1;
        assert_eq!(controls.len(), 1);
        assert_eq!(controls[0].endpoint, "[::1]:3799".parse().unwrap());
        assert!(!controls[0].require_accounting_selectors);
        let enhanced = format!("{valid}\nrequire_accounting_selectors=true");
        assert!(parse_with_disconnect(&enhanced).unwrap().1[0].require_accounting_selectors);
        for invalid in [
            valid.replace("nas='lab'", "nas='other'"),
            valid.replace("enabled = true", "enabled = false"),
            valid.replace("[::1]:3799", "[2001:db8::1]:3799"),
            valid.replace("[::1]:3799", "[::1]:0"),
            valid.replace("[::1]:0", "127.0.0.1:0"),
            valid.replace("[::1]:0", "[::]:0"),
            valid.replace("Router", ""),
        ] {
            assert_eq!(
                parse(&invalid).err(),
                Some("invalid UDP Disconnect settings")
            );
        }
    }

    #[test]
    fn multi_nas_udp_disconnect_routes_and_rejects_duplicates() {
        let base = r#"
database = "state.db"
auth_bind = ["127.0.0.1:1812", "[::1]:1812"]
acct_bind = ["127.0.0.1:1813", "[::1]:1813"]
[[nas]]
id = "branch-a"
enabled = true
endpoints = ["127.0.0.1"]
secret_env = "TEST_SECRET"
[[nas]]
id = "branch-b"
enabled = true
endpoints = ["::1"]
secret_env = "TEST_SECRET"
[[udp_disconnect]]
nas = "branch-a"
nas_identifier = "BranchA"
bind = "127.0.0.1:0"
endpoint = "127.0.0.1:3799"
require_accounting_selectors = true
[[udp_disconnect]]
nas = "branch-b"
nas_identifier = "BranchB"
bind = "[::1]:0"
endpoint = "[::1]:3799"
"#;
        let (_, controls) = parse_with_disconnect(base).unwrap();
        assert_eq!(controls.len(), 2);
        assert_eq!(controls[0].nas, "branch-a");
        assert!(controls[0].require_accounting_selectors);
        assert_eq!(controls[1].nas, "branch-b");
        assert!(!controls[1].require_accounting_selectors);

        let dup = base.replace(
            "nas = \"branch-b\"\nnas_identifier = \"BranchB\"\nbind = \"[::1]:0\"\nendpoint = \"[::1]:3799\"",
            "nas = \"branch-a\"\nnas_identifier = \"BranchA2\"\nbind = \"127.0.0.1:0\"\nendpoint = \"127.0.0.1:3800\"",
        );
        assert_eq!(parse(&dup).err(), Some("invalid UDP Disconnect settings"));
    }

    #[test]
    fn multi_nas_radsec_disconnect_rejects_aliased_sockets_and_duplicates() {
        let base = format!(
            "{RADSEC}[[nas]]\nid = \"second\"\nenabled = true\nendpoints = []\nsecret_env = \"TEST_SECRET\"\nradsec_fingerprint = \"{}\"\n",
            "cd".repeat(32)
        );
        let valid = format!(
            "{base}[[radsec_disconnect]]\nnas = \"pinned\"\nnas_identifier = \"Hub\"\nsocket = \"pinned.sock\"\n[[radsec_disconnect]]\nnas = \"second\"\nnas_identifier = \"Branch\"\nsocket = \"second.sock\"\n"
        );
        let config = parse(&valid).unwrap();
        assert_eq!(config.radsec_disconnect.len(), 2);
        assert_eq!(
            config.radsec_disconnect[0].socket,
            Path::new("lab/pinned.sock")
        );
        assert_eq!(
            config.radsec_disconnect[1].socket,
            Path::new("lab/second.sock")
        );
        let absolute = std::path::absolute("lab/pinned.sock").unwrap();
        for alias in [
            "./pinned.sock".to_owned(),
            "control/../pinned.sock".to_owned(),
            absolute.to_str().unwrap().to_owned(),
        ] {
            let dup = valid.replace("socket = \"second.sock\"", &format!("socket = \"{alias}\""));
            assert_ne!(dup, valid);
            assert_eq!(
                parse(&dup).err(),
                Some("invalid RadSec Disconnect settings")
            );
        }
        let dup_nas = valid.replace(
            "nas = \"second\"\nnas_identifier",
            "nas = \"pinned\"\nnas_identifier",
        );
        assert_ne!(dup_nas, valid);
        assert_eq!(
            parse(&dup_nas).err(),
            Some("invalid RadSec Disconnect settings")
        );
        let unpinned = valid.replace(
            "nas = \"second\"\nnas_identifier",
            "nas = \"unknown\"\nnas_identifier",
        );
        assert_eq!(
            parse(&unpinned).err(),
            Some("invalid RadSec Disconnect settings")
        );
        assert_eq!(
            lexical_path(Path::new("../../a/./b")),
            PathBuf::from("../../a/b")
        );
    }

    #[test]
    fn management_has_independent_trust_and_requires_a_radius_transport() {
        let text = format!("{RADSEC}{MANAGEMENT}");
        let config = parse(&text).unwrap();
        assert!(config.eap_tls.is_none());
        let options = config.management.unwrap();
        assert_eq!(options.post_quantum, "preferred");
        assert_eq!(options.ca_file, Path::new("lab/operators.pem"));
        assert_eq!(options.cert_file, Path::new("lab/web.pem"));
        assert_eq!(options.key_file, Path::new("lab/web.key"));
        let udp =
            include_str!("../../../radix.example.toml").replace("RADIX_LAB_SECRET", "TEST_SECRET");
        let dual = MANAGEMENT.replace(r#"["[::1]:9443"]"#, r#"["[::1]:1812", "127.0.0.1:1812"]"#);
        let mixed = parse(&format!("{udp}{dual}post_quantum='required'")).unwrap();
        assert_eq!(mixed.management.unwrap().post_quantum, "required");
        let standalone = RADSEC.replace("[radsec]", "[management]");
        assert_eq!(
            parse(&standalone).err(),
            Some("missing listeners, database or NAS")
        );
        for invalid in [
            text.replace("9443", "2083"),
            text.replace("9443", "0"),
            text.replace("[::1]:9443", "[::]:9443"),
            text.replace("[::1]:9443", "[::ffff:127.0.0.1]:9443"),
            text.replace(r#"["[::1]:9443"]"#, "[]"),
            text.replace("operators.pem", ""),
            text.replace("web.pem", ""),
            text.replace("web.key", ""),
            format!("{text}post_quantum='invalid'"),
            format!("{text}allow_anonymous=true"),
        ] {
            assert!(parse(&invalid).is_err());
        }
    }

    #[test]
    fn enrollment_needs_eap_trust_and_its_own_tcp_endpoints() {
        let settings = r#"
[enrollment]
bind = ["[::1]:8443", "127.0.0.1:8443"]
cert_file = "web.pem"
key_file = "web.key"
issuer_file = "issuer.pem"
issuer_key_file = "issuer.key"
"#;
        let tls = r#"
[eap_tls]
ca_file = "clients.pem"
cert_file = "eap.pem"
key_file = "eap.key"
"#;
        assert!(parse(&format!("{RADSEC}{settings}")).is_err());
        let valid = format!("{RADSEC}{tls}{settings}");
        assert!(parse(&format!("{valid}{MANAGEMENT}")).is_ok());
        assert!(parse(&format!("{valid}{MANAGEMENT}").replace("9443", "8443")).is_err());
        let options = parse(&valid).unwrap().enrollment.unwrap();
        assert_eq!(options.post_quantum, "preferred");
        assert_eq!(options.issuer_file, Path::new("lab/issuer.pem"));
        assert_eq!(options.issuer_key_file, Path::new("lab/issuer.key"));
        for invalid in [
            valid.replace(":8443", ":2083"),
            valid.replace("[::1]:8443", "127.0.0.1:8443"),
            valid.replace("127.0.0.1:8443", "0.0.0.0:8443"),
            valid.replace("issuer.key", ""),
            valid.replace("issuer.pem", ""),
            valid.replace("[enrollment]", "[enrollment]\npost_quantum = 'invalid'"),
        ] {
            assert!(parse(&invalid).is_err());
        }
    }

    #[test]
    fn invalid_radsec_configuration_fails_before_readiness() {
        for invalid in ["0", &"ab".repeat(33), &"+1".repeat(32), &"é".repeat(32)] {
            assert_eq!(
                parse(&RADSEC.replace(PIN, invalid)).err(),
                Some("invalid RadSec fingerprint")
            );
        }
        let duplicate = format!(
            "{RADSEC}\n[[nas]]\nid='disabled'\nendpoints=[]\nenabled=false\nsecret_env='ABSENT'\nradsec_fingerprint='{}'",
            PIN.to_uppercase()
        );
        assert_eq!(
            parse(&duplicate).err(),
            Some("duplicate RadSec fingerprint")
        );
        for bind in [
            "[]",
            "['[::]:2083']",
            "['127.0.0.1:0']",
            "['224.0.0.1:2083']",
            "['[::1]:2083','[0:0:0:0:0:0:0:1]:2083']",
        ] {
            assert!(parse(&RADSEC.replace(r#"["[::1]:2083"]"#, bind)).is_err());
        }
        for bad in [
            RADSEC.replace("enabled = true", "enabled = false"),
            RADSEC.replace("TEST_SECRET", "ABSENT"),
            RADSEC.replace("server.key", ""),
            RADSEC.replace("[radsec]", "[radsec]\npost_quantum = 'unsafe'"),
            RADSEC.replace("auth_bind = []", "auth_bind = ['127.0.0.1:1812']"),
            RADSEC.replace("endpoints = []", "endpoints = ['127.0.0.1']"),
            RADSEC
                .split("radsec_fingerprint")
                .next()
                .unwrap()
                .to_owned(),
            include_str!("../../../radix.example.toml").replace("RADIX_LAB_SECRET", "TEST_SECRET")
                + &format!("\nradsec_fingerprint='{PIN}'"),
        ] {
            assert!(parse(&bad).is_err());
        }
        assert!(Config::parse(RADSEC, Path::new("."), |_| Some("short".into())).is_err());
        assert!(parse(RADSEC).is_ok());
    }
}
