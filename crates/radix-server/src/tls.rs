//! TLS for EAP, RadSec and HTTPS. Each exchange gets a fresh rustls connection.
use rustls::{
    CertificateError, Error, ProtocolVersion, RootCertStore, ServerConfig, ServerConnection,
    crypto::{
        CryptoProvider,
        aws_lc_rs::{default_provider, kx_group},
    },
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject},
    server::{NoServerSessionStorage, WebPkiClientVerifier, danger::ClientCertVerifier},
    version::{TLS12, TLS13},
};
use sha2::{Digest, Sha256};
use std::{io::Write, path::Path, sync::Arc};
use x509_cert::{
    Certificate, TbsCertificate,
    der::{
        Decode,
        oid::db::rfc5280::{ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH},
    },
    ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Service {
    RadSec,
    Eap,
    Enrollment,
    Management,
    Console,
}

impl Service {
    fn single_ca(self) -> bool {
        matches!(self, Self::RadSec | Self::Management)
    }
}

#[derive(Clone)]
pub(crate) struct Server {
    config: Arc<ServerConfig>,
    issuers: Arc<[Issuer]>,
    pub(crate) profile: Arc<Profile>,
    validity: Window,
}

/// Public identities of the certificates actually passed to rustls.
#[derive(serde::Serialize)]
pub(crate) struct Profile {
    pub mode: String,
    pub server_chain_sha256: Vec<String>,
    pub client_ca_sha256: Vec<String>,
}

struct Issuer {
    ca: CertificateDer<'static>,
    id: String,
    validity: Window,
    verifier: Arc<dyn ClientCertVerifier>,
}

pub(crate) struct Peer {
    pub issuer_id: String,
    pub serial: Vec<u8>,
    pub fingerprint: [u8; 32],
    pub not_after: u64,
}

pub(crate) struct Session {
    conn: ServerConnection,
    server: Server,
    validity: Option<Window>,
    success_sent: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Window {
    start: u64,
    end: u64,
}

impl Window {
    fn from_cert(cert: &TbsCertificate) -> Self {
        Self {
            start: cert.validity.not_before.to_unix_duration().as_secs(),
            end: cert.validity.not_after.to_unix_duration().as_secs(),
        }
    }

    /// Bound a reused connection by both chains after rustls authenticates the peer.
    pub(crate) fn with_client(self, chain: &[CertificateDer<'_>]) -> Result<Self> {
        let (leaf, rest) = chain.split_first().ok_or("radsec_missing_certificate")?;
        let cert = parse(leaf)?;
        check_leaf(&cert, true)?;
        let validity = self.intersect(Self::from_cert(&cert)).with_chain(rest)?;
        validity.check()?;
        Ok(validity)
    }

    fn intersect(self, other: Self) -> Self {
        Self {
            start: self.start.max(other.start),
            end: self.end.min(other.end),
        }
    }

    fn with_chain(mut self, chain: &[CertificateDer<'_>]) -> Result<Self> {
        for der in chain {
            self = self.intersect(Self::from_cert(&parse(der)?));
        }
        Ok(self)
    }

    pub(crate) fn check(self) -> Result<()> {
        let now = UnixTime::now().as_secs();
        if now < self.start {
            Err("reject_not_yet_valid")
        } else if now >= self.end {
            Err("reject_expired")
        } else {
            Ok(())
        }
    }
}

pub(crate) fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_file_iter(path)
        .map_err(|_| "tls_certificate_file")?
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| "tls_certificate_pem")
}

pub(crate) fn parse(der: &CertificateDer<'_>) -> Result<TbsCertificate> {
    Certificate::from_der(der)
        .map(|c| c.tbs_certificate)
        .map_err(|_| "reject_invalid_certificate")
}

fn check_leaf(cert: &TbsCertificate, client: bool) -> Result<()> {
    let eku = cert
        .get::<ExtendedKeyUsage>()
        .map_err(|_| "reject_invalid_purpose")?;
    let purpose = if client {
        ID_KP_CLIENT_AUTH
    } else {
        ID_KP_SERVER_AUTH
    };
    if !eku.is_some_and(|(_, usage)| usage.0.contains(&purpose))
        || cert
            .get::<KeyUsage>()
            .map_err(|_| "reject_invalid_purpose")?
            .is_some_and(|(_, usage)| !usage.digital_signature())
        || cert
            .get::<BasicConstraints>()
            .map_err(|_| "reject_invalid_certificate")?
            .is_some_and(|(_, constraints)| constraints.ca)
    {
        return Err("reject_invalid_purpose");
    }
    Ok(())
}

// The handshake trusts the full set. Keep a single-anchor verifier for each
// issuer so credentials with identical issuer names and serials stay distinct.
fn load_issuers(
    path: &Path,
    service: Service,
    provider: &Arc<CryptoProvider>,
) -> Result<(Vec<Issuer>, RootCertStore)> {
    let cas = certificates(path)?;
    if service.single_ca() && cas.len() != 1 {
        return Err("tls_single_ca_required");
    }
    if !(1..=8).contains(&cas.len()) {
        return Err("tls_invalid_ca_count");
    }
    let mut issuers = Vec::new();
    let mut roots = RootCertStore::empty();
    let mut keys = Vec::new();
    for ca in cas {
        let anchor = parse(&ca).map_err(|_| "tls_ca_invalid")?;
        if !anchor
            .get::<BasicConstraints>()
            .map_err(|_| "tls_ca_invalid")?
            .is_some_and(|(_, constraints)| constraints.ca)
            || anchor
                .get::<KeyUsage>()
                .map_err(|_| "tls_ca_invalid")?
                .is_some_and(|(_, usage)| !usage.key_cert_sign())
        {
            return Err("tls_ca_invalid");
        }
        let validity = Window::from_cert(&anchor);
        let key = anchor.subject_public_key_info.subject_public_key;
        if keys.contains(&key) {
            return Err("tls_duplicate_ca_key");
        }
        keys.push(key);
        let mut single = RootCertStore::empty();
        single.add(ca.clone()).map_err(|_| "tls_ca_invalid")?;
        roots.roots.extend_from_slice(&single.roots);
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(single), provider.clone())
                .build()
                .map_err(|_| "tls_verifier")?;
        issuers.push(Issuer {
            id: format!("{:x}", Sha256::digest(&ca)),
            ca,
            validity,
            verifier,
        });
    }
    if !issuers.iter().any(|i| i.validity.check().is_ok()) {
        return Err("tls_certificate_validity");
    }
    Ok((issuers, roots))
}

impl Server {
    pub(crate) fn config(&self) -> Arc<ServerConfig> {
        self.config.clone()
    }

    pub(crate) fn validity(&self) -> Window {
        self.validity
    }

    pub(crate) fn check(&self) -> Result<()> {
        self.validity.check()
    }

    pub(crate) fn trusts(&self, issuer_id: &str) -> bool {
        self.issuers
            .iter()
            .any(|i| i.id == issuer_id && i.validity.check().is_ok())
    }

    pub fn load(ca: &Path, cert: &Path, key: &Path, mode: &str) -> Result<Self> {
        Self::build(Some(ca), cert, key, mode, Service::RadSec)
    }

    pub(crate) fn eap(ca: &Path, cert: &Path, key: &Path, mode: &str) -> Result<Self> {
        Self::build(Some(ca), cert, key, mode, Service::Eap)
    }

    pub(crate) fn enrollment(ca: &Path, cert: &Path, key: &Path, mode: &str) -> Result<Self> {
        Self::build(Some(ca), cert, key, mode, Service::Enrollment)
    }

    pub(crate) fn management(ca: &Path, cert: &Path, key: &Path, mode: &str) -> Result<Self> {
        Self::build(Some(ca), cert, key, mode, Service::Management)
    }

    pub(crate) fn console(cert: &Path, key: &Path, mode: &str) -> Result<Self> {
        Self::build(None, cert, key, mode, Service::Console)
    }

    /// An operator CA must remain separate even if the same key appears in a
    /// different certificate or under another path in a device or NAS bundle.
    pub(crate) fn require_distinct_ca(&self, other: &Self) -> Result<()> {
        let [operator] = self.issuers.as_ref() else {
            return Err("tls_single_ca_required");
        };
        let key = parse(&operator.ca)?
            .subject_public_key_info
            .subject_public_key;
        for issuer in other.issuers.iter() {
            if parse(&issuer.ca)?
                .subject_public_key_info
                .subject_public_key
                == key
            {
                return Err("management_requires_separate_ca");
            }
        }
        Ok(())
    }

    fn build(
        ca: Option<&Path>,
        cert: &Path,
        key: &Path,
        mode: &str,
        service: Service,
    ) -> Result<Self> {
        let mut provider = default_provider();
        // Pin the allowlist so provider default changes cannot broaden the policy.
        let mut groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
        match mode {
            "preferred" => groups.insert(0, kx_group::X25519MLKEM768),
            "disabled" => {}
            "required" => groups = vec![kx_group::X25519MLKEM768],
            _ => return Err("tls_invalid_mode"),
        }
        provider.kx_groups = groups;
        let provider = Arc::new(provider);
        let (issuers, roots) = if let Some(ca) = ca {
            let (issuers, roots) = load_issuers(ca, service, &provider)?;
            (issuers, Some(roots))
        } else {
            (Vec::new(), None)
        };
        let chain = certificates(cert)?;
        let leaf = parse(chain.first().ok_or("tls_server_certificate_missing")?)
            .map_err(|_| "tls_server_certificate_invalid")?;
        check_leaf(&leaf, false).map_err(|_| "tls_server_certificate_purpose")?;
        let mut validity = Window::from_cert(&leaf)
            .with_chain(&chain[1..])
            .map_err(|_| "tls_server_certificate_invalid")?;
        // RadSec and management pin one root throughout. Device authentication
        // and renewal bind each peer to its own root after the handshake.
        if service.single_ca() {
            validity = validity.intersect(issuers[0].validity);
        }
        validity.check().map_err(|_| "tls_certificate_validity")?;
        let verifier = if let Some(roots) = roots {
            let mut builder =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
            if service == Service::Enrollment {
                // The initial enrollment request authenticates with an invitation.
                // The renewal handler also requires a verified client identity.
                builder = builder.allow_unauthenticated();
            }
            builder.build().map_err(|_| "tls_verifier")?
        } else {
            WebPkiClientVerifier::no_client_auth()
        };
        let versions: &[_] = if mode == "required" {
            &[&TLS13]
        } else {
            &[&TLS13, &TLS12]
        };
        let key = PrivateKeyDer::from_pem_file(key).map_err(|_| "tls_private_key")?;
        let profile = Arc::new(Profile {
            mode: mode.into(),
            server_chain_sha256: chain
                .iter()
                .map(|der| format!("{:x}", Sha256::digest(der)))
                .collect(),
            client_ca_sha256: issuers.iter().map(|issuer| issuer.id.clone()).collect(),
        });
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|_| "tls_provider")?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(|_| "tls_server_key_pair")?;
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.require_ems = true;

        Ok(Self {
            config: Arc::new(config),
            profile,
            issuers: issuers.into(),
            validity,
        })
    }

    /// Only call after rustls has verified CertificateVerify on this connection.
    pub(crate) fn client(&self, chain: &[CertificateDer<'_>]) -> Result<Peer> {
        self.resolve(chain).map(|(peer, _)| peer)
    }

    fn resolve(&self, chain: &[CertificateDer<'_>]) -> Result<(Peer, Window)> {
        let (leaf, root) = match chain {
            [leaf] => (leaf, None),
            [leaf, root] => (leaf, Some(root)),
            _ => return Err("reject_untrusted"),
        };
        let cert = parse(leaf)?;
        check_leaf(&cert, true)?;
        let validity = self.validity.intersect(Window::from_cert(&cert));
        validity.check()?;

        // Verify the leaf directly, excluding any supplied chain. An appended
        // root may confirm the unique signer, but can never select one.
        let now = UnixTime::now();
        let mut signers = self
            .issuers
            .iter()
            .filter(|issuer| issuer.verifier.verify_client_cert(leaf, &[], now).is_ok());
        let issuer = signers.next().ok_or("reject_untrusted")?;
        if signers.next().is_some() || root.is_some_and(|r| *r != issuer.ca) {
            return Err("reject_untrusted");
        }
        let validity = validity.intersect(issuer.validity);
        validity.check()?;
        let peer = Peer {
            issuer_id: issuer.id.clone(),
            serial: serial(cert.serial_number.as_bytes())?,
            fingerprint: Sha256::digest(leaf).into(),
            not_after: validity.end,
        };
        Ok((peer, validity))
    }

    pub fn start(&self) -> Result<Session> {
        self.check()?;
        Ok(Session {
            conn: ServerConnection::new(self.config.clone()).map_err(|_| "reject_tls_failed")?,
            server: self.clone(),
            validity: None,
            success_sent: false,
        })
    }
}

fn denial(error: Error) -> &'static str {
    use CertificateError::*;
    match error {
        Error::NoCertificatesPresented => "reject_missing_certificate",
        Error::InvalidCertificate(reason) => match reason {
            Expired | ExpiredContext { .. } => "reject_expired",
            NotValidYet | NotValidYetContext { .. } => "reject_not_yet_valid",
            InvalidPurpose | InvalidPurposeContext { .. } => "reject_invalid_purpose",
            // An unrelated authority can have the same subject as the pinned CA.
            UnknownIssuer | BadSignature => "reject_untrusted",
            Revoked => "reject_revoked",
            _ => "reject_invalid_certificate",
        },
        Error::PeerIncompatible(_) => "reject_tls_incompatible",
        _ => "reject_tls_failed",
    }
}

// The enrollment key is an unsigned magnitude. Only a DER sign byte may be removed.
fn serial(bytes: &[u8]) -> Result<Vec<u8>> {
    let value = match bytes {
        [0, high, ..] if *high >= 128 => &bytes[1..],
        [1..=127, ..] => bytes,
        _ => return Err("reject_invalid_serial"),
    };
    if value.len() > 20 {
        return Err("reject_invalid_serial");
    }
    Ok(value.to_vec())
}

impl Session {
    pub fn receive(&mut self, mut bytes: &[u8]) -> Result<Vec<u8>> {
        if bytes.is_empty() || self.ready() {
            return Err("reject_tls_state");
        }
        while !bytes.is_empty() {
            if self
                .conn
                .read_tls(&mut bytes)
                .map_err(|_| "reject_tls_failed")?
                == 0
            {
                return Err("reject_tls_failed");
            }
            let io = self.conn.process_new_packets().map_err(denial)?;
            if io.plaintext_bytes_to_read() != 0 || io.peer_has_closed() {
                return Err("reject_tls_state");
            }
        }
        self.output()
    }

    fn output(&mut self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        while self.conn.wants_write() {
            self.conn
                .write_tls(&mut bytes)
                .map_err(|_| "reject_tls_failed")?;
        }
        Ok(bytes)
    }

    pub fn ready(&self) -> bool {
        !self.conn.is_handshaking()
    }

    pub fn is_tls13(&self) -> bool {
        self.conn.protocol_version() == Some(ProtocolVersion::TLSv1_3)
    }

    pub fn version(&self) -> Option<&'static str> {
        match self.conn.protocol_version()? {
            ProtocolVersion::TLSv1_2 => Some("TLS1.2"),
            ProtocolVersion::TLSv1_3 => Some("TLS1.3"),
            _ => None,
        }
    }

    pub fn group(&self) -> Option<&'static str> {
        self.conn.negotiated_key_exchange_group()?.name().as_str()
    }

    pub fn identity(&mut self) -> Result<Peer> {
        if !self.ready() {
            return Err("reject_tls_state");
        }
        let chain = self
            .conn
            .peer_certificates()
            .ok_or("reject_missing_certificate")?;
        let (peer, validity) = self.server.resolve(chain)?;
        self.validity = Some(validity);
        Ok(peer)
    }

    pub fn valid_now(&self) -> bool {
        self.validity.is_some_and(|window| window.check().is_ok())
    }

    pub fn protected_success(&mut self) -> Result<Vec<u8>> {
        if !self.is_tls13() || !self.valid_now() || self.success_sent {
            return Err("reject_tls_state");
        }
        // RFC 9190 section 2.5. The peer must acknowledge this before EAP-Success.
        self.conn
            .writer()
            .write_all(&[0])
            .map_err(|_| "reject_tls_failed")?;
        self.success_sent = true;
        self.output()
    }

    pub fn msk(&self) -> Result<[u8; 64]> {
        if !self.valid_now() {
            return Err("reject_tls_state");
        }
        // RFC 9190 section 2.3 exports 128 bytes with EAP type 13 as the
        // context. RFC 5216 section 2.3 uses the TLS 1.2 PRF without context.
        let (label, context): (&[u8], Option<&[u8]>) = match self.conn.protocol_version() {
            Some(ProtocolVersion::TLSv1_3) if self.success_sent => {
                (b"EXPORTER_EAP_TLS_Key_Material", Some(&[13]))
            }
            Some(ProtocolVersion::TLSv1_2) => (b"client EAP encryption", None),
            _ => return Err("reject_tls_state"),
        };
        let mut material = Zeroizing::new([0; 128]);
        self.conn
            .export_keying_material(&mut material[..], label, context)
            .map_err(|_| "reject_tls_export")?;
        let mut msk = [0; 64];
        msk.copy_from_slice(&material[..64]);
        Ok(msk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserve_unsigned_serial_without_accepting_negative_or_zero() {
        assert_eq!(serial(&[0, 0x80, 0]).unwrap(), [0x80, 0]);
        assert_eq!(serial(&[0x7f, 0]).unwrap(), [0x7f, 0]);
        for bad in [&[][..], &[0], &[0, 1], &[0x80], &[1; 21]] {
            assert_eq!(serial(bad), Err("reject_invalid_serial"));
        }
    }
}
