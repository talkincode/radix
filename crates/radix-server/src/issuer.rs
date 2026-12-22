//! Issue direct client certificates for an authorized, digest-bound PKCS#10 request.
use crate::tls;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use radix_store::{
    EnrollmentError::{self, Forbidden, Storage},
    IssuedCertificate,
};
use rustls::{
    RootCertStore, SignatureScheme,
    crypto::aws_lc_rs::{default_provider, sign::any_ecdsa_type},
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject},
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
    sign::Signer,
};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc, time::Duration};
use x509_cert::{
    Certificate, TbsCertificate, Version,
    der::{
        DateTime, Decode, Encode,
        asn1::{BitString, GeneralizedTime, UtcTime},
        oid::db::{
            rfc5280::{ANY_EXTENDED_KEY_USAGE, ID_KP_CLIENT_AUTH},
            rfc5912::{ECDSA_WITH_SHA_256, ID_EC_PUBLIC_KEY, SECP_256_R_1},
        },
        referenced::OwnedToRef,
    },
    ext::{
        AsExtension, Extensions,
        pkix::{
            AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
            SubjectKeyIdentifier,
        },
    },
    name::Name,
    request::CertReq,
    serial_number::SerialNumber,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    time::{Time, Validity},
};
use zeroize::Zeroizing;

const LIFETIME: u64 = 30 * 24 * 60 * 60;

pub(crate) struct Issuer {
    id: String,
    name: Name,
    validity: Validity,
    signer: Box<dyn Signer>,
    verifier: Arc<dyn ClientCertVerifier>,
    subject: Name,
    extensions: Extensions,
}

fn algorithm() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ECDSA_WITH_SHA_256,
        parameters: None,
    }
}

fn verify_csr(der: &[u8]) -> Result<SubjectPublicKeyInfoOwned, EnrollmentError> {
    if der.len() > 8192 {
        return Err(Forbidden);
    }
    let csr = CertReq::from_der(der).map_err(|_| Forbidden)?;
    // Require canonical DER so the bytes we verify exactly match the signed input.
    if csr.algorithm != algorithm() || csr.to_der().map_err(|_| Forbidden)? != der {
        return Err(Forbidden);
    }
    let key = &csr.info.public_key;
    key.algorithm
        .owned_to_ref()
        .assert_oids(ID_EC_PUBLIC_KEY, SECP_256_R_1)
        .map_err(|_| Forbidden)?;
    let point = key.subject_public_key.as_bytes().ok_or(Forbidden)?;
    if point.len() != 65 || point[0] != 4 {
        return Err(Forbidden);
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
        .verify(
            &csr.info.to_der().map_err(|_| Forbidden)?,
            csr.signature.as_bytes().ok_or(Forbidden)?,
        )
        .map_err(|_| Forbidden)?;
    // Never copy the requested name, SANs, extensions or other attributes.
    Ok(csr.info.public_key)
}

/// Parse either a 64-character hex SHA-256 digest or a PEM-encoded PKCS#10 CSR.
/// PEM CSRs are verified against the exact ECDSA P-256 + canonical DER rules
/// enforced by `/v1/enroll`, returning friendly error text on mismatch.
pub(crate) fn csr_sha256_from_pem_or_hex(raw: &str) -> Result<[u8; 32], &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter a PEM CSR or a 64-character DER SHA-256 digest.");
    }
    if !trimmed.contains("-----BEGIN") {
        return crate::config::hex32(trimmed.as_bytes()).ok_or(
            "Expected either a PEM CSR (-----BEGIN CERTIFICATE REQUEST-----) or a 64-character hex SHA-256 digest of the DER CSR.",
        );
    }
    let der = decode_csr_pem(trimmed)?;
    let csr = CertReq::from_der(&der).map_err(|_| "The pasted CSR is not valid PKCS#10 DER.")?;
    if csr.algorithm != algorithm() {
        return Err(
            "Only ECDSA P-256 (SHA-256) CSRs are supported. Regenerate using: openssl ecparam -name prime256v1.",
        );
    }
    if csr.to_der().map_err(|_| "Invalid CSR encoding.")? != der {
        return Err("The pasted CSR is not canonically DER-encoded.");
    }
    let key = &csr.info.public_key;
    if key
        .algorithm
        .owned_to_ref()
        .assert_oids(ID_EC_PUBLIC_KEY, SECP_256_R_1)
        .is_err()
    {
        return Err(
            "Only ECDSA P-256 (prime256v1) keys are accepted. RSA, P-384, and Ed25519 CSRs will be rejected at enrollment.",
        );
    }
    verify_csr(&der).map_err(
        |_| "The CSR signature verification failed. Check that the file was copied intact.",
    )?;
    Ok(Sha256::digest(&der).into())
}

fn decode_csr_pem(pem: &str) -> Result<Vec<u8>, &'static str> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE REQUEST-----";
    const END: &str = "-----END CERTIFICATE REQUEST-----";
    let Some(start) = pem.find(BEGIN) else {
        return Err("Missing -----BEGIN CERTIFICATE REQUEST----- header.");
    };
    let rest = &pem[start + BEGIN.len()..];
    let Some(end) = rest.find(END) else {
        return Err("Missing -----END CERTIFICATE REQUEST----- footer.");
    };
    if !rest[end + END.len()..].trim().is_empty() {
        return Err("Unexpected trailing data after -----END CERTIFICATE REQUEST-----.");
    }
    let body: String = rest[..end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if body.is_empty() || body.len() > 16_384 || !body.len().is_multiple_of(4) {
        return Err("The pasted PEM CSR body is invalid or too large.");
    }
    decode_base64(&body).ok_or("The pasted PEM CSR contains invalid base64.")
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let chunk_count = bytes.len() / 4;
    let mut out = Vec::with_capacity(chunk_count * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == chunk_count;
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            } else if !is_last {
                return None;
            }
        } else if !is_last || chunk[3] != b'=' {
            return None;
        }
    }
    Some(out)
}

fn certificate_time(seconds: u64) -> Result<Time, EnrollmentError> {
    let date = DateTime::from_unix_duration(Duration::from_secs(seconds)).map_err(|_| Storage)?;
    if date.year() <= UtcTime::MAX_YEAR {
        Ok(UtcTime::from_date_time(date).map_err(|_| Storage)?.into())
    } else {
        Ok(GeneralizedTime::from_date_time(date).into())
    }
}

fn profile(ca: &TbsCertificate) -> x509_cert::der::Result<(Name, Extensions)> {
    let subject = "CN=Radix Device".parse()?;
    let mut extensions = vec![
        BasicConstraints {
            ca: false,
            path_len_constraint: None,
        }
        .to_extension(&subject, &[])?,
        KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(&subject, &[])?,
        ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]).to_extension(&subject, &[])?,
    ];
    if let Some((_, ski)) = ca.get::<SubjectKeyIdentifier>()? {
        extensions.push(
            AuthorityKeyIdentifier {
                key_identifier: Some(ski.0),
                ..Default::default()
            }
            .to_extension(&subject, &[])?,
        );
    }
    Ok((subject, extensions))
}

impl Issuer {
    pub(crate) fn load(ca: &Path, key: &Path) -> Result<Self, &'static str> {
        const INVALID_CA: &str = "invalid issuing CA";
        const INVALID_KEY: &str = "invalid issuing key";
        let [der]: [_; 1] = tls::certificates(ca)?.try_into().map_err(|_| INVALID_CA)?;
        let anchor = tls::parse(&der).map_err(|_| INVALID_CA)?;
        let now = UnixTime::now().as_secs();
        if anchor.subject.is_empty()
            || now < anchor.validity.not_before.to_unix_duration().as_secs()
            || now >= anchor.validity.not_after.to_unix_duration().as_secs()
            || !anchor
                .get::<BasicConstraints>()
                .map_err(|_| INVALID_CA)?
                .is_some_and(|(critical, constraints)| critical && constraints.ca)
            || !anchor
                .get::<KeyUsage>()
                .map_err(|_| INVALID_CA)?
                .is_some_and(|(_, usage)| usage.key_cert_sign())
            || anchor
                .get::<ExtendedKeyUsage>()
                .map_err(|_| INVALID_CA)?
                .is_some_and(|(_, usage)| {
                    !usage.0.contains(&ID_KP_CLIENT_AUTH)
                        && !usage.0.contains(&ANY_EXTENDED_KEY_USAGE)
                })
        {
            return Err(INVALID_CA);
        }
        let private = Zeroizing::new(PrivateKeyDer::from_pem_file(key).map_err(|_| INVALID_KEY)?);
        let pair = any_ecdsa_type(&private).map_err(|_| INVALID_KEY)?;
        let signer = pair
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or(INVALID_KEY)?;
        if pair.public_key().ok_or(INVALID_KEY)?.as_ref()
            != anchor
                .subject_public_key_info
                .to_der()
                .map_err(|_| INVALID_CA)?
        {
            return Err(INVALID_KEY);
        }
        let id = format!("{:x}", Sha256::digest(&der));
        let mut roots = RootCertStore::empty();
        roots.add(der).map_err(|_| INVALID_CA)?;
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(default_provider()),
        )
        .build()
        .map_err(|_| INVALID_CA)?;
        let (subject, extensions) = profile(&anchor).map_err(|_| INVALID_CA)?;
        Ok(Self {
            id,
            name: anchor.subject,
            validity: anchor.validity,
            signer,
            verifier,
            subject,
            extensions,
        })
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn issue_with_cap(
        &self,
        csr: &[u8],
        not_after_cap: Option<i64>,
    ) -> Result<IssuedCertificate, EnrollmentError> {
        let key = verify_csr(csr)?;
        let now = UnixTime::now();
        let start = now.as_secs();
        let mut end = (start + LIFETIME).min(self.validity.not_after.to_unix_duration().as_secs());
        if let Some(cap) = not_after_cap {
            if cap <= 0 {
                return Err(Forbidden);
            }
            end = end.min(cap as u64);
        }
        if start < self.validity.not_before.to_unix_duration().as_secs() || start >= end {
            return Err(Forbidden);
        }
        // Fixed-width positive serial with no DER sign padding or leading zeros.
        let mut serial = vec![0; 20];
        getrandom::fill(&mut serial).map_err(|_| Storage)?;
        serial[0] = (serial[0] & 0x3f) | 0x40;
        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::new(&serial).map_err(|_| Storage)?,
            signature: algorithm(),
            issuer: self.name.clone(),
            validity: Validity {
                not_before: certificate_time(start)?,
                not_after: certificate_time(end)?,
            },
            subject: self.subject.clone(),
            subject_public_key_info: key,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(self.extensions.clone()),
        };
        let signature = self
            .signer
            .sign(&tbs.to_der().map_err(|_| Storage)?)
            .map_err(|_| Storage)?;
        let der = Certificate {
            tbs_certificate: tbs,
            signature_algorithm: algorithm(),
            signature: BitString::from_bytes(&signature).map_err(|_| Storage)?,
        }
        .to_der()
        .map_err(|_| Storage)?;
        // Check the final DER against only this signer before allowing persistence.
        self.verifier
            .verify_client_cert(&CertificateDer::from(der.as_slice()), &[], now)
            .map_err(|_| Storage)?;
        Ok(IssuedCertificate {
            serial,
            der,
            not_before: start as i64,
            not_after: end as i64,
        })
    }
}
