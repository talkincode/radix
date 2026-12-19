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

    pub(crate) fn issue(&self, csr: &[u8]) -> Result<IssuedCertificate, EnrollmentError> {
        let key = verify_csr(csr)?;
        let now = UnixTime::now();
        let start = now.as_secs();
        let end = (start + LIFETIME).min(self.validity.not_after.to_unix_duration().as_secs());
        if start < self.validity.not_before.to_unix_duration().as_secs() || start >= end {
            return Err(Storage);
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
