use std::io;

use anyhow::{Context as _, bail};
use rustls::{RootCertStore, pki_types::CertificateDer};
use serde::Serialize;
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, X509Certificate};

const MAX_UPSTREAM_ROOT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct UpstreamRootMetadata {
    pub fingerprint_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub signature_algorithm: String,
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Debug)]
pub struct ParsedUpstreamRoot {
    pub pem: String,
    pub certificate: CertificateDer<'static>,
    pub metadata: UpstreamRootMetadata,
}

pub fn parse_upstream_root(input: &[u8]) -> anyhow::Result<ParsedUpstreamRoot> {
    if input.is_empty() || input.len() > MAX_UPSTREAM_ROOT_BYTES {
        bail!("upstream root PEM must contain 1-65536 bytes");
    }
    let pem = std::str::from_utf8(input).context("upstream root must be UTF-8 PEM text")?;
    if pem.contains("PRIVATE KEY") {
        bail!("upstream root import accepts only a public CA certificate");
    }
    let mut reader = io::Cursor::new(input);
    let mut certificates = Vec::new();
    for item in rustls_pemfile::read_all(&mut reader) {
        match item.context("failed to parse upstream root PEM")? {
            rustls_pemfile::Item::X509Certificate(certificate) => {
                certificates.push(certificate);
            }
            _ => bail!("upstream root PEM must contain only one certificate"),
        }
    }
    if certificates.len() != 1 {
        bail!("exactly one PEM-encoded root CA certificate is required");
    }
    let certificate = certificates.remove(0);
    let (_, parsed) = X509Certificate::from_der(certificate.as_ref())
        .context("upstream root is not a valid X.509 certificate")?;
    if !parsed.validity().is_valid() {
        bail!("upstream root CA is expired or not yet valid");
    }
    if !parsed
        .basic_constraints()
        .context("invalid upstream root basic constraints")?
        .is_some_and(|constraints| constraints.value.ca)
    {
        bail!("upstream root must have the CA basic constraint");
    }
    if parsed
        .key_usage()
        .context("invalid upstream root key usage")?
        .is_some_and(|usage| !usage.value.key_cert_sign())
    {
        bail!("upstream root must permit certificate signing");
    }
    if parsed.subject() != parsed.issuer() {
        bail!("upstream root must be self-signed");
    }
    parsed
        .verify_signature(None)
        .context("upstream root self-signature is invalid")?;
    RootCertStore::empty()
        .add(certificate.clone())
        .context("upstream root cannot be used as a rustls trust anchor")?;
    let metadata = UpstreamRootMetadata {
        fingerprint_sha256: fingerprint(certificate.as_ref()),
        subject: parsed.subject().to_string(),
        issuer: parsed.issuer().to_string(),
        signature_algorithm: parsed.signature_algorithm.algorithm.to_id_string(),
        not_before: parsed.validity().not_before.timestamp(),
        not_after: parsed.validity().not_after.timestamp(),
    };
    Ok(ParsedUpstreamRoot {
        pem: pem.trim().to_owned() + "\n",
        certificate,
        metadata,
    })
}

fn fingerprint(certificate: &[u8]) -> String {
    Sha256::digest(certificate)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ca() -> rcgen::CertifiedIssuer<'static, rcgen::KeyPair> {
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        rcgen::CertifiedIssuer::self_signed(params, rcgen::KeyPair::generate().expect("test key"))
            .expect("test root")
    }

    #[test]
    fn accepts_a_cryptographically_valid_ca_and_reports_its_identity() {
        let ca = ca();
        let parsed = parse_upstream_root(ca.pem().as_bytes()).expect("valid test root");
        assert_eq!(parsed.metadata.fingerprint_sha256, fingerprint(ca.der()));
        assert_eq!(parsed.certificate, *ca.der());
        assert_eq!(parsed.metadata.subject, parsed.metadata.issuer);
        assert!(parsed.pem.ends_with("-----END CERTIFICATE-----\n"));
    }

    #[test]
    fn rejects_leaves_private_keys_and_missing_certificates() {
        let ca = ca();
        let leaf = rcgen::CertifiedIssuer::signed_by(
            rcgen::CertificateParams::new(vec!["example.test".to_owned()]).expect("leaf name"),
            rcgen::KeyPair::generate().expect("leaf key"),
            &ca,
        )
        .expect("leaf");
        let error = parse_upstream_root(leaf.pem().as_bytes()).expect_err("leaf must be rejected");
        assert!(error.to_string().contains("CA basic constraint"));
        let with_key = format!(
            "{}\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            ca.pem()
        );
        assert!(parse_upstream_root(with_key.as_bytes()).is_err());
        for invalid in [b"".as_slice(), b"not a certificate", &[0_u8; 65_537]] {
            assert!(parse_upstream_root(invalid).is_err());
        }
    }
}
