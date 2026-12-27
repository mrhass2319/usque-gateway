use std::{fmt, net::IpAddr};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use p12_keystore::{
    Certificate as Pkcs12Certificate, EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm,
};
use rand::{RngCore, rngs::OsRng};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, PublicKeyData, SanType, SerialNumber,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use x509_parser::{
    certificate::X509Certificate,
    extensions::{GeneralName, ParsedExtension},
    oid_registry::{OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_SIG_ECDSA_WITH_SHA384},
    prelude::parse_x509_certificate,
};
use zeroize::Zeroizing;

const CLOCK_SKEW: Duration = Duration::minutes(5);
const CA_VALIDITY: Duration = Duration::days(3650);
const MAX_CA_VALIDITY: Duration = Duration::days(3651);
const LEAF_VALIDITY: Duration = Duration::hours(24);
const MAX_CERTIFICATE_DER_LEN: usize = 64 * 1024;
const MAX_PRIVATE_KEY_DER_LEN: usize = 16 * 1024;
const MAX_CERTIFICATE_PEM_LEN: usize = 96 * 1024;
const MAX_PRIVATE_KEY_PEM_LEN: usize = 24 * 1024;
const MAX_HOST_LEN: usize = 253;
const MAX_PKCS12_PASSWORD_LEN: usize = 1024;
const SERIAL_LEN: usize = 20;
const CA_COMMON_NAME: &str = "Usque Gateway MITM CA";
const PKCS12_ALIAS: &str = "Usque Gateway MITM CA";

#[derive(Debug, Error)]
pub enum MitmCaError {
    #[error("CA certificate is malformed or too large")]
    InvalidCertificate,
    #[error("CA private key must be a valid P-384 PKCS#8 key")]
    InvalidPrivateKey,
    #[error("CA certificate and private key do not match")]
    KeyMismatch,
    #[error("certificate must use P-384 keys and ECDSA with SHA-384")]
    UnsupportedAlgorithm,
    #[error("CA certificate must be self-signed with a valid signature")]
    InvalidSignature,
    #[error("CA certificate must have critical CA:TRUE, pathlen:0 and signing-only key usage")]
    InvalidCaConstraints,
    #[error("CA certificate must have matching subject and authority key identifiers")]
    InvalidKeyIdentifiers,
    #[error("certificate serial number must be positive, nonzero and at most 20 octets")]
    InvalidSerial,
    #[error("certificate validity is invalid, expired or excessive")]
    InvalidValidity,
    #[error("leaf host must be an exact valid DNS name or IP address")]
    InvalidHost,
    #[error("generated leaf certificate failed validation")]
    InvalidLeaf,
    #[error("PKCS#12 password is too long")]
    InvalidPkcs12Password,
    #[error("certificate generation or signing failed")]
    Certificate(#[from] rcgen::Error),
    #[error("public-certificate PKCS#12 export failed")]
    Pkcs12(#[from] p12_keystore::error::Error),
}

pub struct MitmCa {
    issuer: Issuer<'static, KeyPair>,
    certificate_der: Vec<u8>,
    fingerprint_sha256: [u8; 32],
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
}

impl fmt::Debug for MitmCa {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MitmCa")
            .field("algorithm", &"ECDSA P-384 SHA-384")
            .field("fingerprint_sha256", &self.fingerprint_hex())
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl MitmCa {
    pub fn generate() -> Result<Self, MitmCaError> {
        Self::generate_at(OffsetDateTime::now_utc())
    }

    fn generate_at(now: OffsetDateTime) -> Result<Self, MitmCaError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let mut params = CertificateParams::default();
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, CA_COMMON_NAME);
        name.push(DnType::OrganizationName, "Usque Gateway");
        params.distinguished_name = name;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.extended_key_usages.clear();
        params.subject_alt_names.clear();
        params.not_before = now - CLOCK_SKEW;
        params.not_after = now + CA_VALIDITY;
        params.serial_number = Some(random_serial()?);
        params.use_authority_key_identifier_extension = true;
        let certificate = params.self_signed(&key)?;
        let key_der = Zeroizing::new(key.serialize_der());
        Self::from_der_at(certificate.der().as_ref(), &key_der, now)
    }

    pub fn from_der(certificate_der: &[u8], private_key_pkcs8: &[u8]) -> Result<Self, MitmCaError> {
        Self::from_der_at(
            certificate_der,
            private_key_pkcs8,
            OffsetDateTime::now_utc(),
        )
    }

    fn from_der_at(
        certificate_der: &[u8],
        private_key_pkcs8: &[u8],
        now: OffsetDateTime,
    ) -> Result<Self, MitmCaError> {
        if certificate_der.is_empty() || certificate_der.len() > MAX_CERTIFICATE_DER_LEN {
            return Err(MitmCaError::InvalidCertificate);
        }
        if private_key_pkcs8.is_empty() || private_key_pkcs8.len() > MAX_PRIVATE_KEY_DER_LEN {
            return Err(MitmCaError::InvalidPrivateKey);
        }
        let (remainder, certificate) =
            parse_x509_certificate(certificate_der).map_err(|_| MitmCaError::InvalidCertificate)?;
        if !remainder.is_empty() {
            return Err(MitmCaError::InvalidCertificate);
        }
        validate_ca(&certificate, now)?;

        let key = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(private_key_pkcs8),
            &PKCS_ECDSA_P384_SHA384,
        )
        .map_err(|_| MitmCaError::InvalidPrivateKey)?;
        if key.subject_public_key_info() != certificate.public_key().raw {
            return Err(MitmCaError::KeyMismatch);
        }

        let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(certificate_der), key)
            .map_err(|_| MitmCaError::InvalidCertificate)?;
        let digest = Sha256::digest(certificate_der);
        let mut fingerprint_sha256 = [0_u8; 32];
        fingerprint_sha256.copy_from_slice(&digest);
        Ok(Self {
            issuer,
            certificate_der: certificate_der.to_vec(),
            fingerprint_sha256,
            not_before: certificate.validity().not_before.to_datetime(),
            not_after: certificate.validity().not_after.to_datetime(),
        })
    }

    pub fn from_pem(
        certificate_pem: &str,
        private_key_pkcs8_pem: &str,
    ) -> Result<Self, MitmCaError> {
        Self::from_pem_at(
            certificate_pem,
            private_key_pkcs8_pem,
            OffsetDateTime::now_utc(),
        )
    }

    fn from_pem_at(
        certificate_pem: &str,
        private_key_pkcs8_pem: &str,
        now: OffsetDateTime,
    ) -> Result<Self, MitmCaError> {
        if certificate_pem.is_empty() || certificate_pem.len() > MAX_CERTIFICATE_PEM_LEN {
            return Err(MitmCaError::InvalidCertificate);
        }
        if private_key_pkcs8_pem.is_empty() || private_key_pkcs8_pem.len() > MAX_PRIVATE_KEY_PEM_LEN
        {
            return Err(MitmCaError::InvalidPrivateKey);
        }
        let mut certificate_reader = std::io::Cursor::new(certificate_pem.as_bytes());
        let certificates = rustls_pemfile::certs(&mut certificate_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| MitmCaError::InvalidCertificate)?;
        if certificates.len() != 1 {
            return Err(MitmCaError::InvalidCertificate);
        }
        let mut key_reader = std::io::Cursor::new(private_key_pkcs8_pem.as_bytes());
        let keys = rustls_pemfile::pkcs8_private_keys(&mut key_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| MitmCaError::InvalidPrivateKey)?;
        if keys.len() != 1 {
            return Err(MitmCaError::InvalidPrivateKey);
        }
        let key_der = Zeroizing::new(keys[0].secret_pkcs8_der().to_vec());
        Self::from_der_at(certificates[0].as_ref(), &key_der, now)
    }

    pub fn issue_leaf(&self, host: &str) -> Result<LeafCertificate, MitmCaError> {
        self.issue_leaf_at(host, OffsetDateTime::now_utc())
    }

    fn issue_leaf_at(
        &self,
        host: &str,
        now: OffsetDateTime,
    ) -> Result<LeafCertificate, MitmCaError> {
        let now = now
            .replace_nanosecond(0)
            .map_err(|_| MitmCaError::InvalidValidity)?;
        let host = LeafHost::parse(host)?;
        self.ensure_usable_at(now)?;
        let not_before = now - CLOCK_SKEW;
        let not_after = std::cmp::min(now + LEAF_VALIDITY, self.not_after);
        if not_after <= not_before {
            return Err(MitmCaError::InvalidValidity);
        }

        let canonical_host = host.to_string();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let mut params = CertificateParams::default();
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, canonical_host);
        params.distinguished_name = name;
        params.subject_alt_names = vec![host.san_type()];
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = not_before;
        params.not_after = not_after;
        params.serial_number = Some(random_serial()?);
        params.use_authority_key_identifier_extension = true;
        let certificate = params.signed_by(&key, &self.issuer)?;
        let certificate_der = certificate.der().to_vec();
        validate_leaf(&certificate_der, &host, &self.certificate_der, &key, now)?;
        Ok(LeafCertificate {
            certificate_der,
            private_key_pkcs8: Zeroizing::new(key.serialize_der()),
            not_before,
            not_after,
        })
    }

    fn ensure_usable_at(&self, now: OffsetDateTime) -> Result<(), MitmCaError> {
        if self.not_before > now + CLOCK_SKEW || self.not_after <= now + CLOCK_SKEW {
            return Err(MitmCaError::InvalidValidity);
        }
        Ok(())
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    pub fn certificate_pem(&self) -> String {
        encode_pem("CERTIFICATE", &self.certificate_der)
    }

    pub fn private_key_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.issuer.key().serialize_der())
    }

    pub fn private_key_pkcs8_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(encode_pem(
            "PRIVATE KEY",
            self.issuer.key().serialized_der(),
        ))
    }

    pub fn certificate_pkcs12(&self, password: &str) -> Result<Vec<u8>, MitmCaError> {
        if password.len() > MAX_PKCS12_PASSWORD_LEN {
            return Err(MitmCaError::InvalidPkcs12Password);
        }
        let certificate = Pkcs12Certificate::from_der(&self.certificate_der)?;
        let mut store = KeyStore::new();
        store.add_entry(PKCS12_ALIAS, KeyStoreEntry::Certificate(certificate));
        Ok(store
            .writer(password)
            .encryption_algorithm(EncryptionAlgorithm::PbeWithHmacSha256AndAes256)
            .mac_algorithm(MacAlgorithm::HmacSha256)
            .write()?)
    }

    pub fn fingerprint_sha256(&self) -> &[u8; 32] {
        &self.fingerprint_sha256
    }

    pub fn fingerprint_hex(&self) -> String {
        let mut output = String::with_capacity(32 * 3 - 1);
        for (index, byte) in self.fingerprint_sha256.iter().enumerate() {
            if index != 0 {
                output.push(':');
            }
            use fmt::Write as _;
            let _ = write!(output, "{byte:02X}");
        }
        output
    }

    pub fn not_before(&self) -> OffsetDateTime {
        self.not_before
    }

    pub fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }
}

pub struct LeafCertificate {
    certificate_der: Vec<u8>,
    private_key_pkcs8: Zeroizing<Vec<u8>>,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
}

impl fmt::Debug for LeafCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LeafCertificate")
            .field("certificate_der_len", &self.certificate_der.len())
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl LeafCertificate {
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    pub fn certificate_pem(&self) -> String {
        encode_pem("CERTIFICATE", &self.certificate_der)
    }

    pub fn private_key_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.private_key_pkcs8.to_vec())
    }

    pub fn private_key_pkcs8_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(encode_pem("PRIVATE KEY", &self.private_key_pkcs8))
    }

    pub fn not_before(&self) -> OffsetDateTime {
        self.not_before
    }

    pub fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LeafHost {
    Dns(String),
    Ip(IpAddr),
}

impl LeafHost {
    pub fn parse(host: &str) -> Result<Self, MitmCaError> {
        if host.is_empty() || host.len() > MAX_HOST_LEN || host.trim() != host {
            return Err(MitmCaError::InvalidHost);
        }
        if let Some(bracketed) = host.strip_prefix('[') {
            let address = bracketed
                .strip_suffix(']')
                .and_then(|value| value.parse::<IpAddr>().ok())
                .filter(IpAddr::is_ipv6)
                .ok_or(MitmCaError::InvalidHost)?;
            return Ok(Self::Ip(address));
        }
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(Self::Ip(address));
        }
        let normalized = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        if normalized.is_empty()
            || normalized.len() > MAX_HOST_LEN
            || normalized.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || !label.is_ascii()
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                    || label.starts_with('-')
                    || label.ends_with('-')
            })
        {
            return Err(MitmCaError::InvalidHost);
        }
        Ok(Self::Dns(normalized))
    }

    fn san_type(&self) -> SanType {
        match self {
            Self::Dns(name) => SanType::DnsName(
                name.as_str()
                    .try_into()
                    .unwrap_or_else(|_| unreachable!("validated DNS name must be IA5")),
            ),
            Self::Ip(address) => SanType::IpAddress(*address),
        }
    }
}

impl fmt::Display for LeafHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(name) => formatter.write_str(name),
            Self::Ip(address) => write!(formatter, "{address}"),
        }
    }
}

fn random_serial() -> Result<SerialNumber, MitmCaError> {
    let mut serial = [0_u8; SERIAL_LEN];
    loop {
        OsRng
            .try_fill_bytes(&mut serial)
            .map_err(|_| MitmCaError::InvalidSerial)?;
        serial[0] &= 0x7f;
        if serial.iter().any(|byte| *byte != 0) {
            return Ok(SerialNumber::from_slice(&serial));
        }
    }
}

fn parse_certificate(der: &[u8]) -> Result<X509Certificate<'_>, MitmCaError> {
    let (remainder, certificate) =
        parse_x509_certificate(der).map_err(|_| MitmCaError::InvalidCertificate)?;
    if !remainder.is_empty() {
        return Err(MitmCaError::InvalidCertificate);
    }
    Ok(certificate)
}

fn validate_p384(certificate: &X509Certificate<'_>) -> Result<(), MitmCaError> {
    if certificate.version() != x509_parser::x509::X509Version::V3
        || certificate.signature_algorithm.algorithm != OID_SIG_ECDSA_WITH_SHA384
        || certificate.tbs_certificate.signature.algorithm != OID_SIG_ECDSA_WITH_SHA384
        || certificate.signature_algorithm.parameters.is_some()
        || certificate.tbs_certificate.signature.parameters.is_some()
    {
        return Err(MitmCaError::UnsupportedAlgorithm);
    }
    let public_key = certificate.public_key();
    if public_key.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY {
        return Err(MitmCaError::UnsupportedAlgorithm);
    }
    let curve = public_key
        .algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok())
        .ok_or(MitmCaError::UnsupportedAlgorithm)?;
    if curve != OID_NIST_EC_P384
        || public_key.subject_public_key.data.len() != 97
        || public_key.subject_public_key.data.first() != Some(&4)
    {
        return Err(MitmCaError::UnsupportedAlgorithm);
    }
    Ok(())
}

fn validate_serial(certificate: &X509Certificate<'_>) -> Result<(), MitmCaError> {
    let raw = certificate.tbs_certificate.raw_serial();
    let serial = certificate.tbs_certificate.serial.to_bytes_be();
    if raw.is_empty()
        || raw[0] & 0x80 != 0
        || serial.is_empty()
        || serial.len() > SERIAL_LEN
        || serial.iter().all(|byte| *byte == 0)
    {
        return Err(MitmCaError::InvalidSerial);
    }
    Ok(())
}

fn key_identifiers<'a>(
    certificate: &'a X509Certificate<'a>,
) -> Result<(&'a [u8], &'a [u8]), MitmCaError> {
    let mut subject = None;
    let mut authority = None;
    for extension in certificate.extensions() {
        match extension.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(identifier) => {
                if extension.critical || subject.replace(identifier.0).is_some() {
                    return Err(MitmCaError::InvalidKeyIdentifiers);
                }
            }
            ParsedExtension::AuthorityKeyIdentifier(identifier) => {
                if extension.critical
                    || identifier.authority_cert_issuer.is_some()
                    || identifier.authority_cert_serial.is_some()
                {
                    return Err(MitmCaError::InvalidKeyIdentifiers);
                }
                let identifier = identifier
                    .key_identifier
                    .as_ref()
                    .map(|identifier| identifier.0)
                    .ok_or(MitmCaError::InvalidKeyIdentifiers)?;
                if authority.replace(identifier).is_some() {
                    return Err(MitmCaError::InvalidKeyIdentifiers);
                }
            }
            _ => {}
        }
    }
    let subject = subject
        .filter(|identifier| !identifier.is_empty())
        .ok_or(MitmCaError::InvalidKeyIdentifiers)?;
    let authority = authority.ok_or(MitmCaError::InvalidKeyIdentifiers)?;
    Ok((subject, authority))
}

fn validate_ca(certificate: &X509Certificate<'_>, now: OffsetDateTime) -> Result<(), MitmCaError> {
    validate_p384(certificate)?;
    validate_serial(certificate)?;
    if certificate.subject() != certificate.issuer() {
        return Err(MitmCaError::InvalidSignature);
    }
    certificate
        .verify_signature(None)
        .map_err(|_| MitmCaError::InvalidSignature)?;

    let basic = certificate
        .basic_constraints()
        .map_err(|_| MitmCaError::InvalidCaConstraints)?
        .ok_or(MitmCaError::InvalidCaConstraints)?;
    if !basic.critical || !basic.value.ca || basic.value.path_len_constraint != Some(0) {
        return Err(MitmCaError::InvalidCaConstraints);
    }
    let usage = certificate
        .key_usage()
        .map_err(|_| MitmCaError::InvalidCaConstraints)?
        .ok_or(MitmCaError::InvalidCaConstraints)?;
    if !usage.critical || usage.value.flags != (1 << 5) | (1 << 6) {
        return Err(MitmCaError::InvalidCaConstraints);
    }
    if certificate
        .extended_key_usage()
        .map_err(|_| MitmCaError::InvalidCaConstraints)?
        .is_some()
    {
        return Err(MitmCaError::InvalidCaConstraints);
    }
    let (subject, authority) = key_identifiers(certificate)?;
    if subject != authority {
        return Err(MitmCaError::InvalidKeyIdentifiers);
    }

    let not_before = certificate.validity().not_before.to_datetime();
    let not_after = certificate.validity().not_after.to_datetime();
    if not_after <= not_before
        || not_after - not_before > MAX_CA_VALIDITY
        || not_before > now + CLOCK_SKEW
        || not_after <= now + CLOCK_SKEW
    {
        return Err(MitmCaError::InvalidValidity);
    }
    Ok(())
}

fn validate_leaf(
    der: &[u8],
    host: &LeafHost,
    ca_der: &[u8],
    key: &KeyPair,
    now: OffsetDateTime,
) -> Result<(), MitmCaError> {
    let certificate = parse_certificate(der).map_err(|_| MitmCaError::InvalidLeaf)?;
    let ca = parse_certificate(ca_der)?;
    validate_p384(&certificate).map_err(|_| MitmCaError::InvalidLeaf)?;
    validate_serial(&certificate).map_err(|_| MitmCaError::InvalidLeaf)?;
    if certificate.issuer() != ca.subject()
        || key.subject_public_key_info() != certificate.public_key().raw
        || certificate.subject() == certificate.issuer()
    {
        return Err(MitmCaError::InvalidLeaf);
    }
    certificate
        .verify_signature(Some(ca.public_key()))
        .map_err(|_| MitmCaError::InvalidLeaf)?;

    if certificate
        .basic_constraints()
        .map_err(|_| MitmCaError::InvalidLeaf)?
        .is_some_and(|basic| basic.value.ca)
    {
        return Err(MitmCaError::InvalidLeaf);
    }
    let usage = certificate
        .key_usage()
        .map_err(|_| MitmCaError::InvalidLeaf)?
        .ok_or(MitmCaError::InvalidLeaf)?;
    if !usage.critical || usage.value.flags != 1 {
        return Err(MitmCaError::InvalidLeaf);
    }
    let extended = certificate
        .extended_key_usage()
        .map_err(|_| MitmCaError::InvalidLeaf)?
        .ok_or(MitmCaError::InvalidLeaf)?;
    if extended.critical
        || !extended.value.server_auth
        || extended.value.any
        || extended.value.client_auth
        || extended.value.code_signing
        || extended.value.email_protection
        || extended.value.time_stamping
        || extended.value.ocsp_signing
        || !extended.value.other.is_empty()
    {
        return Err(MitmCaError::InvalidLeaf);
    }

    let san = certificate
        .subject_alternative_name()
        .map_err(|_| MitmCaError::InvalidLeaf)?
        .ok_or(MitmCaError::InvalidLeaf)?;
    if san.value.general_names.len() != 1 || !san_matches(&san.value.general_names[0], host) {
        return Err(MitmCaError::InvalidLeaf);
    }
    let (_, authority) = key_identifiers(&certificate).map_err(|_| MitmCaError::InvalidLeaf)?;
    let (ca_subject, _) = key_identifiers(&ca)?;
    if authority != ca_subject {
        return Err(MitmCaError::InvalidLeaf);
    }

    let not_before = certificate.validity().not_before.to_datetime();
    let not_after = certificate.validity().not_after.to_datetime();
    if not_before != now - CLOCK_SKEW
        || not_after != std::cmp::min(now + LEAF_VALIDITY, ca.validity().not_after.to_datetime())
        || not_after <= not_before
        || not_after - not_before > LEAF_VALIDITY + CLOCK_SKEW
        || not_before > now + CLOCK_SKEW
        || not_after > ca.validity().not_after.to_datetime()
    {
        return Err(MitmCaError::InvalidLeaf);
    }
    Ok(())
}

fn san_matches(name: &GeneralName<'_>, host: &LeafHost) -> bool {
    match (name, host) {
        (GeneralName::DNSName(actual), LeafHost::Dns(expected)) => *actual == expected,
        (GeneralName::IPAddress(actual), LeafHost::Ip(IpAddr::V4(expected))) => {
            *actual == expected.octets()
        }
        (GeneralName::IPAddress(actual), LeafHost::Ip(IpAddr::V6(expected))) => {
            *actual == expected.octets()
        }
        _ => false,
    }
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut output =
        String::with_capacity(encoded.len() + encoded.len() / 64 + label.len() * 2 + 32);
    output.push_str("-----BEGIN ");
    output.push_str(label);
    output.push_str("-----\n");
    for start in (0..encoded.len()).step_by(64) {
        output.push_str(&encoded[start..std::cmp::min(start + 64, encoded.len())]);
        output.push('\n');
    }
    output.push_str("-----END ");
    output.push_str(label);
    output.push_str("-----\n");
    output
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration as StdDuration};

    use p12_keystore::Pkcs12Archive;
    use rcgen::PKCS_ECDSA_P256_SHA256;
    use rustls::{
        RootCertStore,
        client::WebPkiServerVerifier,
        client::danger::ServerCertVerifier,
        pki_types::{PrivateKeyDer, ServerName, UnixTime},
    };

    use super::*;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("fixed test timestamp")
    }

    fn ca() -> MitmCa {
        MitmCa::generate_at(now()).expect("generate test CA")
    }

    fn parse(der: &[u8]) -> X509Certificate<'_> {
        parse_certificate(der).expect("parse generated certificate")
    }

    fn custom_ca(
        algorithm: &'static rcgen::SignatureAlgorithm,
        constraints: BasicConstraints,
        usages: Vec<KeyUsagePurpose>,
    ) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        let key = KeyPair::generate_for(algorithm).expect("generate custom key");
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.is_ca = IsCa::Ca(constraints);
        params.key_usages = usages;
        params.not_before = now() - CLOCK_SKEW;
        params.not_after = now() + Duration::days(30);
        params.serial_number = Some(SerialNumber::from(42_u64));
        params.use_authority_key_identifier_extension = true;
        let certificate = params.self_signed(&key).expect("self-sign custom CA");
        (
            certificate.der().to_vec(),
            Zeroizing::new(key.serialize_der()),
        )
    }

    #[test]
    fn generated_ca_has_strict_p384_constraints_and_validity() {
        let ca = ca();
        let certificate = parse(ca.certificate_der());
        validate_p384(&certificate).expect("P-384/SHA-384");
        validate_serial(&certificate).expect("positive random serial");
        certificate.verify_signature(None).expect("self signature");
        let basic = certificate
            .basic_constraints()
            .expect("basic constraints")
            .expect("required basic constraints");
        assert!(basic.critical && basic.value.ca);
        assert_eq!(basic.value.path_len_constraint, Some(0));
        let usage = certificate
            .key_usage()
            .expect("key usage")
            .expect("required");
        assert!(usage.critical);
        assert!(usage.value.key_cert_sign() && usage.value.crl_sign());
        assert_eq!(usage.value.flags, 0b1100000);
        assert!(certificate.extended_key_usage().expect("EKU").is_none());
        let (subject, authority) = key_identifiers(&certificate).expect("key identifiers");
        assert_eq!(subject, authority);
        assert_eq!(ca.not_before(), now() - CLOCK_SKEW);
        assert_eq!(ca.not_after(), now() + CA_VALIDITY);
        assert!(
            ca.certificate_pem()
                .starts_with("-----BEGIN CERTIFICATE-----\n")
        );
        assert_eq!(ca.fingerprint_hex().len(), 95);
        assert_eq!(
            &Sha256::digest(ca.certificate_der())[..],
            ca.fingerprint_sha256()
        );
    }

    #[test]
    fn der_and_pem_round_trip_preserve_identity_and_issue() {
        let original = ca();
        let key = original.private_key_pkcs8();
        let from_der =
            MitmCa::from_der_at(original.certificate_der(), &key, now()).expect("DER import");
        assert_eq!(from_der.certificate_der(), original.certificate_der());
        assert_eq!(from_der.fingerprint_sha256(), original.fingerprint_sha256());

        let pem = original.certificate_pem();
        let key_pem = original.private_key_pkcs8_pem();
        let from_pem = MitmCa::from_pem_at(&pem, &key_pem, now()).expect("PEM import");
        assert_eq!(from_pem.certificate_der(), original.certificate_der());
        from_pem
            .issue_leaf_at("example.com", now())
            .expect("issue after import");
    }

    #[test]
    fn dns_leaf_is_exact_normalized_and_short_lived() {
        let ca = ca();
        let leaf = ca
            .issue_leaf_at("ExAmPlE.CoM.", now())
            .expect("issue DNS leaf");
        let certificate = parse(leaf.certificate_der());
        validate_p384(&certificate).expect("leaf algorithm");
        assert_eq!(
            certificate
                .subject()
                .iter_common_name()
                .next()
                .and_then(|cn| cn.as_str().ok()),
            Some("example.com")
        );
        let san = certificate
            .subject_alternative_name()
            .expect("SAN extension")
            .expect("required SAN");
        assert_eq!(san.value.general_names.len(), 1);
        assert_eq!(
            san.value.general_names[0],
            GeneralName::DNSName("example.com")
        );
        let usage = certificate.key_usage().expect("KU").expect("required KU");
        assert!(usage.critical && usage.value.digital_signature());
        assert_eq!(usage.value.flags, 1);
        let eku = certificate
            .extended_key_usage()
            .expect("EKU")
            .expect("required EKU");
        assert!(eku.value.server_auth && !eku.value.client_auth && eku.value.other.is_empty());
        assert!(
            certificate
                .basic_constraints()
                .expect("BC")
                .is_none_or(|bc| !bc.value.ca)
        );
        assert_eq!(leaf.not_before(), now() - CLOCK_SKEW);
        assert_eq!(leaf.not_after(), now() + LEAF_VALIDITY);
        certificate
            .verify_signature(Some(parse(ca.certificate_der()).public_key()))
            .expect("CA signature");
        assert_ne!(
            certificate.tbs_certificate.serial,
            parse(ca.certificate_der()).tbs_certificate.serial
        );
    }

    #[test]
    fn ipv4_and_ipv6_leaves_use_ip_sans_not_dns() {
        let ca = ca();
        for (input, expected) in [
            ("192.0.2.10", GeneralName::IPAddress(&[192, 0, 2, 10])),
            (
                "[2001:0db8:0:0:0:0:0:1]",
                GeneralName::IPAddress(&[32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            ),
        ] {
            let leaf = ca.issue_leaf_at(input, now()).expect("issue IP leaf");
            let certificate = parse(leaf.certificate_der());
            let san = certificate
                .subject_alternative_name()
                .expect("SAN")
                .expect("required");
            assert_eq!(san.value.general_names, vec![expected]);
        }
    }

    #[test]
    fn invalid_and_non_exact_hosts_are_rejected() {
        let ca = ca();
        for host in [
            "",
            " ",
            " example.com",
            "example.com ",
            "*.example.com",
            "example.com:443",
            "https://example.com",
            "example..com",
            ".example.com",
            "-bad.com",
            "bad-.com",
            "bad_name.com",
            "éxample.com",
            "[192.0.2.1]",
            "[::1",
            "::1]",
            "2001:db8::1%eth0",
        ] {
            assert!(matches!(
                ca.issue_leaf_at(host, now()),
                Err(MitmCaError::InvalidHost)
            ));
        }
        assert!(matches!(
            LeafHost::parse(&format!("{}.com", "a".repeat(64))),
            Err(MitmCaError::InvalidHost)
        ));
        assert!(matches!(
            LeafHost::parse(&"a".repeat(254)),
            Err(MitmCaError::InvalidHost)
        ));
    }

    #[test]
    fn mismatched_and_wrong_algorithm_keys_are_rejected() {
        let first = ca();
        let second = ca();
        let wrong_key = second.private_key_pkcs8();
        assert!(matches!(
            MitmCa::from_der_at(first.certificate_der(), &wrong_key, now()),
            Err(MitmCaError::KeyMismatch)
        ));
        let (p256_cert, p256_key) = custom_ca(
            &PKCS_ECDSA_P256_SHA256,
            BasicConstraints::Constrained(0),
            vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign],
        );
        assert!(matches!(
            MitmCa::from_der_at(&p256_cert, &p256_key, now()),
            Err(MitmCaError::UnsupportedAlgorithm)
        ));
        let p384_key = first.private_key_pkcs8();
        assert!(matches!(
            MitmCa::from_der_at(&p256_cert, &p384_key, now()),
            Err(MitmCaError::UnsupportedAlgorithm)
        ));
    }

    #[test]
    fn invalid_ca_constraints_usages_and_validity_are_rejected() {
        for (constraints, usages) in [
            (
                BasicConstraints::Unconstrained,
                vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign],
            ),
            (
                BasicConstraints::Constrained(1),
                vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign],
            ),
            (
                BasicConstraints::Constrained(0),
                vec![KeyUsagePurpose::KeyCertSign],
            ),
            (
                BasicConstraints::Constrained(0),
                vec![
                    KeyUsagePurpose::KeyCertSign,
                    KeyUsagePurpose::CrlSign,
                    KeyUsagePurpose::DigitalSignature,
                ],
            ),
        ] {
            let (certificate, key) = custom_ca(&PKCS_ECDSA_P384_SHA384, constraints, usages);
            assert!(matches!(
                MitmCa::from_der_at(&certificate, &key, now()),
                Err(MitmCaError::InvalidCaConstraints)
            ));
        }

        let original = ca();
        let key = original.private_key_pkcs8();
        assert!(matches!(
            MitmCa::from_der_at(original.certificate_der(), &key, now() + MAX_CA_VALIDITY),
            Err(MitmCaError::InvalidValidity)
        ));
        assert!(matches!(
            original.issue_leaf_at("example.com", original.not_after() - CLOCK_SKEW),
            Err(MitmCaError::InvalidValidity)
        ));
    }

    #[test]
    fn malformed_and_oversized_inputs_fail_closed() {
        let ca = ca();
        let key = ca.private_key_pkcs8();
        for certificate in [
            &[][..],
            &[0x30, 0x00][..],
            &vec![0_u8; MAX_CERTIFICATE_DER_LEN + 1],
        ] {
            assert!(MitmCa::from_der_at(certificate, &key, now()).is_err());
        }
        assert!(MitmCa::from_der_at(ca.certificate_der(), &[], now()).is_err());
        assert!(MitmCa::from_der_at(ca.certificate_der(), &[1, 2, 3], now()).is_err());
        assert!(
            MitmCa::from_pem("not a certificate", ca.private_key_pkcs8_pem().as_str()).is_err()
        );
        assert!(MitmCa::from_pem(&ca.certificate_pem(), "not a key").is_err());
    }

    #[test]
    fn independent_cas_and_leaves_have_unique_serials_and_fingerprints() {
        let first = ca();
        let second = ca();
        assert_ne!(first.certificate_der(), second.certificate_der());
        assert_ne!(first.fingerprint_sha256(), second.fingerprint_sha256());
        let first_leaf = first
            .issue_leaf_at("example.com", now())
            .expect("first leaf");
        let second_leaf = first
            .issue_leaf_at("example.com", now())
            .expect("second leaf");
        assert_ne!(first_leaf.certificate_der(), second_leaf.certificate_der());
        assert_ne!(
            parse(first_leaf.certificate_der()).tbs_certificate.serial,
            parse(second_leaf.certificate_der()).tbs_certificate.serial
        );
    }

    #[test]
    fn rustls_verifies_leaf_chain_hostname_and_key() {
        let ca = ca();
        let leaf = ca.issue_leaf_at("example.com", now()).expect("leaf");
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.certificate_der().to_vec()))
            .expect("add CA root");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .expect("build verifier");
        let timestamp = (now() + Duration::hours(1)).unix_timestamp() as u64;
        verifier
            .verify_server_cert(
                &CertificateDer::from(leaf.certificate_der().to_vec()),
                &[],
                &ServerName::try_from("example.com").expect("server name"),
                &[],
                UnixTime::since_unix_epoch(StdDuration::from_secs(timestamp)),
            )
            .expect("valid chain and hostname");
        assert!(
            verifier
                .verify_server_cert(
                    &CertificateDer::from(leaf.certificate_der().to_vec()),
                    &[],
                    &ServerName::try_from("other.example").expect("other name"),
                    &[],
                    UnixTime::since_unix_epoch(StdDuration::from_secs(timestamp)),
                )
                .is_err()
        );
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.certificate_der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.private_key_pkcs8().to_vec())),
            )
            .expect("leaf key matches certificate");
    }

    #[test]
    fn public_exports_match_ca_and_pkcs12_has_no_secret_bags() {
        let ca = ca();
        let pem = ca.certificate_pem();
        let mut reader = std::io::Cursor::new(pem.as_bytes());
        let decoded = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .expect("decode public PEM");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].as_ref(), ca.certificate_der());
        assert!(!pem.contains("PRIVATE KEY"));

        let p12 = ca
            .certificate_pkcs12("install-only")
            .expect("PKCS#12 export");
        let archive = Pkcs12Archive::from_pkcs12(&p12, "install-only").expect("PKCS#12 import");
        assert_eq!(archive.certs.len(), 1);
        assert_eq!(archive.certs[0].cert.as_der(), ca.certificate_der());
        assert!(archive.keys.is_empty());
        assert!(archive.secrets.is_empty());
        assert!(Pkcs12Archive::from_pkcs12(&p12, "wrong").is_err());
        let private_key = ca.private_key_pkcs8();
        assert!(
            !p12.windows(private_key.len())
                .any(|window| window == private_key.as_slice())
        );
        assert!(
            ca.certificate_pkcs12(&"x".repeat(MAX_PKCS12_PASSWORD_LEN + 1))
                .is_err()
        );
    }

    #[test]
    fn leaf_secret_accessors_return_pkcs8_not_public_downloads() {
        let ca = ca();
        let leaf = ca.issue_leaf_at("example.com", now()).expect("leaf");
        let key = leaf.private_key_pkcs8();
        let key_pem = leaf.private_key_pkcs8_pem();
        assert_eq!(encode_pem("PRIVATE KEY", &key), key_pem.as_str());
        assert!(key_pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(!leaf.certificate_pem().contains("PRIVATE KEY"));
        assert!(!format!("{ca:?}").contains("private_key"));
        assert!(!format!("{leaf:?}").contains("private_key"));
        assert!(
            !ca.certificate_pkcs12("")
                .expect("empty-password P12")
                .is_empty()
        );
    }

    #[test]
    fn tampered_signatures_and_missing_authority_identifiers_are_rejected() {
        let ca = ca();
        let mut tampered = ca.certificate_der().to_vec();
        let last = tampered.last_mut().expect("certificate is nonempty");
        *last ^= 1;
        let key = ca.private_key_pkcs8();
        assert!(matches!(
            MitmCa::from_der_at(&tampered, &key, now()),
            Err(MitmCaError::InvalidSignature)
        ));

        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("key");
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now() - CLOCK_SKEW;
        params.not_after = now() + Duration::days(30);
        params.serial_number = Some(SerialNumber::from(42_u64));
        params.use_authority_key_identifier_extension = false;
        let certificate = params.self_signed(&key).expect("certificate");
        let key = Zeroizing::new(key.serialize_der());
        assert!(matches!(
            MitmCa::from_der_at(certificate.der(), &key, now()),
            Err(MitmCaError::InvalidKeyIdentifiers)
        ));
    }

    #[test]
    fn excessive_ca_validity_is_rejected() {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).expect("key");
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now() - CLOCK_SKEW;
        params.not_after = now() + MAX_CA_VALIDITY + Duration::days(1);
        params.serial_number = Some(SerialNumber::from(42_u64));
        params.use_authority_key_identifier_extension = true;
        let certificate = params.self_signed(&key).expect("certificate");
        let key = Zeroizing::new(key.serialize_der());
        assert!(matches!(
            MitmCa::from_der_at(certificate.der(), &key, now()),
            Err(MitmCaError::InvalidValidity)
        ));
    }

    #[test]
    fn leaf_validity_is_capped_by_ca_expiry() {
        let ca = ca();
        let issued_at = ca.not_after() - Duration::hours(1);
        let leaf = ca
            .issue_leaf_at("example.com", issued_at)
            .expect("short final leaf");
        assert_eq!(leaf.not_after(), ca.not_after());
        assert_eq!(leaf.not_before(), issued_at - CLOCK_SKEW);
        assert!(leaf.not_after() - leaf.not_before() < LEAF_VALIDITY);
    }

    #[test]
    fn current_time_public_api_smoke_test() {
        let ca = MitmCa::generate().expect("current CA");
        let imported = MitmCa::from_pem(&ca.certificate_pem(), ca.private_key_pkcs8_pem().as_str())
            .expect("current PEM import");
        imported.issue_leaf("example.com").expect("current leaf");
    }
}
