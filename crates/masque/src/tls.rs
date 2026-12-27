use std::{fs::File, io::BufReader, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{
    ClientConfig, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use usque_gateway_core::config::IdentityConfig;
use x509_parser::prelude::FromDer;

#[derive(Debug)]
struct PinnedServerVerifier {
    expected_spki: Arc<Vec<u8>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedServerVerifier {
    fn new(expected_spki: Vec<u8>, provider: &CryptoProvider) -> Self {
        Self {
            expected_spki: Arc::new(expected_spki),
            algorithms: provider.signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let (_, certificate) =
            x509_parser::certificate::X509Certificate::from_der(end_entity.as_ref())
                .map_err(|_| rustls::Error::General("invalid endpoint certificate".to_owned()))?;
        let matches = certificate.public_key().raw == self.expected_spki.as_slice();
        tracing::info!(
            matches,
            actual = certificate.public_key().raw.len(),
            expected = self.expected_spki.len(),
            "validating Cloudflare endpoint public key"
        );
        if !matches {
            return Err(rustls::Error::General(
                "endpoint public key pin mismatch".to_owned(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, certificate, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub fn client_config(identity: &IdentityConfig) -> Result<ClientConfig, anyhow::Error> {
    let mut certificate_reader = BufReader::new(File::open(&identity.certificate_path)?);
    let certificates =
        rustls_pemfile::certs(&mut certificate_reader).collect::<Result<Vec<_>, _>>()?;
    if certificates.is_empty() {
        anyhow::bail!("client certificate file is empty");
    }
    let mut key_reader = BufReader::new(File::open(&identity.private_key_path)?);
    let private_key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("client private key is missing"))?;
    let expected_spki = if identity
        .endpoint_public_key_base64
        .contains("-----BEGIN PUBLIC KEY-----")
    {
        let mut reader = BufReader::new(std::io::Cursor::new(
            identity.endpoint_public_key_base64.as_bytes(),
        ));
        rustls_pemfile::public_keys(&mut reader)
            .next()
            .transpose()?
            .ok_or_else(|| anyhow::anyhow!("endpoint public key PEM is empty"))?
            .as_ref()
            .to_vec()
    } else {
        STANDARD.decode(&identity.endpoint_public_key_base64)?
    };
    if expected_spki.is_empty() {
        anyhow::bail!("endpoint public key pin is empty");
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let _ = roots;
    let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerVerifier::new(
            expected_spki,
            &provider,
        )))
        .with_client_auth_cert(certificates, private_key)?;
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.enable_early_data = false;
    Ok(config)
}
