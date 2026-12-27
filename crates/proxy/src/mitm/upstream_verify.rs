use std::sync::Arc;

use rustls::{
    RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};

#[derive(Debug)]
pub(crate) struct StrictUpstreamVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl StrictUpstreamVerifier {
    pub(crate) fn new(roots: RootCertStore) -> anyhow::Result<Self> {
        Ok(Self {
            inner: WebPkiServerVerifier::builder(Arc::new(roots)).build()?,
        })
    }
}

impl ServerCertVerifier for StrictUpstreamVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let result = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if let Err(error) = &result {
            let chain = std::iter::once(end_entity)
                .chain(intermediates.iter())
                .take(8)
                .map(|certificate| {
                    x509_parser::prelude::parse_x509_certificate(certificate.as_ref())
                        .ok()
                        .map(|(_, certificate)| {
                            format!(
                                "subject={} issuer={}",
                                certificate.subject(),
                                certificate.issuer()
                            )
                        })
                        .unwrap_or_else(|| "unparseable certificate".to_owned())
                })
                .collect::<Vec<_>>();
            tracing::warn!(?server_name, %error, ?chain, "rejected upstream TLS certificate chain");
        }
        result
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, certificate, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, certificate, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificates() -> (
        rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
        rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
    ) {
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::CertifiedIssuer::self_signed(
            ca_params,
            rcgen::KeyPair::generate().expect("test CA key"),
        )
        .expect("test CA");
        let leaf = rcgen::CertifiedIssuer::signed_by(
            rcgen::CertificateParams::new(vec!["example.test".to_owned()]).expect("leaf names"),
            rcgen::KeyPair::generate().expect("leaf key"),
            &ca,
        )
        .expect("signed leaf");
        (ca, leaf)
    }

    #[test]
    fn strict_verification_accepts_known_ca_and_rejects_unknown_ca() {
        let (ca, leaf) = certificates();
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).expect("trust test CA");
        let verifier = StrictUpstreamVerifier::new(roots).expect("strict verifier");
        verifier
            .verify_server_cert(
                leaf.der(),
                &[],
                &ServerName::try_from("example.test").expect("server name"),
                &[],
                UnixTime::now(),
            )
            .expect("known test CA verifies");
        let (unrelated_ca, _) = certificates();
        let mut unrelated_roots = RootCertStore::empty();
        unrelated_roots
            .add(unrelated_ca.der().clone())
            .expect("trust unrelated test CA");
        let rejected = StrictUpstreamVerifier::new(unrelated_roots)
            .expect("unrelated root verifier")
            .verify_server_cert(
                leaf.der(),
                &[],
                &ServerName::try_from("example.test").expect("server name"),
                &[],
                UnixTime::now(),
            );
        assert!(rejected.is_err(), "an unknown issuer must not be trusted");
    }
}
