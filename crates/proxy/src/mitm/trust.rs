use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};

use crate::mitm_ca::MitmCa;

use super::MitmProfileHandle;

const MAX_MAGIC_HEAD: usize = 16 * 1024;

#[derive(Clone, Debug)]
pub struct TrustResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub filename: Option<&'static str>,
    pub content_length: usize,
    pub body: Vec<u8>,
}

pub fn is_magic_host(host: &str) -> bool {
    host.trim_end_matches('.').eq_ignore_ascii_case("mitm.it")
}

pub fn trust_response(
    ca: &MitmCa,
    path: &str,
    head: bool,
) -> anyhow::Result<Option<TrustResponse>> {
    let (content_type, filename, body) = match path {
        "/" => (
            "text/html; charset=utf-8",
            None,
            installation_page(ca).into_bytes(),
        ),
        "/cert/pem" => (
            "application/x-pem-file",
            Some("mitmproxy-ca-cert.pem"),
            ca.certificate_pem().into_bytes(),
        ),
        "/cert/cer" | "/cert/der" => (
            "application/pkix-cert",
            Some("mitmproxy-ca-cert.cer"),
            ca.certificate_der().to_vec(),
        ),
        "/cert/p12" => (
            "application/x-pkcs12",
            Some("mitmproxy-ca-cert.p12"),
            ca.certificate_pkcs12("")
                .context("failed to encode public PKCS#12")?,
        ),
        _ => return Ok(None),
    };
    Ok(Some(TrustResponse {
        status: 200,
        content_type,
        filename,
        content_length: body.len(),
        body: if head { Vec::new() } else { body },
    }))
}

pub async fn serve_magic_connection(
    handle: MitmProfileHandle,
    stream: TcpStream,
    header_timeout: Duration,
) -> anyhow::Result<()> {
    let mut stream = BufReader::new(stream);
    let head = match tokio::time::timeout(header_timeout, read_magic_head(&mut stream)).await {
        Err(_) => {
            return write_empty_response(&mut stream, 408, None).await;
        }
        Ok(Err(MagicHeadError::TooLarge)) => {
            return write_empty_response(&mut stream, 431, None).await;
        }
        Ok(Err(MagicHeadError::Incomplete)) => {
            return write_empty_response(&mut stream, 400, None).await;
        }
        Ok(Err(MagicHeadError::Io(error))) => return Err(error.into()),
        Ok(Ok(None)) => return Ok(()),
        Ok(Ok(Some(head))) => head,
    };
    let request = match MagicRequest::parse(&head) {
        Ok(request) => request,
        Err(_) => return write_empty_response(&mut stream, 400, None).await,
    };
    let head_only = match request.method {
        "GET" => false,
        "HEAD" => true,
        _ => return write_empty_response(&mut stream, 405, Some("Allow: GET, HEAD\r\n")).await,
    };
    let response = match handle.trust_response(request.path, head_only) {
        Ok(Some(response)) => response,
        Ok(None) | Err(_) => return write_empty_response(&mut stream, 404, None).await,
    };
    write_trust_response(&mut stream, &response, head_only).await
}

struct MagicRequest<'a> {
    method: &'a str,
    path: &'a str,
}

impl<'a> MagicRequest<'a> {
    fn parse(head: &'a [u8]) -> anyhow::Result<Self> {
        super::http1::validate_request_head(head)?;
        let text = std::str::from_utf8(head)?;
        let mut lines = text.split("\r\n");
        let request_line = lines
            .next()
            .ok_or_else(|| anyhow!("missing HTTP request line"))?;
        let mut parts = request_line.split(' ');
        let method = parts.next().ok_or_else(|| anyhow!("missing HTTP method"))?;
        let target = parts.next().ok_or_else(|| anyhow!("missing HTTP target"))?;
        if !target.starts_with('/') {
            bail!("magic service requires origin-form request targets");
        }
        target
            .parse::<http::uri::PathAndQuery>()
            .map_err(|_| anyhow!("invalid magic request path"))?;
        let path = target
            .split('?')
            .next()
            .ok_or_else(|| anyhow!("missing magic request path"))?;
        let mut hosts = lines
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("host"));
        let (_, host) = hosts
            .next()
            .ok_or_else(|| anyhow!("magic service requires Host"))?;
        if hosts.next().is_some() || host.trim() != "mitm.it" {
            bail!("magic service requires exactly one canonical mitm.it Host");
        }
        Ok(Self { method, path })
    }
}

enum MagicHeadError {
    Io(std::io::Error),
    Incomplete,
    TooLarge,
}

impl From<std::io::Error> for MagicHeadError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

async fn read_magic_head(
    stream: &mut BufReader<TcpStream>,
) -> Result<Option<Vec<u8>>, MagicHeadError> {
    let mut output = Vec::new();
    loop {
        let available = stream.fill_buf().await?;
        if available.is_empty() {
            return if output.is_empty() {
                Ok(None)
            } else {
                Err(MagicHeadError::Incomplete)
            };
        }
        if let Some(position) = available
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let length = position + 4;
            if output.len() + length > MAX_MAGIC_HEAD {
                return Err(MagicHeadError::TooLarge);
            }
            output.extend_from_slice(&available[..length]);
            stream.consume(length);
            return Ok(Some(output));
        }
        if output.len() + available.len() > MAX_MAGIC_HEAD {
            return Err(MagicHeadError::TooLarge);
        }
        output.extend_from_slice(available);
        let length = available.len();
        stream.consume(length);
    }
}

async fn write_empty_response(
    stream: &mut BufReader<TcpStream>,
    status: u16,
    extra_headers: Option<&str>,
) -> anyhow::Result<()> {
    let reason = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("Response");
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n"
    );
    if let Some(extra_headers) = extra_headers {
        head.push_str(extra_headers);
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;
    stream.shutdown().await?;
    Ok(())
}

async fn write_trust_response(
    stream: &mut BufReader<TcpStream>,
    response: &TrustResponse,
    head: bool,
) -> anyhow::Result<()> {
    let reason = http::StatusCode::from_u16(response.status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("OK");
    let mut head_bytes = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        response.status, reason, response.content_type, response.content_length,
    );
    if let Some(filename) = response.filename {
        head_bytes.push_str(&format!(
            "Content-Disposition: attachment; filename=\"{filename}\"\r\n"
        ));
    }
    head_bytes.push_str("\r\n");
    stream.write_all(head_bytes.as_bytes()).await?;
    if !head {
        stream.write_all(&response.body).await?;
    }
    stream.flush().await?;
    stream.shutdown().await?;
    Ok(())
}

fn installation_page(ca: &MitmCa) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Usque Gateway CA</title><style>body{{font:16px system-ui;max-width:760px;margin:3em auto;padding:0 1em;line-height:1.5}}code{{overflow-wrap:anywhere}}nav a{{margin-right:1em}}</style></head><body><h1>Usque Gateway inspection certificate</h1><p>Install this CA only on devices whose traffic you are authorized to inspect. Verify its SHA-256 fingerprint against the authenticated MITM Settings page before trusting it.</p><p><code>{}</code></p><nav><a href=\"/cert/pem\">PEM</a><a href=\"/cert/cer\">DER / CER</a><a href=\"/cert/p12\">PKCS#12 (public certificate only)</a></nav><h2>Installation</h2><ul><li><b>iOS:</b> download the PEM or CER profile, approve it in Settings, then enable full trust under Settings → General → About → Certificate Trust Settings.</li><li><b>Android:</b> download the CER and add it under Security → Encryption &amp; credentials → Install a certificate → CA certificate. Android applications may require a user-CA network security policy.</li><li><b>Windows:</b> open the CER, install it into Local Machine or Current User, and select Trusted Root Certification Authorities.</li><li><b>macOS:</b> open the CER in Keychain Access, add it to the login or System keychain, and set When using this certificate to Always Trust.</li><li><b>Firefox:</b> import the PEM under Settings → Privacy &amp; Security → Certificates → View Certificates → Authorities.</li></ul><p>The PKCS#12 download intentionally contains no private key.</p></body></html>",
        ca.fingerprint_hex()
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use tokio::{io::AsyncReadExt, net::TcpListener};
    use usque_gateway_core::config::{MitigationConfig, MitmFilters, MitmProfile, NetworkObjects};
    use usque_gateway_identity::IdentityStore;

    use super::*;

    struct Fixture {
        handle: MitmProfileHandle,
        directory: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.handle.shutdown();
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    fn fixture(trust_enabled: bool) -> Fixture {
        let directory =
            std::env::temp_dir().join(format!("usque-magic-trust-test-{}", uuid::Uuid::new_v4()));
        let identity = IdentityStore::open(&directory).expect("open identity store");
        let profile = MitmProfile {
            id: "magic-test".to_owned(),
            name: "Magic test".to_owned(),
            enabled: true,
            filters: MitmFilters::default(),
            modifications: Vec::new(),
            capture: None,
            interactive: None,
            saved_responses: Vec::new(),
            retention: None,
            resources: None,
            block_udp_443: false,
        };
        let settings = MitigationConfig {
            enabled: true,
            trust_service_enabled: trust_enabled,
            ..MitigationConfig::default()
        };
        let objects = NetworkObjects {
            ip_groups: Vec::new(),
            domain_groups: Vec::new(),
            port_groups: Vec::new(),
            region_groups: Vec::new(),
        };
        let handle = MitmProfileHandle::new(profile, &settings, &objects, identity)
            .expect("start MITM profile");
        Fixture { handle, directory }
    }

    async fn exchange(handle: MitmProfileHandle, request: &[u8]) -> Vec<u8> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let address = listener.local_addr().expect("listener address");
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            serve_magic_connection(handle, stream, Duration::from_secs(1)).await
        });
        let mut client = TcpStream::connect(address).await.expect("connect client");
        client.write_all(request).await.expect("write request");
        client.shutdown().await.expect("finish request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read response");
        task.await
            .expect("join magic service")
            .expect("serve magic connection");
        response
    }

    fn split_response(response: &[u8]) -> (&str, &[u8]) {
        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("response header terminator");
        (
            std::str::from_utf8(&response[..split]).expect("response headers"),
            &response[split + 4..],
        )
    }

    #[tokio::test]
    async fn magic_get_serves_public_ca_with_safe_headers() {
        let fixture = fixture(true);
        let expected = fixture
            .handle
            .trust_response("/cert/pem", false)
            .expect("trust response")
            .expect("enabled trust service");
        let response = exchange(
            fixture.handle.clone(),
            b"GET /cert/pem HTTP/1.1\r\nHost: mitm.it\r\n\r\n",
        )
        .await;
        let (head, body) = split_response(&response);
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.contains(&format!("Content-Length: {}\r\n", expected.body.len())));
        assert!(head.contains("Cache-Control: no-store\r\n"));
        assert!(head.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(head.contains("Connection: close\r\n"));
        assert_eq!(body, expected.body);
        assert!(String::from_utf8_lossy(body).contains("BEGIN CERTIFICATE"));
        assert!(!String::from_utf8_lossy(body).contains("PRIVATE KEY"));
    }

    #[tokio::test]
    async fn magic_head_preserves_get_length_without_body() {
        let fixture = fixture(true);
        let expected = fixture
            .handle
            .trust_response("/cert/der", false)
            .expect("trust response")
            .expect("enabled trust service");
        let response = exchange(
            fixture.handle.clone(),
            b"HEAD /cert/der HTTP/1.1\r\nHost: mitm.it\r\n\r\n",
        )
        .await;
        let (head, body) = split_response(&response);
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.contains(&format!("Content-Length: {}\r\n", expected.body.len())));
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn magic_rejects_wrong_and_duplicate_hosts() {
        let fixture = fixture(true);
        for request in [
            &b"GET /cert/pem HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
            &b"GET /cert/pem HTTP/1.1\r\nHost: mitm.it:80\r\n\r\n"[..],
            &b"GET /cert/pem HTTP/1.1\r\nHost: mitm.it\r\nHost: mitm.it\r\n\r\n"[..],
        ] {
            let response = exchange(fixture.handle.clone(), request).await;
            let (head, body) = split_response(&response);
            assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"));
            assert!(head.contains("Cache-Control: no-store\r\n"));
            assert!(body.is_empty());
        }
    }

    #[tokio::test]
    async fn magic_rejects_unsupported_methods_with_allow() {
        let fixture = fixture(true);
        let response = exchange(
            fixture.handle.clone(),
            b"POST /cert/pem HTTP/1.1\r\nHost: mitm.it\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let (head, body) = split_response(&response);
        assert!(head.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(head.contains("Allow: GET, HEAD"));
        assert!(head.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn magic_rejects_oversized_headers() {
        let fixture = fixture(true);
        let request = format!(
            "GET /cert/pem HTTP/1.1\r\nHost: mitm.it\r\nX-Filler: {}\r\n\r\n",
            "a".repeat(MAX_MAGIC_HEAD)
        );
        let response = exchange(fixture.handle.clone(), request.as_bytes()).await;
        let (head, body) = split_response(&response);
        assert!(head.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"));
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn magic_requires_origin_form_targets() {
        let fixture = fixture(true);
        let response = exchange(
            fixture.handle.clone(),
            b"GET http://mitm.it/cert/pem HTTP/1.1\r\nHost: mitm.it\r\n\r\n",
        )
        .await;
        let (head, body) = split_response(&response);
        assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn magic_returns_not_found_when_trust_is_disabled() {
        let fixture = fixture(false);
        let response = exchange(
            fixture.handle.clone(),
            b"GET /cert/pem HTTP/1.1\r\nHost: mitm.it\r\n\r\n",
        )
        .await;
        let (head, body) = split_response(&response);
        assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(head.contains("Cache-Control: no-store\r\n"));
        assert!(body.is_empty());
    }
}
