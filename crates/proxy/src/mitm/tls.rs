use anyhow::{Context as _, anyhow, bail};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use usque_gateway_identity::MitmTlsMetadata;
use x509_parser::{extensions::GeneralName, prelude::parse_x509_certificate};

use crate::mitm_ca::LeafHost;

const MAX_CLIENT_HELLO: usize = 64 * 1024;
const MAX_TLS_RECORD: usize = 16 * 1024 + 2048;

#[derive(Clone, Debug, Default)]
pub(crate) struct ClientHello {
    pub(crate) sni: Option<String>,
    pub(crate) alpn: Vec<String>,
}

pub(crate) fn canonical_host(host: &str) -> anyhow::Result<String> {
    Ok(LeafHost::parse(host)?.to_string())
}

pub(crate) async fn read_client_hello<S>(
    stream: &mut S,
    prefix: &[u8],
) -> anyhow::Result<(Vec<u8>, ClientHello)>
where
    S: AsyncRead + Unpin,
{
    let mut bytes = prefix.to_vec();
    let mut buffer = [0_u8; 4096];
    loop {
        match parse_client_hello(&bytes)? {
            Some(hello) => return Ok((bytes, hello)),
            None if bytes.len() >= MAX_CLIENT_HELLO => bail!("TLS ClientHello exceeds 64 KiB"),
            None => {
                let count = stream.read(&mut buffer).await?;
                if count == 0 {
                    bail!("truncated TLS ClientHello");
                }
                bytes.extend_from_slice(&buffer[..count]);
            }
        }
    }
}

fn parse_client_hello(input: &[u8]) -> anyhow::Result<Option<ClientHello>> {
    let mut handshake = Vec::new();
    let mut offset = 0;
    while input.len().saturating_sub(offset) >= 5 {
        if input[offset] != 22 {
            bail!("TLS stream does not begin with a handshake record");
        }
        let length = u16::from_be_bytes([input[offset + 3], input[offset + 4]]) as usize;
        if length > MAX_TLS_RECORD {
            bail!("TLS handshake record is oversized");
        }
        if input.len() < offset + 5 + length {
            return Ok(None);
        }
        handshake.extend_from_slice(&input[offset + 5..offset + 5 + length]);
        offset += 5 + length;
        if handshake.len() >= 4 {
            let hello_length =
                u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
            if hello_length > MAX_CLIENT_HELLO {
                bail!("TLS ClientHello is oversized");
            }
            if handshake.len() >= hello_length + 4 {
                if handshake[0] != 1 {
                    bail!("first TLS handshake message is not ClientHello");
                }
                return parse_hello_body(&handshake[4..hello_length + 4]).map(Some);
            }
        }
        if offset == input.len() {
            break;
        }
    }
    if input.len() < 5 || input.len() > MAX_CLIENT_HELLO {
        return Ok(None);
    }
    Ok(None)
}

fn parse_hello_body(body: &[u8]) -> anyhow::Result<ClientHello> {
    let mut cursor = Cursor::new(body);
    cursor.take(34)?;
    let session_len = cursor.u8()? as usize;
    cursor.take(session_len)?;
    let cipher_len = cursor.u16()? as usize;
    if cipher_len == 0 || !cipher_len.is_multiple_of(2) {
        bail!("invalid TLS cipher-suite list");
    }
    cursor.take(cipher_len)?;
    let compression_len = cursor.u8()? as usize;
    if compression_len == 0 {
        bail!("invalid TLS compression list");
    }
    cursor.take(compression_len)?;
    let extensions_len = cursor.u16()? as usize;
    let extensions = cursor.take(extensions_len)?;
    if !cursor.remaining().is_empty() {
        bail!("invalid TLS ClientHello length");
    }
    let mut cursor = Cursor::new(extensions);
    let mut hello = ClientHello::default();
    while !cursor.remaining().is_empty() {
        let kind = cursor.u16()?;
        let length = cursor.u16()? as usize;
        let value = cursor.take(length)?;
        match kind {
            0 => parse_sni(value, &mut hello)?,
            16 => parse_alpn(value, &mut hello)?,
            _ => {}
        }
    }
    Ok(hello)
}

fn parse_sni(value: &[u8], hello: &mut ClientHello) -> anyhow::Result<()> {
    let mut cursor = Cursor::new(value);
    let length = cursor.u16()? as usize;
    if length != cursor.remaining().len() || hello.sni.is_some() {
        bail!("invalid or duplicate TLS SNI extension");
    }
    let mut found = false;
    while !cursor.remaining().is_empty() {
        let kind = cursor.u8()?;
        let length = cursor.u16()? as usize;
        let name = cursor.take(length)?;
        if kind == 0 {
            if found || name.is_empty() {
                bail!("invalid TLS server-name list");
            }
            let name = std::str::from_utf8(name).context("TLS SNI is not ASCII")?;
            hello.sni = Some(canonical_host(name)?);
            found = true;
        }
    }
    if !found {
        bail!("TLS SNI extension has no hostname");
    }
    Ok(())
}

fn parse_alpn(value: &[u8], hello: &mut ClientHello) -> anyhow::Result<()> {
    if !hello.alpn.is_empty() {
        bail!("duplicate TLS ALPN extension");
    }
    let mut cursor = Cursor::new(value);
    let length = cursor.u16()? as usize;
    if length != cursor.remaining().len() {
        bail!("invalid TLS ALPN extension");
    }
    while !cursor.remaining().is_empty() {
        let length = cursor.u8()? as usize;
        if length == 0 {
            bail!("empty TLS ALPN protocol");
        }
        let protocol = cursor.take(length)?;
        hello
            .alpn
            .push(String::from_utf8(protocol.to_vec()).map_err(|_| anyhow!("non-ASCII ALPN"))?);
    }
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.offset..]
    }

    fn take(&mut self, length: usize) -> anyhow::Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| anyhow!("truncated TLS ClientHello"))?;
        let value = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> anyhow::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> anyhow::Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into()?))
    }
}

pub(crate) fn upstream_metadata<S>(
    stream: &tokio_rustls::client::TlsStream<S>,
) -> Option<MitmTlsMetadata> {
    let (_, session) = stream.get_ref();
    let certificate = session.peer_certificates()?.first()?;
    let (_, parsed) = parse_x509_certificate(certificate).ok()?;
    let subject_alt_names = parsed
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(name) => Some((*name).to_owned()),
                    GeneralName::IPAddress(address) => {
                        if address.len() == 4 {
                            Some(
                                std::net::Ipv4Addr::from(<[u8; 4]>::try_from(*address).ok()?)
                                    .to_string(),
                            )
                        } else if address.len() == 16 {
                            Some(
                                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*address).ok()?)
                                    .to_string(),
                            )
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    Some(MitmTlsMetadata {
        version: format!(
            "{:?}",
            session
                .protocol_version()
                .unwrap_or(rustls::ProtocolVersion::TLSv1_3)
        ),
        cipher_suite: format!(
            "{:?}",
            session.negotiated_cipher_suite().map(|suite| suite.suite())
        ),
        peer_certificate_sha256: super::runtime::hex(&Sha256::digest(certificate.as_ref())),
        subject: Some(parsed.subject().to_string()),
        issuer: Some(parsed.issuer().to_string()),
        not_before: u64::try_from(parsed.validity().not_before.timestamp()).ok(),
        not_after: u64::try_from(parsed.validity().not_after.timestamp()).ok(),
        subject_alt_names,
    })
}

pub(crate) fn client_alpn<S>(stream: &tokio_rustls::server::TlsStream<S>) -> Option<String> {
    stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|protocol| String::from_utf8_lossy(protocol).into_owned())
}

pub(crate) fn upstream_alpn<S>(stream: &tokio_rustls::client::TlsStream<S>) -> Option<String> {
    stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|protocol| String::from_utf8_lossy(protocol).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fragmented_client_hello_and_preserves_alpn() {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]);
        body.push(0);
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions.extend_from_slice(&16_u16.to_be_bytes());
        extensions.extend_from_slice(&14_u16.to_be_bytes());
        extensions.extend_from_slice(&[0]);
        extensions.extend_from_slice(&11_u16.to_be_bytes());
        extensions.extend_from_slice(b"example.com");
        extensions.extend_from_slice(&16_u16.to_be_bytes());
        extensions.extend_from_slice(&14_u16.to_be_bytes());
        extensions.extend_from_slice(&12_u16.to_be_bytes());
        extensions.extend_from_slice(&[2]);
        extensions.extend_from_slice(b"h2");
        extensions.extend_from_slice(&[8]);
        extensions.extend_from_slice(b"http/1.1");
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut handshake = vec![1, 0, 0, body.len() as u8];
        handshake.extend_from_slice(&body);
        let record_length = handshake.len() as u16;
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&record_length.to_be_bytes());
        record.extend_from_slice(&handshake);
        let hello = parse_client_hello(&record)
            .expect("valid ClientHello")
            .expect("complete ClientHello");
        assert_eq!(hello.sni.as_deref(), Some("example.com"));
        assert_eq!(hello.alpn, ["h2", "http/1.1"]);
        assert!(
            parse_client_hello(&record[..record.len() - 1])
                .expect("partial")
                .is_none()
        );
    }
}
