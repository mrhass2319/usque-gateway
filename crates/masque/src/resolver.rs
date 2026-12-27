use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use bytes::{BufMut, Bytes, BytesMut};
use rand::RngCore;
use tokio::time::timeout;
use ts_netstack_smoltcp::CreateSocket;

const DNS_SERVER_V4: SocketAddr =
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 53);
const DNS_SERVER_V6: SocketAddr = SocketAddr::new(
    IpAddr::V6(std::net::Ipv6Addr::new(
        0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
    )),
    53,
);

pub async fn resolve(
    config: &usque_gateway_core::config::TunnelConfig,
    channel: &ts_netstack_smoltcp::netcore::Channel,
    local: SocketAddr,
    host: &str,
    port: u16,
) -> Result<SocketAddr, anyhow::Error> {
    if host.len() > 253 || host.is_empty() {
        anyhow::bail!("invalid DNS hostname");
    }
    let prefer_ipv4 = !config.assigned_ipv4.is_unspecified();
    let server = if prefer_ipv4 {
        DNS_SERVER_V4
    } else {
        DNS_SERVER_V6
    };
    let socket = channel.udp_bind(local).await?;
    for query_type in if prefer_ipv4 { [1, 28] } else { [28, 1] } {
        let query = encode_query(host, query_type)?;
        timeout(Duration::from_secs(5), socket.send_to(server, &query)).await??;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let (source, response) = timeout(remaining, socket.recv_from_bytes()).await??;
            if source != server {
                continue;
            }
            if let Some(address) = decode_answer(
                &response,
                u16::from_be_bytes([query[0], query[1]]),
                query_type,
            )? {
                return Ok(SocketAddr::new(address, port));
            }
            break;
        }
    }
    anyhow::bail!("tunnel DNS returned no A or AAAA record for {host}")
}

pub async fn resolve_kernel(
    config: &usque_gateway_core::config::TunnelConfig,
    kernel: &crate::kernel::KernelTunnel,
    local: SocketAddr,
    host: &str,
    port: u16,
) -> Result<SocketAddr, anyhow::Error> {
    if host.len() > 253 || host.is_empty() {
        anyhow::bail!("invalid DNS hostname");
    }
    let prefer_ipv4 = !config.assigned_ipv4.is_unspecified();
    let server = if prefer_ipv4 {
        DNS_SERVER_V4
    } else {
        DNS_SERVER_V6
    };
    let socket = kernel.bind_udp(local, server).await?;
    for query_type in if prefer_ipv4 { [1, 28] } else { [28, 1] } {
        let query = encode_query(host, query_type)?;
        timeout(Duration::from_secs(5), socket.send(&query)).await??;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut response = vec![0_u8; 4096];
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let (count, source) = timeout(remaining, socket.recv_from(&mut response)).await??;
            if source != server {
                continue;
            }
            if let Some(address) = decode_answer(
                &response[..count],
                u16::from_be_bytes([query[0], query[1]]),
                query_type,
            )? {
                return Ok(SocketAddr::new(address, port));
            }
            break;
        }
    }
    anyhow::bail!("tunnel DNS returned no A or AAAA record for {host}")
}

pub async fn resolve_channel(
    channel: &ts_netstack_smoltcp::netcore::Channel,
    local: SocketAddr,
    server: SocketAddr,
    host: &str,
    port: u16,
    prefer_ipv4: bool,
) -> Result<SocketAddr, anyhow::Error> {
    let socket = channel.udp_bind(local).await?;
    for query_type in if prefer_ipv4 { [1, 28] } else { [28, 1] } {
        let query = encode_query(host, query_type)?;
        timeout(Duration::from_secs(5), socket.send_to(server, &query)).await??;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let (source, response) = timeout(remaining, socket.recv_from_bytes()).await??;
            if source != server {
                continue;
            }
            if let Some(address) = decode_answer(
                &response,
                u16::from_be_bytes([query[0], query[1]]),
                query_type,
            )? {
                return Ok(SocketAddr::new(address, port));
            }
            break;
        }
    }
    anyhow::bail!("WireGuard DNS returned no A or AAAA record for {host}")
}

fn encode_query(host: &str, query_type: u16) -> Result<Bytes, anyhow::Error> {
    let mut message = BytesMut::with_capacity(512);
    message.put_u16(rand::rngs::OsRng.next_u32() as u16);
    message.put_u16(0x0100);
    message.put_u16(1);
    message.put_u16(0);
    message.put_u16(0);
    message.put_u16(0);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            anyhow::bail!("invalid DNS hostname");
        }
        message.put_u8(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.put_u8(0);
    message.put_u16(query_type);
    message.put_u16(1);
    Ok(message.freeze())
}

fn decode_answer(
    message: &[u8],
    id: u16,
    wanted_type: u16,
) -> Result<Option<IpAddr>, anyhow::Error> {
    if message.len() < 12
        || u16::from_be_bytes([message[0], message[1]]) != id
        || message[2] & 0x80 == 0
    {
        return Ok(None);
    }
    if message[3] & 0x0f != 0 {
        return Ok(None);
    }
    let questions = read_u16(message, 4)?;
    let answers = read_u16(message, 6)?;
    let mut offset = 12;
    for _ in 0..questions {
        skip_name(message, &mut offset, 0)?;
        offset = offset
            .checked_add(4)
            .filter(|end| *end <= message.len())
            .ok_or_else(|| anyhow::anyhow!("truncated DNS question"))?;
    }
    for _ in 0..answers {
        skip_name(message, &mut offset, 0)?;
        if offset + 10 > message.len() {
            anyhow::bail!("truncated DNS answer");
        }
        let record_type = read_u16(message, offset)?;
        let class = read_u16(message, offset + 2)?;
        let length = read_u16(message, offset + 8)? as usize;
        offset += 10;
        if offset + length > message.len() {
            anyhow::bail!("truncated DNS record");
        }
        if class == 1 && record_type == wanted_type {
            match (record_type, length) {
                (1, 4) => {
                    return Ok(Some(IpAddr::from(<[u8; 4]>::try_from(
                        &message[offset..offset + 4],
                    )?)));
                }
                (28, 16) => {
                    return Ok(Some(IpAddr::from(<[u8; 16]>::try_from(
                        &message[offset..offset + 16],
                    )?)));
                }
                _ => {}
            }
        }
        offset += length;
    }
    Ok(None)
}

fn skip_name(message: &[u8], offset: &mut usize, depth: u8) -> Result<(), anyhow::Error> {
    if depth > 8 {
        anyhow::bail!("DNS compression pointer loop");
    }
    loop {
        let length = *message
            .get(*offset)
            .ok_or_else(|| anyhow::anyhow!("truncated DNS name"))?;
        if length & 0xc0 == 0xc0 {
            let second = *message
                .get(*offset + 1)
                .ok_or_else(|| anyhow::anyhow!("truncated DNS pointer"))?;
            let pointer = (((length as usize & 0x3f) << 8) | second as usize) as u16;
            let _ = pointer;
            *offset += 2;
            return Ok(());
        }
        if length & 0xc0 != 0 {
            anyhow::bail!("invalid DNS label");
        }
        *offset += 1;
        if length == 0 {
            return Ok(());
        }
        *offset = offset
            .checked_add(length as usize)
            .filter(|end| *end <= message.len())
            .ok_or_else(|| anyhow::anyhow!("truncated DNS label"))?;
    }
}

fn read_u16(message: &[u8], offset: usize) -> Result<u16, anyhow::Error> {
    Ok(u16::from_be_bytes(
        message
            .get(offset..offset + 2)
            .ok_or_else(|| anyhow::anyhow!("truncated DNS header"))?
            .try_into()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compressed_a_answer() {
        let query = encode_query("example.com", 1).expect("query");
        let id = query.slice(..2);
        let mut response = BytesMut::new();
        response.extend_from_slice(&id);
        response.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        response.extend_from_slice(&query[12..]);
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        assert_eq!(
            decode_answer(&response, u16::from_be_bytes([id[0], id[1]]), 1).expect("answer"),
            Some("192.0.2.1".parse().expect("IP"))
        );
    }
}
