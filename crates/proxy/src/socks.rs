use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use usque_gateway_core::{
    FlowMetadata, Protocol, TargetAddress,
    config::{IngressConfig, ListenerConfig},
};

use crate::{GatewayRouter, ProxyError, relay};

pub async fn handle_v5(
    mut stream: BufReader<TcpStream>,
    peer: SocketAddr,
    config: &ListenerConfig,
    limits: &IngressConfig,
    router: GatewayRouter,
) -> Result<(), ProxyError> {
    let version = stream.read_u8().await?;
    let method_count = stream.read_u8().await? as usize;
    if version != 5 || method_count == 0 {
        return Err(ProxyError::Protocol);
    }
    let mut methods = vec![0_u8; method_count];
    stream.read_exact(&mut methods).await?;
    let portal_authorized = config
        .portal(limits)
        .is_some_and(|portal| router.captive_portal_authorized(portal, peer.ip()));
    if portal_authorized || !config.authentication_required() {
        if !methods.contains(&0) {
            return Err(ProxyError::Authentication);
        }
        stream.write_all(&[5, 0]).await?;
    } else if config.proxy_authentication_required() {
        if !methods.contains(&2) {
            return Err(ProxyError::Authentication);
        }
        stream.write_all(&[5, 2]).await?;
        authenticate_v5(&mut stream, config, &router).await?;
    } else {
        stream.write_all(&[5, 255]).await?;
        return Err(ProxyError::Authentication);
    }
    if stream.read_u8().await? != 5 {
        return Err(ProxyError::Protocol);
    }
    let command = stream.read_u8().await?;
    if stream.read_u8().await? != 0 {
        return Err(ProxyError::Protocol);
    }
    let target = read_address(&mut stream).await?;
    match command {
        1 => {
            let flow = FlowMetadata::new(Protocol::Tcp, &config.name, peer, target);
            let profile = router
                .mitm_for_listener(config)
                .map_err(|error| ProxyError::Rejected(error.to_string()))?
                .filter(|profile| profile.should_intercept(&flow));
            if let Some(profile) = profile {
                if let Err(error) = router.authorize(&flow).await {
                    stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    return Err(ProxyError::Rejected(error.to_string()));
                }
                stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                if stream.buffer().is_empty() {
                    stream.fill_buf().await?;
                }
                let prefix = stream.buffer().to_vec();
                let client = Box::new(stream.into_inner()) as crate::BoxStream;
                return profile
                    .serve_connect(client, flow, prefix, router)
                    .await
                    .map_err(|error| ProxyError::Rejected(error.to_string()));
            }
            match router.connect(&flow).await {
                Ok(mut upstream) => {
                    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    let (sent, received) =
                        relay(&mut stream, &mut upstream, limits.io_buffer_bytes).await?;
                    let mut event =
                        usque_gateway_core::FlowEvent::decision(&flow, "closed", "flow");
                    event.bytes_sent = sent;
                    event.bytes_received = received;
                    router.policy().log().emit(event);
                    Ok(())
                }
                Err(error) => {
                    stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    Err(ProxyError::Rejected(error.to_string()))
                }
            }
        }
        3 => {
            let bind_ip = if peer.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            };
            let socket = tokio::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
            let local = socket.local_addr()?;
            let reply_address = if local.ip().is_unspecified() {
                SocketAddr::new(peer.ip(), local.port())
            } else {
                local
            };
            stream.write_all(&[5, 0, 0]).await?;
            write_address(&mut stream, &TargetAddress::Ip(reply_address)).await?;
            crate::udp::serve_socks5(stream, socket, peer, config, router).await
        }
        _ => {
            stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            Err(ProxyError::Protocol)
        }
    }
}

async fn authenticate_v5(
    stream: &mut BufReader<TcpStream>,
    config: &ListenerConfig,
    router: &GatewayRouter,
) -> Result<(), ProxyError> {
    if stream.read_u8().await? != 1 {
        return Err(ProxyError::Authentication);
    }
    let username = read_short_string(stream).await?;
    let password = read_short_string(stream).await?;
    if crate::auth::authenticate_async(router.clone(), config.clone(), username, password).await {
        stream.write_all(&[1, 0]).await?;
        Ok(())
    } else {
        stream.write_all(&[1, 1]).await?;
        Err(ProxyError::Authentication)
    }
}

async fn read_short_string(stream: &mut (impl AsyncRead + Unpin)) -> Result<String, ProxyError> {
    let length = stream.read_u8().await? as usize;
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await?;
    String::from_utf8(bytes).map_err(|_| ProxyError::Authentication)
}

pub async fn read_address(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<TargetAddress, ProxyError> {
    match stream.read_u8().await? {
        1 => {
            let ip = Ipv4Addr::from(stream.read_u32().await?.to_be_bytes());
            Ok(TargetAddress::Ip(SocketAddr::new(
                IpAddr::V4(ip),
                stream.read_u16().await?,
            )))
        }
        4 => {
            let mut octets = [0_u8; 16];
            stream.read_exact(&mut octets).await?;
            Ok(TargetAddress::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                stream.read_u16().await?,
            )))
        }
        3 => {
            let length = stream.read_u8().await? as usize;
            if length == 0 {
                return Err(ProxyError::Protocol);
            }
            let mut host = vec![0_u8; length];
            stream.read_exact(&mut host).await?;
            let host = String::from_utf8(host).map_err(|_| ProxyError::Protocol)?;
            let port = stream.read_u16().await?;
            Ok(TargetAddress::Domain { host, port })
        }
        _ => Err(ProxyError::Protocol),
    }
}

pub async fn write_address(
    stream: &mut (impl AsyncWriteExt + Unpin),
    address: &TargetAddress,
) -> io::Result<()> {
    match address {
        TargetAddress::Ip(SocketAddr::V4(address)) => {
            stream.write_all(&[1]).await?;
            stream.write_all(&address.ip().octets()).await?;
            stream.write_u16(address.port()).await?;
        }
        TargetAddress::Ip(SocketAddr::V6(address)) => {
            stream.write_all(&[4]).await?;
            stream.write_all(&address.ip().octets()).await?;
            stream.write_u16(address.port()).await?;
        }
        TargetAddress::Domain { host, port } => {
            let host = host.as_bytes();
            if host.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "domain too long",
                ));
            }
            stream.write_all(&[3, host.len() as u8]).await?;
            stream.write_all(host).await?;
            stream.write_u16(*port).await?;
        }
    }
    Ok(())
}

pub async fn handle_v4(
    mut stream: BufReader<TcpStream>,
    peer: SocketAddr,
    config: &ListenerConfig,
    limits: &IngressConfig,
    router: GatewayRouter,
) -> Result<(), ProxyError> {
    let portal_authorized = config
        .portal(limits)
        .is_some_and(|portal| router.captive_portal_authorized(portal, peer.ip()));
    if config.proxy_authentication_required()
        || (config.captive_portal_enabled && !portal_authorized)
    {
        return Err(ProxyError::Authentication);
    }
    if stream.read_u8().await? != 4 {
        return Err(ProxyError::Protocol);
    }
    let command = stream.read_u8().await?;
    let port = stream.read_u16().await?;
    let ip = Ipv4Addr::from(stream.read_u32().await?.to_be_bytes());
    read_cstring(&mut stream).await?;
    let target = if ip.octets()[0..3] == [0, 0, 0] && ip.octets()[3] != 0 {
        let host = read_cstring(&mut stream).await?;
        TargetAddress::Domain { host, port }
    } else {
        TargetAddress::Ip(SocketAddr::new(IpAddr::V4(ip), port))
    };
    if command != 1 {
        stream.write_all(&[0, 91, 0, 0, 0, 0, 0, 0]).await?;
        return Err(ProxyError::Protocol);
    }
    let flow = FlowMetadata::new(Protocol::Tcp, &config.name, peer, target);
    let profile = router
        .mitm_for_listener(config)
        .map_err(|error| ProxyError::Rejected(error.to_string()))?
        .filter(|profile| profile.should_intercept(&flow));
    if let Some(profile) = profile {
        if let Err(error) = router.authorize(&flow).await {
            stream.write_all(&[0, 91, 0, 0, 0, 0, 0, 0]).await?;
            return Err(ProxyError::Rejected(error.to_string()));
        }
        stream.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await?;
        if stream.buffer().is_empty() {
            stream.fill_buf().await?;
        }
        let prefix = stream.buffer().to_vec();
        let client = Box::new(stream.into_inner()) as crate::BoxStream;
        return profile
            .serve_connect(client, flow, prefix, router)
            .await
            .map_err(|error| ProxyError::Rejected(error.to_string()));
    }
    match router.connect(&flow).await {
        Ok(mut upstream) => {
            stream.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await?;
            relay(&mut stream, &mut upstream, limits.io_buffer_bytes).await?;
            Ok(())
        }
        Err(error) => {
            stream.write_all(&[0, 91, 0, 0, 0, 0, 0, 0]).await?;
            Err(ProxyError::Rejected(error.to_string()))
        }
    }
}

async fn read_cstring(stream: &mut (impl AsyncRead + Unpin)) -> Result<String, ProxyError> {
    let mut bytes = Vec::new();
    loop {
        let byte = stream.read_u8().await?;
        if byte == 0 {
            break;
        }
        if bytes.len() >= 255 {
            return Err(ProxyError::Protocol);
        }
        bytes.push(byte);
    }
    String::from_utf8(bytes).map_err(|_| ProxyError::Protocol)
}
