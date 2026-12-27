use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

pub const MAX_CAPSULE_BYTES: usize = 64 * 1024;
pub const MAX_DATAGRAM_BYTES: usize = 65_535;
pub const MAX_VARINT: u64 = (1_u64 << 62) - 1;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("truncated variable-length integer")]
    TruncatedVarint,
    #[error("invalid variable-length integer")]
    InvalidVarint,
    #[error("invalid CONNECT-IP datagram")]
    InvalidDatagram,
    #[error("capsule exceeds 64 KiB")]
    CapsuleTooLarge,
    #[error("malformed capsule")]
    MalformedCapsule,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpDatagram {
    pub context_id: u64,
    pub packet: Bytes,
}

impl IpDatagram {
    pub fn new(packet: Bytes) -> Self {
        Self {
            context_id: 0,
            packet,
        }
    }

    pub fn encode(&self) -> Result<Bytes, ProtocolError> {
        if self.packet.is_empty() || self.packet.len() > MAX_DATAGRAM_BYTES {
            return Err(ProtocolError::InvalidDatagram);
        }
        let mut encoded = BytesMut::with_capacity(8 + self.packet.len());
        encode_varint(self.context_id, &mut encoded)?;
        encoded.extend_from_slice(&self.packet);
        Ok(encoded.freeze())
    }

    pub fn decode(mut encoded: Bytes) -> Result<Self, ProtocolError> {
        let context_id = decode_varint(&mut encoded)?;
        if encoded.is_empty() || encoded.len() > MAX_DATAGRAM_BYTES {
            return Err(ProtocolError::InvalidDatagram);
        }
        let version = encoded[0] >> 4;
        if version != 4 && version != 6 {
            return Err(ProtocolError::InvalidDatagram);
        }
        Ok(Self {
            context_id,
            packet: encoded,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpPrefix {
    pub request_id: u64,
    pub address: IpAddr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectIpCapsule {
    AddressAssign(Vec<IpPrefix>),
    AddressRequest(Vec<IpPrefix>),
    RouteAdvertisement(Bytes),
    Unknown { capsule_type: u64, payload: Bytes },
}

#[derive(Debug, Clone, Default)]
pub struct PeerNetworkState {
    pub assignments_advertised: bool,
    pub assigned_addresses: Vec<IpPrefix>,
    pub routes_advertised: bool,
}

impl PeerNetworkState {
    pub fn apply(&mut self, capsule: ConnectIpCapsule) {
        match capsule {
            ConnectIpCapsule::AddressAssign(addresses) => {
                self.assignments_advertised = true;
                self.assigned_addresses = addresses;
            }
            ConnectIpCapsule::RouteAdvertisement(_) => self.routes_advertised = true,
            _ => {}
        }
    }
}

impl ConnectIpCapsule {
    pub fn decode_if_complete(input: &mut Bytes) -> Result<Option<Self>, ProtocolError> {
        let mut cursor = input.clone();
        let capsule_type = match decode_varint(&mut cursor) {
            Ok(value) => value,
            Err(ProtocolError::TruncatedVarint) => return Ok(None),
            Err(error) => return Err(error),
        };
        let length = match decode_varint(&mut cursor) {
            Ok(value) => value,
            Err(ProtocolError::TruncatedVarint) => return Ok(None),
            Err(error) => return Err(error),
        };
        if length > MAX_CAPSULE_BYTES as u64 {
            return Err(ProtocolError::CapsuleTooLarge);
        }
        let header_length = input.len() - cursor.len();
        let frame_length = header_length
            .checked_add(length as usize)
            .ok_or(ProtocolError::CapsuleTooLarge)?;
        if input.len() < frame_length {
            return Ok(None);
        }
        let mut payload = cursor.split_to(length as usize);
        let capsule = match capsule_type {
            0x01 => Self::AddressAssign(decode_prefixes(&mut payload)?),
            0x02 => Self::AddressRequest(decode_prefixes(&mut payload)?),
            0x03 => Self::RouteAdvertisement(payload),
            _ => Self::Unknown {
                capsule_type,
                payload,
            },
        };
        input.advance(frame_length);
        Ok(Some(capsule))
    }
}

fn decode_prefixes(payload: &mut Bytes) -> Result<Vec<IpPrefix>, ProtocolError> {
    let mut prefixes = Vec::new();
    while payload.has_remaining() {
        if prefixes.len() >= 4096 {
            return Err(ProtocolError::MalformedCapsule);
        }
        let request_id = decode_varint(payload)?;
        let family = take(payload, 1)?[0];
        let address = match family {
            4 => IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(take(payload, 4)?.as_ref())
                    .map_err(|_| ProtocolError::MalformedCapsule)?,
            )),
            6 => IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(take(payload, 16)?.as_ref())
                    .map_err(|_| ProtocolError::MalformedCapsule)?,
            )),
            _ => return Err(ProtocolError::MalformedCapsule),
        };
        let prefix_len = take(payload, 1)?[0];
        if prefix_len > if family == 4 { 32 } else { 128 } {
            return Err(ProtocolError::MalformedCapsule);
        }
        prefixes.push(IpPrefix {
            request_id,
            address,
            prefix_len,
        });
    }
    Ok(prefixes)
}

fn take(input: &mut Bytes, length: usize) -> Result<Bytes, ProtocolError> {
    if input.len() < length {
        return Err(ProtocolError::MalformedCapsule);
    }
    Ok(input.split_to(length))
}

pub fn encode_route_advertisement(networks: &[ipnet::IpNet]) -> Result<Bytes, ProtocolError> {
    let mut ranges = networks
        .iter()
        .map(|network| (network.network(), network.broadcast()))
        .collect::<Vec<_>>();
    ranges.sort();
    let mut payload = BytesMut::new();
    for (start, end) in ranges {
        match (start, end) {
            (IpAddr::V4(start), IpAddr::V4(end)) => {
                payload.put_u8(4);
                payload.extend_from_slice(&start.octets());
                payload.extend_from_slice(&end.octets());
            }
            (IpAddr::V6(start), IpAddr::V6(end)) => {
                payload.put_u8(6);
                payload.extend_from_slice(&start.octets());
                payload.extend_from_slice(&end.octets());
            }
            _ => return Err(ProtocolError::MalformedCapsule),
        }
        payload.put_u8(0);
        if payload.len() > MAX_CAPSULE_BYTES {
            return Err(ProtocolError::CapsuleTooLarge);
        }
    }
    let mut frame = BytesMut::with_capacity(8 + payload.len());
    encode_varint(0x03, &mut frame)?;
    encode_varint(payload.len() as u64, &mut frame)?;
    frame.extend_from_slice(&payload);
    Ok(frame.freeze())
}

pub fn encode_varint(value: u64, output: &mut BytesMut) -> Result<(), ProtocolError> {
    match value {
        0..=63 => output.put_u8(value as u8),
        64..=16_383 => output.put_u16(value as u16 | 0x4000),
        16_384..=1_073_741_823 => output.put_u32(value as u32 | 0x8000_0000),
        1_073_741_824..=MAX_VARINT => output.put_u64(value | 0xc000_0000_0000_0000),
        _ => return Err(ProtocolError::InvalidVarint),
    }
    Ok(())
}

pub fn decode_varint(input: &mut Bytes) -> Result<u64, ProtocolError> {
    let first = *input.first().ok_or(ProtocolError::TruncatedVarint)?;
    let width = 1_usize << (first >> 6);
    if input.len() < width {
        return Err(ProtocolError::TruncatedVarint);
    }
    Ok(match width {
        1 => input.get_u8() as u64 & 0x3f,
        2 => input.get_u16() as u64 & 0x3fff,
        4 => input.get_u32() as u64 & 0x3fff_ffff,
        8 => input.get_u64() & MAX_VARINT,
        _ => return Err(ProtocolError::InvalidVarint),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagrams_and_varints_round_trip() {
        for value in [
            0,
            63,
            64,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            MAX_VARINT,
        ] {
            let mut encoded = BytesMut::new();
            encode_varint(value, &mut encoded).expect("valid varint");
            assert_eq!(decode_varint(&mut encoded.freeze()).expect("decode"), value);
        }
        let packet = Bytes::from_static(&[0x45, 0, 0, 20]);
        let datagram = IpDatagram::new(packet).encode().expect("encode datagram");
        assert_eq!(
            IpDatagram::decode(datagram)
                .expect("decode datagram")
                .packet,
            Bytes::from_static(&[0x45, 0, 0, 20])
        );
    }

    #[test]
    fn mesh_route_advertisement_uses_rfc9484_ranges() {
        let networks = vec!["192.168.50.0/24".parse().expect("network")];
        let encoded = encode_route_advertisement(&networks).expect("advertisement");
        assert_eq!(
            encoded,
            Bytes::from_static(&[3, 10, 4, 192, 168, 50, 0, 192, 168, 50, 255, 0,])
        );
        let mut framed = Bytes::from_static(&[3, 10, 4, 192, 168, 50, 0, 192, 168, 50, 255, 0]);
        assert!(matches!(
            ConnectIpCapsule::decode_if_complete(&mut framed),
            Ok(Some(ConnectIpCapsule::RouteAdvertisement(_)))
        ));
    }

    #[test]
    fn incomplete_capsules_do_not_consume_input() {
        let mut input = Bytes::from_static(&[1, 20, 0]);
        assert!(
            ConnectIpCapsule::decode_if_complete(&mut input)
                .expect("incomplete")
                .is_none()
        );
        assert_eq!(input.len(), 3);
    }
}
