use std::sync::Arc;

use anyhow::{Context as _, anyhow, bail};
use futures::{SinkExt, StreamExt};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        protocol::{Role, WebSocketConfig},
    },
};
use usque_gateway_core::{
    FlowMetadata,
    config::{MitmModification, MitmModificationRule, MitmProtocol, TrafficDirection},
};
use usque_gateway_identity::{MitmDirection, MitmHeader, MitmMessageKind};

use super::{FlowRecorder, MitmProfileHandle, PendingIntercept, runtime::InterceptAction};
use crate::BoxStream;

const MAX_WEBSOCKET_MESSAGE: usize = 16 * 1024 * 1024;
const MAX_WEBSOCKET_FRAME: usize = 1024 * 1024;
const WEBSOCKET_WRITE_BUFFER: usize = 64 * 1024;
const MAX_WEBSOCKET_WRITE_BUFFER: usize = MAX_WEBSOCKET_MESSAGE + WEBSOCKET_WRITE_BUFFER;

pub(crate) fn strip_permessage_deflate(headers: &mut Vec<MitmHeader>) {
    for header in headers.iter_mut() {
        if !header.name.eq_ignore_ascii_case("sec-websocket-extensions") {
            continue;
        }
        let extensions = split_extensions(&header.value);
        let retained = extensions
            .map(|extensions| {
                extensions
                    .into_iter()
                    .filter(|extension| {
                        extension.split(';').next().is_none_or(|name| {
                            !name.trim().eq_ignore_ascii_case("permessage-deflate")
                        })
                    })
                    .map(str::trim)
                    .filter(|extension| !extension.is_empty())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        header.value = retained;
    }
    headers.retain(|header| {
        !header.name.eq_ignore_ascii_case("sec-websocket-extensions") || !header.value.is_empty()
    });
}

fn split_extensions(value: &str) -> Option<Vec<&str>> {
    let mut output = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                output.push(&value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if quoted || escaped {
        return None;
    }
    output.push(&value[start..]);
    Some(output)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay(
    handle: MitmProfileHandle,
    recorder: Arc<FlowRecorder>,
    client: BoxStream,
    upstream: BoxStream,
    flow: &FlowMetadata,
    method: &str,
    target: &str,
) -> anyhow::Result<()> {
    let path = target
        .parse::<http::Uri>()
        .ok()
        .and_then(|uri| uri.path_and_query().map(|path| path.path().to_owned()))
        .unwrap_or_else(|| target.split('?').next().unwrap_or("/").to_owned());
    if !handle.matches_http(flow, MitmProtocol::WebSocket, method, &path) {
        bail!("WebSocket upgrade does not match the selected MITM profile");
    }
    let config = WebSocketConfig::default()
        .write_buffer_size(WEBSOCKET_WRITE_BUFFER)
        .max_write_buffer_size(MAX_WEBSOCKET_WRITE_BUFFER)
        .max_message_size(Some(MAX_WEBSOCKET_MESSAGE))
        .max_frame_size(Some(MAX_WEBSOCKET_FRAME))
        .accept_unmasked_frames(false);
    let mut client = WebSocketStream::from_raw_socket(client, Role::Server, Some(config)).await;
    let mut upstream = WebSocketStream::from_raw_socket(upstream, Role::Client, Some(config)).await;
    let target = target.to_owned();
    let mut sequence = 0_u64;
    loop {
        tokio::select! {
            _ = handle.cancellation().cancelled_owned() => return Ok(()),
            message = client.next() => {
                let Some(message) = message else { return Ok(()); };
                let message = message.context("client WebSocket protocol error")?;
                sequence += 1;
                let ping = matches!(message, Message::Ping(_));
                let close = matches!(message, Message::Close(_));
                let Some(message) = process(&handle, &recorder, MitmDirection::ClientToServer, sequence, &target, message).await? else {
                    close_with_deadline(&handle, &mut client).await;
                    close_with_deadline(&handle, &mut upstream).await;
                    return Ok(());
                };
                if ping {
                    flush_with_deadline(&handle, &mut client).await?;
                } else {
                    send_with_deadline(&handle, &mut upstream, message).await?;
                }
                if close {
                    close_with_deadline(&handle, &mut client).await;
                    return Ok(());
                }
            }
            message = upstream.next() => {
                let Some(message) = message else { return Ok(()); };
                let message = message.context("upstream WebSocket protocol error")?;
                sequence += 1;
                let ping = matches!(message, Message::Ping(_));
                let close = matches!(message, Message::Close(_));
                let Some(message) = process(&handle, &recorder, MitmDirection::ServerToClient, sequence, &target, message).await? else {
                    close_with_deadline(&handle, &mut client).await;
                    close_with_deadline(&handle, &mut upstream).await;
                    return Ok(());
                };
                if ping {
                    flush_with_deadline(&handle, &mut upstream).await?;
                } else {
                    send_with_deadline(&handle, &mut client, message).await?;
                }
                if close {
                    close_with_deadline(&handle, &mut upstream).await;
                    return Ok(());
                }
            }
        }
    }
}

async fn send_with_deadline(
    handle: &MitmProfileHandle,
    socket: &mut WebSocketStream<BoxStream>,
    message: Message,
) -> anyhow::Result<()> {
    tokio::time::timeout(handle.timeouts().body, socket.send(message))
        .await
        .map_err(|_| anyhow!("WebSocket write timed out"))?
        .context("WebSocket write failed")
}

async fn flush_with_deadline(
    handle: &MitmProfileHandle,
    socket: &mut WebSocketStream<BoxStream>,
) -> anyhow::Result<()> {
    tokio::time::timeout(handle.timeouts().body, socket.flush())
        .await
        .map_err(|_| anyhow!("WebSocket control response timed out"))?
        .context("WebSocket control response failed")
}

async fn close_with_deadline(handle: &MitmProfileHandle, socket: &mut WebSocketStream<BoxStream>) {
    let _ = tokio::time::timeout(handle.timeouts().body, socket.close(None)).await;
}

async fn process(
    handle: &MitmProfileHandle,
    recorder: &Arc<FlowRecorder>,
    direction: MitmDirection,
    sequence: u64,
    target: &str,
    message: Message,
) -> anyhow::Result<Option<Message>> {
    let data_message = matches!(message, Message::Text(_) | Message::Binary(_));
    let original = message_bytes(&message);
    if !data_message {
        record_message(
            recorder,
            direction,
            MitmMessageKind::WebSocketFrame,
            &original,
            &original,
            None,
            Vec::new(),
        );
        return Ok(Some(message));
    }

    let rule_direction = match direction {
        MitmDirection::ClientToServer => TrafficDirection::Request,
        MitmDirection::ServerToClient => TrafficDirection::Response,
    };
    let (changed, applied_rules) = apply_message_rules(&original, &handle.rules(rule_direction))?;
    let mut forwarded = match message {
        Message::Text(_) => Message::Text(
            String::from_utf8(changed)
                .map_err(|_| anyhow!("WebSocket text edit produced invalid UTF-8"))?
                .into(),
        ),
        Message::Binary(_) => Message::Binary(changed.into()),
        _ => return Err(anyhow!("non-data message entered data processing")),
    };
    if !applied_rules.is_empty() {
        recorder.update(|flow| {
            flow.modified = true;
            flow.modifications.extend(applied_rules);
        });
    }
    if let Some(config) = handle.interactive() {
        let pending = PendingIntercept {
            token: uuid::Uuid::new_v4().to_string(),
            flow_id: recorder.id(),
            sequence,
            direction,
            method: None,
            url: Some(target.to_owned()),
            status: None,
            headers: Vec::new(),
            body: message_bytes(&forwarded),
            expires_at: super::now()
                + config
                    .timeout_seconds
                    .unwrap_or(handle.timeouts().intercept.as_secs()),
        };
        match handle.intercept(config, pending).await {
            InterceptAction::Continue => {}
            InterceptAction::Drop => return Ok(None),
            InterceptAction::SavedResponse { .. } => {
                bail!("saved responses cannot replace WebSocket messages")
            }
            InterceptAction::Edit { edit } => {
                if let Some(body) = edit.body {
                    if body.len() > MAX_WEBSOCKET_MESSAGE {
                        bail!("edited WebSocket message exceeds 16 MiB");
                    }
                    forwarded = match forwarded {
                        Message::Text(_) => Message::Text(
                            String::from_utf8(body)
                                .map_err(|_| anyhow!("WebSocket text edit produced invalid UTF-8"))?
                                .into(),
                        ),
                        Message::Binary(_) => Message::Binary(body.into()),
                        _ => return Err(anyhow!("non-data message entered data processing")),
                    };
                    recorder.update(|flow| {
                        flow.modified = true;
                        if !flow.modifications.iter().any(|rule| rule == "interactive") {
                            flow.modifications.push("interactive".to_owned());
                        }
                    });
                }
            }
        }
    }
    let output = message_bytes(&forwarded);
    if output.len() > MAX_WEBSOCKET_MESSAGE {
        bail!("WebSocket message edit exceeds 16 MiB");
    }
    let content_type = match forwarded {
        Message::Text(_) => Some("text/websocket".to_owned()),
        Message::Binary(_) => Some("application/octet-stream".to_owned()),
        _ => None,
    };
    record_message(
        recorder,
        direction,
        MitmMessageKind::WebSocketMessage,
        &original,
        &output,
        content_type,
        vec![MitmHeader {
            name: "websocket-aggregation".to_owned(),
            value: "reassembled-message".to_owned(),
        }],
    );
    Ok(Some(forwarded))
}

fn apply_message_rules(
    input: &[u8],
    rules: &[MitmModificationRule],
) -> anyhow::Result<(Vec<u8>, Vec<String>)> {
    let mut output = input.to_vec();
    let mut applied = Vec::new();
    for rule in rules {
        match &rule.action {
            MitmModification::ReplaceText {
                pattern,
                replacement,
            } if !pattern.is_empty() => {
                output = bounded_replace(
                    &output,
                    pattern.as_bytes(),
                    replacement.as_bytes(),
                    MAX_WEBSOCKET_MESSAGE,
                )?;
            }
            MitmModification::ReplaceBytes {
                pattern_hex,
                replacement_hex,
            } => {
                if let (Ok(pattern), Ok(replacement)) = (
                    super::runtime::decode_hex(pattern_hex),
                    super::runtime::decode_hex(replacement_hex),
                ) && !pattern.is_empty()
                {
                    output =
                        bounded_replace(&output, &pattern, &replacement, MAX_WEBSOCKET_MESSAGE)?;
                }
            }
            _ => continue,
        }
        applied.push(rule.id.clone());
    }
    Ok((output, applied))
}

fn bounded_replace(
    input: &[u8],
    pattern: &[u8],
    replacement: &[u8],
    limit: usize,
) -> anyhow::Result<Vec<u8>> {
    let mut count = 0_usize;
    let mut offset = 0_usize;
    while let Some(relative) = input[offset..]
        .windows(pattern.len())
        .position(|window| window == pattern)
    {
        count = count
            .checked_add(1)
            .ok_or_else(|| anyhow!("WebSocket replacement count overflow"))?;
        offset += relative + pattern.len();
    }
    let removed = count
        .checked_mul(pattern.len())
        .ok_or_else(|| anyhow!("WebSocket edit size overflow"))?;
    let added = count
        .checked_mul(replacement.len())
        .ok_or_else(|| anyhow!("WebSocket edit size overflow"))?;
    let length = input
        .len()
        .checked_sub(removed)
        .and_then(|length| length.checked_add(added))
        .ok_or_else(|| anyhow!("WebSocket edit size overflow"))?;
    if length > limit {
        bail!("WebSocket message edit exceeds 16 MiB");
    }
    Ok(super::http1::replace_all(input, pattern, replacement))
}

fn record_message(
    recorder: &FlowRecorder,
    direction: MitmDirection,
    kind: MitmMessageKind,
    original: &[u8],
    forwarded: &[u8],
    content_type: Option<String>,
    headers: Vec<MitmHeader>,
) {
    recorder.http_message_variants(
        direction,
        kind,
        headers.clone(),
        headers,
        None,
        None,
        None,
        original,
        forwarded,
        content_type,
    );
}

fn message_bytes(message: &Message) -> Vec<u8> {
    match message {
        Message::Text(text) => text.as_bytes().to_vec(),
        Message::Binary(bytes) | Message::Ping(bytes) | Message::Pong(bytes) => bytes.to_vec(),
        Message::Close(frame) => frame
            .as_ref()
            .map(|frame| {
                let mut bytes = frame.code.to_string().into_bytes();
                bytes.push(b' ');
                bytes.extend_from_slice(frame.reason.as_bytes());
                bytes
            })
            .unwrap_or_default(),
        Message::Frame(frame) => frame.payload().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, time::Duration};

    use tokio::{
        net::{TcpListener, TcpStream},
        task::JoinHandle,
    };
    use usque_gateway_core::{
        TargetAddress,
        config::{MitigationConfig, MitmFilters, MitmProfile, NetworkObjects},
    };
    use usque_gateway_identity::IdentityStore;

    use super::*;

    fn objects() -> NetworkObjects {
        NetworkObjects {
            ip_groups: Vec::new(),
            domain_groups: Vec::new(),
            port_groups: Vec::new(),
            region_groups: Vec::new(),
        }
    }

    fn profile_handle(
        modifications: Vec<MitmModificationRule>,
        filters: MitmFilters,
    ) -> (MitmProfileHandle, std::path::PathBuf) {
        let directory =
            std::env::temp_dir().join(format!("usque-websocket-mitm-{}", uuid::Uuid::new_v4()));
        let identity = IdentityStore::open(&directory).expect("open identity store");
        let profile = MitmProfile {
            id: "loopback-websocket".to_owned(),
            name: "Loopback WebSocket".to_owned(),
            enabled: true,
            filters,
            modifications,
            capture: None,
            interactive: None,
            saved_responses: Vec::new(),
            retention: None,
            resources: None,
            block_udp_443: false,
        };
        let settings = MitigationConfig {
            enabled: true,
            ..MitigationConfig::default()
        };
        let handle = MitmProfileHandle::new(profile, &settings, &objects(), identity)
            .expect("start profile");
        (handle, directory)
    }

    async fn loopback(
        handle: MitmProfileHandle,
    ) -> (
        WebSocketStream<TcpStream>,
        WebSocketStream<TcpStream>,
        JoinHandle<anyhow::Result<()>>,
    ) {
        let client_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_address = client_listener.local_addr().expect("proxy address");
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
        let origin_address = origin_listener.local_addr().expect("origin address");
        let origin = tokio::spawn(async move {
            let (stream, _) = origin_listener.accept().await.expect("accept origin");
            WebSocketStream::from_raw_socket(stream, Role::Server, None).await
        });
        let relay_handle = handle.clone();
        let relay_task = tokio::spawn(async move {
            let (client, peer) = client_listener.accept().await?;
            let upstream = TcpStream::connect(origin_address).await?;
            let flow = FlowMetadata::new(
                usque_gateway_core::Protocol::Tcp,
                "loopback-websocket-test",
                peer,
                TargetAddress::Ip(origin_address),
            );
            let (permit, recorder) = relay_handle.start_flow(&flow, "websocket")?;
            let result = relay(
                relay_handle.clone(),
                recorder,
                Box::new(client),
                Box::new(upstream),
                &flow,
                "GET",
                "/chat?exact=yes",
            )
            .await;
            drop(permit);
            relay_handle.finish_flow();
            result
        });
        let client = TcpStream::connect(proxy_address)
            .await
            .expect("connect proxy");
        let client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        let origin = origin.await.expect("origin join");
        (client, origin, relay_task)
    }

    #[test]
    fn extension_filter_preserves_other_extensions_and_quoted_parameters() {
        let mut headers = vec![
            MitmHeader {
                name: "Sec-WebSocket-Extensions".to_owned(),
                value: "permessage-deflate; client_max_window_bits=15, x-test; note=\"a,b\""
                    .to_owned(),
            },
            MitmHeader {
                name: "sec-websocket-extensions".to_owned(),
                value: "PerMessage-Deflate".to_owned(),
            },
            MitmHeader {
                name: "x-unrelated".to_owned(),
                value: "permessage-deflate".to_owned(),
            },
        ];
        strip_permessage_deflate(&mut headers);
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0].value, "x-test; note=\"a,b\"");
        assert_eq!(headers[1].name, "x-unrelated");

        let mut malformed = vec![MitmHeader {
            name: "sec-websocket-extensions".to_owned(),
            value: "x-test; note=\"unterminated, permessage-deflate".to_owned(),
        }];
        strip_permessage_deflate(&mut malformed);
        assert!(malformed.is_empty());
    }

    #[test]
    fn replacements_are_bounded_before_allocation() {
        let replacement = vec![b'x'; MAX_WEBSOCKET_MESSAGE];
        let error = bounded_replace(b"aa", b"a", &replacement, MAX_WEBSOCKET_MESSAGE)
            .expect_err("oversized replacement");
        assert!(error.to_string().contains("16 MiB"));
        assert_eq!(
            bounded_replace(b"a-a", b"-", b"::", MAX_WEBSOCKET_MESSAGE)
                .expect("bounded replacement"),
            b"a::a"
        );
    }

    #[tokio::test]
    async fn loopback_edits_messages_and_preserves_control_masking() {
        let rules = vec![
            MitmModificationRule {
                id: "request-message".to_owned(),
                enabled: true,
                direction: TrafficDirection::Request,
                action: MitmModification::ReplaceText {
                    pattern: "hello".to_owned(),
                    replacement: "howdy".to_owned(),
                },
            },
            MitmModificationRule {
                id: "response-message".to_owned(),
                enabled: true,
                direction: TrafficDirection::Response,
                action: MitmModification::ReplaceText {
                    pattern: "welcome".to_owned(),
                    replacement: "proxied welcome".to_owned(),
                },
            },
            MitmModificationRule {
                id: "control-must-not-change".to_owned(),
                enabled: true,
                direction: TrafficDirection::Both,
                action: MitmModification::ReplaceText {
                    pattern: "ctl".to_owned(),
                    replacement: "edited".to_owned(),
                },
            },
        ];
        let (handle, directory) = profile_handle(rules, MitmFilters::default());
        let (mut client, mut origin, relay_task) = loopback(handle.clone()).await;

        client
            .send(Message::Text("hello origin".into()))
            .await
            .expect("send masked client text");
        let message = origin
            .next()
            .await
            .expect("origin text")
            .expect("origin text valid");
        assert_eq!(message.into_text().expect("text"), "howdy origin");

        origin
            .send(Message::Text("welcome client".into()))
            .await
            .expect("send unmasked origin text");
        let message = client
            .next()
            .await
            .expect("client text")
            .expect("client text valid");
        assert_eq!(message.into_text().expect("text"), "proxied welcome client");

        client
            .send(Message::Ping(b"ctl".to_vec().into()))
            .await
            .expect("send masked ping");
        let pong = tokio::time::timeout(Duration::from_secs(2), client.next())
            .await
            .expect("pong deadline")
            .expect("pong")
            .expect("valid pong");
        assert_eq!(pong, Message::Pong(b"ctl".to_vec().into()));

        client
            .send(Message::Close(None))
            .await
            .expect("client close");
        let closed = origin
            .next()
            .await
            .expect("origin close")
            .expect("origin close valid");
        assert!(matches!(closed, Message::Close(_)));
        tokio::time::timeout(Duration::from_secs(2), relay_task)
            .await
            .expect("relay shutdown")
            .expect("relay join")
            .expect("relay result");
        handle.shutdown();
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn websocket_protocol_filter_is_enforced_before_relay() {
        let filters = MitmFilters {
            exclude: usque_gateway_core::config::MitmMatchCriteria {
                protocols: vec![MitmProtocol::WebSocket],
                ..Default::default()
            },
            ..Default::default()
        };
        let (handle, directory) = profile_handle(Vec::new(), filters);
        let address: SocketAddr = "127.0.0.1:9".parse().expect("target");
        let flow = FlowMetadata::new(
            usque_gateway_core::Protocol::Tcp,
            "loopback-websocket-filter-test",
            "127.0.0.1:1234".parse().expect("client"),
            TargetAddress::Ip(address),
        );
        let (permit, recorder) = handle.start_flow(&flow, "websocket").expect("start flow");
        let (client, _) = tokio::io::duplex(1024);
        let (upstream, _) = tokio::io::duplex(1024);
        let result = relay(
            handle.clone(),
            recorder.clone(),
            Box::new(client),
            Box::new(upstream),
            &flow,
            "GET",
            "/chat",
        )
        .await;
        assert!(result.is_err());
        recorder.finish(result.err().map(|error| error.to_string()));
        drop(permit);
        handle.finish_flow();
        handle.shutdown();
        let _ = std::fs::remove_dir_all(directory);
    }
}
