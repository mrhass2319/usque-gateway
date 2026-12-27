use std::sync::Arc;

use anyhow::{Context as _, anyhow, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use usque_gateway_core::{
    FlowMetadata,
    config::{MitmModification, MitmModificationRule, MitmScheme, TrafficDirection},
};
use usque_gateway_identity::MitmDirection;

use super::{FlowRecorder, MitmProfileHandle, tls};
use crate::{BoxStream, GatewayRouter};

pub(crate) async fn serve_connect(
    handle: MitmProfileHandle,
    client: BoxStream,
    flow: FlowMetadata,
    prefix: Vec<u8>,
    router: GatewayRouter,
) -> anyhow::Result<()> {
    if prefix.first() == Some(&22) || prefix.is_empty() {
        return serve_tls(handle, client, flow, prefix, router).await;
    }
    if looks_like_http(&prefix) {
        return super::http1::serve(handle, client, flow, prefix, MitmScheme::Http, router, None)
            .await;
    }
    let upstream = router
        .connect(&flow)
        .await
        .map_err(|error| anyhow!(error))?;
    serve_raw_authorized(handle, client, upstream, flow, prefix, "tcp").await
}

async fn serve_tls(
    handle: MitmProfileHandle,
    client: BoxStream,
    mut flow: FlowMetadata,
    prefix: Vec<u8>,
    router: GatewayRouter,
) -> anyhow::Result<()> {
    router
        .authorize(&flow)
        .await
        .map_err(|error| anyhow!(error))?;
    let mut client = client;
    let (hello_bytes, hello) = tokio::time::timeout(
        handle.timeouts().handshake,
        tls::read_client_hello(&mut client, &prefix),
    )
    .await
    .map_err(|_| anyhow!("TLS ClientHello read timed out"))??;
    flow.tls_sni = hello.sni.clone();
    if !handle.matches_flow(&flow, None) {
        bail!("TLS flow no longer matches after SNI classification");
    }
    let host = hello.sni.clone().unwrap_or_else(|| flow.target.host());
    let acceptor = handle.tls_acceptor(&host).await?;
    let client = super::PrefixStream::new(hello_bytes, client);
    let client = tokio::time::timeout(handle.timeouts().handshake, acceptor.accept(client))
        .await
        .map_err(|_| anyhow!("client TLS handshake timed out"))?
        .context("client TLS handshake failed")?;
    let alpn = tls::client_alpn(&client);
    let client: BoxStream = Box::new(client);
    if alpn.as_deref() == Some("h2") {
        return super::http2::serve(handle, client, flow, router).await;
    }
    let mut sniff = BufReader::new(client);
    let available = tokio::time::timeout(handle.timeouts().handshake, sniff.fill_buf())
        .await
        .map_err(|_| anyhow!("decrypted protocol classification timed out"))??;
    let prefix = available.to_vec();
    let client = sniff.into_inner();
    if alpn.as_deref() == Some("http/1.1") || looks_like_http(&prefix) {
        return super::http1::serve(
            handle,
            client,
            flow,
            prefix,
            MitmScheme::Https,
            router,
            None,
        )
        .await;
    }
    let upstream = router
        .connect(&flow)
        .await
        .map_err(|error| anyhow!(error))?;
    let upstream = handle.connect_tls(upstream, &host).await?;
    let metadata = tls::upstream_metadata(&upstream);
    let upstream: BoxStream = Box::new(upstream);
    let (permit, recorder) = handle.start_flow(&flow, "tls")?;
    recorder.update(|record| {
        record.tls = metadata;
        record.alpn = alpn;
    });
    let result = relay_with_cancellation(&handle, &recorder, client, upstream, prefix).await;
    recorder.finish(result.as_ref().err().map(|error| error.to_string()));
    drop(permit);
    result
}

pub(crate) async fn serve_raw_authorized(
    handle: MitmProfileHandle,
    client: BoxStream,
    upstream: BoxStream,
    flow: FlowMetadata,
    prefix: Vec<u8>,
    protocol: &str,
) -> anyhow::Result<()> {
    let (permit, recorder) = handle.start_flow(&flow, protocol)?;
    let result = relay_with_cancellation(&handle, &recorder, client, upstream, prefix).await;
    recorder.finish(result.as_ref().err().map(|error| error.to_string()));
    drop(permit);
    result
}

async fn relay_with_cancellation(
    handle: &MitmProfileHandle,
    recorder: &Arc<FlowRecorder>,
    client: BoxStream,
    upstream: BoxStream,
    prefix: Vec<u8>,
) -> anyhow::Result<()> {
    let cancellation = handle.cancellation();
    tokio::select! {
        _ = cancellation.cancelled() => Ok(()),
        result = relay_decrypted(handle, recorder, client, upstream, prefix) => result,
    }
}

async fn relay_decrypted(
    handle: &MitmProfileHandle,
    recorder: &Arc<FlowRecorder>,
    client: BoxStream,
    upstream: BoxStream,
    prefix: Vec<u8>,
) -> anyhow::Result<()> {
    let client = super::PrefixStream::new(prefix, client);
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let request = copy_direction(
        handle.clone(),
        recorder.clone(),
        client_read,
        upstream_write,
        MitmDirection::ClientToServer,
        TrafficDirection::Request,
    );
    let response = copy_direction(
        handle.clone(),
        recorder.clone(),
        upstream_read,
        client_write,
        MitmDirection::ServerToClient,
        TrafficDirection::Response,
    );
    tokio::try_join!(request, response)?;
    Ok(())
}

async fn copy_direction<R, W>(
    handle: MitmProfileHandle,
    recorder: Arc<FlowRecorder>,
    mut reader: R,
    mut writer: W,
    direction: MitmDirection,
    rule_direction: TrafficDirection,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let rules = handle.rules(rule_direction);
    let cancellation = handle.cancellation();
    let mut replacer = StreamByteReplacer::new(&rules);
    let mut reported_modification = false;
    let mut buffer = vec![0_u8; 32 * 1024];
    loop {
        let count = tokio::select! {
            _ = cancellation.cancelled() => return Ok(()),
            result = reader.read(&mut buffer) => result?,
        };
        if count == 0 {
            let forwarded = replacer.finish(super::http1::MAX_BODY)?;
            if !forwarded.is_empty() {
                recorder.stream_chunk(direction, &[], &forwarded);
                writer.write_all(&forwarded).await?;
                writer.flush().await?;
            }
            writer.shutdown().await?;
            return Ok(());
        }
        let original = &buffer[..count];
        let forwarded = replacer.push(original, super::http1::MAX_BODY)?;
        if replacer.changed() && !reported_modification {
            reported_modification = true;
            recorder.update(|flow| {
                flow.modified = true;
                flow.modifications
                    .extend(rules.iter().map(|rule| rule.id.clone()));
            });
        }
        recorder.stream_chunk(direction, original, &forwarded);
        if !forwarded.is_empty() {
            writer.write_all(&forwarded).await?;
            writer.flush().await?;
        }
    }
}

pub(crate) fn try_apply_byte_rules(
    input: &[u8],
    rules: &[MitmModificationRule],
    limit: usize,
) -> anyhow::Result<Vec<u8>> {
    let mut output = input.to_vec();
    for rule in rules {
        match &rule.action {
            MitmModification::ReplaceText {
                pattern,
                replacement,
            } if !pattern.is_empty() => {
                output = super::http1::replace_all_checked(
                    &output,
                    pattern.as_bytes(),
                    replacement.as_bytes(),
                    limit,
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
                        super::http1::replace_all_checked(&output, &pattern, &replacement, limit)?;
                }
            }
            _ => {}
        }
    }
    Ok(output)
}

struct StreamByteReplacer {
    rules: Vec<StreamingRule>,
}

impl StreamByteReplacer {
    fn new(rules: &[MitmModificationRule]) -> Self {
        let rules = rules
            .iter()
            .filter_map(|rule| match &rule.action {
                MitmModification::ReplaceText {
                    pattern,
                    replacement,
                } if !pattern.is_empty() => Some(StreamingRule {
                    pattern: pattern.as_bytes().to_vec(),
                    replacement: replacement.as_bytes().to_vec(),
                    pending: Vec::new(),
                    changed: false,
                }),
                MitmModification::ReplaceBytes {
                    pattern_hex,
                    replacement_hex,
                } => {
                    let pattern = super::runtime::decode_hex(pattern_hex).ok()?;
                    let replacement = super::runtime::decode_hex(replacement_hex).ok()?;
                    (!pattern.is_empty()).then_some(StreamingRule {
                        pattern,
                        replacement,
                        pending: Vec::new(),
                        changed: false,
                    })
                }
                _ => None,
            })
            .collect();
        Self { rules }
    }

    fn push(&mut self, input: &[u8], limit: usize) -> anyhow::Result<Vec<u8>> {
        let mut output = input.to_vec();
        for rule in &mut self.rules {
            output = rule.push(output, false, limit)?;
        }
        Ok(output)
    }

    fn finish(&mut self, limit: usize) -> anyhow::Result<Vec<u8>> {
        let mut output = Vec::new();
        for rule in &mut self.rules {
            output = rule.push(output, true, limit)?;
        }
        Ok(output)
    }

    fn changed(&self) -> bool {
        self.rules.iter().any(|rule| rule.changed)
    }
}

struct StreamingRule {
    pattern: Vec<u8>,
    replacement: Vec<u8>,
    pending: Vec<u8>,
    changed: bool,
}

impl StreamingRule {
    fn push(&mut self, input: Vec<u8>, eof: bool, limit: usize) -> anyhow::Result<Vec<u8>> {
        let mut data = std::mem::take(&mut self.pending);
        data.extend_from_slice(&input);
        let output_len = stream_output_len(&data, &self.pattern, &self.replacement, eof, limit)?;
        let mut output = Vec::with_capacity(output_len);
        let mut offset = 0;
        while offset < data.len() {
            let remaining = &data[offset..];
            if !eof && remaining.len() < self.pattern.len() {
                self.pending.extend_from_slice(remaining);
                break;
            }
            if remaining.starts_with(&self.pattern) {
                output.extend_from_slice(&self.replacement);
                self.changed = true;
                offset += self.pattern.len();
            } else {
                output.push(data[offset]);
                offset += 1;
            }
        }
        Ok(output)
    }
}

fn stream_output_len(
    data: &[u8],
    pattern: &[u8],
    replacement: &[u8],
    eof: bool,
    limit: usize,
) -> anyhow::Result<usize> {
    let mut output_len = 0_usize;
    let mut offset = 0;
    while offset < data.len() {
        let remaining = &data[offset..];
        if !eof && remaining.len() < pattern.len() {
            break;
        }
        if remaining.starts_with(pattern) {
            output_len = output_len
                .checked_add(replacement.len())
                .ok_or_else(|| anyhow::anyhow!("stream replacement length overflow"))?;
            offset += pattern.len();
        } else {
            output_len = output_len
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("stream replacement length overflow"))?;
            offset += 1;
        }
        if output_len > limit {
            anyhow::bail!("stream replacement output exceeds {limit} bytes");
        }
    }
    Ok(output_len)
}

fn looks_like_http(prefix: &[u8]) -> bool {
    [
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "TRACE ", "CONNECT ",
    ]
    .iter()
    .any(|method| prefix.starts_with(method.as_bytes()))
}

use tokio::io::AsyncBufReadExt as _;

#[cfg(test)]
mod tests {
    use super::*;

    fn text_rule(pattern: &str, replacement: &str) -> MitmModificationRule {
        MitmModificationRule {
            id: format!("rule-{pattern}"),
            enabled: true,
            direction: TrafficDirection::Both,
            action: MitmModification::ReplaceText {
                pattern: pattern.to_owned(),
                replacement: replacement.to_owned(),
            },
        }
    }

    #[test]
    fn replacement_spans_reads_and_flushes_bounded_tail() {
        let mut replacer = StreamByteReplacer::new(&[text_rule("abcdef", "changed")]);
        let mut output = replacer.push(b"xxab", 1024).expect("bounded replacement");
        output.extend_from_slice(&replacer.push(b"cde", 1024).expect("bounded replacement"));
        assert!(output.is_empty() || output == b"xx");
        output.extend_from_slice(&replacer.push(b"fyy", 1024).expect("bounded replacement"));
        output.extend_from_slice(&replacer.finish(1024).expect("bounded flush"));
        assert_eq!(output, b"xxchangedyy");
        assert!(replacer.changed());
        assert!(replacer.rules[0].pending.len() < replacer.rules[0].pattern.len());
    }

    #[test]
    fn ordered_rules_compose_across_chunk_boundaries() {
        let mut replacer = StreamByteReplacer::new(&[text_rule("ab", "x"), text_rule("xc", "z")]);
        let mut output = replacer.push(b"a", 1024).expect("bounded replacement");
        output.extend_from_slice(&replacer.push(b"bc", 1024).expect("bounded replacement"));
        output.extend_from_slice(&replacer.finish(1024).expect("bounded flush"));
        assert_eq!(output, b"z");
    }

    #[test]
    fn binary_replacement_handles_fragmented_pattern() {
        let rule = MitmModificationRule {
            id: "binary".to_owned(),
            enabled: true,
            direction: TrafficDirection::Both,
            action: MitmModification::ReplaceBytes {
                pattern_hex: "00ff10".to_owned(),
                replacement_hex: "dead".to_owned(),
            },
        };
        let mut replacer = StreamByteReplacer::new(&[rule]);
        let mut output = replacer
            .push(&[0, 0xff], 1024)
            .expect("bounded replacement");
        output.extend_from_slice(
            &replacer
                .push(&[0x10, 1], 1024)
                .expect("bounded replacement"),
        );
        output.extend_from_slice(&replacer.finish(1024).expect("bounded flush"));
        assert_eq!(output, [0xde, 0xad, 1]);
    }

    #[test]
    fn replacement_expansion_is_rejected_before_allocation() {
        assert!(crate::mitm::http1::replace_all_checked(b"aaaa", b"a", b"aaaaaaaa", 15).is_err());
        let mut replacer = StreamByteReplacer::new(&[text_rule("aa", "aaaaaa")]);
        assert!(replacer.push(b"aaaa", 7).is_err());
    }
}
