use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context as _, anyhow, bail};
use futures::TryFutureExt as _;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use usque_gateway_core::{
    FlowMetadata, TargetAddress,
    config::{MitmModification, MitmModificationRule, MitmProtocol, MitmScheme, TrafficDirection},
};
use usque_gateway_identity::{MitmDirection, MitmHeader, MitmMessageKind, MitmSavedResponse};

use super::{
    FlowRecorder, MitmProfileHandle, PendingIntercept,
    runtime::{HttpRequestContext, InterceptAction, decode_hex},
};
use crate::{BoxStream, GatewayRouter};

const MAX_HEAD: usize = 64 * 1024;
pub(crate) const MAX_BODY: usize = 16 * 1024 * 1024;
const MAX_TRAILERS: usize = 16 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct HttpRequest {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) version: String,
    pub(crate) headers: Vec<MitmHeader>,
    pub(crate) body: Vec<u8>,
    pub(crate) trailers: Vec<MitmHeader>,
}

#[derive(Clone, Debug)]
pub(crate) struct HttpResponse {
    pub(crate) version: String,
    pub(crate) status: u16,
    pub(crate) reason: String,
    pub(crate) headers: Vec<MitmHeader>,
    pub(crate) body: Vec<u8>,
    pub(crate) trailers: Vec<MitmHeader>,
}

pub(crate) async fn serve(
    handle: MitmProfileHandle,
    client: BoxStream,
    mut flow: FlowMetadata,
    prefix: Vec<u8>,
    scheme: MitmScheme,
    router: GatewayRouter,
    mut upstream: Option<BoxStream>,
) -> anyhow::Result<()> {
    router
        .authorize(&flow)
        .await
        .map_err(|error| anyhow!(error))?;
    let (permit, recorder) = handle.start_flow(&flow, "http1")?;
    let cancellation = handle.cancellation();
    let result = tokio::select! {
        _ = cancellation.cancelled() => Ok(()),
        result = serve_inner(
            &handle,
            client,
            &mut flow,
            prefix,
            scheme,
            &router,
            &mut upstream,
            &recorder,
        ) => result,
    };
    recorder.finish(result.as_ref().err().map(|error| error.to_string()));
    drop(permit);
    result
}

#[allow(clippy::too_many_arguments)]
async fn serve_inner(
    handle: &MitmProfileHandle,
    client: BoxStream,
    flow: &mut FlowMetadata,
    prefix: Vec<u8>,
    scheme: MitmScheme,
    router: &GatewayRouter,
    upstream_slot: &mut Option<BoxStream>,
    recorder: &Arc<FlowRecorder>,
) -> anyhow::Result<()> {
    let mut client = BufReader::new(super::PrefixStream::new(prefix, client));
    let connection_url = RequestUrl::for_flow(flow, scheme);
    let mut authorized_url = Some(connection_url.clone());
    let initial_upstream = upstream_slot.take();
    let mut origin = initial_upstream.map(BufReader::new);
    let mut origin_url = origin.as_ref().map(|_| connection_url.clone());
    let saved_body = handle.saved_response_requires_body().await?;
    let full_request = handle.interactive().is_some()
        || super::content::has_body_rules(&handle.rules(TrafficDirection::Request))
        || saved_body;
    let full_response = handle.interactive().is_some()
        || super::content::has_body_rules(&handle.rules(TrafficDirection::Response));
    loop {
        let request_head = tokio::time::timeout(
            handle.timeouts().handshake,
            read_head(&mut client, MAX_HEAD),
        )
        .await
        .map_err(|_| anyhow!("HTTP request header read timed out"))??;
        let Some(request_head) = request_head else {
            return Ok(());
        };
        let mut request = parse_request_head(request_head)?;
        let original_url = RequestUrl::parse(&request, scheme)?;
        let request_flow = flow_for_authority(flow, &connection_url, &original_url);
        let authorized = authorized_url
            .as_mut()
            .ok_or_else(|| anyhow!("request authority state unavailable"))?;
        original_url.record(recorder, &request.method);
        ensure_authority_authorized(router, flow, &connection_url, &original_url, authorized)
            .await?;
        let path = request_path(&request.target)?;
        if !handle.matches_http(
            &request_flow,
            MitmProtocol::Http1,
            &request.method,
            path.as_ref(),
        ) {
            bail!(
                "HTTP message does not match the selected MITM profile after connection classification"
            );
        }
        let framing = framing(&request.headers, true, &request.version)?;
        if has_expect_continue(&request.headers) && framing.body_expected {
            client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
            client.flush().await?;
        }
        let stream_request = !full_request && framing.body_expected;
        if !stream_request {
            (request.body, request.trailers) =
                read_body(&mut client, &framing, handle.timeouts().body).await?;
        }
        let mut original_request = request.clone();
        let request_context = request_context(&request, scheme, &request_flow)?;
        let saved = handle.saved_response(&request_context).await?;
        let mut replayed = false;
        let mut response_stream = None;
        let mut response = if let Some((saved, apply_modifications)) = saved {
            if stream_request {
                let captured = transfer_body(
                    &mut client,
                    tokio::io::sink(),
                    &framing,
                    handle.capture_config().max_body_bytes,
                    handle.timeouts().body,
                )
                .await?;
                original_request.body = captured.data.clone();
                request.body = captured.data;
                recorder.update(|flow| flow.truncated |= captured.truncated);
            }
            record_request(recorder, &original_request, &request);
            replayed = true;
            recorder.update(|flow| flow.replayed = true);
            let mut response = response_from_saved(saved);
            if apply_modifications {
                apply_response_rules(
                    &mut response,
                    &handle.rules(TrafficDirection::Response),
                    recorder,
                )?;
            }
            response
        } else {
            apply_request_rules(
                &mut request,
                &handle.rules(TrafficDirection::Request),
                recorder,
            )?;
            let forwarded_url = RequestUrl::parse(&request, scheme)?;
            forwarded_url.record(recorder, &request.method);
            ensure_authority_authorized(router, flow, &connection_url, &forwarded_url, authorized)
                .await?;
            if origin_url
                .as_ref()
                .is_none_or(|current| !current.same_authority(&forwarded_url))
            {
                origin = None;
                origin_url = None;
            }
            match intercept_message(
                handle,
                recorder,
                MitmDirection::ClientToServer,
                None,
                Some(request.target.clone()),
                None,
                &mut request.headers,
                &mut request.body,
                Some(&mut request.method),
                Some(&mut request.target),
                None,
            )
            .await?
            {
                InterceptOutcome::Continue => {
                    let edited_url = RequestUrl::parse(&request, scheme)?;
                    edited_url.record(recorder, &request.method);
                    ensure_authority_authorized(
                        router,
                        flow,
                        &connection_url,
                        &edited_url,
                        authorized,
                    )
                    .await?;
                    if origin_url
                        .as_ref()
                        .is_none_or(|current| !current.same_authority(&edited_url))
                    {
                        origin = None;
                        origin_url = None;
                    }
                    if origin.is_none() {
                        let connected = connect_authority(
                            handle,
                            router,
                            flow,
                            &connection_url,
                            &edited_url,
                            recorder,
                        )
                        .await
                        .map_err(|error| {
                            anyhow!(
                                "connect to authority {}: {error}",
                                edited_url.absolute_url()
                            )
                        })?;
                        origin = Some(BufReader::new(connected));
                        origin_url = Some(edited_url.clone());
                    }
                    if header_contains(&original_request.headers, "upgrade", "websocket") {
                        super::websocket::strip_permessage_deflate(&mut request.headers);
                    }
                    let origin = origin
                        .as_mut()
                        .ok_or_else(|| anyhow!("origin unavailable"))?;
                    if stream_request {
                        tokio::time::timeout(
                            handle.timeouts().body,
                            write_request_head(
                                origin.get_mut(),
                                &request,
                                framing.length,
                                framing.chunked,
                            ),
                        )
                        .await
                        .map_err(|_| anyhow!("HTTP upstream request head write timed out"))??;
                        origin.flush().await?;
                        let captured = transfer_body(
                            &mut client,
                            origin.get_mut(),
                            &framing,
                            handle.capture_config().max_body_bytes,
                            handle.timeouts().body,
                        )
                        .await?;
                        original_request.body = captured.data.clone();
                        request.body = captured.data;
                        recorder.update(|flow| flow.truncated |= captured.truncated);
                    } else {
                        tokio::time::timeout(
                            handle.timeouts().body,
                            write_request(origin.get_mut(), &request).map_err(|error| {
                                anyhow!("write request for {}: {error}", edited_url.absolute_url())
                            }),
                        )
                        .await
                        .map_err(|_| anyhow!("HTTP upstream request write timed out"))??;
                    }
                    origin.flush().await.map_err(|error| {
                        anyhow!("flush request for {}: {error}", edited_url.absolute_url())
                    })?;
                    record_request(recorder, &original_request, &request);
                    let (response, response_framing) = read_response(
                        origin,
                        &request.method,
                        handle.timeouts().handshake,
                        handle.timeouts().body,
                        !full_response,
                        client.get_mut(),
                    )
                    .await
                    .map_err(|error| {
                        anyhow!("read response for {}: {error}", edited_url.absolute_url())
                    })?;
                    response_stream = response_framing;
                    response
                }
                InterceptOutcome::Drop => bail!("request dropped by interactive interception"),
                InterceptOutcome::Replace(saved) => {
                    let edited_url = RequestUrl::parse(&request, scheme)?;
                    edited_url.record(recorder, &request.method);
                    ensure_authority_authorized(
                        router,
                        flow,
                        &connection_url,
                        &edited_url,
                        authorized,
                    )
                    .await?;
                    record_request(recorder, &original_request, &request);
                    replayed = true;
                    recorder.update(|flow| flow.replayed = true);
                    response_from_saved(*saved)
                }
            }
        };
        let mut original_response = response.clone();
        if !replayed {
            apply_response_rules(
                &mut response,
                &handle.rules(TrafficDirection::Response),
                recorder,
            )?;
        }
        match intercept_message(
            handle,
            recorder,
            MitmDirection::ServerToClient,
            None,
            Some(original_request.target.clone()),
            Some(response.status),
            &mut response.headers,
            &mut response.body,
            None,
            None,
            Some(&mut response.status),
        )
        .await?
        {
            InterceptOutcome::Continue => {}
            InterceptOutcome::Drop => bail!("response dropped by interactive interception"),
            InterceptOutcome::Replace(saved) => {
                recorder.update(|flow| flow.replayed = true);
                response = response_from_saved(*saved);
            }
        }
        if original_response.status == 101
            && header_contains(&original_request.headers, "upgrade", "websocket")
        {
            super::websocket::strip_permessage_deflate(&mut response.headers);
        }
        let effective_framing = response_framing(&response, &request.method)?;
        let original_response_eof = response_stream.as_ref().is_some_and(|framing| framing.eof);
        if !effective_framing.body_expected && !effective_framing.eof {
            if let Some(original_framing) = response_stream.take() {
                let origin = origin
                    .as_mut()
                    .ok_or_else(|| anyhow!("bodyless response has no origin to drain"))?;
                transfer_body(
                    origin,
                    tokio::io::sink(),
                    &original_framing,
                    0,
                    handle.timeouts().body,
                )
                .await?;
            }
            response.body.clear();
            response.trailers.clear();
        }
        let upgrade = response.status == 101
            && header_contains(&original_request.headers, "upgrade", "websocket");
        let generic_upgrade = response.status == 101;
        let request_close = !keep_alive_request(&original_request);
        let response_close = original_response_eof || !keep_alive_response(&original_response);
        if let Some(framing) = response_stream {
            tokio::time::timeout(
                handle.timeouts().body,
                write_response_stream_head(client.get_mut(), &response, &framing),
            )
            .await
            .map_err(|_| anyhow!("HTTP client response head write timed out"))??;
            client.flush().await?;
            let origin = origin
                .as_mut()
                .ok_or_else(|| anyhow!("streaming response has no origin"))?;
            let captured = transfer_body(
                origin,
                client.get_mut(),
                &framing,
                handle.capture_config().max_body_bytes,
                handle.timeouts().body,
            )
            .await
            .map_err(|error| {
                anyhow!(
                    "transfer response for {}: {error}",
                    original_url.absolute_url()
                )
            })?;
            original_response.body = captured.data.clone();
            response.body = captured.data;
            recorder.update(|flow| flow.truncated |= captured.truncated);
        } else {
            tokio::time::timeout(
                handle.timeouts().body,
                write_response(
                    client.get_mut(),
                    &response,
                    original_request.method.eq_ignore_ascii_case("HEAD"),
                ),
            )
            .await
            .map_err(|_| anyhow!("HTTP client response write timed out"))??;
            client.flush().await?;
        }
        record_response(recorder, &original_response, &response);
        if upgrade || generic_upgrade {
            let Some(origin) = origin else {
                bail!("upgraded response has no origin connection");
            };
            let client_prefix = client.buffer().to_vec();
            let origin_prefix = origin.buffer().to_vec();
            let client =
                super::PrefixStream::new(client_prefix, Box::new(client.into_inner()) as BoxStream);
            let origin = super::PrefixStream::new(origin_prefix, origin.into_inner());
            if upgrade {
                super::websocket::relay(
                    handle.clone(),
                    recorder.clone(),
                    Box::new(client),
                    Box::new(origin),
                    flow,
                    &original_request.method,
                    &original_request.target,
                )
                .await?;
            } else {
                let mut client = Box::new(client) as BoxStream;
                let mut origin = Box::new(origin) as BoxStream;
                tokio::io::copy_bidirectional(&mut client, &mut origin).await?;
            }
            return Ok(());
        }
        if request_close
            || response_close
            || matches!(original_response.version.as_str(), "HTTP/1.0")
                && !header_contains(&original_response.headers, "connection", "keep-alive")
        {
            return Ok(());
        }
    }
}

async fn read_response(
    origin: &mut BufReader<BoxStream>,
    request_method: &str,
    header_timeout: std::time::Duration,
    body_timeout: std::time::Duration,
    stream_body: bool,
    client: &mut super::PrefixStream,
) -> anyhow::Result<(HttpResponse, Option<Framing>)> {
    loop {
        let head = tokio::time::timeout(header_timeout, read_head(origin, MAX_HEAD))
            .await
            .map_err(|_| anyhow!("HTTP response header read timed out"))??
            .ok_or_else(|| anyhow!("origin closed before response headers"))?;
        let response = parse_response_head(head.clone())?;
        if (100..200).contains(&response.status) && response.status != 101 {
            client.write_all(&head).await?;
            client.write_all(b"\r\n").await?;
            client.flush().await?;
            continue;
        }
        let framing = response_framing(&response, request_method)?;
        if stream_body && (framing.body_expected || framing.eof) {
            return Ok((response, Some(framing)));
        }
        let mut response = response;
        (response.body, response.trailers) = read_body(origin, &framing, body_timeout).await?;
        return Ok((response, None));
    }
}

pub(crate) fn request_context(
    request: &HttpRequest,
    scheme: MitmScheme,
    flow: &FlowMetadata,
) -> anyhow::Result<HttpRequestContext> {
    let parsed_url = RequestUrl::parse(request, scheme)?;
    Ok(HttpRequestContext {
        method: request.method.to_ascii_uppercase(),
        scheme,
        authority: parsed_url.host.clone(),
        port: parsed_url.port,
        path: parsed_url.path.clone(),
        query: parsed_url.query.clone(),
        body: request.body.clone(),
        client: flow.client,
        source_mac: flow.source_mac.clone(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RequestUrl {
    secure: bool,
    host: String,
    port: u16,
    path: String,
    query: Option<String>,
}

impl RequestUrl {
    fn parse(request: &HttpRequest, scheme: MitmScheme) -> anyhow::Result<Self> {
        let host = request_host(request)?;
        let (host, port) = authority_parts(
            &host,
            match scheme {
                MitmScheme::Http => 80,
                MitmScheme::Https => 443,
            },
        )?;
        let target = if request.target.starts_with('/') {
            request.target.clone()
        } else {
            request
                .target
                .parse::<http::Uri>()
                .ok()
                .and_then(|uri| uri.path_and_query().map(|path| path.as_str().to_owned()))
                .unwrap_or_else(|| "/".to_owned())
        };
        let parsed = target
            .parse::<http::uri::PathAndQuery>()
            .map_err(|_| anyhow!("invalid HTTP request path"))?;
        Ok(Self {
            secure: matches!(scheme, MitmScheme::Https),
            host,
            port,
            path: parsed.path().to_owned(),
            query: parsed.query().map(str::to_owned),
        })
    }

    fn for_flow(flow: &FlowMetadata, scheme: MitmScheme) -> Self {
        let host = flow.tls_sni.clone().unwrap_or_else(|| flow.target.host());
        Self {
            secure: matches!(scheme, MitmScheme::Https),
            host: canonical_authority_host(&host)
                .unwrap_or_else(|_| host.trim_end_matches('.').to_ascii_lowercase()),
            port: flow.target.port(),
            path: "/".to_owned(),
            query: None,
        }
    }

    fn same_authority(&self, other: &Self) -> bool {
        self.secure == other.secure && self.host == other.host && self.port == other.port
    }

    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == if self.secure { 443 } else { 80 } {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    fn absolute_url(&self) -> String {
        let query = self
            .query
            .as_deref()
            .map(redact_query)
            .map(|query| format!("?{query}"))
            .unwrap_or_default();
        format!(
            "{}://{}{}{}",
            if self.secure { "https" } else { "http" },
            self.authority(),
            self.path,
            query
        )
    }

    fn record(&self, recorder: &FlowRecorder, method: &str) {
        let url = self.absolute_url();
        recorder.update(|flow| {
            flow.host = Some(self.host.clone());
            flow.url = Some(url);
            flow.method = Some(method.to_ascii_uppercase());
            flow.api_path = Some(self.path.clone());
            flow.query = self.query.as_deref().map(redact_query);
        });
    }
}

fn flow_for_authority(
    flow: &FlowMetadata,
    initial: &RequestUrl,
    target: &RequestUrl,
) -> FlowMetadata {
    if target.same_authority(initial) {
        return flow.clone();
    }
    let mut changed = flow.clone();
    changed.id = uuid::Uuid::new_v4();
    changed.application = None;
    changed.tls_sni = None;
    changed.target = if let Ok(ip) = target.host.parse() {
        TargetAddress::Ip(SocketAddr::new(ip, target.port))
    } else {
        TargetAddress::Domain {
            host: target.host.clone(),
            port: target.port,
        }
    };
    changed.application = usque_gateway_core::classification::domain_application(&target.host);
    changed
}

async fn ensure_authority_authorized(
    router: &GatewayRouter,
    flow: &FlowMetadata,
    initial: &RequestUrl,
    target: &RequestUrl,
    authorized: &mut RequestUrl,
) -> anyhow::Result<()> {
    if authorized.same_authority(target) {
        return Ok(());
    }
    let request_flow = flow_for_authority(flow, initial, target);
    router
        .authorize(&request_flow)
        .await
        .map_err(|error| anyhow!(error))?;
    *authorized = target.clone();
    Ok(())
}

async fn connect_authority(
    handle: &MitmProfileHandle,
    router: &GatewayRouter,
    flow: &FlowMetadata,
    initial: &RequestUrl,
    target: &RequestUrl,
    recorder: &FlowRecorder,
) -> anyhow::Result<BoxStream> {
    let request_flow = flow_for_authority(flow, initial, target);
    let connected = router
        .connect(&request_flow)
        .await
        .map_err(|error| anyhow!(error))?;
    if !target.secure {
        return Ok(connected);
    }
    let host = if target.same_authority(initial) {
        flow.tls_sni.clone().unwrap_or_else(|| target.host.clone())
    } else {
        target.host.clone()
    };
    let upstream = handle
        .connect_tls_with_alpn(connected, &host, vec![b"http/1.1".to_vec()])
        .await?;
    if super::tls::upstream_alpn(&upstream).as_deref() == Some("h2") {
        bail!("upstream selected HTTP/2 for an HTTP/1 client flow");
    }
    let metadata = super::tls::upstream_metadata(&upstream);
    recorder.update(|record| record.tls = metadata);
    Ok(Box::new(upstream) as BoxStream)
}

fn redact_query(query: &str) -> String {
    query
        .split('&')
        .map(|pair| {
            let (key, _) = pair.split_once('=').unwrap_or((pair, ""));
            if sensitive_query_key(key) {
                format!("{key}=REDACTED")
            } else {
                pair.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn sensitive_query_key(key: &str) -> bool {
    let key = percent_decode(key.as_bytes()).to_ascii_lowercase();
    matches!(
        key.as_str(),
        "access_token"
            | "api_key"
            | "apikey"
            | "auth"
            | "authorization"
            | "code"
            | "credential"
            | "credentials"
            | "id_token"
            | "jwt"
            | "key"
            | "passwd"
            | "password"
            | "refresh_token"
            | "secret"
            | "session"
            | "session_id"
            | "sig"
            | "signature"
            | "token"
    ) || key.ends_with("_token")
        || key.ends_with("_secret")
        || key.ends_with("_password")
        || key.ends_with("_signature")
}

fn percent_decode(input: &[u8]) -> String {
    let mut output = Vec::with_capacity(input.len());
    let mut offset = 0;
    while offset < input.len() {
        if input[offset] == b'%'
            && offset + 2 < input.len()
            && let (Some(high), Some(low)) = (
                char::from(input[offset + 1]).to_digit(16),
                char::from(input[offset + 2]).to_digit(16),
            )
        {
            output.push((high * 16 + low) as u8);
            offset += 3;
        } else {
            output.push(input[offset]);
            offset += 1;
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn redact_target(target: &str) -> String {
    let Some((prefix, query)) = target.split_once('?') else {
        return target.to_owned();
    };
    format!("{prefix}?{}", redact_query(query))
}

fn authority_parts(authority: &str, default_port: u16) -> anyhow::Result<(String, u16)> {
    let authority = authority
        .parse::<http::uri::Authority>()
        .map_err(|_| anyhow!("invalid HTTP authority"))?;
    Ok((
        canonical_authority_host(authority.host())?,
        authority.port_u16().unwrap_or(default_port),
    ))
}

fn canonical_authority_host(host: &str) -> anyhow::Result<String> {
    super::tls::canonical_host(host)
}

pub(crate) fn response_from_saved(saved: MitmSavedResponse) -> HttpResponse {
    HttpResponse {
        version: "HTTP/1.1".to_owned(),
        status: saved.status,
        reason: reason_phrase(saved.status).to_owned(),
        headers: saved.headers,
        body: saved.body,
        trailers: Vec::new(),
    }
}

pub(crate) fn apply_request_rules(
    request: &mut HttpRequest,
    rules: &[MitmModificationRule],
    recorder: &FlowRecorder,
) -> anyhow::Result<()> {
    if super::content::has_body_rules(rules) {
        super::content::decode_body(&mut request.headers, &mut request.body)?;
    }
    apply_request_rules_decoded(request, rules, recorder)?;
    Ok(())
}

fn apply_request_rules_decoded(
    request: &mut HttpRequest,
    rules: &[MitmModificationRule],
    recorder: &FlowRecorder,
) -> anyhow::Result<()> {
    for rule in rules {
        match &rule.action {
            MitmModification::SetHeader { name, value } => {
                set_header(&mut request.headers, name, value)
            }
            MitmModification::RemoveHeader { name } => remove_header(&mut request.headers, name),
            MitmModification::SetMethod { method } => request.method = method.clone(),
            MitmModification::SetUrl { url } => {
                request.target = match url.query() {
                    Some(query) => format!("{}?{query}", url.path()),
                    None => url.path().to_owned(),
                };
                if let Some(host) = url.host_str() {
                    let host = match url.port() {
                        Some(port) => format!("{host}:{port}"),
                        None => host.to_owned(),
                    };
                    set_header(&mut request.headers, "host", &host);
                }
            }
            MitmModification::SetBody { value } => request.body = value.as_bytes().to_vec(),
            MitmModification::SetBodyBytes { value_hex } => {
                if let Ok(body) = decode_hex(value_hex) {
                    request.body = body;
                }
            }
            MitmModification::ReplaceText {
                pattern,
                replacement,
            } => {
                request.body = replace_all_checked(
                    &request.body,
                    pattern.as_bytes(),
                    replacement.as_bytes(),
                    MAX_BODY,
                )?;
            }
            MitmModification::ReplaceBytes {
                pattern_hex,
                replacement_hex,
            } => {
                if let (Ok(pattern), Ok(replacement)) =
                    (decode_hex(pattern_hex), decode_hex(replacement_hex))
                    && !pattern.is_empty()
                {
                    request.body =
                        replace_all_checked(&request.body, &pattern, &replacement, MAX_BODY)?;
                }
            }
            MitmModification::SetStatus { .. } => {}
        }
        recorder.update(|flow| {
            flow.modified = true;
            if !flow.modifications.contains(&rule.id) {
                flow.modifications.push(rule.id.clone());
            }
        });
    }
    Ok(())
}

pub(crate) fn apply_response_rules(
    response: &mut HttpResponse,
    rules: &[MitmModificationRule],
    recorder: &FlowRecorder,
) -> anyhow::Result<()> {
    if super::content::has_body_rules(rules) {
        super::content::decode_body(&mut response.headers, &mut response.body)?;
    }
    apply_response_rules_decoded(response, rules, recorder)?;
    Ok(())
}

fn apply_response_rules_decoded(
    response: &mut HttpResponse,
    rules: &[MitmModificationRule],
    recorder: &FlowRecorder,
) -> anyhow::Result<()> {
    for rule in rules {
        match &rule.action {
            MitmModification::SetHeader { name, value } => {
                set_header(&mut response.headers, name, value)
            }
            MitmModification::RemoveHeader { name } => remove_header(&mut response.headers, name),
            MitmModification::SetStatus { status } => {
                response.status = *status;
                response.reason = reason_phrase(*status).to_owned();
            }
            MitmModification::SetBody { value } => response.body = value.as_bytes().to_vec(),
            MitmModification::SetBodyBytes { value_hex } => {
                if let Ok(body) = decode_hex(value_hex) {
                    response.body = body;
                }
            }
            MitmModification::ReplaceText {
                pattern,
                replacement,
            } => {
                response.body = replace_all_checked(
                    &response.body,
                    pattern.as_bytes(),
                    replacement.as_bytes(),
                    MAX_BODY,
                )?;
            }
            MitmModification::ReplaceBytes {
                pattern_hex,
                replacement_hex,
            } => {
                if let (Ok(pattern), Ok(replacement)) =
                    (decode_hex(pattern_hex), decode_hex(replacement_hex))
                    && !pattern.is_empty()
                {
                    response.body =
                        replace_all_checked(&response.body, &pattern, &replacement, MAX_BODY)?;
                }
            }
            MitmModification::SetMethod { .. } | MitmModification::SetUrl { .. } => {}
        }
        recorder.update(|flow| {
            flow.modified = true;
            if !flow.modifications.contains(&rule.id) {
                flow.modifications.push(rule.id.clone());
            }
        });
    }
    Ok(())
}

pub(crate) enum InterceptOutcome {
    Continue,
    Drop,
    Replace(Box<MitmSavedResponse>),
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn intercept_message(
    handle: &MitmProfileHandle,
    recorder: &FlowRecorder,
    direction: MitmDirection,
    sequence: Option<u64>,
    url: Option<String>,
    status: Option<u16>,
    headers: &mut Vec<MitmHeader>,
    body: &mut Vec<u8>,
    mut method: Option<&mut String>,
    mut request_target: Option<&mut String>,
    mut response_status: Option<&mut u16>,
) -> anyhow::Result<InterceptOutcome> {
    let Some(config) = handle.interactive() else {
        return Ok(InterceptOutcome::Continue);
    };
    let pending = PendingIntercept {
        token: uuid::Uuid::new_v4().to_string(),
        flow_id: recorder.id(),
        sequence: sequence.unwrap_or(0),
        direction,
        method: method.as_ref().map(|value| (*value).clone()),
        url,
        status,
        headers: headers.clone(),
        body: body.clone(),
        expires_at: super::now()
            + config
                .timeout_seconds
                .unwrap_or(handle.timeouts().intercept.as_secs()),
    };
    match handle.intercept(config, pending).await {
        InterceptAction::Continue => Ok(InterceptOutcome::Continue),
        InterceptAction::Drop => Ok(InterceptOutcome::Drop),
        InterceptAction::SavedResponse { saved_response_id } => {
            let saved = handle
                .saved_response_by_id(&saved_response_id)
                .await?
                .ok_or_else(|| anyhow!("selected saved response is unavailable"))?;
            Ok(InterceptOutcome::Replace(Box::new(saved)))
        }
        InterceptAction::Edit { edit } => {
            if let Some(edit_method) = edit.method {
                let method = method
                    .as_mut()
                    .ok_or_else(|| anyhow!("method edit on a non-request"))?;
                validate_method(&edit_method)?;
                **method = edit_method;
            }
            if let Some(edit_url) = edit.url {
                let target = request_target
                    .as_mut()
                    .ok_or_else(|| anyhow!("URL edit on a non-request"))?;
                let parsed = edit_url
                    .parse::<http::Uri>()
                    .map_err(|_| anyhow!("invalid edited URL"))?;
                **target = parsed
                    .path_and_query()
                    .map_or("/", |value| value.as_str())
                    .to_owned();
                if let Some(authority) = parsed.authority() {
                    set_header(headers, "host", authority.as_str());
                }
            }
            if let Some(edit_status) = edit.status {
                let status = response_status
                    .as_mut()
                    .ok_or_else(|| anyhow!("status edit on a non-response"))?;
                if !(200..=599).contains(&edit_status) {
                    bail!("invalid edited response status");
                }
                **status = edit_status;
            }
            if let Some(edit_headers) = edit.headers {
                validate_headers(&edit_headers)?;
                *headers = edit_headers;
            }
            if let Some(edit_body) = edit.body {
                if edit_body.len() > MAX_BODY {
                    bail!("edited body exceeds 16 MiB");
                }
                *body = edit_body;
            }
            recorder.update(|flow| {
                flow.modified = true;
                if !flow.modifications.iter().any(|rule| rule == "interactive") {
                    flow.modifications.push("interactive".to_owned());
                }
            });
            Ok(InterceptOutcome::Continue)
        }
    }
}

fn record_request(recorder: &FlowRecorder, original: &HttpRequest, forwarded: &HttpRequest) {
    recorder.http_message_variants(
        MitmDirection::ClientToServer,
        MitmMessageKind::HttpRequest,
        original.headers.clone(),
        forwarded.headers.clone(),
        Some(forwarded.method.clone()),
        Some(redact_target(&forwarded.target)),
        None,
        &original.body,
        &forwarded.body,
        header_value(&forwarded.headers, "content-type").map(str::to_owned),
    );
}

fn record_response(recorder: &FlowRecorder, original: &HttpResponse, forwarded: &HttpResponse) {
    recorder.http_message_variants(
        MitmDirection::ServerToClient,
        MitmMessageKind::HttpResponse,
        original.headers.clone(),
        forwarded.headers.clone(),
        None,
        None,
        Some(forwarded.status),
        &original.body,
        &forwarded.body,
        header_value(&forwarded.headers, "content-type").map(str::to_owned),
    );
}

async fn write_request(stream: &mut BoxStream, request: &HttpRequest) -> anyhow::Result<()> {
    validate_method(&request.method)?;
    let target = if request.target.starts_with('/') {
        request.target.clone()
    } else {
        let uri = request
            .target
            .parse::<http::Uri>()
            .map_err(|_| anyhow!("invalid request target"))?;
        uri.path_and_query()
            .map_or("/", |value| value.as_str())
            .to_owned()
    };
    let upgrade = header_value(&request.headers, "upgrade").map(str::to_owned);
    let mut headers = request.headers.clone();
    sanitize_forward_headers(&mut headers);
    if let Some(upgrade) = upgrade {
        set_header(&mut headers, "connection", "Upgrade");
        set_header(&mut headers, "upgrade", &upgrade);
    }
    let chunked = header_contains(&request.headers, "transfer-encoding", "chunked")
        || !request.trailers.is_empty();
    if chunked {
        set_header(&mut headers, "transfer-encoding", "chunked");
    } else {
        set_header(
            &mut headers,
            "content-length",
            &request.body.len().to_string(),
        );
    }
    let head = format!("{} {} {}\r\n", request.method, target, request.version);
    stream.write_all(head.as_bytes()).await?;
    write_headers(stream, &headers).await?;
    write_body(stream, &request.body, &request.trailers, chunked).await
}

async fn write_response<W>(
    stream: &mut W,
    response: &HttpResponse,
    head_only: bool,
) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let upgrade = (response.status == 101)
        .then(|| header_value(&response.headers, "upgrade").map(str::to_owned))
        .flatten();
    let mut headers = response.headers.clone();
    sanitize_forward_headers(&mut headers);
    if let Some(upgrade) = upgrade {
        set_header(&mut headers, "connection", "Upgrade");
        set_header(&mut headers, "upgrade", &upgrade);
    }
    let chunked = header_contains(&response.headers, "transfer-encoding", "chunked")
        || !response.trailers.is_empty();
    let bodyless = head_only
        || response.status == 204
        || response.status == 304
        || (100..200).contains(&response.status);
    if bodyless {
        if response.status == 204 || (100..200).contains(&response.status) {
            remove_header(&mut headers, "content-length");
        } else if let Some(length) = header_value(&response.headers, "content-length") {
            set_header(&mut headers, "content-length", length);
        }
    } else if chunked {
        set_header(&mut headers, "transfer-encoding", "chunked");
    } else {
        set_header(
            &mut headers,
            "content-length",
            &response.body.len().to_string(),
        );
    }
    stream
        .write_all(
            format!(
                "{} {} {}\r\n",
                response.version, response.status, response.reason
            )
            .as_bytes(),
        )
        .await?;
    write_headers(stream, &headers).await?;
    if !head_only
        && response.status != 204
        && response.status != 304
        && !(100..200).contains(&response.status)
    {
        write_body(stream, &response.body, &response.trailers, chunked).await?;
    }
    Ok(())
}

async fn write_headers<W>(stream: &mut W, headers: &[MitmHeader]) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin,
{
    for header in headers {
        stream.write_all(header.name.as_bytes()).await?;
        stream.write_all(b": ").await?;
        stream.write_all(header.value.as_bytes()).await?;
        stream.write_all(b"\r\n").await?;
    }
    stream.write_all(b"\r\n").await?;
    Ok(())
}

async fn write_body<W>(
    stream: &mut W,
    body: &[u8],
    trailers: &[MitmHeader],
    chunked: bool,
) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if !chunked {
        stream.write_all(body).await?;
        return Ok(());
    }
    if !body.is_empty() {
        stream
            .write_all(format!("{:x}\r\n", body.len()).as_bytes())
            .await?;
        stream.write_all(body).await?;
        stream.write_all(b"\r\n").await?;
    }
    stream.write_all(b"0\r\n").await?;
    for trailer in trailers {
        stream.write_all(trailer.name.as_bytes()).await?;
        stream.write_all(b": ").await?;
        stream.write_all(trailer.value.as_bytes()).await?;
        stream.write_all(b"\r\n").await?;
    }
    stream.write_all(b"\r\n").await?;
    Ok(())
}

async fn write_request_head(
    stream: &mut BoxStream,
    request: &HttpRequest,
    content_length: Option<usize>,
    chunked: bool,
) -> anyhow::Result<()> {
    validate_method(&request.method)?;
    let target = if request.target.starts_with('/') {
        request.target.clone()
    } else {
        request
            .target
            .parse::<http::Uri>()
            .map_err(|_| anyhow!("invalid request target"))?
            .path_and_query()
            .map_or("/", |value| value.as_str())
            .to_owned()
    };
    let upgrade = header_value(&request.headers, "upgrade").map(str::to_owned);
    let mut headers = request.headers.clone();
    sanitize_forward_headers(&mut headers);
    if let Some(upgrade) = upgrade {
        set_header(&mut headers, "connection", "Upgrade");
        set_header(&mut headers, "upgrade", &upgrade);
    }
    if chunked {
        set_header(&mut headers, "transfer-encoding", "chunked");
    } else {
        set_header(
            &mut headers,
            "content-length",
            &content_length.unwrap_or(0).to_string(),
        );
    }
    stream
        .write_all(format!("{} {} {}\r\n", request.method, target, request.version).as_bytes())
        .await?;
    write_headers(stream, &headers).await
}

async fn write_response_stream_head<W>(
    stream: &mut W,
    response: &HttpResponse,
    framing: &Framing,
) -> anyhow::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut headers = response.headers.clone();
    sanitize_forward_headers(&mut headers);
    if framing.chunked {
        set_header(&mut headers, "transfer-encoding", "chunked");
    } else if let Some(length) = framing.length {
        set_header(&mut headers, "content-length", &length.to_string());
    }
    stream
        .write_all(
            format!(
                "{} {} {}\r\n",
                response.version, response.status, response.reason
            )
            .as_bytes(),
        )
        .await?;
    write_headers(stream, &headers).await
}

#[derive(Default)]
struct CapturedBody {
    data: Vec<u8>,
    original_len: u64,
    truncated: bool,
}

impl CapturedBody {
    fn push(&mut self, bytes: &[u8], limit: usize) {
        self.original_len = self.original_len.saturating_add(bytes.len() as u64);
        let remaining = limit.saturating_sub(self.data.len());
        self.data
            .extend_from_slice(&bytes[..bytes.len().min(remaining)]);
        self.truncated |= self.original_len > limit as u64;
    }
}

async fn transfer_body<R, W>(
    reader: &mut R,
    mut writer: W,
    framing: &Framing,
    capture_limit: usize,
    timeout: std::time::Duration,
) -> anyhow::Result<CapturedBody>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    tokio::time::timeout(
        timeout,
        transfer_body_inner(reader, &mut writer, framing, capture_limit),
    )
    .await
    .map_err(|_| anyhow!("HTTP body transfer timed out"))?
}

async fn transfer_body_inner<R, W>(
    reader: &mut R,
    writer: &mut W,
    framing: &Framing,
    capture_limit: usize,
) -> anyhow::Result<CapturedBody>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut captured = CapturedBody::default();
    if framing.chunked {
        loop {
            let line = read_line(reader, 1024).await?;
            writer.write_all(&line).await?;
            writer.write_all(b"\r\n").await?;
            let text = std::str::from_utf8(&line)?;
            let size_text = text.split(';').next().unwrap_or_default().trim();
            if size_text.is_empty()
                || size_text.len() > 16
                || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                bail!("invalid HTTP chunk size");
            }
            let mut remaining = usize::from_str_radix(size_text, 16)?;
            if remaining == 0 {
                let trailers = read_trailers(reader).await?;
                for trailer in trailers {
                    writer.write_all(trailer.name.as_bytes()).await?;
                    writer.write_all(b": ").await?;
                    writer.write_all(trailer.value.as_bytes()).await?;
                    writer.write_all(b"\r\n").await?;
                }
                writer.write_all(b"\r\n").await?;
                return Ok(captured);
            }
            let mut buffer = [0_u8; 32 * 1024];
            while remaining != 0 {
                let read_limit = remaining.min(32 * 1024);
                let count = reader.read(&mut buffer[..read_limit]).await?;
                if count == 0 {
                    bail!("truncated HTTP chunk");
                }
                writer.write_all(&buffer[..count]).await?;
                captured.push(&buffer[..count], capture_limit);
                remaining -= count;
            }
            if reader.read_u16().await? != u16::from_be_bytes(*b"\r\n") {
                bail!("invalid HTTP chunk terminator");
            }
            writer.write_all(b"\r\n").await?;
        }
    }
    let mut remaining = framing.length;
    let mut buffer = [0_u8; 32 * 1024];
    loop {
        let count = if let Some(remaining) = &mut remaining {
            if *remaining == 0 {
                break;
            }
            let read_limit = (*remaining).min(32 * 1024);
            reader
                .read(&mut buffer[..read_limit])
                .await
                .map_err(|error| {
                    anyhow!(
                        "read response body with {} bytes remaining: {error}",
                        *remaining
                    )
                })?
        } else if framing.eof {
            reader.read(&mut buffer).await?
        } else {
            break;
        };
        if count == 0 {
            if remaining.is_some() {
                bail!("truncated Content-Length body");
            }
            break;
        }
        writer
            .write_all(&buffer[..count])
            .await
            .map_err(|error| anyhow!("write response body: {error}"))?;
        captured.push(&buffer[..count], capture_limit);
        if let Some(remaining) = &mut remaining {
            *remaining -= count;
        }
    }
    Ok(captured)
}

struct Framing {
    length: Option<usize>,
    chunked: bool,
    eof: bool,
    body_expected: bool,
}

fn framing(headers: &[MitmHeader], request: bool, version: &str) -> anyhow::Result<Framing> {
    let content_lengths = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-length"))
        .collect::<Vec<_>>();
    if content_lengths.len() > 1 {
        bail!("duplicate Content-Length headers");
    }
    let length = content_lengths
        .first()
        .map(|header| {
            if header.value.is_empty()
                || !header.value.bytes().all(|byte| byte.is_ascii_digit())
                || header.value.len() > 20
            {
                bail!("invalid Content-Length");
            }
            header
                .value
                .parse::<usize>()
                .context("Content-Length overflow")
        })
        .transpose()?;
    let transfer = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("transfer-encoding"))
        .collect::<Vec<_>>();
    if transfer.len() > 1 || !transfer.is_empty() && length.is_some() {
        bail!("ambiguous Transfer-Encoding and Content-Length framing");
    }
    let chunked = if let Some(header) = transfer.first() {
        let codings = header.value.split(',').map(str::trim).collect::<Vec<_>>();
        if version != "HTTP/1.1"
            || codings.is_empty()
            || codings
                .last()
                .is_none_or(|coding| !coding.eq_ignore_ascii_case("chunked"))
            || codings[..codings.len() - 1]
                .iter()
                .any(|coding| !coding.eq_ignore_ascii_case("identity"))
        {
            bail!("unsupported Transfer-Encoding");
        }
        true
    } else {
        false
    };
    Ok(Framing {
        length,
        chunked,
        eof: !request && length.is_none() && !chunked,
        body_expected: chunked || length.is_some_and(|length| length != 0),
    })
}

fn response_framing(response: &HttpResponse, request_method: &str) -> anyhow::Result<Framing> {
    if request_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&response.status)
        || matches!(response.status, 204 | 304)
    {
        framing(&response.headers, false, &response.version)?;
        return Ok(Framing {
            length: Some(0),
            chunked: false,
            eof: false,
            body_expected: false,
        });
    }
    framing(&response.headers, false, &response.version)
}

async fn read_body<R>(
    reader: &mut R,
    framing: &Framing,
    timeout: std::time::Duration,
) -> anyhow::Result<(Vec<u8>, Vec<MitmHeader>)>
where
    R: AsyncBufRead + Unpin,
{
    tokio::time::timeout(timeout, async {
        if framing.chunked {
            return read_chunked(reader).await;
        }
        if let Some(length) = framing.length {
            if length > MAX_BODY {
                bail!("HTTP body exceeds 16 MiB processing limit");
            }
            let mut body = vec![0_u8; length];
            reader.read_exact(&mut body).await?;
            return Ok((body, Vec::new()));
        }
        if framing.eof {
            let mut body = Vec::new();
            reader
                .take((MAX_BODY + 1) as u64)
                .read_to_end(&mut body)
                .await?;
            if body.len() > MAX_BODY {
                bail!("EOF-delimited response exceeds 16 MiB processing limit");
            }
            return Ok((body, Vec::new()));
        }
        Ok((Vec::new(), Vec::new()))
    })
    .await
    .map_err(|_| anyhow!("HTTP body read timed out"))?
}

async fn read_chunked<R>(reader: &mut R) -> anyhow::Result<(Vec<u8>, Vec<MitmHeader>)>
where
    R: AsyncBufRead + Unpin,
{
    let mut body = Vec::new();
    loop {
        let line = read_line(reader, 1024).await?;
        let line = std::str::from_utf8(&line)?;
        let size_text = line.split(';').next().unwrap_or_default().trim();
        if size_text.is_empty()
            || size_text.len() > 16
            || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("invalid HTTP chunk size");
        }
        let size = usize::from_str_radix(size_text, 16)?;
        if size == 0 {
            let trailers = read_trailers(reader).await?;
            if trailers.iter().any(|header| {
                matches!(
                    header.name.to_ascii_lowercase().as_str(),
                    "content-length" | "transfer-encoding" | "host" | "connection" | "upgrade"
                )
            }) {
                bail!("forbidden HTTP trailer field");
            }
            return Ok((body, trailers));
        }
        if body
            .len()
            .checked_add(size)
            .is_none_or(|length| length > MAX_BODY)
        {
            bail!("chunked body exceeds 16 MiB processing limit");
        }
        let mut chunk = vec![0_u8; size];
        reader.read_exact(&mut chunk).await?;
        body.extend_from_slice(&chunk);
        if reader.read_u16().await? != u16::from_be_bytes(*b"\r\n") {
            bail!("invalid HTTP chunk terminator");
        }
    }
}

async fn read_trailers<R>(reader: &mut R) -> anyhow::Result<Vec<MitmHeader>>
where
    R: AsyncBufRead + Unpin,
{
    let mut bytes = Vec::new();
    loop {
        let line = read_line(reader, MAX_TRAILERS).await?;
        if line.is_empty() {
            return parse_header_lines(&bytes);
        }
        if bytes.len() + line.len() + 2 > MAX_TRAILERS {
            bail!("HTTP trailer limit exceeded");
        }
        bytes.extend_from_slice(&line);
        bytes.extend_from_slice(b"\r\n");
    }
}

async fn read_line<R>(reader: &mut R, limit: usize) -> anyhow::Result<Vec<u8>>
where
    R: AsyncBufRead + Unpin,
{
    let mut output = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            bail!("truncated HTTP line");
        }
        if let Some(position) = available.windows(2).position(|window| window == b"\r\n") {
            if output.len() + position > limit {
                bail!("HTTP line limit exceeded");
            }
            output.extend_from_slice(&available[..position]);
            reader.consume(position + 2);
            return Ok(output);
        }
        if output.len() + available.len() > limit {
            bail!("HTTP line limit exceeded");
        }
        output.extend_from_slice(available);
        let length = available.len();
        reader.consume(length);
    }
}

async fn read_head<R>(reader: &mut R, limit: usize) -> anyhow::Result<Option<Vec<u8>>>
where
    R: AsyncBufRead + Unpin,
{
    let mut output = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if output.is_empty() {
                return Ok(None);
            }
            bail!("truncated HTTP headers");
        }
        if let Some(position) = available
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            if output.len() + position + 4 > limit {
                bail!("HTTP header limit exceeded");
            }
            output.extend_from_slice(&available[..position + 2]);
            reader.consume(position + 4);
            return Ok(Some(output));
        }
        if output.len() + available.len() > limit {
            bail!("HTTP header limit exceeded");
        }
        output.extend_from_slice(available);
        let length = available.len();
        reader.consume(length);
    }
}

pub(crate) fn validate_request_head(bytes: &[u8]) -> anyhow::Result<()> {
    parse_request_head(bytes.to_vec()).map(|_| ())
}

fn parse_request_head(bytes: Vec<u8>) -> anyhow::Result<HttpRequest> {
    let (first, headers) = parse_head(&bytes)?;
    let mut parts = first.split(' ');
    let method = parts.next().ok_or_else(|| anyhow!("missing HTTP method"))?;
    let target = parts.next().ok_or_else(|| anyhow!("missing HTTP target"))?;
    let version = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP version"))?;
    if parts.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        bail!("invalid HTTP request line");
    }
    validate_method(method)?;
    if target.is_empty() || target.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
        bail!("invalid HTTP request target");
    }
    let request = HttpRequest {
        method: method.to_owned(),
        target: target.to_owned(),
        version: version.to_owned(),
        headers,
        body: Vec::new(),
        trailers: Vec::new(),
    };
    request_host(&request)?;
    framing(&request.headers, true, &request.version)?;
    Ok(request)
}

fn parse_response_head(bytes: Vec<u8>) -> anyhow::Result<HttpResponse> {
    let (first, headers) = parse_head(&bytes)?;
    let mut parts = first.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| anyhow!("missing response version"))?;
    let status = parts
        .next()
        .ok_or_else(|| anyhow!("missing response status"))?;
    let reason = parts.next().unwrap_or_default();
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || status.len() != 3
        || !status.bytes().all(|byte| byte.is_ascii_digit())
        || reason.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0))
    {
        bail!("invalid HTTP response line");
    }
    Ok(HttpResponse {
        version: version.to_owned(),
        status: status.parse()?,
        reason: reason.to_owned(),
        headers,
        body: Vec::new(),
        trailers: Vec::new(),
    })
}

fn parse_head(bytes: &[u8]) -> anyhow::Result<(String, Vec<MitmHeader>)> {
    let end = bytes
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or_else(|| anyhow!("missing HTTP first line"))?;
    let first = std::str::from_utf8(&bytes[..end])?.to_owned();
    let headers = parse_header_lines(&bytes[end + 2..])?;
    Ok((first, headers))
}

fn parse_header_lines(mut bytes: &[u8]) -> anyhow::Result<Vec<MitmHeader>> {
    let mut headers = Vec::new();
    while !bytes.is_empty() {
        if bytes.starts_with(b"\r\n") {
            if bytes.len() != 2 {
                bail!("data after HTTP header terminator");
            }
            break;
        }
        let end = bytes
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| anyhow!("truncated HTTP header"))?;
        let line = &bytes[..end];
        if line
            .first()
            .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
        {
            bail!("obsolete folded HTTP headers are forbidden");
        }
        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or_else(|| anyhow!("header has no colon"))?;
        let name = &line[..colon];
        validate_header_name_bytes(name)?;
        let value = &line[colon + 1..];
        if value.iter().any(|byte| matches!(byte, 0 | b'\r' | b'\n')) {
            bail!("invalid HTTP header value");
        }
        let value = trim_http(value);
        headers.push(MitmHeader {
            name: std::str::from_utf8(name)?.to_owned(),
            value: String::from_utf8(value.to_vec())
                .map_err(|_| anyhow!("HTTP headers must be UTF-8"))?,
        });
        bytes = &bytes[end + 2..];
    }
    Ok(headers)
}

fn trim_http(mut value: &[u8]) -> &[u8] {
    while value
        .first()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[1..];
    }
    while value
        .last()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[..value.len() - 1];
    }
    value
}

fn request_host(request: &HttpRequest) -> anyhow::Result<String> {
    let hosts = request
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("host"))
        .collect::<Vec<_>>();
    if hosts.len() > 1 || request.version == "HTTP/1.1" && hosts.is_empty() {
        bail!("HTTP/1.1 requires exactly one Host header");
    }
    let host = hosts.first().map(|header| header.value.clone());
    if request.target.starts_with('/') {
        return host.ok_or_else(|| anyhow!("origin-form request requires Host"));
    }
    let uri = request
        .target
        .parse::<http::Uri>()
        .map_err(|_| anyhow!("invalid absolute request target"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow!("absolute request target has no authority"))?
        .to_string();
    if let Some(host) = host {
        let (left_host, left_port) = authority_parts(&authority, 80)?;
        let (right_host, right_port) = authority_parts(&host, 80)?;
        if left_host != right_host || left_port != right_port {
            bail!("absolute URI and Host authority mismatch");
        }
    }
    Ok(authority)
}

fn request_path(target: &str) -> anyhow::Result<std::borrow::Cow<'_, str>> {
    if target.starts_with('/') {
        return Ok(std::borrow::Cow::Borrowed(
            target.split('?').next().unwrap_or("/"),
        ));
    }
    let uri = target
        .parse::<http::Uri>()
        .map_err(|_| anyhow!("invalid request target"))?;
    Ok(std::borrow::Cow::Owned(uri.path().to_owned()))
}

fn validate_method(method: &str) -> anyhow::Result<()> {
    if method.is_empty() || !method.bytes().all(is_token) {
        bail!("invalid HTTP method");
    }
    Ok(())
}

fn validate_headers(headers: &[MitmHeader]) -> anyhow::Result<()> {
    for header in headers {
        validate_header_name_bytes(header.name.as_bytes())?;
        if header
            .value
            .bytes()
            .any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
        {
            bail!("invalid edited header value");
        }
    }
    Ok(())
}

fn validate_header_name_bytes(name: &[u8]) -> anyhow::Result<()> {
    if name.is_empty() || !name.iter().copied().all(is_token) {
        bail!("invalid HTTP header name");
    }
    Ok(())
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn set_header(headers: &mut Vec<MitmHeader>, name: &str, value: &str) {
    remove_header(headers, name);
    headers.push(MitmHeader {
        name: name.to_owned(),
        value: value.to_owned(),
    });
}

fn remove_header(headers: &mut Vec<MitmHeader>, name: &str) {
    headers.retain(|header| !header.name.eq_ignore_ascii_case(name));
}

pub(crate) fn header_value<'a>(headers: &'a [MitmHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.as_str())
}

fn header_contains(headers: &[MitmHeader], name: &str, token: &str) -> bool {
    headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case(name)
            && header
                .value
                .split(',')
                .any(|value| value.trim().eq_ignore_ascii_case(token))
    })
}

fn sanitize_forward_headers(headers: &mut Vec<MitmHeader>) {
    let connection_headers = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("connection"))
        .flat_map(|header| {
            header
                .value
                .split(',')
                .map(str::trim)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    headers.retain(|header| {
        !connection_headers
            .iter()
            .any(|name| header.name.eq_ignore_ascii_case(name))
            && !matches!(
                header.name.to_ascii_lowercase().as_str(),
                "connection"
                    | "proxy-connection"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "upgrade"
                    | "te"
                    | "trailer"
                    | "content-length"
                    | "proxy-authorization"
            )
    });
}

fn keep_alive_request(request: &HttpRequest) -> bool {
    !header_contains(&request.headers, "connection", "close")
        && (request.version == "HTTP/1.1"
            || header_contains(&request.headers, "connection", "keep-alive"))
}

fn keep_alive_response(response: &HttpResponse) -> bool {
    !header_contains(&response.headers, "connection", "close")
        && (response.version == "HTTP/1.1"
            || header_contains(&response.headers, "connection", "keep-alive"))
}

fn has_expect_continue(headers: &[MitmHeader]) -> bool {
    header_contains(headers, "expect", "100-continue")
}

pub(crate) fn replace_all(input: &[u8], pattern: &[u8], replacement: &[u8]) -> Vec<u8> {
    replace_all_checked(input, pattern, replacement, MAX_BODY).unwrap_or_else(|_| input.to_vec())
}

pub(crate) fn replace_all_checked(
    input: &[u8],
    pattern: &[u8],
    replacement: &[u8],
    limit: usize,
) -> anyhow::Result<Vec<u8>> {
    if pattern.is_empty() {
        return Ok(input.to_vec());
    }
    let mut matches = 0_usize;
    let mut match_offset = 0;
    while let Some(relative) = input[match_offset..]
        .windows(pattern.len())
        .position(|window| window == pattern)
    {
        matches = matches
            .checked_add(1)
            .ok_or_else(|| anyhow!("replacement count overflow"))?;
        match_offset += relative + pattern.len();
    }
    let retained = input
        .len()
        .checked_sub(
            matches
                .checked_mul(pattern.len())
                .ok_or_else(|| anyhow!("replacement length overflow"))?,
        )
        .ok_or_else(|| anyhow!("replacement length underflow"))?;
    let output_len = retained
        .checked_add(
            matches
                .checked_mul(replacement.len())
                .ok_or_else(|| anyhow!("replacement length overflow"))?,
        )
        .ok_or_else(|| anyhow!("replacement length overflow"))?;
    if output_len > limit {
        bail!("replacement output exceeds {limit} bytes");
    }
    let mut output = Vec::with_capacity(output_len);
    let mut offset = 0;
    while let Some(relative) = input[offset..]
        .windows(pattern.len())
        .position(|window| window == pattern)
    {
        let position = offset + relative;
        output.extend_from_slice(&input[offset..position]);
        output.extend_from_slice(replacement);
        offset = position + pattern.len();
    }
    output.extend_from_slice(&input[offset..]);
    Ok(output)
}

fn reason_phrase(status: u16) -> &'static str {
    http::StatusCode::from_u16(status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("Response")
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use tokio::net::{TcpListener, TcpStream};
    use usque_gateway_core::{
        RouteAction, TargetAddress,
        config::{
            FirewallConfig, MitigationConfig, MitmFilters, MitmProfile, MitmSavedResponseRule,
            NetworkObjects,
        },
    };
    use usque_gateway_firewall::{EventLog, PolicyEngine};
    use usque_gateway_identity::{IdentityStore, MitmSavedResponse, MitmSavedResponseMatcher};

    use super::*;

    #[test]
    fn rejects_ambiguous_and_duplicate_framing() {
        let headers = vec![
            MitmHeader {
                name: "Content-Length".into(),
                value: "3".into(),
            },
            MitmHeader {
                name: "Content-Length".into(),
                value: "3".into(),
            },
        ];
        assert!(framing(&headers, true, "HTTP/1.1").is_err());
        let headers = vec![
            MitmHeader {
                name: "Content-Length".into(),
                value: "3".into(),
            },
            MitmHeader {
                name: "Transfer-Encoding".into(),
                value: "chunked".into(),
            },
        ];
        assert!(framing(&headers, true, "HTTP/1.1").is_err());
    }

    #[test]
    fn strict_headers_reject_folding_and_whitespace_names() {
        assert!(parse_header_lines(b"X-Test : value\r\n\r\n").is_err());
        assert!(parse_header_lines(b" folded\r\n\r\n").is_err());
        assert_eq!(
            parse_header_lines(b"X-Test: \tvalue \t\r\n\r\n").expect("valid headers")[0].value,
            "value"
        );
    }

    #[tokio::test]
    async fn chunked_body_is_binary_safe_and_bounded() {
        let bytes = b"3\r\na\0b\r\n3;ext=yes\r\ncde\r\n0\r\nX-Check: yes\r\n\r\n";
        let mut reader = BufReader::new(&bytes[..]);
        let body = read_chunked(&mut reader).await.expect("chunked body");
        assert_eq!(body.0, b"a\0bcde");
        assert_eq!(body.1[0].name, "X-Check");
        assert_eq!(reader.buffer(), b"");
    }

    fn objects() -> NetworkObjects {
        NetworkObjects {
            ip_groups: Vec::new(),
            domain_groups: Vec::new(),
            port_groups: Vec::new(),
            region_groups: Vec::new(),
        }
    }

    fn direct_router() -> GatewayRouter {
        let firewall = FirewallConfig {
            kill_switch: true,
            default_action: RouteAction::Direct,
            default_acl_action: usque_gateway_core::config::AclAction::Allow,
            mesh_ingress_default_action: usque_gateway_core::config::AclAction::Allow,
            objects: objects(),
            rules: Vec::new(),
            log_capacity: 16,
        };
        GatewayRouter::new(
            Arc::new(PolicyEngine::new(&firewall, EventLog::new(16))),
            None,
            None,
            None,
            None,
            std::time::Duration::from_secs(2),
        )
    }

    fn profile_handle(
        modifications: Vec<MitmModificationRule>,
        saved_responses: Vec<MitmSavedResponseRule>,
    ) -> (MitmProfileHandle, Arc<IdentityStore>, std::path::PathBuf) {
        let directory =
            std::env::temp_dir().join(format!("usque-http1-mitm-{}", uuid::Uuid::new_v4()));
        let identity = IdentityStore::open(&directory).expect("open identity store");
        let profile = MitmProfile {
            id: "loopback".to_owned(),
            name: "Loopback".to_owned(),
            enabled: true,
            filters: MitmFilters::default(),
            modifications,
            capture: None,
            interactive: None,
            saved_responses,
            retention: None,
            resources: None,
            block_udp_443: false,
        };
        let settings = MitigationConfig {
            enabled: true,
            ..MitigationConfig::default()
        };
        let handle = MitmProfileHandle::new(profile, &settings, &objects(), Arc::clone(&identity))
            .expect("start profile");
        (handle, identity, directory)
    }

    async fn proxy_pair(
        handle: MitmProfileHandle,
        target: SocketAddr,
        router: GatewayRouter,
    ) -> (SocketAddr, tokio::task::JoinHandle<anyhow::Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let address = listener.local_addr().expect("proxy address");
        let task = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await?;
            let flow = FlowMetadata::new(
                usque_gateway_core::Protocol::Tcp,
                "loopback",
                peer,
                TargetAddress::Ip(target),
            );
            handle
                .serve_plain_http(Box::new(stream), flow, Vec::new(), router)
                .await
        });
        (address, task)
    }

    #[tokio::test]
    async fn loopback_rules_modify_messages_and_reframe_body() {
        let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
        let origin_address = origin.local_addr().expect("origin address");
        let origin_task = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.expect("accept origin");
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut buffer).await.expect("read request");
                assert_ne!(count, 0);
                request.extend_from_slice(&buffer[..count]);
            }
            assert!(request.windows(11).any(|window| window == b"X-Test: yes"));
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin",
                )
                .await
                .expect("write origin response");
        });
        let rules = vec![
            MitmModificationRule {
                id: "request-header".to_owned(),
                enabled: true,
                direction: TrafficDirection::Request,
                action: MitmModification::SetHeader {
                    name: "X-Test".to_owned(),
                    value: "yes".to_owned(),
                },
            },
            MitmModificationRule {
                id: "response-body".to_owned(),
                enabled: true,
                direction: TrafficDirection::Response,
                action: MitmModification::ReplaceText {
                    pattern: "origin".to_owned(),
                    replacement: "modified".to_owned(),
                },
            },
        ];
        let (handle, _, directory) = profile_handle(rules, Vec::new());
        let (proxy, task) = proxy_pair(handle.clone(), origin_address, direct_router()).await;
        let mut client = TcpStream::connect(proxy).await.expect("connect proxy");
        client
            .write_all(
                format!("GET / HTTP/1.1\r\nHost: {origin_address}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .expect("write request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read response");
        task.await.expect("proxy task").expect("proxy exchange");
        origin_task.await.expect("origin task");
        let response = String::from_utf8(response).expect("response text");
        assert!(
            response.contains("Content-Length: 8\r\n")
                || response.contains("content-length: 8\r\n")
        );
        assert!(response.ends_with("modified"));
        handle.shutdown();
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn exact_saved_response_replays_without_origin_dial() {
        let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
        let origin_address = origin.local_addr().expect("origin address");
        let hits = Arc::new(AtomicUsize::new(0));
        let origin_hits = Arc::clone(&hits);
        let origin_task = tokio::spawn(async move {
            let _ = origin.accept().await;
            origin_hits.fetch_add(1, Ordering::Relaxed);
        });
        let rule = MitmSavedResponseRule {
            id: "replay".to_owned(),
            saved_response_id: "saved".to_owned(),
            enabled: true,
            matcher: Default::default(),
            apply_response_modifications: false,
        };
        let (handle, identity, directory) = profile_handle(Vec::new(), vec![rule]);
        identity
            .put_mitm_saved_response(
                &MitmSavedResponse {
                    id: "saved".to_owned(),
                    profile_id: "loopback".to_owned(),
                    name: "Saved test".to_owned(),
                    created_at: 1,
                    updated_at: 1,
                    matcher: MitmSavedResponseMatcher {
                        method: "GET".to_owned(),
                        scheme: "http".to_owned(),
                        authority: "localhost".to_owned(),
                        port: None,
                        path: "/".to_owned(),
                        query: None,
                        client_ip: None,
                        request_body_sha256: None,
                    },
                    status: 201,
                    headers: vec![MitmHeader {
                        name: "Content-Type".to_owned(),
                        value: "text/plain".to_owned(),
                    }],
                    body: b"replayed".to_vec(),
                },
                1024,
                &handle.retention_policy(),
            )
            .expect("store saved response");
        let (proxy, task) = proxy_pair(handle.clone(), origin_address, direct_router()).await;
        let mut client = TcpStream::connect(proxy).await.expect("connect proxy");
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read replay");
        task.await.expect("proxy task").expect("replay exchange");
        assert_eq!(hits.load(Ordering::Relaxed), 0);
        assert!(response.starts_with(b"HTTP/1.1 201 Created\r\n"));
        assert!(response.ends_with(b"replayed"));
        origin_task.abort();
        handle.shutdown();
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn normalized_url_redacts_sensitive_query_values() {
        let request = HttpRequest {
            method: "GET".to_owned(),
            target: "/resource?%74oken=secret&ok=1".to_owned(),
            version: "HTTP/1.1".to_owned(),
            headers: vec![MitmHeader {
                name: "Host".to_owned(),
                value: "ExAmPlE.CoM:8443".to_owned(),
            }],
            body: Vec::new(),
            trailers: Vec::new(),
        };
        let parsed = RequestUrl::parse(&request, MitmScheme::Https).expect("parse URL");
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, 8443);
        assert_eq!(parsed.path, "/resource");
        assert_eq!(
            parsed.absolute_url(),
            "https://example.com:8443/resource?%74oken=REDACTED&ok=1"
        );
    }

    #[tokio::test]
    async fn keepalive_authority_change_dials_the_new_origin() {
        async fn origin(body: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
            let address = listener.local_addr().expect("origin address");
            let task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept origin");
                let mut request = [0_u8; 2048];
                let _ = stream.read(&mut request).await.expect("read request");
                let headers = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                    body.len()
                );
                stream
                    .write_all(headers.as_bytes())
                    .await
                    .expect("write head");
                stream.write_all(body).await.expect("write body");
                stream.shutdown().await.expect("shutdown origin");
            });
            (address, task)
        }

        let (first_address, first) = origin(b"one").await;
        let (second_address, second) = origin(b"two").await;
        let (handle, _, directory) = profile_handle(Vec::new(), Vec::new());
        let (proxy, task) = proxy_pair(handle.clone(), first_address, direct_router()).await;
        let mut client = TcpStream::connect(proxy).await.expect("connect proxy");
        let first_request = format!(
            "GET http://{first_address}/first HTTP/1.1\r\nHost: {first_address}\r\n\r\nGET http://{second_address}/second HTTP/1.1\r\nHost: {second_address}\r\nConnection: close\r\n\r\n"
        );
        client
            .write_all(first_request.as_bytes())
            .await
            .expect("write requests");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read responses");
        task.await.expect("proxy task").expect("proxy exchanges");
        first.await.expect("first origin");
        second.await.expect("second origin");
        let response = String::from_utf8(response).expect("response text");
        assert!(response.contains("one"));
        assert!(response.contains("two"));
        handle.shutdown();
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oversized_capture_only_response_streams_unchanged() {
        const BODY_LEN: usize = MAX_BODY + 32 * 1024;
        let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
        let origin_address = origin.local_addr().expect("origin address");
        let origin_task = tokio::spawn(async move {
            let (mut stream, _) = origin.accept().await.expect("accept origin");
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let count = stream.read(&mut buffer).await.expect("read request");
                assert_ne!(count, 0, "origin closed before request headers");
                request.extend_from_slice(&buffer[..count]);
            }
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {BODY_LEN}\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .expect("write response head");
            let payload = vec![0x5a_u8; 128 * 1024];
            let mut remaining = BODY_LEN;
            while remaining != 0 {
                let count = remaining.min(payload.len());
                stream
                    .write_all(&payload[..count])
                    .await
                    .expect("write body");
                remaining -= count;
            }
            stream.shutdown().await.expect("shutdown large origin");
        });
        let (handle, _, directory) = profile_handle(Vec::new(), Vec::new());
        let (proxy, task) = proxy_pair(handle.clone(), origin_address, direct_router()).await;
        let mut client = TcpStream::connect(proxy).await.expect("connect proxy");
        client
            .write_all(
                format!(
                    "GET /large HTTP/1.1\r\nHost: {origin_address}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("write request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read large response");
        task.await.expect("proxy task").expect("large exchange");
        origin_task.await.expect("origin task");
        let header_end = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("response headers")
            + 4;
        assert_eq!(response.len() - header_end, BODY_LEN);
        assert!(response[header_end..].iter().all(|byte| *byte == 0x5a));
        handle.shutdown();
        let _ = std::fs::remove_dir_all(directory);
    }
}
