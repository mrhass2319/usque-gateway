use std::{collections::HashMap, sync::Arc, time::Duration};

use anyhow::{Context as _, anyhow, bail};
use bytes::Bytes;
use futures::future::poll_fn;
use h2::{
    Reason, RecvStream, SendStream,
    client::{ResponseFuture, SendRequest},
    server::SendResponse,
};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, Uri, uri::Authority};
use tokio::{sync::Mutex, task::JoinSet};
use usque_gateway_core::{
    FlowMetadata, TargetAddress,
    config::{MitmProtocol, MitmScheme, TrafficDirection},
};
use usque_gateway_identity::{MitmDirection, MitmHeader, MitmMessageKind};

use super::{
    FlowRecorder, MitmProfileHandle,
    http1::{self, HttpRequest, HttpResponse},
};
use crate::{BoxStream, GatewayRouter};

const MAX_H2_BODY: usize = 16 * 1024 * 1024;
const H2_DATA_CHUNK: usize = 16 * 1024;
const MAX_STREAM_CAPTURE: usize = 64 * 1024;
const MAX_UPSTREAM_AUTHORITIES: usize = 64;

type SharedUpstream = Arc<Mutex<Option<SendRequest<Bytes>>>>;

#[derive(Clone, Default)]
struct UpstreamPool {
    entries: Arc<Mutex<HashMap<String, SharedUpstream>>>,
}

impl UpstreamPool {
    async fn entry(&self, key: String) -> anyhow::Result<SharedUpstream> {
        let mut entries = self.entries.lock().await;
        if let Some(entry) = entries.get(&key) {
            return Ok(Arc::clone(entry));
        }
        if entries.len() >= MAX_UPSTREAM_AUTHORITIES {
            bail!("HTTP/2 upstream authority limit reached");
        }
        let entry = SharedUpstream::default();
        entries.insert(key, Arc::clone(&entry));
        Ok(entry)
    }
}

#[derive(Clone, Copy)]
struct RequestScheme {
    value: MitmScheme,
    text: &'static str,
    default_port: u16,
}

#[derive(Clone)]
struct RequestTarget {
    scheme: RequestScheme,
    authority: String,
    host: String,
    port: u16,
    target: String,
}

impl RequestTarget {
    fn key(&self) -> String {
        format!("{}://{}:{}", self.scheme.text, self.host, self.port)
    }

    fn url(&self) -> anyhow::Result<String> {
        absolute_uri(self, &self.target).map(|uri| uri.to_string())
    }
}

pub(crate) async fn serve(
    handle: MitmProfileHandle,
    client: BoxStream,
    flow: FlowMetadata,
    router: GatewayRouter,
) -> anyhow::Result<()> {
    router
        .authorize(&flow)
        .await
        .map_err(|error| anyhow!(error))?;
    let mut builder = h2::server::Builder::new();
    builder.max_header_list_size(64 * 1024);
    builder.max_concurrent_streams(handle.max_concurrent_streams() as u32);
    let handshake = tokio::time::timeout(handle.timeouts().handshake, builder.handshake(client));
    let mut connection = tokio::select! {
        _ = handle.cancellation().cancelled_owned() => return Ok(()),
        result = handshake => result.map_err(|_| anyhow!("HTTP/2 server handshake timed out"))??,
    };
    let upstream = UpstreamPool::default();
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            _ = handle.cancellation().cancelled_owned() => break,
            accepted = connection.accept() => {
                let Some(accepted) = accepted else { break; };
                let (request, respond) = accepted?;
                let permit = match handle.acquire_stream().await {
                    Ok(permit) => permit,
                    Err(_) => {
                        let mut respond = respond;
                        respond.send_reset(Reason::REFUSED_STREAM);
                        continue;
                    }
                };
                let handle = handle.clone();
                let mut stream_flow = flow.clone();
                stream_flow.id = uuid::Uuid::new_v4();
                let router = router.clone();
                let upstream = upstream.clone();
                streams.spawn(async move {
                    let result = serve_stream(handle, stream_flow, router, upstream, request, respond).await;
                    if let Err(error) = &result {
                        tracing::warn!(error = %format!("{error:#}"), "MITM HTTP/2 stream failed");
                    }
                    drop(permit);
                    result
                });
            }
            completed = streams.join_next(), if !streams.is_empty() => {
                if let Some(Err(error)) = completed {
                    tracing::debug!(%error, "HTTP/2 stream task failed");
                }
            }
        }
    }
    streams.abort_all();
    while streams.join_next().await.is_some() {}
    Ok(())
}

async fn serve_stream(
    handle: MitmProfileHandle,
    mut flow: FlowMetadata,
    router: GatewayRouter,
    upstream: UpstreamPool,
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
) -> anyhow::Result<()> {
    let (parts, body) = request.into_parts();
    let (target, mut request) = parse_request_head(&parts)?;
    flow = flow_for_authority(&flow, &target)?;
    router
        .authorize(&flow)
        .await
        .map_err(|error| anyhow!(error))?;
    let path = request_path(&target.target)?;
    if !handle.matches_http(&flow, MitmProtocol::Http2, &request.method, path) {
        bail!("HTTP/2 stream does not match the selected profile");
    }
    let (permit, recorder) = handle.start_flow(&flow, "http2")?;
    let cancelled = handle.cancellation().clone().cancelled_owned();
    let result = tokio::select! {
        _ = cancelled => Err(anyhow!("HTTP/2 stream cancelled")),
        result = serve_stream_inner(&handle, &flow, &router, &upstream, &recorder, target, &mut request, body, &mut respond) => result,
    };
    if let Err(error) = &result {
        respond.send_reset(if handle.cancellation().is_cancelled() {
            Reason::CANCEL
        } else {
            Reason::INTERNAL_ERROR
        });
        recorder.finish(Some(error.to_string()));
    } else {
        recorder.finish(None);
    }
    drop(permit);
    handle.finish_flow();
    result
}

#[allow(clippy::too_many_arguments)]
async fn serve_stream_inner(
    handle: &MitmProfileHandle,
    flow: &FlowMetadata,
    router: &GatewayRouter,
    upstream: &UpstreamPool,
    recorder: &Arc<FlowRecorder>,
    original_target: RequestTarget,
    request: &mut HttpRequest,
    mut body: RecvStream,
    respond: &mut SendResponse<Bytes>,
) -> anyhow::Result<()> {
    let request_rules = handle.rules(TrafficDirection::Request);
    let buffer_request = handle.interactive().is_some()
        || super::content::has_body_rules(&request_rules)
        || handle.saved_response_requires_body().await?;
    if buffer_request {
        request.body = read_h2_body(&mut body, handle.timeouts().body).await?;
        request.trailers = read_h2_trailers(&mut body, handle.timeouts().body).await?;
    }
    let original_request = request.clone();
    let context = http1::request_context(request, original_target.scheme.value, flow)?;
    let saved = handle.saved_response(&context).await?;
    let mut replayed = false;

    let response = if let Some((saved, apply_modifications)) = saved {
        replayed = true;
        recorder.update(|flow| flow.replayed = true);
        let capture = if buffer_request {
            CapturePrefix::from_bytes(&request.body)
        } else {
            discard_h2_body(&mut body, handle.timeouts().body, capture_limit(handle)).await?
        };
        record_request(
            recorder,
            &original_target,
            &original_target,
            &original_request,
            &original_request,
            &capture,
            &capture,
        );
        let mut response = http1::response_from_saved(saved);
        if apply_modifications {
            http1::apply_response_rules(
                &mut response,
                &handle.rules(TrafficDirection::Response),
                recorder,
            )?;
        }
        StreamResponse::Buffered(response)
    } else {
        http1::apply_request_rules(request, &request_rules, recorder)?;
        match http1::intercept_message(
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
            http1::InterceptOutcome::Continue => {
                let forwarded_target = forwarded_target(&original_target, request)?;
                let forwarded_flow = flow_for_authority(flow, &forwarded_target)?;
                router
                    .authorize(&forwarded_flow)
                    .await
                    .map_err(|error| anyhow!(error))?;
                let end_of_stream = if buffer_request {
                    request.body.is_empty() && request.trailers.is_empty()
                } else {
                    body.is_end_stream()
                };
                let (response_future, send) = open_upstream_stream(
                    handle,
                    &forwarded_flow,
                    router,
                    upstream,
                    recorder,
                    &forwarded_target,
                    request,
                    buffer_request,
                    end_of_stream,
                )
                .await?;
                if !buffer_request {
                    return serve_streaming_exchange(
                        handle,
                        recorder,
                        respond,
                        &original_target,
                        &forwarded_target,
                        &original_request,
                        request,
                        body,
                        send,
                        response_future,
                    )
                    .await;
                }
                if !request.body.is_empty() || !request.trailers.is_empty() {
                    send_h2_body(
                        send,
                        &request.body,
                        request.trailers.clone(),
                        handle.timeouts().body,
                    )
                    .await?;
                }
                let original_capture = CapturePrefix::from_bytes(&original_request.body);
                let forwarded_capture = CapturePrefix::from_bytes(&request.body);
                record_request(
                    recorder,
                    &original_target,
                    &forwarded_target,
                    &original_request,
                    request,
                    &original_capture,
                    &forwarded_capture,
                );
                let response = tokio::time::timeout(
                    handle.timeouts().body,
                    receive_upstream_response(response_future, respond),
                )
                .await
                .map_err(|_| anyhow!("HTTP/2 upstream response timed out"))??;
                StreamResponse::Upstream(response)
            }
            http1::InterceptOutcome::Drop => {
                bail!("HTTP/2 request dropped by interactive interception")
            }
            http1::InterceptOutcome::Replace(saved) => {
                replayed = true;
                recorder.update(|flow| flow.replayed = true);
                let forwarded_target = forwarded_target(&original_target, request)?;
                let forwarded_flow = flow_for_authority(flow, &forwarded_target)?;
                router
                    .authorize(&forwarded_flow)
                    .await
                    .map_err(|error| anyhow!(error))?;
                let original_capture = CapturePrefix::from_bytes(&original_request.body);
                let forwarded_capture = CapturePrefix::from_bytes(&request.body);
                record_request(
                    recorder,
                    &original_target,
                    &forwarded_target,
                    &original_request,
                    request,
                    &original_capture,
                    &forwarded_capture,
                );
                StreamResponse::Buffered(http1::response_from_saved(*saved))
            }
        }
    };

    match response {
        StreamResponse::Buffered(response) => {
            serve_buffered_response(
                handle,
                recorder,
                respond,
                &original_request,
                response,
                replayed,
            )
            .await
        }
        StreamResponse::Upstream(response) => {
            serve_upstream_response(handle, recorder, respond, &original_request, response).await
        }
    }
}

enum StreamResponse {
    Buffered(HttpResponse),
    Upstream(Response<RecvStream>),
}

#[allow(clippy::too_many_arguments)]
async fn serve_streaming_exchange(
    handle: &MitmProfileHandle,
    recorder: &Arc<FlowRecorder>,
    respond: &mut SendResponse<Bytes>,
    original_target: &RequestTarget,
    forwarded_target: &RequestTarget,
    original_request: &HttpRequest,
    forwarded_request: &HttpRequest,
    body: RecvStream,
    send: SendStream<Bytes>,
    response: ResponseFuture,
) -> anyhow::Result<()> {
    let upload = forward_h2_body(body, send, handle.timeouts().body, capture_limit(handle));
    tokio::pin!(upload);
    enum FirstCompletion {
        Upload(CapturePrefix, Response<RecvStream>),
        Response(Response<RecvStream>),
    }
    let first = {
        let receive = receive_upstream_response(response, respond);
        tokio::pin!(receive);
        tokio::select! {
            capture = &mut upload => {
                let capture = capture?;
                let response = tokio::time::timeout(handle.timeouts().body, receive.as_mut())
                    .await
                    .map_err(|_| anyhow!("HTTP/2 upstream response timed out"))??;
                FirstCompletion::Upload(capture, response)
            }
            response = &mut receive => FirstCompletion::Response(response?),
        }
    };
    match first {
        FirstCompletion::Upload(capture, response) => {
            record_request(
                recorder,
                original_target,
                forwarded_target,
                original_request,
                forwarded_request,
                &capture,
                &capture,
            );
            serve_upstream_response(handle, recorder, respond, original_request, response).await
        }
        FirstCompletion::Response(response) => {
            let (result, capture) = tokio::join!(
                serve_upstream_response(handle, recorder, respond, original_request, response),
                &mut upload,
            );
            let capture = capture?;
            record_request(
                recorder,
                original_target,
                forwarded_target,
                original_request,
                forwarded_request,
                &capture,
                &capture,
            );
            result
        }
    }
}

async fn serve_buffered_response(
    handle: &MitmProfileHandle,
    recorder: &Arc<FlowRecorder>,
    respond: &mut SendResponse<Bytes>,
    original_request: &HttpRequest,
    mut response: HttpResponse,
    replayed: bool,
) -> anyhow::Result<()> {
    let original_response = response.clone();
    if !replayed {
        http1::apply_response_rules(
            &mut response,
            &handle.rules(TrafficDirection::Response),
            recorder,
        )?;
    }
    match http1::intercept_message(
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
        http1::InterceptOutcome::Continue => {}
        http1::InterceptOutcome::Drop => {
            bail!("HTTP/2 response dropped by interactive interception")
        }
        http1::InterceptOutcome::Replace(saved) => {
            recorder.update(|flow| flow.replayed = true);
            response = http1::response_from_saved(*saved);
        }
    }
    if !response_has_body(&original_request.method, response.status) {
        response.body.clear();
        response.trailers.clear();
    }
    let original_body = CapturePrefix::from_bytes(&original_response.body);
    let forwarded_body = CapturePrefix::from_bytes(&response.body);
    record_response(
        recorder,
        &original_response,
        &response,
        &original_body,
        &forwarded_body,
    );
    let body_length =
        response_has_body(&original_request.method, response.status).then_some(response.body.len());
    let outgoing = build_client_response(&response, &original_request.method, body_length)?;
    let end_of_stream = response.body.is_empty() && response.trailers.is_empty();
    let send = respond.send_response(outgoing, end_of_stream)?;
    if !end_of_stream {
        send_h2_body(
            send,
            &response.body,
            response.trailers,
            handle.timeouts().body,
        )
        .await?;
    }
    Ok(())
}

async fn serve_upstream_response(
    handle: &MitmProfileHandle,
    recorder: &Arc<FlowRecorder>,
    respond: &mut SendResponse<Bytes>,
    original_request: &HttpRequest,
    response: Response<RecvStream>,
) -> anyhow::Result<()> {
    let (parts, mut body) = response.into_parts();
    let mut head = HttpResponse {
        version: "HTTP/2".to_owned(),
        status: parts.status.as_u16(),
        reason: reason_phrase(parts.status.as_u16()),
        headers: identity_headers(&parts.headers)?,
        body: Vec::new(),
        trailers: Vec::new(),
    };
    let response_rules = handle.rules(TrafficDirection::Response);
    if handle.interactive().is_some() || super::content::has_body_rules(&response_rules) {
        head.body = read_h2_body(&mut body, handle.timeouts().body).await?;
        head.trailers = read_h2_trailers(&mut body, handle.timeouts().body).await?;
        return serve_buffered_response(handle, recorder, respond, original_request, head, false)
            .await;
    }

    http1::apply_response_rules(&mut head, &response_rules, recorder)?;
    let original_response = head.clone();
    let has_body = response_has_body(&original_request.method, head.status);
    let end_of_stream = !has_body || body.is_end_stream();
    let outgoing = build_client_response(&head, &original_request.method, None)?;
    let send = respond.send_response(outgoing, end_of_stream)?;
    if !has_body {
        let original_body =
            discard_h2_body(&mut body, handle.timeouts().body, capture_limit(handle)).await?;
        let forwarded_body = CapturePrefix::default();
        record_response(
            recorder,
            &original_response,
            &head,
            &original_body,
            &forwarded_body,
        );
    } else if end_of_stream {
        let capture = CapturePrefix::default();
        record_response(recorder, &original_response, &head, &capture, &capture);
    } else {
        let capture =
            forward_h2_body(body, send, handle.timeouts().body, capture_limit(handle)).await?;
        record_response(recorder, &original_response, &head, &capture, &capture);
    }
    Ok(())
}

fn response_has_body(method: &str, status: u16) -> bool {
    !method.eq_ignore_ascii_case("HEAD")
        && !(100..200).contains(&status)
        && !matches!(status, 204 | 304)
}

fn build_client_response(
    response: &HttpResponse,
    request_method: &str,
    body_length: Option<usize>,
) -> anyhow::Result<Response<()>> {
    if (100..200).contains(&response.status) {
        bail!("informational HTTP/2 response cannot be sent as final");
    }
    let has_body = response_has_body(request_method, response.status);
    let preserve_length = request_method.eq_ignore_ascii_case("HEAD") || response.status == 304;
    let mut builder = Response::builder()
        .status(response.status)
        .version(http::Version::HTTP_2);
    for header in &response.headers {
        if forbidden_h2_header(&header.name)
            || header.name.eq_ignore_ascii_case("te")
            || header.name.eq_ignore_ascii_case("content-length")
                && (body_length.is_some() || !preserve_length)
        {
            continue;
        }
        builder = builder.header(&header.name, &header.value);
    }
    if has_body && let Some(length) = body_length {
        builder = builder.header("content-length", length.to_string());
    }
    Ok(builder.body(())?)
}

async fn connect_upstream(
    handle: &MitmProfileHandle,
    flow: &FlowMetadata,
    router: &GatewayRouter,
    recorder: &Arc<FlowRecorder>,
    target: &RequestTarget,
) -> anyhow::Result<SendRequest<Bytes>> {
    let stream = router.connect(flow).await.map_err(|error| anyhow!(error))?;
    let stream: BoxStream = match target.scheme.value {
        MitmScheme::Http => stream,
        MitmScheme::Https => {
            let host = flow.tls_sni.as_deref().unwrap_or(&target.host);
            let stream = handle
                .connect_tls_with_alpn(stream, host, vec![b"h2".to_vec()])
                .await?;
            if super::tls::upstream_alpn(&stream).as_deref() != Some("h2") {
                bail!("upstream did not negotiate HTTP/2");
            }
            recorder.update(|record| {
                record.tls = super::tls::upstream_metadata(&stream);
                record.alpn = Some("h2".to_owned());
            });
            Box::new(stream)
        }
    };
    let mut builder = h2::client::Builder::new();
    builder.max_header_list_size(64 * 1024);
    let (sender, connection) = tokio::time::timeout(
        handle.timeouts().handshake,
        builder.handshake::<_, Bytes>(stream),
    )
    .await
    .map_err(|_| anyhow!("HTTP/2 upstream handshake timed out"))??;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::debug!(%error, "HTTP/2 upstream connection closed");
        }
    });
    Ok(sender)
}

#[allow(clippy::too_many_arguments)]
async fn open_upstream_stream(
    handle: &MitmProfileHandle,
    flow: &FlowMetadata,
    router: &GatewayRouter,
    pool: &UpstreamPool,
    recorder: &Arc<FlowRecorder>,
    target: &RequestTarget,
    request: &HttpRequest,
    buffered: bool,
    end_of_stream: bool,
) -> anyhow::Result<(ResponseFuture, SendStream<Bytes>)> {
    let entry = pool.entry(target.key()).await?;
    let mut guard = entry.lock().await;
    if guard.is_none() {
        *guard = Some(connect_upstream(handle, flow, router, recorder, target).await?);
    }
    let sender = guard
        .as_mut()
        .ok_or_else(|| anyhow!("HTTP/2 upstream unavailable"))?;
    let ready = tokio::time::timeout(handle.timeouts().body, sender.clone().ready()).await;
    let mut sender = match ready {
        Ok(Ok(sender)) => sender,
        Ok(Err(error)) => {
            *guard = None;
            return Err(error.into());
        }
        Err(_) => {
            *guard = None;
            bail!("HTTP/2 upstream stream readiness timed out");
        }
    };
    let outgoing = build_upstream_request(request, target, buffered.then_some(request.body.len()))?;
    let result = sender.send_request(outgoing, end_of_stream);
    drop(guard);
    match result {
        Ok(stream) => Ok(stream),
        Err(error) => {
            *entry.lock().await = None;
            Err(error.into())
        }
    }
}

async fn receive_upstream_response(
    mut response: ResponseFuture,
    respond: &mut SendResponse<Bytes>,
) -> anyhow::Result<Response<RecvStream>> {
    loop {
        match poll_fn(|context| response.poll_informational(context)).await {
            Some(Ok(informational)) => {
                respond.send_informational(build_informational_response(&informational)?)?;
            }
            Some(Err(error)) => return Err(error.into()),
            None => break,
        }
    }
    Ok(response.await?)
}

fn parse_request_head(
    parts: &http::request::Parts,
) -> anyhow::Result<(RequestTarget, HttpRequest)> {
    let scheme = match parts.uri.scheme_str() {
        Some("http") => RequestScheme {
            value: MitmScheme::Http,
            text: "http",
            default_port: 80,
        },
        Some("https") => RequestScheme {
            value: MitmScheme::Https,
            text: "https",
            default_port: 443,
        },
        Some(_) => bail!("unsupported HTTP/2 request scheme"),
        None => bail!("HTTP/2 request has no scheme"),
    };
    let hosts = parts.headers.get_all("host").iter().collect::<Vec<_>>();
    if hosts.len() > 1 {
        bail!("HTTP/2 request has multiple Host headers");
    }
    let host = hosts
        .first()
        .map(|value| value.to_str().context("non-UTF-8 Host header"))
        .transpose()?;
    let authority = parts
        .uri
        .authority()
        .map(|value| value.as_str())
        .or(host)
        .ok_or_else(|| anyhow!("HTTP/2 request has no authority"))?;
    if let Some(host) = host
        && parts.uri.authority().is_some()
        && !same_authority(authority, host, scheme.default_port)?
    {
        bail!("HTTP/2 :authority and Host mismatch");
    }
    let parsed_authority = authority
        .parse::<Authority>()
        .map_err(|_| anyhow!("invalid HTTP/2 authority"))?;
    let host_name = super::tls::canonical_host(parsed_authority.host())?;
    let port = parsed_authority.port_u16().unwrap_or(scheme.default_port);
    let target = parts
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("*")
        .to_owned();
    let target = RequestTarget {
        scheme,
        authority: parsed_authority.to_string(),
        host: host_name,
        port,
        target,
    };
    let mut headers = identity_headers(&parts.headers)?;
    if host.is_none() {
        headers.push(MitmHeader {
            name: "host".to_owned(),
            value: target.authority.clone(),
        });
    }
    Ok((
        target.clone(),
        HttpRequest {
            method: parts.method.as_str().to_owned(),
            target: target.target.clone(),
            version: "HTTP/2".to_owned(),
            headers,
            body: Vec::new(),
            trailers: Vec::new(),
        },
    ))
}

fn forwarded_target(
    original: &RequestTarget,
    request: &HttpRequest,
) -> anyhow::Result<RequestTarget> {
    let hosts = request
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("host"))
        .collect::<Vec<_>>();
    if hosts.len() > 1 {
        bail!("modified HTTP/2 request has multiple Host headers");
    }
    let authority = hosts
        .first()
        .map(|header| header.value.as_str())
        .unwrap_or(&original.authority);
    let parsed = authority
        .parse::<Authority>()
        .map_err(|_| anyhow!("invalid modified HTTP/2 authority"))?;
    let path = request
        .target
        .parse::<http::uri::PathAndQuery>()
        .map_err(|_| anyhow!("invalid modified HTTP/2 path"))?;
    Ok(RequestTarget {
        scheme: original.scheme,
        authority: parsed.to_string(),
        host: super::tls::canonical_host(parsed.host())?,
        port: parsed.port_u16().unwrap_or(original.scheme.default_port),
        target: path.to_string(),
    })
}

fn same_authority(left: &str, right: &str, default_port: u16) -> anyhow::Result<bool> {
    let left = left
        .parse::<Authority>()
        .map_err(|_| anyhow!("invalid HTTP/2 :authority"))?;
    let right = right
        .parse::<Authority>()
        .map_err(|_| anyhow!("invalid HTTP/2 Host header"))?;
    let left_host = super::tls::canonical_host(left.host())?;
    let right_host = super::tls::canonical_host(right.host())?;
    Ok(left_host == right_host
        && left.port_u16().unwrap_or(default_port) == right.port_u16().unwrap_or(default_port))
}

fn flow_for_authority(flow: &FlowMetadata, target: &RequestTarget) -> anyhow::Result<FlowMetadata> {
    let mut flow = flow.clone();
    let transparent = matches!(target.scheme.value, MitmScheme::Https)
        && flow.target.port() == target.port
        && flow.tls_sni.as_deref().is_some_and(|sni| {
            super::tls::canonical_host(sni).is_ok_and(|host| host == target.host)
        });
    if !transparent {
        flow.target = TargetAddress::Domain {
            host: target.host.clone(),
            port: target.port,
        };
        flow.tls_sni = Some(target.host.clone());
        flow.application = usque_gateway_core::classification::domain_application(&target.host);
    }
    Ok(flow)
}

fn absolute_uri(target: &RequestTarget, path: &str) -> anyhow::Result<Uri> {
    Uri::builder()
        .scheme(target.scheme.text)
        .authority(target.authority.as_str())
        .path_and_query(path)
        .build()
        .map_err(|error| anyhow!("invalid HTTP/2 request target: {error}"))
}

fn build_upstream_request(
    request: &HttpRequest,
    target: &RequestTarget,
    body_length: Option<usize>,
) -> anyhow::Result<Request<()>> {
    let uri = absolute_uri(target, &request.target)?;
    let content_length = request_content_length(&request.headers)?;
    let mut builder = Request::builder()
        .method(request.method.as_str())
        .uri(uri)
        .version(http::Version::HTTP_2);
    for header in &request.headers {
        if forbidden_h2_header(&header.name)
            || header.name.eq_ignore_ascii_case("host")
            || header.name.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        if header.name.eq_ignore_ascii_case("te")
            && !header.value.trim().eq_ignore_ascii_case("trailers")
        {
            continue;
        }
        builder = builder.header(&header.name, &header.value);
    }
    if let Some(length) = body_length {
        builder = builder.header("content-length", length.to_string());
    } else if let Some(length) = content_length {
        builder = builder.header("content-length", length);
    }
    Ok(builder.body(())?)
}

fn build_informational_response(response: &Response<()>) -> anyhow::Result<Response<()>> {
    let mut builder = Response::builder()
        .status(response.status())
        .version(http::Version::HTTP_2);
    for (name, value) in response.headers() {
        if forbidden_h2_header(name.as_str())
            || name == http::header::CONTENT_LENGTH
            || name == http::header::TE
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    Ok(builder.body(())?)
}

fn request_path(target: &str) -> anyhow::Result<&str> {
    target
        .parse::<http::uri::PathAndQuery>()
        .map_err(|_| anyhow!("invalid HTTP/2 request path"))?;
    Ok(target.split('?').next().unwrap_or("/"))
}

fn request_content_length(headers: &[MitmHeader]) -> anyhow::Result<Option<String>> {
    let values = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-length"))
        .collect::<Vec<_>>();
    if values.len() > 1 {
        bail!("duplicate HTTP/2 Content-Length headers");
    }
    values
        .first()
        .map(|header| {
            if header.value.is_empty()
                || header.value.len() > 20
                || !header.value.bytes().all(|byte| byte.is_ascii_digit())
            {
                bail!("invalid HTTP/2 Content-Length");
            }
            header
                .value
                .parse::<u64>()
                .context("HTTP/2 Content-Length overflow")?;
            Ok(header.value.clone())
        })
        .transpose()
}

#[derive(Default)]
struct CapturePrefix {
    bytes: Vec<u8>,
    total: usize,
    limit: usize,
}

impl CapturePrefix {
    fn with_limit(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            total: bytes.len(),
            limit: bytes.len(),
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.total = self.total.saturating_add(bytes.len());
        let retained_limit = self.limit.saturating_add(1);
        if self.bytes.len() < retained_limit {
            let remaining = retained_limit - self.bytes.len();
            self.bytes
                .extend_from_slice(&bytes[..bytes.len().min(remaining)]);
        }
    }
}

fn capture_limit(handle: &MitmProfileHandle) -> usize {
    handle
        .capture_config()
        .max_body_bytes
        .min(MAX_STREAM_CAPTURE)
}

async fn read_h2_body(body: &mut RecvStream, timeout: Duration) -> anyhow::Result<Vec<u8>> {
    tokio::time::timeout(timeout, async {
        let mut output = Vec::new();
        while let Some(data) = body.data().await {
            let data = data?;
            if output
                .len()
                .checked_add(data.len())
                .is_none_or(|length| length > MAX_H2_BODY)
            {
                bail!("HTTP/2 body exceeds 16 MiB processing limit");
            }
            body.flow_control().release_capacity(data.len())?;
            output.extend_from_slice(&data);
        }
        Ok(output)
    })
    .await
    .map_err(|_| anyhow!("HTTP/2 request body read timed out"))?
}

async fn read_h2_trailers(
    body: &mut RecvStream,
    timeout: Duration,
) -> anyhow::Result<Vec<MitmHeader>> {
    tokio::time::timeout(timeout, body.trailers())
        .await
        .map_err(|_| anyhow!("HTTP/2 request trailers timed out"))?
        .map(|headers| {
            headers
                .map(|headers| identity_headers(&headers))
                .transpose()
        })?
        .map(Option::unwrap_or_default)
}

async fn discard_h2_body(
    body: &mut RecvStream,
    timeout: Duration,
    capture_limit: usize,
) -> anyhow::Result<CapturePrefix> {
    tokio::time::timeout(timeout, async {
        let mut capture = CapturePrefix::with_limit(capture_limit);
        while let Some(data) = body.data().await {
            let data = data?;
            capture.push(&data);
            body.flow_control().release_capacity(data.len())?;
        }
        let _ = read_h2_trailers(body, timeout).await?;
        Ok(capture)
    })
    .await
    .map_err(|_| anyhow!("HTTP/2 request body discard timed out"))?
}

async fn forward_h2_body(
    mut body: RecvStream,
    mut send: SendStream<Bytes>,
    timeout: Duration,
    capture_limit: usize,
) -> anyhow::Result<CapturePrefix> {
    let mut capture = CapturePrefix::with_limit(capture_limit);
    if body.is_end_stream() {
        return Ok(capture);
    }
    loop {
        let Some(data) = tokio::time::timeout(timeout, body.data())
            .await
            .map_err(|_| anyhow!("HTTP/2 request body read timed out"))?
        else {
            break;
        };
        let data = data?;
        let length = data.len();
        capture.push(&data);
        tokio::time::timeout(timeout, send_bytes(&mut send, data))
            .await
            .map_err(|_| anyhow!("HTTP/2 request body write timed out"))??;
        body.flow_control().release_capacity(length)?;
    }
    let trailers = tokio::time::timeout(timeout, body.trailers())
        .await
        .map_err(|_| anyhow!("HTTP/2 request trailers timed out"))??;
    if let Some(trailers) = trailers {
        send.send_trailers(header_map(&identity_headers(&trailers)?)?)?;
    } else {
        send.send_data(Bytes::new(), true)?;
    }
    Ok(capture)
}

async fn send_h2_body(
    mut stream: SendStream<Bytes>,
    body: &[u8],
    trailers: Vec<MitmHeader>,
    timeout: Duration,
) -> anyhow::Result<()> {
    tokio::time::timeout(timeout, async {
        for chunk in body.chunks(H2_DATA_CHUNK) {
            send_bytes(&mut stream, Bytes::copy_from_slice(chunk)).await?;
        }
        if trailers.is_empty() {
            stream.send_data(Bytes::new(), true)?;
        } else {
            stream.send_trailers(header_map(&trailers)?)?;
        }
        Ok(())
    })
    .await
    .map_err(|_| anyhow!("HTTP/2 buffered body send timed out"))?
}

async fn send_bytes(stream: &mut SendStream<Bytes>, mut data: Bytes) -> anyhow::Result<()> {
    while !data.is_empty() {
        stream.reserve_capacity(data.len().min(H2_DATA_CHUNK));
        let capacity = poll_fn(|context| stream.poll_capacity(context))
            .await
            .ok_or_else(|| anyhow!("HTTP/2 stream closed while waiting for body capacity"))??;
        let length = data.len().min(capacity).min(H2_DATA_CHUNK);
        stream.send_data(data.split_to(length), false)?;
    }
    Ok(())
}

fn identity_headers(headers: &HeaderMap) -> anyhow::Result<Vec<MitmHeader>> {
    headers
        .iter()
        .map(|(name, value)| {
            Ok(MitmHeader {
                name: name.as_str().to_owned(),
                value: value
                    .to_str()
                    .context("non-UTF-8 HTTP/2 header")?
                    .to_owned(),
            })
        })
        .collect()
}

fn header_map(headers: &[MitmHeader]) -> anyhow::Result<HeaderMap> {
    let mut output = HeaderMap::new();
    for header in headers {
        if forbidden_h2_header(&header.name)
            || matches!(
                header.name.to_ascii_lowercase().as_str(),
                "content-length" | "host" | "te" | "trailer"
            )
        {
            continue;
        }
        output.append(
            HeaderName::from_bytes(header.name.as_bytes())?,
            HeaderValue::from_str(&header.value)?,
        );
    }
    Ok(output)
}

fn forbidden_h2_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection" | "proxy-connection" | "keep-alive" | "transfer-encoding" | "upgrade"
    )
}

#[allow(clippy::too_many_arguments)]
fn record_request(
    recorder: &FlowRecorder,
    original_target: &RequestTarget,
    forwarded_target: &RequestTarget,
    original: &HttpRequest,
    forwarded: &HttpRequest,
    original_body: &CapturePrefix,
    forwarded_body: &CapturePrefix,
) {
    let original_url = original_target
        .url()
        .unwrap_or_else(|_| original.target.clone());
    let forwarded_url = forwarded_target
        .url()
        .unwrap_or_else(|_| forwarded.target.clone());
    let path = request_path(&original.target)
        .unwrap_or(&original.target)
        .to_owned();
    let query = original
        .target
        .parse::<http::uri::PathAndQuery>()
        .ok()
        .and_then(|target| target.query().map(str::to_owned));
    recorder.update(|flow| {
        flow.url = Some(original_url);
        flow.api_path = Some(path);
        flow.query = query;
    });
    recorder.http_message_variants(
        MitmDirection::ClientToServer,
        MitmMessageKind::HttpRequest,
        original.headers.clone(),
        forwarded.headers.clone(),
        Some(forwarded.method.clone()),
        Some(forwarded_url),
        None,
        &original_body.bytes,
        &forwarded_body.bytes,
        http1::header_value(&forwarded.headers, "content-type").map(str::to_owned),
    );
    recorder.update(|flow| {
        flow.truncated |= forwarded_body.total > forwarded_body.bytes.len();
        flow.request_bytes = flow
            .request_bytes
            .saturating_sub(forwarded_body.bytes.len() as u64)
            .saturating_add(forwarded_body.total as u64);
    });
}

fn record_response(
    recorder: &FlowRecorder,
    original: &HttpResponse,
    forwarded: &HttpResponse,
    original_body: &CapturePrefix,
    forwarded_body: &CapturePrefix,
) {
    recorder.http_message_variants(
        MitmDirection::ServerToClient,
        MitmMessageKind::HttpResponse,
        original.headers.clone(),
        forwarded.headers.clone(),
        None,
        None,
        Some(forwarded.status),
        &original_body.bytes,
        &forwarded_body.bytes,
        http1::header_value(&forwarded.headers, "content-type").map(str::to_owned),
    );
    recorder.update(|flow| {
        flow.truncated |= forwarded_body.total > forwarded_body.bytes.len();
        flow.response_bytes = flow
            .response_bytes
            .saturating_sub(forwarded_body.bytes.len() as u64)
            .saturating_add(forwarded_body.total as u64);
    });
}

fn reason_phrase(status: u16) -> String {
    http::StatusCode::from_u16(status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("Response")
        .to_owned()
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, time::Duration};

    use tokio::{
        net::{TcpListener, TcpStream},
        task::JoinHandle,
    };
    use usque_gateway_core::{
        RouteAction,
        config::{
            FirewallConfig, MitigationConfig, MitmFilters, MitmModification, MitmModificationRule,
            MitmProfile, MitmResourceConfig, NetworkObjects,
        },
    };
    use usque_gateway_firewall::{EventLog, PolicyEngine};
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
            Duration::from_secs(2),
        )
    }

    fn profile_handle(max_concurrent_streams: usize) -> (MitmProfileHandle, std::path::PathBuf) {
        profile_handle_with_rules(max_concurrent_streams, Vec::new())
    }

    fn profile_handle_with_rules(
        max_concurrent_streams: usize,
        modifications: Vec<MitmModificationRule>,
    ) -> (MitmProfileHandle, std::path::PathBuf) {
        let directory =
            std::env::temp_dir().join(format!("usque-http2-mitm-{}", uuid::Uuid::new_v4()));
        let identity = IdentityStore::open(&directory).expect("open identity store");
        let profile = MitmProfile {
            id: "loopback-h2".to_owned(),
            name: "Loopback h2".to_owned(),
            enabled: true,
            filters: MitmFilters::default(),
            modifications,
            capture: None,
            interactive: None,
            saved_responses: Vec::new(),
            retention: None,
            resources: Some(MitmResourceConfig {
                max_concurrent_streams,
                ..MitmResourceConfig::default()
            }),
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

    async fn spawn_proxy(
        handle: MitmProfileHandle,
        target: SocketAddr,
        router: GatewayRouter,
    ) -> (SocketAddr, JoinHandle<anyhow::Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let address = listener.local_addr().expect("proxy address");
        let task = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await?;
            let flow = FlowMetadata::new(
                usque_gateway_core::Protocol::Tcp,
                "loopback-h2-test",
                peer,
                TargetAddress::Ip(target),
            );
            let result = serve(handle, Box::new(stream), flow, router).await;
            if let Err(error) = &result {
                eprintln!("h2 proxy task failed: {error:#}");
            }
            result
        });
        (address, task)
    }

    async fn read_response_body(mut body: RecvStream) -> Vec<u8> {
        let mut output = Vec::new();
        while let Some(data) = body.data().await {
            let data = data.expect("response DATA");
            body.flow_control()
                .release_capacity(data.len())
                .expect("release response capacity");
            output.extend_from_slice(&data);
        }
        output
    }

    #[tokio::test]
    async fn loopback_streams_oversized_bodies_and_isolates_authorities() {
        let first = TcpListener::bind("127.0.0.1:0").await.expect("bind first");
        let first_address = first.local_addr().expect("first address");
        let second = TcpListener::bind("127.0.0.1:0").await.expect("bind second");
        let second_address = second.local_addr().expect("second address");
        let size = MAX_H2_BODY + 1;
        let first_task = tokio::spawn(async move {
            let (stream, _) = first.accept().await.expect("accept first");
            let mut connection = h2::server::handshake(stream).await.expect("first h2");
            let (request, mut respond) = connection
                .accept()
                .await
                .expect("first request")
                .expect("first stream");
            assert_eq!(request.uri().path(), "/large");
            assert_eq!(request.uri().query(), Some("exact=yes"));
            respond
                .send_informational(
                    Response::builder()
                        .status(103)
                        .header("link", "</style.css>")
                        .body(())
                        .expect("informational"),
                )
                .expect("send 103");
            let received = tokio::select! {
                received = read_response_body(request.into_body()) => received,
                result = poll_fn(|context| connection.poll_closed(context)) => {
                    result.expect("first connection");
                    panic!("first connection ended before request body");
                }
            };
            assert_eq!(received.len(), size);
            assert!(received.iter().all(|byte| *byte == 0x5a));
            let mut send = respond
                .send_response(
                    Response::builder()
                        .status(200)
                        .header("content-length", size.to_string())
                        .body(())
                        .expect("response"),
                    false,
                )
                .expect("send headers");
            send.send_data(Bytes::from(vec![0x5a; size]), true)
                .expect("send large response");
            assert!(connection.accept().await.is_none());
        });
        let second_task = tokio::spawn(async move {
            let (stream, _) = second.accept().await.expect("accept second");
            let mut connection = h2::server::handshake(stream).await.expect("second h2");
            let (request, mut respond) = connection
                .accept()
                .await
                .expect("second request")
                .expect("second stream");
            assert_eq!(
                request.uri().authority(),
                Some(&second_address.to_string().parse().expect("authority"))
            );
            assert_eq!(request.uri().path(), "/second");
            assert!(request.into_body().is_end_stream());
            respond
                .send_response(
                    Response::builder()
                        .status(200)
                        .header("content-length", "6")
                        .body(())
                        .expect("second response"),
                    false,
                )
                .expect("second headers")
                .send_data(Bytes::from_static(b"second"), true)
                .expect("second body");
            assert!(connection.accept().await.is_none());
        });

        let (handle, directory) = profile_handle(7);
        let (proxy_address, proxy_task) =
            spawn_proxy(handle.clone(), first_address, direct_router()).await;
        let stream = TcpStream::connect(proxy_address)
            .await
            .expect("connect proxy");
        let (client, mut connection) = h2::client::handshake(stream).await.expect("client h2");
        tokio::time::timeout(
            Duration::from_secs(2),
            poll_fn(|context| {
                if connection.max_concurrent_send_streams() == 7 {
                    return std::task::Poll::Ready(Ok::<(), anyhow::Error>(()));
                }
                match std::future::Future::poll(std::pin::Pin::new(&mut connection), context) {
                    std::task::Poll::Pending => std::task::Poll::Pending,
                    std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Err(anyhow!(
                        "client connection ended before receiving HTTP/2 settings"
                    ))),
                    std::task::Poll::Ready(Err(error)) => std::task::Poll::Ready(Err(error.into())),
                }
            }),
        )
        .await
        .expect("HTTP/2 settings deadline")
        .expect("HTTP/2 settings");
        assert_eq!(connection.max_concurrent_send_streams(), 7);
        let connection_task = tokio::spawn(connection);

        let request = Request::builder()
            .method("POST")
            .uri(format!("http://{first_address}/large?exact=yes"))
            .header("content-length", size.to_string())
            .body(())
            .expect("large request");
        let (mut response, mut send) = client
            .clone()
            .ready()
            .await
            .expect("ready large")
            .send_request(request, false)
            .expect("send large headers");
        send.send_data(Bytes::from(vec![0x5a; size]), true)
            .expect("send large request");
        drop(send);
        let informational = poll_fn(|context| response.poll_informational(context))
            .await
            .expect("informational present")
            .expect("informational valid");
        assert_eq!(informational.status(), 103);
        assert_eq!(informational.headers()["link"], "</style.css>");
        assert!(
            poll_fn(|context| response.poll_informational(context))
                .await
                .is_none()
        );
        let response = response.await.expect("large response");
        assert_eq!(response.status(), 200);
        let received = read_response_body(response.into_body()).await;
        assert_eq!(received.len(), size);
        assert!(received.iter().all(|byte| *byte == 0x5a));

        let request = Request::builder()
            .method("GET")
            .uri(format!("http://{second_address}/second"))
            .body(())
            .expect("second request");
        let response = client
            .clone()
            .ready()
            .await
            .expect("ready second")
            .send_request(request, true)
            .expect("send second")
            .0
            .await
            .expect("second response");
        assert_eq!(read_response_body(response.into_body()).await, b"second");

        let mismatch = Request::builder()
            .method("GET")
            .uri(format!("http://{first_address}/mismatch"))
            .header("host", second_address.to_string())
            .body(())
            .expect("mismatch request");
        let result = client
            .clone()
            .ready()
            .await
            .expect("ready mismatch")
            .send_request(mismatch, true)
            .expect("mismatch headers")
            .0
            .await;
        assert!(result.is_err());

        drop(client);
        tokio::time::timeout(Duration::from_secs(5), connection_task)
            .await
            .expect("client shutdown")
            .expect("client join")
            .expect("client connection");
        tokio::time::timeout(Duration::from_secs(5), proxy_task)
            .await
            .expect("proxy shutdown")
            .expect("proxy join")
            .expect("proxy result");
        tokio::time::timeout(Duration::from_secs(5), first_task)
            .await
            .expect("first shutdown")
            .expect("first join");
        tokio::time::timeout(Duration::from_secs(5), second_task)
            .await
            .expect("second shutdown")
            .expect("second join");
        handle.shutdown();
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn edited_authority_dials_the_new_origin() {
        let original = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind original");
        let original_address = original.local_addr().expect("original address");
        let edited = TcpListener::bind("127.0.0.1:0").await.expect("bind edited");
        let edited_address = edited.local_addr().expect("edited address");
        let origin_task = tokio::spawn(async move {
            let (stream, _) = edited.accept().await.expect("accept edited origin");
            let mut connection = h2::server::handshake(stream).await.expect("edited h2");
            let (request, mut respond) = connection
                .accept()
                .await
                .expect("edited request")
                .expect("edited stream");
            assert_eq!(
                request.uri().authority().expect("authority").as_str(),
                &edited_address.to_string()
            );
            assert_eq!(request.uri().path(), "/edited");
            respond
                .send_response(
                    Response::builder()
                        .status(200)
                        .header("content-length", "6")
                        .body(())
                        .expect("edited response"),
                    false,
                )
                .expect("edited headers")
                .send_data(Bytes::from_static(b"edited"), true)
                .expect("edited body");
            assert!(connection.accept().await.is_none());
        });
        let rule = MitmModificationRule {
            id: "edited-authority".to_owned(),
            enabled: true,
            direction: TrafficDirection::Request,
            action: MitmModification::SetHeader {
                name: "host".to_owned(),
                value: edited_address.to_string(),
            },
        };
        let (handle, directory) = profile_handle_with_rules(8, vec![rule]);
        let (proxy_address, proxy_task) =
            spawn_proxy(handle.clone(), original_address, direct_router()).await;
        let stream = TcpStream::connect(proxy_address)
            .await
            .expect("connect proxy");
        let (client, connection) = h2::client::handshake(stream).await.expect("client h2");
        let connection_task = tokio::spawn(connection);
        let request = Request::builder()
            .method("GET")
            .uri(format!("http://{original_address}/edited"))
            .body(())
            .expect("request");
        let response = client
            .clone()
            .ready()
            .await
            .expect("ready")
            .send_request(request, true)
            .expect("send request")
            .0
            .await
            .expect("response");
        assert_eq!(read_response_body(response.into_body()).await, b"edited");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), original.accept())
                .await
                .is_err()
        );

        drop(client);
        tokio::time::timeout(Duration::from_secs(5), connection_task)
            .await
            .expect("client shutdown")
            .expect("client join")
            .expect("client connection");
        tokio::time::timeout(Duration::from_secs(5), proxy_task)
            .await
            .expect("proxy shutdown")
            .expect("proxy join")
            .expect("proxy result");
        tokio::time::timeout(Duration::from_secs(5), origin_task)
            .await
            .expect("origin shutdown")
            .expect("origin join");
        handle.shutdown();
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn authority_validation_and_transparent_flow_metadata_are_exact() {
        assert!(same_authority("Example.COM", "example.com:443", 443).expect("same authority"));
        assert!(!same_authority("example.com", "example.com:444", 443).expect("different ports"));
        assert!(!same_authority("example.com", "other.example", 443).expect("different hosts"));

        let original: SocketAddr = "127.0.0.1:9443".parse().expect("original address");
        let mut flow = FlowMetadata::new(
            usque_gateway_core::Protocol::Tcp,
            "transparent-test",
            "127.0.0.1:12345".parse().expect("client"),
            TargetAddress::Ip(original),
        );
        flow.tls_sni = Some("example.com".to_owned());
        let target = RequestTarget {
            scheme: RequestScheme {
                value: MitmScheme::Https,
                text: "https",
                default_port: 443,
            },
            authority: "example.com:9443".to_owned(),
            host: "example.com".to_owned(),
            port: 9443,
            target: "/exact?query=yes".to_owned(),
        };
        let routed = flow_for_authority(&flow, &target).expect("transparent route");
        assert_eq!(routed.target, TargetAddress::Ip(original));
        assert_eq!(routed.tls_sni.as_deref(), Some("example.com"));
        assert_eq!(
            target.url().expect("URL"),
            "https://example.com:9443/exact?query=yes"
        );
    }

    #[test]
    fn bodyless_responses_preserve_legal_framing() {
        let response = HttpResponse {
            version: "HTTP/2".to_owned(),
            status: 204,
            reason: "No Content".to_owned(),
            headers: vec![MitmHeader {
                name: "content-length".to_owned(),
                value: "99".to_owned(),
            }],
            body: vec![1],
            trailers: Vec::new(),
        };
        let response = build_client_response(&response, "GET", None).expect("204 response");
        assert!(!response.headers().contains_key("content-length"));

        let mut response = HttpResponse {
            version: "HTTP/2".to_owned(),
            status: 200,
            reason: "OK".to_owned(),
            headers: vec![MitmHeader {
                name: "content-length".to_owned(),
                value: "999".to_owned(),
            }],
            body: Vec::new(),
            trailers: Vec::new(),
        };
        let head = build_client_response(&response, "HEAD", None).expect("HEAD response");
        assert_eq!(head.headers()["content-length"], "999");
        response.status = 304;
        let not_modified = build_client_response(&response, "GET", None).expect("304 response");
        assert_eq!(not_modified.headers()["content-length"], "999");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires live network"]
    async fn live_tls_h2_reports_proxy_errors() {
        let Ok(host) = std::env::var("USQUE_LIVE_TLS_HOST") else {
            return;
        };
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (handle, directory) = profile_handle(8);
        let (client, proxy) = tokio::io::duplex(64 * 1024);
        let flow = FlowMetadata::new(
            usque_gateway_core::Protocol::Tcp,
            "live-h2",
            "127.0.0.1:54321".parse().expect("client address"),
            TargetAddress::Domain {
                host: host.clone(),
                port: 443,
            },
        );
        let mut proxy_task = tokio::spawn(crate::mitm::engine::serve_connect(
            handle.clone(),
            Box::new(proxy),
            flow,
            Vec::new(),
            direct_router(),
        ));
        let result = tokio::time::timeout(Duration::from_secs(35), async {
            let trust = handle
                .trust_response("/cert/pem", false)
                .expect("trust response")
                .expect("public test CA");
            let mut roots = rustls::RootCertStore::empty();
            let mut certificate_bytes = trust.body.as_slice();
            for certificate in rustls_pemfile::certs(&mut certificate_bytes) {
                roots
                    .add(certificate.expect("test CA certificate"))
                    .expect("add test CA");
            }
            let mut config = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = vec![b"h2".to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let server_name =
                rustls::pki_types::ServerName::try_from(host.clone()).expect("live host DNS name");
            let tls = connector
                .connect(server_name, client)
                .await
                .expect("intercepted TLS handshake");
            let (client, connection) = h2::client::handshake(tls).await.expect("HTTP/2 handshake");
            let connection_task = tokio::spawn(connection);
            let request = Request::builder()
                .method("GET")
                .uri(format!("https://{host}/"))
                .body(())
                .expect("live request");
            let (mut response, send) = client
                .clone()
                .ready()
                .await
                .expect("live HTTP/2 readiness")
                .send_request(request, true)
                .expect("send live request");
            drop(send);
            let response = tokio::select! {
                response = &mut response => response.expect("live HTTP/2 response"),
                completed = &mut proxy_task => {
                    match completed.expect("proxy join") {
                        Ok(()) => panic!("proxy ended before the live response"),
                        Err(error) => panic!("proxy error for {host}: {error:#}"),
                    }
                }
            };
            assert!(
                response.status().is_success() || response.status().is_redirection(),
                "unexpected live status: {}",
                response.status()
            );
            let mut body = response.into_body();
            while let Some(data) = body.data().await {
                let data = data.expect("live response DATA");
                body.flow_control()
                    .release_capacity(data.len())
                    .expect("release live response capacity");
            }
            drop(body);
            drop(client);
            handle.shutdown();
            connection_task.abort();
            (&mut proxy_task)
                .await
                .expect("proxy shutdown")
                .expect("proxy result");
        })
        .await;
        handle.shutdown();
        proxy_task.abort();
        let _ = std::fs::remove_dir_all(directory);
        result.expect("live TLS exchange deadline");
    }
}
