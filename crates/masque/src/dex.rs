use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::{SecondsFormat, Utc};
use rustls::{ClientConfig as TlsClientConfig, RootCertStore};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::RwLock,
    task::JoinHandle,
    time::{MissedTickBehavior, interval, timeout},
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use url::Url;
use usque_gateway_core::{
    TargetAddress,
    config::{MasqueConfig, TunnelConfig},
};

use crate::{
    TunnelPool,
    enrollment::{registration, reporting_client, send_report},
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const TEST_TIMEOUT: Duration = Duration::from_secs(20);

trait DexStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> DexStream for T {}

#[derive(Debug, Clone, Serialize)]
pub struct DexTestStatus {
    pub tunnel_id: String,
    pub test_id: String,
    pub name: String,
    pub definition: Value,
    pub result: Option<Value>,
    pub last_run: Option<String>,
    pub last_error: Option<String>,
}

pub struct DexPool {
    statuses: Arc<RwLock<HashMap<(String, String), DexTestStatus>>>,
    tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
    pool: Arc<TunnelPool>,
    cancellation: CancellationToken,
}

impl DexPool {
    pub fn start(
        config: &MasqueConfig,
        pool: Arc<TunnelPool>,
        cancellation: CancellationToken,
    ) -> Arc<Self> {
        let dex = Arc::new(Self {
            statuses: Arc::new(RwLock::new(HashMap::new())),
            tasks: std::sync::Mutex::new(Vec::new()),
            pool,
            cancellation,
        });
        for tunnel in &config.tunnels {
            dex.add_tunnel(tunnel.clone());
        }
        dex
    }

    pub fn add_tunnel(&self, tunnel: TunnelConfig) {
        let task = tokio::spawn(run_tunnel(
            tunnel,
            Arc::clone(&self.pool),
            Arc::clone(&self.statuses),
            self.cancellation.clone(),
        ));
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.push(task);
        }
    }

    pub async fn statuses(&self) -> Vec<DexTestStatus> {
        let mut statuses = self
            .statuses
            .read()
            .await
            .values()
            .cloned()
            .collect::<Vec<_>>();
        statuses.sort_by(|a, b| a.tunnel_id.cmp(&b.tunnel_id).then(a.name.cmp(&b.name)));
        statuses
    }

    pub async fn run_now(&self, tunnel_id: &str, test_id: &str) -> Result<(), anyhow::Error> {
        let status = self
            .statuses
            .read()
            .await
            .get(&(tunnel_id.to_owned(), test_id.to_owned()))
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("DEX test is not loaded yet"))?;
        if !status
            .definition
            .get("targeted")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            anyhow::bail!("DEX test is not targeted at this device");
        }
        let tunnel = self.pool.tunnel_config(tunnel_id).await?;
        let task = tokio::spawn(run_and_upload(
            tunnel,
            status.definition,
            Arc::clone(&self.pool),
            Arc::clone(&self.statuses),
        ));
        task.await??;
        Ok(())
    }

    pub fn resource_usage(&self) -> BTreeMap<String, u64> {
        let mut metrics = BTreeMap::new();
        if let Ok(statuses) = self.statuses.try_read() {
            metrics.insert("tests".to_owned(), statuses.len() as u64);
            for status in statuses.values() {
                if status.result.is_some() {
                    metrics
                        .entry("completed_tests".to_owned())
                        .and_modify(|value| *value += 1);
                }
                if status.last_error.is_some() {
                    metrics
                        .entry("test_errors".to_owned())
                        .and_modify(|value| *value += 1);
                }
            }
        }
        metrics
    }

    pub fn shutdown(&self) {
        if let Ok(mut tasks) = self.tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
    }
}

async fn run_tunnel(
    tunnel: TunnelConfig,
    pool: Arc<TunnelPool>,
    statuses: Arc<RwLock<HashMap<(String, String), DexTestStatus>>>,
    cancellation: CancellationToken,
) {
    let mut next_runs: HashMap<String, Instant> = HashMap::new();
    let mut ticker = interval(Duration::from_secs(15));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        let definitions = match registration(&tunnel).await {
            Ok(value) => dex_definitions(&value),
            Err(error) => {
                tracing::warn!(tunnel = %tunnel.id, %error, "Cloudflare DEX registration lookup failed");
                Vec::new()
            }
        };
        for definition in definitions {
            let Some(test_id) = definition
                .get("test_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
            else {
                continue;
            };
            let enabled = definition
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let targeted = definition
                .get("targeted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let name = definition
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("Cloudflare DEX test")
                .to_owned();
            statuses
                .write()
                .await
                .entry((tunnel.id.clone(), test_id.clone()))
                .and_modify(|status| {
                    status.definition = definition.clone();
                    status.name = name.clone();
                })
                .or_insert_with(|| DexTestStatus {
                    tunnel_id: tunnel.id.clone(),
                    test_id: test_id.clone(),
                    name,
                    definition: definition.clone(),
                    result: None,
                    last_run: None,
                    last_error: None,
                });
            let due = next_runs
                .get(&test_id)
                .is_none_or(|next| *next <= Instant::now());
            if enabled && targeted && due && !cancellation.is_cancelled() {
                match run_and_upload(
                    tunnel.clone(),
                    definition.clone(),
                    Arc::clone(&pool),
                    Arc::clone(&statuses),
                )
                .await
                {
                    Ok(()) => {}
                    Err(error) => {
                        tracing::warn!(tunnel = %tunnel.id, test = %test_id, %error, "DEX test failed")
                    }
                }
                let seconds = definition
                    .get("interval")
                    .and_then(Value::as_u64)
                    .unwrap_or(300)
                    .max(60);
                next_runs.insert(test_id, Instant::now() + Duration::from_secs(seconds));
            } else if !enabled || !targeted {
                next_runs.remove(&test_id);
            }
        }
        tokio::select! {
            _ = cancellation.cancelled() => break,
            _ = ticker.tick() => {}
        }
    }
}

fn dex_definitions(registration: &Value) -> Vec<Value> {
    let result = registration
        .get("result")
        .filter(|value| !value.is_null())
        .unwrap_or(registration);
    result
        .get("dex_tests")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

async fn run_and_upload(
    tunnel: TunnelConfig,
    definition: Value,
    pool: Arc<TunnelPool>,
    statuses: Arc<RwLock<HashMap<(String, String), DexTestStatus>>>,
) -> Result<(), anyhow::Error> {
    let test_id = definition
        .get("test_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("DEX definition has no test_id"))?
        .to_owned();
    let name = definition
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Cloudflare DEX test")
        .to_owned();
    let (result, error) =
        match timeout(TEST_TIMEOUT, run_http_test(&tunnel, &definition, &pool)).await {
            Ok(Ok(result)) => (result, None),
            Ok(Err(error)) => {
                let message = error.to_string();
                (error_result(&definition, message.clone()), Some(message))
            }
            Err(_) => (
                error_result(&definition, "test timed out".to_owned()),
                Some("test timed out".to_owned()),
            ),
        };
    let last_run = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);
    statuses.write().await.insert(
        (tunnel.id.clone(), test_id.clone()),
        DexTestStatus {
            tunnel_id: tunnel.id.clone(),
            test_id: test_id.clone(),
            name,
            definition: definition.clone(),
            result: Some(result.clone()),
            last_run: Some(last_run),
            last_error: error,
        },
    );
    if let Err(error) = upload_result(&tunnel, &test_id, &result).await {
        let message = error.to_string();
        if let Some(status) = statuses
            .write()
            .await
            .get_mut(&(tunnel.id.clone(), test_id))
        {
            status.last_error = Some(message.clone());
        }
        return Err(error);
    }
    Ok(())
}

fn error_result(definition: &Value, message: String) -> Value {
    let url = definition
        .pointer("/data/host")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let method = definition
        .pointer("/data/method")
        .and_then(Value::as_str)
        .unwrap_or("GET");
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);
    json!({"type":"http","data":{"request":{"url":url,"method":method,"client_ip":null},"response":{"type":"Error","error_message":message},"time_start":now,"time_end":now}})
}

async fn run_http_test(
    tunnel: &TunnelConfig,
    definition: &Value,
    pool: &Arc<TunnelPool>,
) -> Result<Value, anyhow::Error> {
    let url_text = definition
        .pointer("/data/host")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("only Cloudflare HTTP DEX tests are supported"))?;
    let url = Url::parse(url_text)?;
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("DEX URL has no host"))?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow::anyhow!("DEX URL has no port"))?;
    let secure = url.scheme() == "https";
    if !secure && url.scheme() != "http" {
        anyhow::bail!("DEX URL must use HTTP or HTTPS");
    }
    if definition
        .pointer("/data/allow_untrusted_certs")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        anyhow::bail!("untrusted certificates are not accepted by this DEX client");
    }
    let method = definition
        .pointer("/data/method")
        .and_then(Value::as_str)
        .unwrap_or("GET");
    let started = Utc::now();
    let start_instant = Instant::now();
    let target = host
        .parse::<IpAddr>()
        .map(|ip| TargetAddress::Ip(SocketAddr::new(ip, port)))
        .unwrap_or_else(|_| TargetAddress::Domain {
            host: host.clone(),
            port,
        });
    let allowed = vec![tunnel.id.clone()];
    let socket = pool
        .connect_target(
            &target,
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            Some(&allowed),
        )
        .await?
        .1;
    let connect_end = start_instant.elapsed().as_millis();
    let peer = socket.remote_addr()?;
    let mut stream: Box<dyn DexStream> = Box::new(socket);
    if secure {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let connector = TlsConnector::from(Arc::new(
            TlsClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())?;
        stream = Box::new(connector.connect(server_name, stream).await?);
    }
    let request_start = start_instant.elapsed().as_millis();
    let mut path = url.path().to_owned();
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let request_body = definition
        .pointer("/data/request_body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: usque-gateway-dex/{}\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{request_body}",
        env!("CARGO_PKG_VERSION"),
        request_body.len()
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut wire = Vec::with_capacity(16 * 1024);
    let header_end = loop {
        let mut chunk = [0_u8; 8192];
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            anyhow::bail!("DEX server closed before response headers");
        }
        wire.extend_from_slice(&chunk[..count]);
        if wire.len() > MAX_HEADER_BYTES {
            anyhow::bail!("DEX response headers too large");
        }
        if let Some(position) = wire.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let response_start = start_instant.elapsed().as_millis();
    let headers = String::from_utf8_lossy(&wire[..header_end]).into_owned();
    let status_code = headers
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("invalid HTTP response"))?
        .parse::<u16>()?;
    let mut body = wire.split_off(header_end);
    while body.len() < MAX_BODY_BYTES {
        let mut chunk = [0_u8; 16 * 1024];
        let count = match stream.read(&mut chunk).await {
            Ok(0) => break,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Ok(count) => count,
            Err(error) => return Err(error.into()),
        };
        body.extend_from_slice(&chunk[..count]);
        if body.len() > MAX_BODY_BYTES {
            anyhow::bail!("DEX response body too large");
        }
    }
    let ended = Utc::now();
    let response_end = start_instant.elapsed().as_millis();
    let include_headers = definition
        .pointer("/data/include_response_headers")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let include_body = definition
        .pointer("/data/include_response_body")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut response = json!({
        "type": "Response",
        "client_ip": tunnel.assigned_ipv4,
        "status_code": status_code,
        "server_ip": peer.ip(),
        "header_bytes": header_end,
        "body_bytes": body.len(),
        "domain_lookup_start": 0,
        "domain_lookup_end": connect_end,
        "connect_start": connect_end,
        "connect_end": connect_end,
        "secure_connection_start": connect_end,
        "request_start": request_start,
        "response_start": response_start,
        "response_end": response_end,
    });
    if include_headers {
        response["headers"] = Value::String(headers);
    }
    if include_body {
        response["body"] = Value::String(String::from_utf8_lossy(&body).into_owned());
    }
    Ok(json!({
        "type": "http",
        "data": {
            "request": {"url": url_text, "method": method, "client_ip": tunnel.assigned_ipv4},
            "response": response,
            "time_start": started.to_rfc3339_opts(SecondsFormat::Nanos, true),
            "time_end": ended.to_rfc3339_opts(SecondsFormat::Nanos, true),
        }
    }))
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticResult {
    pub tunnel_id: String,
    pub kind: String,
    pub success: bool,
    pub status_code: Option<u16>,
    pub client_ip: Option<IpAddr>,
    pub server_ip: Option<IpAddr>,
    pub body_bytes: u64,
    pub duration_ms: u64,
    pub megabits_per_second: Option<f64>,
    pub details: Option<String>,
}

async fn diagnostic(
    tunnel: &TunnelConfig,
    pool: &Arc<TunnelPool>,
    kind: &str,
    url: &str,
    include_body: bool,
) -> Result<DiagnosticResult, anyhow::Error> {
    let definition = json!({"data":{"host":url,"method":"GET","include_response_body":include_body,"allow_untrusted_certs":false}});
    let result = timeout(TEST_TIMEOUT, run_http_test(tunnel, &definition, pool))
        .await
        .map_err(|_| anyhow::anyhow!("diagnostic timed out"))??;
    let response = result
        .pointer("/data/response")
        .cloned()
        .unwrap_or_default();
    let status_code = response
        .get("status_code")
        .and_then(Value::as_u64)
        .map(|value| value as u16);
    let body_bytes = response
        .get("body_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let duration_ms = response
        .get("response_end")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Ok(DiagnosticResult {
        tunnel_id: tunnel.id.clone(),
        kind: kind.to_owned(),
        success: status_code.is_some_and(|status| (200..400).contains(&status)),
        status_code,
        client_ip: response
            .get("client_ip")
            .and_then(Value::as_str)
            .and_then(|value| value.parse().ok()),
        server_ip: response
            .get("server_ip")
            .and_then(Value::as_str)
            .and_then(|value| value.parse().ok()),
        body_bytes,
        duration_ms,
        megabits_per_second: (kind == "speed_test" && duration_ms > 0)
            .then_some(body_bytes as f64 * 8.0 / duration_ms as f64 / 1000.0),
        details: response
            .get("body")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

pub async fn connectivity_check(
    tunnel: &TunnelConfig,
    pool: &Arc<TunnelPool>,
) -> Result<DiagnosticResult, anyhow::Error> {
    registration(tunnel).await?;
    diagnostic(
        tunnel,
        pool,
        "connectivity",
        "https://www.cloudflare.com/cdn-cgi/trace",
        true,
    )
    .await
}

pub async fn speed_test(
    tunnel: &TunnelConfig,
    pool: &Arc<TunnelPool>,
    bytes: usize,
) -> Result<DiagnosticResult, anyhow::Error> {
    if !(16 * 1024..=MAX_BODY_BYTES).contains(&bytes) {
        anyhow::bail!("speed test size must be between 16 KiB and 1 MiB");
    }
    diagnostic(
        tunnel,
        pool,
        "speed_test",
        &format!("https://speed.cloudflare.com/__down?bytes={bytes}"),
        false,
    )
    .await
}

async fn upload_result(
    tunnel: &TunnelConfig,
    test_id: &str,
    result: &Value,
) -> Result<(), anyhow::Error> {
    let account = tunnel
        .identity
        .account_tag
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("DEX upload requires an account tag"))?;
    let registration_id = tunnel
        .identity
        .device_id
        .strip_prefix("t.")
        .unwrap_or(&tunnel.identity.device_id);
    let (_, client) = reporting_client(tunnel).await?;
    let token = tunnel.identity.device_token.resolve()?;
    let request = client.post(format!("https://api.devices.cloudflare.com/dex/v1/accounts/{account}/devices/{registration_id}/tests"))
        .bearer_auth(token.as_str())
        .json(&json!({"tests":[{"device_registration":registration_id,"command":{"command_id":test_id,"command_type":"http","data":result}}]}));
    send_report(request, tunnel).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_registration_dex_definitions() {
        let value =
            json!({"result":{"dex_tests":[{"test_id":"test","name":"Status","enabled":true}]}});
        let definitions = dex_definitions(&value);
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0]["test_id"], "test");
    }

    #[test]
    fn errors_use_the_official_result_shape() {
        let result = error_result(
            &json!({"data":{"host":"https://example.com","method":"GET"}}),
            "failed".into(),
        );
        assert_eq!(result["type"], "http");
        assert_eq!(result["data"]["response"]["type"], "Error");
        assert_eq!(result["data"]["response"]["error_message"], "failed");
    }
}
