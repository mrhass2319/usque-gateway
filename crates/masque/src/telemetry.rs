use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::{SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::{
    sync::RwLock,
    task::JoinHandle,
    time::{MissedTickBehavior, interval},
};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::config::{MasqueConfig, TunnelConfig};

use crate::{
    TunnelPool, TunnelState,
    enrollment::{registration, reporting_client, send_report},
};

#[derive(Debug, Clone, Serialize)]
pub struct TelemetryStatus {
    pub tunnel_id: String,
    pub last_success: Option<String>,
    pub last_error: Option<String>,
    pub payload: Option<Value>,
}

pub struct TelemetryPool {
    statuses: Arc<RwLock<HashMap<String, TelemetryStatus>>>,
    tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
    pool: Arc<TunnelPool>,
    host: Arc<tokio::sync::Mutex<crate::HostTelemetryCollector>>,
    cancellation: CancellationToken,
    report_interval: Duration,
    enabled: bool,
}

impl TelemetryPool {
    pub fn start(
        config: &MasqueConfig,
        pool: Arc<TunnelPool>,
        cancellation: CancellationToken,
    ) -> Arc<Self> {
        let telemetry = Arc::new(Self {
            statuses: Arc::new(RwLock::new(HashMap::new())),
            tasks: std::sync::Mutex::new(Vec::new()),
            pool,
            host: Arc::new(tokio::sync::Mutex::new(
                crate::HostTelemetryCollector::default(),
            )),
            cancellation,
            report_interval: Duration::from_secs(config.telemetry.interval_seconds),
            enabled: config.telemetry.enabled,
        });
        if telemetry.enabled {
            for tunnel in &config.tunnels {
                telemetry.add_tunnel(tunnel.clone());
            }
        }
        telemetry
    }

    pub fn add_tunnel(&self, tunnel: TunnelConfig) {
        if !self.enabled {
            return;
        }
        let task = tokio::spawn(report_loop(
            tunnel,
            Arc::clone(&self.pool),
            Arc::clone(&self.host),
            Arc::clone(&self.statuses),
            self.cancellation.clone(),
            self.report_interval,
        ));
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.push(task);
        }
    }

    pub async fn statuses(&self) -> Vec<TelemetryStatus> {
        let mut statuses = self
            .statuses
            .read()
            .await
            .values()
            .cloned()
            .collect::<Vec<_>>();
        statuses.sort_by(|a, b| a.tunnel_id.cmp(&b.tunnel_id));
        statuses
    }

    pub fn resource_usage(&self) -> BTreeMap<String, u64> {
        let mut metrics = BTreeMap::new();
        if let Ok(statuses) = self.statuses.try_read() {
            metrics.insert("reports".to_owned(), statuses.len() as u64);
            for status in statuses.values() {
                if status.last_success.is_some() {
                    metrics
                        .entry("successful_reports".to_owned())
                        .and_modify(|value| *value += 1);
                }
                if status.last_error.is_some() {
                    metrics
                        .entry("report_errors".to_owned())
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

async fn report_loop(
    tunnel: TunnelConfig,
    pool: Arc<TunnelPool>,
    host: Arc<tokio::sync::Mutex<crate::HostTelemetryCollector>>,
    statuses: Arc<RwLock<HashMap<String, TelemetryStatus>>>,
    cancellation: CancellationToken,
    report_interval: Duration,
) {
    let (prepared, client) = match reporting_client(&tunnel).await {
        Ok(config) => config,
        Err(error) => {
            tracing::warn!(tunnel = %tunnel.id, %error, "Cloudflare diagnostics authentication failed");
            set_error(&statuses, &tunnel.id).await;
            return;
        }
    };
    let Some(account) = prepared.identity.account_tag.clone() else {
        set_error(&statuses, &tunnel.id).await;
        return;
    };
    if prepared.identity.device_id.is_empty() {
        set_error(&statuses, &tunnel.id).await;
        return;
    }
    let registration = match registration(&prepared).await {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!(tunnel = %tunnel.id, %error, "Cloudflare diagnostics registration lookup failed");
            set_error(&statuses, &tunnel.id).await;
            return;
        }
    };
    let registration = registration
        .get("result")
        .filter(|result| !result.is_null())
        .unwrap_or(&registration);
    let switch_locked = registration
        .pointer("/policy/switch_locked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut ticker = interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut previous_state = None;
    let mut last_attempt = Instant::now()
        .checked_sub(report_interval)
        .unwrap_or_else(Instant::now);
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            _ = ticker.tick() => {
                let status = pool.statuses().await.into_iter().find(|status| status.id == tunnel.id);
                let connected = status.as_ref().is_some_and(|status| status.state == TunnelState::Connected);
                if previous_state == Some(connected) && last_attempt.elapsed() < report_interval { continue; }
                previous_state = Some(connected);
                last_attempt = Instant::now();
                let host_snapshot = host.lock().await.sample().await;
                let payload = device_state_payload(&prepared, &account, switch_locked, status.as_ref(), &host_snapshot);
                let result = report_device_state(&client, &prepared, &account, payload.clone()).await;
                let mut snapshot = TelemetryStatus { tunnel_id: tunnel.id.clone(), last_success: None, last_error: None, payload: Some(payload) };
                match result {
                    Ok(()) => {
                        snapshot.last_success = Some(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));
                        statuses.write().await.insert(tunnel.id.clone(), snapshot);
                    }
                    Err(error) => {
                        tracing::warn!(tunnel = %tunnel.id, %error, "Cloudflare device-state upload failed");
                        snapshot.last_error = Some("Cloudflare reporting failed; see service logs".to_owned());
                        statuses.write().await.insert(tunnel.id.clone(), snapshot);
                    }
                }
            }
        }
    }
}

async fn set_error(statuses: &Arc<RwLock<HashMap<String, TelemetryStatus>>>, id: &str) {
    statuses.write().await.insert(
        id.to_owned(),
        TelemetryStatus {
            tunnel_id: id.to_owned(),
            last_success: None,
            last_error: Some(
                "Cloudflare reporting unavailable; verify account identity and Access credentials"
                    .to_owned(),
            ),
            payload: None,
        },
    );
}

async fn report_device_state(
    client: &reqwest::Client,
    config: &TunnelConfig,
    account: &str,
    payload: Value,
) -> Result<(), anyhow::Error> {
    let registration_id = config
        .identity
        .device_id
        .strip_prefix("t.")
        .unwrap_or(&config.identity.device_id);
    let url = format!(
        "https://api.devices.cloudflare.com/v0/accounts/{account}/reg/{registration_id}/devicestate"
    );
    let token = config.identity.device_token.resolve()?;
    let request = client.post(url).bearer_auth(token.as_str()).json(&payload);
    send_report(request, config).await?;
    Ok(())
}

fn device_state_payload(
    config: &TunnelConfig,
    account: &str,
    switch_locked: bool,
    status: Option<&crate::TunnelStatus>,
    host: &crate::HostSnapshot,
) -> Value {
    let connected = status.is_some_and(|status| status.state == TunnelState::Connected);
    let transport = status.map(|status| &status.transport);
    let estimated_loss = transport
        .filter(|stats| stats.packets_sent > 0)
        .map(|stats| stats.packets_lost as f64 / stats.packets_sent as f64);
    let mut payload = json!({
        "timestamp": Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true),
        "account_id": account,
        "status": if connected { "Connected" } else { "Disconnected" },
        "mode": "tunnel_only",
        "always_on": true,
        "reg_id": config.identity.device_id.strip_prefix("t.").unwrap_or(&config.identity.device_id),
        "doh_subdomain": format!("{account}.cloudflare-gateway.com"),
        "switch_locked": switch_locked,
        "client_version": crate::CLOUDFLARE_CLIENT_VERSION.trim_start_matches("l-"),
        "client_platform": "linux",
        "warp_metal": host.warp_metal.as_deref().unwrap_or("none"),
        "warp_colo": host.warp_colo.as_deref().unwrap_or("none"),
        "handshake_latency_ms": status.and_then(|status| status.latency_ms),
        "estimated_loss": estimated_loss,
        "tunnel_type": "masque",
        "interfaces": host.interfaces,
        "firewalls": {},
        "cpu_pct": host.cpu_pct,
        "cpu_pct_by_app": host.cpu_pct_by_app,
        "ram_used_pct": host.ram_used_pct,
        "ram_used_pct_by_app": host.ram_used_pct_by_app,
        "ram_available_kb": host.ram_available_kb,
        "disk_usage_pct": host.disk_usage_pct,
        "disk_read_bps": host.disk_read_bps,
        "disk_write_bps": host.disk_write_bps,
        "profile_id": config.profile,
    });
    for key in [
        "cpu_pct",
        "ram_used_pct",
        "ram_available_kb",
        "disk_usage_pct",
        "disk_read_bps",
        "disk_write_bps",
    ] {
        if payload.get(key).is_some_and(Value::is_null) {
            payload.as_object_mut().expect("payload object").remove(key);
        }
    }
    if connected {
        if let Some(stats) = transport {
            payload["tunnelStatsUpstream"] =
                serde_json::to_value(stats).expect("transport stats serialize");
            let mut downstream = serde_json::to_value(stats).expect("transport stats serialize");
            downstream["packets_sent"] = json!(stats.packets_recvd);
            downstream["bytes_sent"] = json!(stats.bytes_recvd);
            downstream["packets_lost"] = Value::Null;
            downstream["packets_retrans"] = Value::Null;
            downstream["bytes_lost"] = Value::Null;
            downstream["bytes_retrans"] = Value::Null;
            payload["tunnelStatsDownstream"] = downstream;
        }
    } else {
        payload["estimated_loss"] = Value::Null;
        payload["handshake_latency_ms"] = Value::Null;
    }
    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use usque_gateway_core::config::{IdentityConfig, SecretRef, TunnelKind};

    #[test]
    fn payload_matches_device_state_contract_without_inventing_metrics() {
        let config = TunnelConfig {
            id: "edge".into(),
            profile: "default".into(),
            enabled: true,
            kind: TunnelKind::Standard,
            endpoint: "162.159.198.2:443".parse().expect("endpoint"),
            sni: "speed.cloudflare.com".into(),
            connect_authority: "cloudflareaccess.com".into(),
            connect_path: "/".into(),
            weight: 1,
            identity: IdentityConfig {
                certificate_path: Default::default(),
                private_key_path: Default::default(),
                endpoint_public_key_base64: String::new(),
                device_id: "t.device".into(),
                device_token: SecretRef {
                    env: "TEST_TOKEN".into(),
                },
                account_tag: Some("account".into()),
                access: None,
            },
            assigned_ipv4: "172.16.0.2".parse().expect("address"),
            assigned_ipv6: "::".parse().expect("address"),
        };
        let payload = device_state_payload(
            &config,
            "account",
            false,
            None,
            &crate::HostSnapshot::default(),
        );
        assert_eq!(payload["status"], "Disconnected");
        assert_eq!(payload["mode"], "tunnel_only");
        assert_eq!(payload["tunnel_type"], "masque");
        assert_eq!(payload["client_platform"], "linux");
        assert_eq!(payload["client_version"], "2026.8.2115.0");
        assert_eq!(payload["reg_id"], "device");
        assert!(payload.get("tunnelStatsUpstream").is_none());
        assert!(payload.get("cpu_pct").is_none());
        assert!(payload.get("estimated_loss").is_some());
    }
}
