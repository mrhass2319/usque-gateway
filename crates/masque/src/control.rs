use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use ipnet::IpNet;
use reqwest::{Client, Method, RequestBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use usque_gateway_core::config::{MasqueConfig, TunnelConfig};

use crate::enrollment::{api_client, registration, send_report, send_unauthenticated};

const ACCOUNT_ROOT: &str = "https://api.cloudflare.com/client/v4/accounts";
const MAX_ACCOUNT_RESPONSE: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct RegistrationControl {
    pub tunnel_id: String,
    pub registration: Value,
    pub certificate_pem: Option<String>,
    pub support_url: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AccountInventory {
    pub connectors: Vec<Value>,
    pub routes: Vec<Value>,
    pub virtual_networks: Vec<Value>,
    pub targets: Vec<Value>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshRoute {
    pub network: IpNet,
    pub connector_id: String,
    pub comment: Option<String>,
    pub virtual_network_id: Option<String>,
}

pub async fn registration_control(
    tunnel: &TunnelConfig,
) -> Result<RegistrationControl, anyhow::Error> {
    let registration = registration(tunnel).await?;
    let certificate_pem = tokio::fs::read_to_string(&tunnel.identity.certificate_path)
        .await
        .ok();
    Ok(RegistrationControl {
        tunnel_id: tunnel.id.clone(),
        registration: sanitize_registration(registration),
        certificate_pem,
        support_url: "https://one.dash.cloudflare.com/".to_owned(),
    })
}

fn sanitize_registration(value: Value) -> Value {
    fn sanitize(value: Value) -> Value {
        match value {
            Value::Object(object) => Value::Object(
                object
                    .into_iter()
                    .filter_map(|(key, value)| {
                        let normalized = key.to_ascii_lowercase().replace('-', "_");
                        if matches!(
                            normalized.as_str(),
                            "token"
                                | "device_token"
                                | "private_key"
                                | "secret"
                                | "client_secret"
                                | "fcm_token"
                                | "install_id"
                                | "key"
                        ) || normalized.ends_with("_token")
                            || normalized.ends_with("_secret")
                        {
                            None
                        } else {
                            Some((key, sanitize(value)))
                        }
                    })
                    .collect(),
            ),
            Value::Array(values) => Value::Array(values.into_iter().map(sanitize).collect()),
            value => value,
        }
    }
    sanitize(value)
}

pub async fn account_api_addresses() -> Result<Vec<IpAddr>, anyhow::Error> {
    let value = send_unauthenticated(
        api_client()?
            .get("https://1.1.1.1/dns-query")
            .query(&[("name", "api.cloudflare.com"), ("type", "A")])
            .header(reqwest::header::ACCEPT, "application/dns-json"),
    )
    .await?;
    let addresses = value
        .get("Answer")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|answer| answer.get("type") == Some(&json!(1)))
        .filter_map(|answer| answer.get("data").and_then(Value::as_str))
        .filter_map(|address| address.parse::<IpAddr>().ok())
        .filter(IpAddr::is_ipv4)
        .take(8)
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        anyhow::bail!("Cloudflare account API DNS returned no IPv4 addresses");
    }
    Ok(addresses)
}

async fn account_client() -> Result<Client, anyhow::Error> {
    let addresses = account_api_addresses()
        .await?
        .into_iter()
        .map(|address| SocketAddr::new(address, 443))
        .collect::<Vec<_>>();
    Ok(Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs("api.cloudflare.com", &addresses)
        .user_agent(concat!("usque-gateway/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(20))
        .build()?)
}

fn account_request(
    client: &Client,
    config: &MasqueConfig,
    tunnel: &TunnelConfig,
    method: Method,
    path: &str,
) -> Result<RequestBuilder, anyhow::Error> {
    if path.contains("..")
        || !path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'?'))
    {
        anyhow::bail!("invalid Cloudflare account API path");
    }
    let account = tunnel
        .identity
        .account_tag
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Cloudflare account tag is not assigned"))?;
    let token = config
        .cloudflare_api_token
        .as_ref()
        .ok_or_else(|| {
            anyhow::anyhow!("configure a Cloudflare account API token in Cloudflare Control first")
        })?
        .resolve()?;
    Ok(client
        .request(method, format!("{ACCOUNT_ROOT}/{account}/{path}"))
        .bearer_auth(token.as_str()))
}

async fn send_account(request: RequestBuilder) -> Result<Value, anyhow::Error> {
    let response = request.send().await?;
    let status = response.status();
    if response
        .content_length()
        .is_some_and(|length| length as usize > MAX_ACCOUNT_RESPONSE)
    {
        anyhow::bail!("Cloudflare account API response too large");
    }
    let mut body = Vec::new();
    let mut response = response;
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_ACCOUNT_RESPONSE {
            anyhow::bail!("Cloudflare account API response too large");
        }
        body.extend_from_slice(&chunk);
    }
    let value: Value = if body.is_empty() {
        json!({"success": true})
    } else {
        serde_json::from_slice(&body)?
    };
    if !status.is_success() || value.get("success").and_then(Value::as_bool) == Some(false) {
        let detail = value
            .pointer("/errors/0/message")
            .and_then(Value::as_str)
            .or_else(|| value.get("message").and_then(Value::as_str))
            .unwrap_or("unknown account API error");
        anyhow::bail!("Cloudflare account API returned HTTP {status}: {detail}");
    }
    Ok(value)
}

fn results(value: Value) -> Vec<Value> {
    value
        .get("result")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

pub async fn inventory(
    config: &MasqueConfig,
    tunnel: &TunnelConfig,
) -> Result<AccountInventory, anyhow::Error> {
    let client = account_client().await?;
    let mut inventory = AccountInventory::default();
    for (name, path) in [
        ("Mesh connectors", "warp_connector"),
        ("Mesh routes", "teamnet/routes"),
        ("virtual networks", "teamnet/virtual_networks"),
        ("Infrastructure Access targets", "infrastructure/targets"),
    ] {
        let request = account_request(&client, config, tunnel, Method::GET, path)?;
        match send_account(request).await {
            Ok(value) => match name {
                "Mesh connectors" => inventory.connectors = results(value),
                "Mesh routes" => inventory.routes = results(value),
                "virtual networks" => inventory.virtual_networks = results(value),
                _ => inventory.targets = results(value),
            },
            Err(error) => {
                tracing::warn!(%error, resource = name, "Cloudflare account inventory lookup failed");
                inventory.errors.push(format!("{name}: {error}"));
            }
        }
    }
    Ok(inventory)
}

pub async fn create_route(
    config: &MasqueConfig,
    tunnel: &TunnelConfig,
    route: &MeshRoute,
) -> Result<Value, anyhow::Error> {
    validate_route(route)?;
    let client = account_client().await?;
    let request =
        account_request(&client, config, tunnel, Method::POST, "teamnet/routes")?.json(&json!({
            "network": route.network.to_string(),
            "tunnel_id": route.connector_id,
            "comment": route.comment,
            "virtual_network_id": route.virtual_network_id,
        }));
    send_account(request).await
}

pub async fn update_route(
    config: &MasqueConfig,
    tunnel: &TunnelConfig,
    id: &str,
    route: &MeshRoute,
) -> Result<Value, anyhow::Error> {
    validate_identifier(id)?;
    validate_route(route)?;
    let client = account_client().await?;
    let request = account_request(
        &client,
        config,
        tunnel,
        Method::PATCH,
        &format!("teamnet/routes/{id}"),
    )?
    .json(&json!({
        "network": route.network.to_string(),
        "tunnel_id": route.connector_id,
        "comment": route.comment,
        "virtual_network_id": route.virtual_network_id,
    }));
    send_account(request).await
}

pub async fn delete_route(
    config: &MasqueConfig,
    tunnel: &TunnelConfig,
    id: &str,
) -> Result<(), anyhow::Error> {
    validate_identifier(id)?;
    let client = account_client().await?;
    send_account(account_request(
        &client,
        config,
        tunnel,
        Method::DELETE,
        &format!("teamnet/routes/{id}"),
    )?)
    .await?;
    Ok(())
}

pub async fn delete_registration(tunnel: &TunnelConfig) -> Result<(), anyhow::Error> {
    if tunnel.identity.device_id.is_empty() {
        anyhow::bail!("tunnel has not been enrolled");
    }
    let account = tunnel
        .identity
        .account_tag
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("device has no account tag"))?;
    let token = tunnel.identity.device_token.resolve()?;
    let request = api_client()?
        .delete(format!(
            "https://api.devices.cloudflare.com/v1/accounts/{account}/reg/{}",
            tunnel.identity.device_id
        ))
        .bearer_auth(token.as_str());
    send_report(request, tunnel).await?;
    Ok(())
}

fn validate_identifier(value: &str) -> Result<(), anyhow::Error> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        anyhow::bail!("invalid Cloudflare resource identifier");
    }
    Ok(())
}

fn validate_route(route: &MeshRoute) -> Result<(), anyhow::Error> {
    validate_identifier(&route.connector_id)?;
    if route
        .comment
        .as_ref()
        .is_some_and(|comment| comment.len() > 256 || comment.contains(['\r', '\n', '\0']))
    {
        anyhow::bail!("Mesh route comments must be one line of at most 256 characters");
    }
    if let Some(id) = &route.virtual_network_id {
        validate_identifier(id)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_secrets_never_reach_the_control_api() {
        let value = json!({"result":{"id":"device","token":"secret","nested":{"device_token":"secret","public_key":"public"}}});
        let safe = sanitize_registration(value);
        assert!(safe.pointer("/result/token").is_none());
        assert!(safe.pointer("/result/nested/device_token").is_none());
        assert_eq!(
            safe.pointer("/result/nested/public_key"),
            Some(&json!("public"))
        );
    }

    #[test]
    fn route_input_rejects_resource_path_injection() {
        let route = MeshRoute {
            network: "192.168.50.0/24".parse().expect("network"),
            connector_id: "../other".to_owned(),
            comment: None,
            virtual_network_id: None,
        };
        assert!(validate_route(&route).is_err());
    }
}
