use std::net::{IpAddr, SocketAddr};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use chrono::Utc;
use p256::{
    SecretKey,
    pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
};
use rand::RngCore;
use reqwest::{Client, RequestBuilder};
use serde::Serialize;
use serde_json::{Value, json};
use usque_gateway_core::config::{TunnelConfig, TunnelKind};
use zeroize::Zeroizing;

const API_ROOT: &str = "https://api.devices.cloudflare.com/v0a4471";
const DEVICES_ROOT: &str = "https://api.devices.cloudflare.com";
const MAX_RESPONSE: usize = 1024 * 1024;

pub struct EnrollmentMaterial {
    pub device_id: String,
    pub device_token: Zeroizing<String>,
    pub certificate_pem: String,
    pub private_key_pem: Zeroizing<String>,
    pub endpoint: SocketAddr,
    pub endpoint_public_key_base64: String,
    pub assigned_ipv4: IpAddr,
    pub assigned_ipv6: IpAddr,
    pub account_tag: Option<String>,
    pub profile: Option<CloudflareProfile>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CloudflareProfile {
    pub id: String,
    pub name: String,
    pub tunnel_protocol: String,
    pub source_tunnel: String,
}

pub async fn enroll(config: &TunnelConfig) -> Result<EnrollmentMaterial, anyhow::Error> {
    let config = prepare_access(config).await?;
    let config = &config;
    let client = api_client()?;
    let mut wireguard_secret = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut wireguard_secret);
    let wireguard_public = PublicKey::from(&StaticSecret::from(wireguard_secret));
    let public_key = STANDARD.encode(wireguard_public.to_bytes());
    let mesh = match &config.kind {
        TunnelKind::Mesh(mesh) => Some(mesh),
        TunnelKind::Standard => None,
    };
    let (account_tag, registration) = if !config.identity.device_id.is_empty() {
        let response = registration(config).await?;
        (config.identity.account_tag.clone(), response)
    } else if let Some(mesh) = mesh {
        let token = mesh.connector_token.as_ref().ok_or_else(|| {
            anyhow::anyhow!("a Cloudflare Mesh connector token is required for enrollment")
        })?;
        let token = token.resolve()?;
        let account = connector_account(token.as_str())?;
        let request = client
            .post(format!(
                "{DEVICES_ROOT}/v1/accounts/{account}/warp_connector"
            ))
            .json(&json!({
                "type": "linux",
                "name": config.profile,
                "model": "usque-gateway",
                "key": public_key,
                "warp_connector_token": token.as_str(),
            }));
        let response = send(authorize(request, config)?).await?;
        (Some(account), response)
    } else {
        let mut serial = [0_u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut serial);
        let serial = serial
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let registration = json!({
            "key": public_key,
            "install_id": "",
            "fcm_token": "",
            "tos": Utc::now().format("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string(),
            "model": config.profile,
            "type": "linux",
            "serial_number": serial,
            "os_version": "",
            "key_type": "curve25519",
            "tunnel_type": "wireguard",
            "locale": "en-US"
        });
        let request = client.post(format!("{API_ROOT}/reg")).json(&registration);
        (None, send(authorize(request, config)?).await?)
    };
    let registration = api_result(&registration);
    let device_id = string_field(registration, "id")?;
    let device_token = if !config.identity.device_id.is_empty() {
        config.identity.device_token.resolve()?
    } else {
        Zeroizing::new(string_field(registration, "token")?)
    };
    let account_tag = account_tag.or_else(|| {
        registration
            .pointer("/account/id")
            .and_then(Value::as_str)
            .map(str::to_owned)
    });

    let signing_key = SecretKey::random(&mut rand::rngs::OsRng);
    let public_key = signing_key.public_key().to_public_key_der()?;
    let private_key_pem = Zeroizing::new(signing_key.to_pkcs8_pem(LineEnding::LF)?.to_string());
    let enrollment = json!({
        "key": STANDARD.encode(public_key.as_bytes()),
        "key_type": "secp256r1",
        "tunnel_type": "masque",
        "type": "linux",
        "name": config.profile
    });
    let patch_url = if let Some(account) = account_tag.as_deref() {
        format!("{DEVICES_ROOT}/v1/accounts/{account}/reg/{device_id}")
    } else {
        format!("{API_ROOT}/reg/{device_id}")
    };
    let request = client
        .patch(patch_url)
        .bearer_auth(device_token.as_str())
        .json(&enrollment);
    let response = send(authorize(request, config)?).await?;
    let registration = api_result(&response);

    let key_pair = rcgen::KeyPair::from_pem(&private_key_pem)?;
    let mut certificate_params = rcgen::CertificateParams::default();
    certificate_params.distinguished_name = rcgen::DistinguishedName::new();
    certificate_params.serial_number = Some(rcgen::SerialNumber::from(0));
    certificate_params.not_before = time::OffsetDateTime::now_utc();
    certificate_params.not_after = certificate_params.not_before + time::Duration::days(1);
    let certificate = certificate_params.self_signed(&key_pair)?;
    let peer = pointer(registration, "/config/peers/0")?.clone();
    let endpoint_public_key_base64 = string_field(&peer, "public_key")?;
    let endpoint = endpoint_field(&peer, "endpoint")?;
    let assigned_ipv4 = address_field(registration, "/config/interface/addresses/v4")?;
    let assigned_ipv6 = address_field(registration, "/config/interface/addresses/v6")?;
    let profile = profile_from(registration, &config.id);
    Ok(EnrollmentMaterial {
        device_id,
        device_token,
        certificate_pem: certificate.pem(),
        private_key_pem,
        endpoint,
        endpoint_public_key_base64,
        assigned_ipv4,
        assigned_ipv6,
        account_tag,
        profile,
    })
}

pub async fn rotate_keys(config: &TunnelConfig) -> Result<EnrollmentMaterial, anyhow::Error> {
    if config.identity.device_id.is_empty() {
        anyhow::bail!("tunnel has not been enrolled");
    }
    let mut wireguard_secret = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut wireguard_secret);
    let wireguard_public = PublicKey::from(&StaticSecret::from(wireguard_secret));
    let url = if let Some(account) = config.identity.account_tag.as_deref() {
        format!(
            "{DEVICES_ROOT}/v1/accounts/{account}/reg/{}",
            config.identity.device_id
        )
    } else {
        format!("{API_ROOT}/reg/{}", config.identity.device_id)
    };
    let token = config.identity.device_token.resolve()?;
    let request = api_client()?
        .patch(url)
        .bearer_auth(token.as_str())
        .json(&json!({
            "key": STANDARD.encode(wireguard_public.to_bytes()),
            "key_type": "curve25519",
        }));
    send(authorize(request, config)?).await?;
    enroll(config).await
}

pub async fn registration(config: &TunnelConfig) -> Result<Value, anyhow::Error> {
    if config.identity.device_id.is_empty() {
        anyhow::bail!("tunnel has not been enrolled");
    }
    let url = if let Some(account) = config.identity.account_tag.as_deref() {
        format!(
            "{DEVICES_ROOT}/v1/accounts/{account}/reg/{}",
            config.identity.device_id
        )
    } else {
        format!("{API_ROOT}/reg/{}", config.identity.device_id)
    };
    let token = config.identity.device_token.resolve()?;
    let mut last_error = None;
    for attempt in 0..2 {
        let request = api_client()?.get(&url).bearer_auth(token.as_str());
        match send(authorize(request, config)?).await {
            Ok(response) => return Ok(response),
            Err(error)
                if error
                    .chain()
                    .filter_map(|cause| cause.downcast_ref::<reqwest::Error>())
                    .any(reqwest::Error::is_request) =>
            {
                last_error = Some(error);
                if attempt == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error.expect("registration attempts always set an error"))
}

pub(crate) async fn reporting_client(
    config: &TunnelConfig,
) -> Result<(TunnelConfig, Client), anyhow::Error> {
    let config = if config.identity.device_id.is_empty() {
        prepare_access(config).await?
    } else {
        config.clone()
    };
    Ok((config, api_client()?))
}

pub(crate) async fn send_report(
    request: RequestBuilder,
    config: &TunnelConfig,
) -> Result<Value, anyhow::Error> {
    send_inner(authorize(request, config)?, true).await
}

pub fn profile_from_registration(value: &Value, tunnel_id: &str) -> Option<CloudflareProfile> {
    profile_from(api_result(value), tunnel_id)
}

fn profile_from(value: &Value, tunnel_id: &str) -> Option<CloudflareProfile> {
    let policy = value.get("policy")?;
    let id = policy
        .get("profile_id")
        .or_else(|| policy.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("assigned-default")
        .to_owned();
    let name = policy
        .get("name")
        .or_else(|| policy.get("config_name"))
        .and_then(Value::as_str)
        .unwrap_or("Cloudflare assigned device profile")
        .to_owned();
    let tunnel_protocol = policy
        .get("tunnel_protocol")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Some(CloudflareProfile {
        id,
        name,
        tunnel_protocol,
        source_tunnel: tunnel_id.to_owned(),
    })
}

fn connector_account(token: &str) -> Result<String, anyhow::Error> {
    let decoded = STANDARD.decode(token.trim())?;
    let value: Value = serde_json::from_slice(&decoded)?;
    let account = string_field(&value, "a")?;
    if account.len() != 32 || !account.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        anyhow::bail!("Mesh token contains an invalid account tag");
    }
    let secret = string_field(&value, "s")?;
    let secret_bytes = STANDARD.decode(secret)?;
    if string_field(&value, "t")?.len() != 36 || !matches!(secret_bytes.len(), 32 | 64) {
        anyhow::bail!("Mesh token has an invalid tunnel ID or secret");
    }
    Ok(account)
}

async fn prepare_access(config: &TunnelConfig) -> Result<TunnelConfig, anyhow::Error> {
    let mut config = config.clone();
    let Some(access) = config.identity.access.as_mut() else {
        return Ok(config);
    };
    if access.assertion.is_some() || access.client_id.is_none() {
        return Ok(config);
    }
    let organization = access
        .organization
        .as_deref()
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 63
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Cloudflare Access service tokens require a valid organization/team name"
            )
        })?;
    let client_id = access
        .client_id
        .as_ref()
        .expect("checked above")
        .resolve()?;
    let client_secret = access
        .client_secret
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Access client ID and secret must be supplied together"))?
        .resolve()?;
    let addresses = access_addresses(organization).await?;
    let response = api_client_builder()
        .resolve_to_addrs(&format!("{organization}.cloudflareaccess.com"), &addresses)
        .build()?
        .get(format!("https://{organization}.cloudflareaccess.com/warp"))
        .header("CF-Access-Client-Id", client_id.as_str())
        .header("CF-Access-Client-Secret", client_secret.as_str())
        .send()
        .await?;
    if response.status() != reqwest::StatusCode::FOUND {
        anyhow::bail!(
            "Cloudflare Access service-token exchange returned HTTP {}",
            response.status()
        );
    }
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .ok_or_else(|| anyhow::anyhow!("Cloudflare Access response omitted the callback location"))?
        .to_str()?;
    let callback = url::Url::parse(location)?;
    let assertion = callback
        .query_pairs()
        .find(|(name, _)| name == "token")
        .map(|(_, value)| value.into_owned())
        .filter(|value| value.split('.').count() == 3)
        .ok_or_else(|| anyhow::anyhow!("Cloudflare Access callback did not contain a valid JWT"))?;
    let env = format!(
        "USQUE_{}_ACCESS_ASSERTION",
        config
            .id
            .to_ascii_uppercase()
            .replace(|character: char| !character.is_ascii_alphanumeric(), "_")
    );
    usque_gateway_core::config::ingest_secret(&env, assertion.as_str())?;
    access.assertion = Some(usque_gateway_core::config::SecretRef { env });
    Ok(config)
}

async fn access_addresses(organization: &str) -> Result<Vec<SocketAddr>, anyhow::Error> {
    let host = format!("{organization}.cloudflareaccess.com");
    let request = api_client()?
        .get("https://1.1.1.1/dns-query")
        .query(&[("name", host.as_str()), ("type", "A")])
        .header(reqwest::header::ACCEPT, "application/dns-json");
    let value = send(request).await?;
    let addresses = parse_access_addresses(&value);
    if addresses.is_empty() {
        anyhow::bail!("Cloudflare Access DNS returned no IPv4 addresses for the organization");
    }
    Ok(addresses)
}

fn parse_access_addresses(value: &Value) -> Vec<SocketAddr> {
    value
        .get("Answer")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|answer| answer.get("type").and_then(Value::as_u64) == Some(1))
        .filter_map(|answer| answer.get("data").and_then(Value::as_str))
        .filter_map(|address| address.parse::<IpAddr>().ok())
        .filter(IpAddr::is_ipv4)
        .take(8)
        .map(|address| SocketAddr::new(address, 443))
        .collect()
}

fn api_addresses() -> [SocketAddr; 2] {
    [
        SocketAddr::from(([162, 159, 137, 105], 443)),
        SocketAddr::from(([162, 159, 138, 105], 443)),
    ]
}

fn api_client_builder() -> reqwest::ClientBuilder {
    Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs("api.devices.cloudflare.com", &api_addresses())
        .user_agent("WARP for Android")
        .timeout(std::time::Duration::from_secs(15))
}

pub(crate) fn api_client() -> Result<Client, anyhow::Error> {
    Ok(api_client_builder().build()?)
}

pub(crate) async fn send_unauthenticated(request: RequestBuilder) -> Result<Value, anyhow::Error> {
    send(request).await
}

fn authorize(
    request: RequestBuilder,
    config: &TunnelConfig,
) -> Result<RequestBuilder, anyhow::Error> {
    let mut request = request.header("CF-Client-Version", crate::CLOUDFLARE_CLIENT_VERSION);
    if let Some(access) = &config.identity.access {
        if let Some(client_id) = &access.client_id {
            request = request.header("CF-Access-Client-Id", client_id.resolve()?.as_str());
        }
        if let Some(client_secret) = &access.client_secret {
            request = request.header("CF-Access-Client-Secret", client_secret.resolve()?.as_str());
        }
        if let Some(assertion) = &access.assertion {
            request = request.header("CF-Access-Jwt-Assertion", assertion.resolve()?.as_str());
        }
    }
    Ok(request)
}

async fn send(request: RequestBuilder) -> Result<Value, anyhow::Error> {
    send_inner(request, false).await
}

async fn send_inner(
    request: RequestBuilder,
    acknowledge_non_json: bool,
) -> Result<Value, anyhow::Error> {
    let response = request.send().await?;
    let status = response.status();
    if response
        .content_length()
        .is_some_and(|length| length as usize > MAX_RESPONSE)
    {
        anyhow::bail!("Cloudflare response too large");
    }
    let mut body = Vec::new();
    let mut response = response;
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_RESPONSE {
            anyhow::bail!("Cloudflare response too large");
        }
        body.extend_from_slice(&chunk);
    }
    let value: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) if status.is_success() && acknowledge_non_json => {
            tracing::debug!(%error, "Cloudflare reporting endpoint returned a non-JSON acknowledgement");
            Value::Null
        }
        Err(error) if status.is_success() => return Err(error.into()),
        Err(_) => Value::Null,
    };
    if !status.is_success() {
        let detail = value
            .pointer("/errors/0/message")
            .and_then(Value::as_str)
            .or_else(|| value.get("message").and_then(Value::as_str))
            .unwrap_or("unknown API error");
        anyhow::bail!("Cloudflare enrollment returned HTTP {status}: {detail}");
    }
    Ok(value)
}

fn api_result(value: &Value) -> &Value {
    value
        .get("result")
        .filter(|result| !result.is_null())
        .unwrap_or(value)
}

fn pointer<'a>(value: &'a Value, path: &str) -> Result<&'a Value, anyhow::Error> {
    value
        .pointer(path)
        .ok_or_else(|| anyhow::anyhow!("Cloudflare response is missing {path}"))
}

fn string_field(value: &Value, field: &str) -> Result<String, anyhow::Error> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("Cloudflare response has invalid {field}"))
}

fn address_field(value: &Value, path: &str) -> Result<IpAddr, anyhow::Error> {
    let text = pointer(value, path)?
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("invalid address at {path}"))?;
    Ok(text.split('/').next().unwrap_or(text).parse()?)
}

fn endpoint_field(peer: &Value, field: &str) -> Result<SocketAddr, anyhow::Error> {
    let endpoint = peer
        .get(field)
        .ok_or_else(|| anyhow::anyhow!("Cloudflare response is missing {field}"))?;
    let text = endpoint
        .get("v4")
        .or_else(|| endpoint.get("v6"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("Cloudflare endpoint is missing"))?;
    let address = if let Ok(address) = text.parse::<SocketAddr>() {
        address
    } else if let Ok(ip) = text.trim_matches(['[', ']']).parse::<IpAddr>() {
        SocketAddr::new(ip, 443)
    } else if let Some((ip, port)) = text.trim_matches(['[', ']']).rsplit_once(':') {
        SocketAddr::new(ip.parse()?, port.parse()?)
    } else {
        anyhow::bail!("invalid Cloudflare endpoint")
    };
    Ok(if address.port() == 0 {
        SocketAddr::new(address.ip(), 443)
    } else {
        address
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_registered_zero_port_endpoints() {
        let peer = json!({"endpoint": {"v4": "162.159.198.2:0"}});
        assert_eq!(
            endpoint_field(&peer, "endpoint").expect("endpoint"),
            "162.159.198.2:443".parse().expect("address")
        );
    }

    #[test]
    fn reads_the_assigned_cloudflare_profile() {
        let response = json!({"result": {"policy": {"profile_id": "p-1", "config_name": "Routers", "tunnel_protocol": "masque"}}});
        let profile = profile_from_registration(&response, "mesh-a").expect("profile");
        assert_eq!(profile.id, "p-1");
        assert_eq!(profile.name, "Routers");
        assert_eq!(profile.tunnel_protocol, "masque");
    }

    #[test]
    fn accepts_legacy_32_byte_connector_secrets() {
        let token = STANDARD.encode(format!(
            "{{\"a\":\"{}\",\"t\":\"ba3cf367-c846-4181-8c83-8726bbad3c11\",\"s\":\"{}\"}}",
            "0".repeat(32),
            STANDARD.encode([7_u8; 32])
        ));
        assert_eq!(
            connector_account(&token).expect("valid connector"),
            "0".repeat(32)
        );
    }

    #[test]
    fn parses_only_ipv4_access_answers() {
        let response = json!({"Answer": [
            {"type": 1, "data": "104.19.194.29"},
            {"type": 28, "data": "2606:4700:300a::6813:c21d"},
            {"type": 1, "data": "104.19.195.29"}
        ]});
        let addresses = parse_access_addresses(&response);
        assert_eq!(
            addresses,
            vec![
                "104.19.194.29:443".parse().expect("address"),
                "104.19.195.29:443".parse().expect("address"),
            ]
        );
    }

    #[test]
    fn rejects_malformed_connector_tokens() {
        let token = STANDARD.encode(br#"{"a":"bad","t":"short","s":"short"}"#);
        assert!(connector_account(&token).is_err());
    }
}
