use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use usque_gateway_core::config::{CaptivePortalConfig, PortalLogoPosition};

use crate::{GatewayRouter, ProxyError};

struct LoginAttempts {
    failures: u8,
    window_started: Instant,
}

fn login_attempts() -> &'static Mutex<HashMap<(String, IpAddr), LoginAttempts>> {
    static ATTEMPTS: OnceLock<Mutex<HashMap<(String, IpAddr), LoginAttempts>>> = OnceLock::new();
    ATTEMPTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn portal_login_allowed(portal_id: &str, client_ip: IpAddr) -> bool {
    let now = Instant::now();
    let mut attempts = login_attempts()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if attempts.len() > 1_024 {
        attempts.retain(|_, attempt| {
            now.duration_since(attempt.window_started) < Duration::from_secs(600)
        });
    }
    let attempt = attempts
        .entry((portal_id.to_owned(), client_ip))
        .or_insert(LoginAttempts {
            failures: 0,
            window_started: now,
        });
    if now.duration_since(attempt.window_started) >= Duration::from_secs(60) {
        attempt.failures = 0;
        attempt.window_started = now;
    }
    attempt.failures < 8
}

fn portal_login_failed(portal_id: &str, client_ip: IpAddr) {
    let now = Instant::now();
    let mut attempts = login_attempts()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let attempt = attempts
        .entry((portal_id.to_owned(), client_ip))
        .or_insert(LoginAttempts {
            failures: 0,
            window_started: now,
        });
    if now.duration_since(attempt.window_started) >= Duration::from_secs(60) {
        attempt.failures = 0;
        attempt.window_started = now;
    }
    attempt.failures = attempt.failures.saturating_add(1);
}

fn portal_login_succeeded(portal_id: &str, client_ip: IpAddr) {
    login_attempts()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .remove(&(portal_id.to_owned(), client_ip));
}

pub(crate) async fn handle<S>(
    mut stream: BufReader<S>,
    peer: SocketAddr,
    portal: &CaptivePortalConfig,
    router: GatewayRouter,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
) -> Result<(), ProxyError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let path = request_path(target);
    let route = path.split('?').next().unwrap_or("/");
    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        if route == "/__usque_portal/logout" {
            router
                .revoke_captive_portal(&portal.id, peer.ip())
                .map_err(|error| ProxyError::Rejected(error.to_string()))?;
            let location = format!(
                "/__usque_portal/?portal={}",
                url::form_urlencoded::byte_serialize(portal.id.as_bytes()).collect::<String>()
            );
            return write_response(
                &mut stream,
                "303 See Other",
                Some(&location),
                "",
                method.eq_ignore_ascii_case("HEAD"),
            )
            .await;
        }
        if route == "/__usque_portal/success" && router.captive_portal_authorized(portal, peer.ip())
        {
            let body = success_page(portal);
            return write_response(
                &mut stream,
                "200 OK",
                None,
                &body,
                method.eq_ignore_ascii_case("HEAD"),
            )
            .await;
        }
        let body = landing_page(portal, &router, None);
        return write_response(
            &mut stream,
            "200 OK",
            None,
            &body,
            method.eq_ignore_ascii_case("HEAD"),
        )
        .await;
    }
    if !method.eq_ignore_ascii_case("POST") || route != "/__usque_portal/login" {
        let body = landing_page(
            portal,
            &router,
            Some("Authenticate through the captive portal before using this proxy."),
        );
        return write_response(
            &mut stream,
            "511 Network Authentication Required",
            None,
            &body,
            false,
        )
        .await;
    }
    if headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
    {
        return Err(ProxyError::Protocol);
    }
    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .ok_or(ProxyError::Protocol)?;
    if content_length == 0 || content_length > 16 * 1024 {
        return Err(ProxyError::Protocol);
    }
    let mut body = vec![0_u8; content_length];
    stream.read_exact(&mut body).await?;
    let fields = url::form_urlencoded::parse(&body)
        .into_owned()
        .collect::<std::collections::HashMap<_, _>>();
    let username = fields
        .get("username")
        .map(String::as_str)
        .unwrap_or_default();
    let password = fields
        .get("password")
        .map(String::as_str)
        .unwrap_or_default();
    let terms_accepted = !portal.require_terms
        || portal.terms_of_service.is_empty()
        || fields.get("terms").is_some_and(|value| value == "on");
    if username.len() > 64 || password.len() > 1024 || !terms_accepted {
        let body = landing_page(
            portal,
            &router,
            Some("Enter valid credentials and accept the terms of service."),
        );
        return write_response(&mut stream, "401 Unauthorized", None, &body, false).await;
    }
    if !portal_login_allowed(&portal.id, peer.ip()) {
        let body = landing_page(
            portal,
            &router,
            Some("Too many failed attempts. Try again in one minute."),
        );
        return write_response(&mut stream, "429 Too Many Requests", None, &body, false).await;
    }
    let login_portal = portal.clone();
    let login_router = router.clone();
    let username = username.to_owned();
    let password = password.to_owned();
    let grant = tokio::task::spawn_blocking(move || {
        login_router.captive_portal_login(&login_portal, peer.ip(), &username, &password)
    })
    .await
    .map_err(|error| ProxyError::Rejected(error.to_string()))?
    .map_err(|error| ProxyError::Rejected(error.to_string()))?;
    if grant.is_some() {
        portal_login_succeeded(&portal.id, peer.ip());
        let location = format!(
            "/__usque_portal/success?portal={}",
            url::form_urlencoded::byte_serialize(portal.id.as_bytes()).collect::<String>()
        );
        write_response(&mut stream, "303 See Other", Some(&location), "", false).await
    } else {
        portal_login_failed(&portal.id, peer.ip());
        let body = landing_page(portal, &router, Some("Invalid username or password."));
        write_response(&mut stream, "401 Unauthorized", None, &body, false).await
    }
}

pub fn is_portal_request(target: &str) -> bool {
    request_path(target)
        .split('?')
        .next()
        .is_some_and(|path| path.starts_with("/__usque_portal/"))
}

pub fn is_captive_probe(target: &str) -> bool {
    let path = request_path(target);
    matches!(
        path.split('?')
            .next()
            .unwrap_or("/")
            .to_ascii_lowercase()
            .as_str(),
        "/canonical.html"
            | "/success.txt"
            | "/hotspot-detect.html"
            | "/library/test/success.html"
            | "/generate_204"
            | "/gen_204"
            | "/connecttest.txt"
            | "/ncsi.txt"
            | "/connectivity-check.html"
            | "/check_network_status.txt"
    )
}

pub fn public_portal_url(
    delivery: &usque_gateway_core::config::PortalDeliveryConfig,
    portal_id: &str,
) -> Option<String> {
    let mut url = delivery.public_url.clone()?;
    url.query_pairs_mut().append_pair("portal", portal_id);
    Some(url.to_string())
}

pub(crate) fn request_path(target: &str) -> String {
    if target.starts_with('/') {
        return target.to_owned();
    }
    target
        .parse::<http::Uri>()
        .ok()
        .and_then(|uri| uri.path_and_query().map(|path| path.as_str().to_owned()))
        .unwrap_or_else(|| "/".to_owned())
}

pub(crate) async fn write_response<S>(
    stream: &mut BufReader<S>,
    status: &str,
    location: Option<&str>,
    body: &str,
    head_only: bool,
) -> Result<(), ProxyError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let location = location
        .map(|value| format!("Location: {value}\r\n"))
        .unwrap_or_default();
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n{location}\r\n",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    if !head_only && !body.is_empty() {
        stream.write_all(body.as_bytes()).await?;
    }
    stream.shutdown().await?;
    Ok(())
}

fn landing_page(
    portal: &CaptivePortalConfig,
    router: &GatewayRouter,
    error: Option<&str>,
) -> String {
    let logo = portal
        .logo_object
        .as_ref()
        .and_then(|reference| image_data(router, reference));
    let background = portal
        .background_object
        .as_ref()
        .and_then(|reference| image_data(router, reference));
    let alignment = match portal.logo_position {
        PortalLogoPosition::Left => "left",
        PortalLogoPosition::Center => "center",
        PortalLogoPosition::Right => "right",
    };
    let logo_html = logo
        .map(|image| format!(r#"<img class="logo" src="{image}" alt="">"#))
        .unwrap_or_default();
    let terms = if portal.terms_of_service.is_empty() {
        String::new()
    } else {
        format!(
            r#"<div class="terms">{}</div>"#,
            html(&portal.terms_of_service)
        )
    };
    let consent = if portal.require_terms && !portal.terms_of_service.is_empty() {
        r#"<label class="consent"><input name="terms" type="checkbox" required> I accept the Terms of Service</label>"#
    } else {
        ""
    };
    let error = error
        .map(|message| format!(r#"<p class="error" role="alert">{}</p>"#, html(message)))
        .unwrap_or_default();
    let background_image = background
        .map(|image| {
            format!("background-image:linear-gradient(0deg,#08101a88,#08101a88),url('{image}');")
        })
        .unwrap_or_default();
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title><style>
*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:28px;font-family:Inter,ui-sans-serif,system-ui,-apple-system,sans-serif;background:{};background-size:cover;background-position:center;color:{};{background_image}}}
.card{{width:min(100%,440px);padding:38px;border-radius:{}px;background:{};box-shadow:0 24px 80px #0007;text-align:{alignment}}}.logo{{width:{}px;height:{}px;object-fit:contain;margin-bottom:20px}}h1{{font-size:28px;line-height:1.2;margin:0 0 16px;text-align:left}}.welcome{{white-space:pre-line;line-height:1.6;text-align:left;opacity:.82}}form{{display:grid;gap:15px;margin-top:24px;text-align:left}}label{{font-size:13px;font-weight:600}}input{{width:100%;padding:13px 14px;border:1px solid #778391;border-radius:8px;background:#fff;color:#111;font:inherit}}button{{border:0;border-radius:8px;padding:14px;background:{};color:#fff;font:600 15px inherit;cursor:pointer}}.consent{{display:flex;align-items:center;gap:9px;font-weight:400}}.consent input{{width:17px;height:17px;accent-color:{}}}.terms{{max-height:150px;overflow:auto;padding:12px;border:1px solid #0003;border-radius:8px;white-space:pre-line;text-align:left;font-size:12px;line-height:1.5}}.error{{color:#a21d25;text-align:left;font-size:13px}}footer{{margin-top:24px;text-align:center;font-size:11px;opacity:.65}}
</style></head><body><main class="card">{logo_html}<h1>{}</h1><p class="welcome">{}</p>{error}<form method="post" action="/__usque_portal/login?portal={}"><label>Username<input name="username" autocomplete="username" maxlength="64" required autofocus></label><label>Password<input name="password" type="password" autocomplete="current-password" maxlength="1024" required></label>{terms}{consent}<button type="submit">{}</button></form><footer>Powered by Usque Gateway</footer></main></body></html>"#,
        html(&portal.title),
        html(&portal.background_color),
        html(&portal.text_color),
        portal.card_radius_px,
        rgba(&portal.card_color, portal.card_opacity_percent),
        portal.logo_size_px,
        portal.logo_size_px,
        html(&portal.accent_color),
        html(&portal.accent_color),
        html(&portal.title),
        html(&portal.welcome_text),
        html(&portal.id),
        html(&portal.button_text),
    )
}

fn success_page(portal: &CaptivePortalConfig) -> String {
    let destination = portal
        .success_url
        .as_ref()
        .map(|url| {
            format!(
                r#"<p><a href="{}">Continue to your destination</a></p>"#,
                html(url.as_str())
            )
        })
        .unwrap_or_default();
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connected</title><style>body{{font-family:system-ui,sans-serif;background:{};color:{};min-height:100vh;display:grid;place-items:center;margin:0}}main{{max-width:440px;padding:40px;border-radius:{}px;background:{};text-align:center}}a{{color:{};font-weight:650}}</style></head><body><main><h1>You’re connected</h1><p>Captive portal authentication succeeded. This client can now use the assigned proxy listener until the authorization expires.</p>{destination}<p><a href="/__usque_portal/logout?portal={}">Sign out</a></p></main></body></html>"#,
        html(&portal.background_color),
        html(&portal.text_color),
        portal.card_radius_px,
        rgba(&portal.card_color, portal.card_opacity_percent),
        html(&portal.accent_color),
        html(&portal.id),
    )
}

fn image_data(router: &GatewayRouter, reference: &std::path::Path) -> Option<String> {
    let contents = router.captive_portal_image(reference).ok().flatten()?;
    let mime = image_mime(&contents)?;
    Some(format!("data:{mime};base64,{}", STANDARD.encode(contents)))
}

fn image_mime(contents: &[u8]) -> Option<&'static str> {
    if contents.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if contents.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if contents.starts_with(b"GIF87a") || contents.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if contents.len() >= 12 && contents.starts_with(b"RIFF") && &contents[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

fn rgba(color: &str, opacity: u8) -> String {
    let channel = |range| u8::from_str_radix(&color[range], 16).unwrap_or(0);
    format!(
        "rgba({},{},{},{:.3})",
        channel(1..3),
        channel(3..5),
        channel(5..7),
        f32::from(opacity) / 100.0
    )
}

fn html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_portal_content() {
        assert_eq!(html("<script>\"'&"), "&lt;script&gt;&quot;&#39;&amp;");
    }

    #[test]
    fn accepts_only_safe_raster_images() {
        assert_eq!(image_mime(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(image_mime(b"<svg onload=alert(1)>"), None);
    }

    #[test]
    fn extracts_origin_and_absolute_request_paths() {
        assert_eq!(
            request_path("/__usque_portal/login"),
            "/__usque_portal/login"
        );
        assert_eq!(
            request_path("http://example.test/__usque_portal/login?x=1"),
            "/__usque_portal/login?x=1"
        );
        assert!(is_portal_request("/__usque_portal/success"));
        assert!(!is_portal_request("http://example.test/"));
    }

    #[test]
    fn recognizes_browser_captive_probes() {
        assert!(is_captive_probe(
            "http://detectportal.firefox.com/canonical.html"
        ));
        assert!(is_captive_probe(
            "http://detectportal.firefox.com/success.txt"
        ));
        assert!(is_captive_probe(
            "http://www.msftconnecttest.com/connecttest.txt"
        ));
        assert!(is_captive_probe("http://clients1.google.com/generate_204"));
        assert!(!is_captive_probe("https://passwords.google.com/"));
    }

    #[tokio::test]
    async fn authenticates_a_real_tcp_client_and_handles_success_and_logout() {
        use std::sync::Arc;
        use usque_gateway_core::{
            RouteAction,
            config::{
                FirewallConfig, InboundProtocol, IngressConfig, ListenerConfig, NetworkObjects,
            },
        };
        use usque_gateway_firewall::{EventLog, PolicyEngine};

        let directory =
            std::env::temp_dir().join(format!("usque-portal-test-{}", uuid::Uuid::new_v4()));
        let identity =
            usque_gateway_identity::IdentityStore::open(&directory).expect("identity store");
        identity
            .create_captive_user("guest", "guest-portal-password")
            .expect("captive user");
        let portal = CaptivePortalConfig {
            id: "guest".to_owned(),
            name: "Guest".to_owned(),
            enabled: true,
            title: "Guest test portal".to_owned(),
            welcome_text: "Welcome".to_owned(),
            button_text: "Sign in".to_owned(),
            terms_of_service: "Terms".to_owned(),
            require_terms: true,
            session_timeout_minutes: 60,
            allowed_users: vec!["guest".to_owned()],
            logo_object: None,
            background_object: None,
            logo_size_px: 96,
            logo_position: PortalLogoPosition::Center,
            background_color: "#101722".to_owned(),
            card_color: "#f4f6f8".to_owned(),
            text_color: "#17202a".to_owned(),
            accent_color: "#f2752e".to_owned(),
            card_opacity_percent: 96,
            card_radius_px: 24,
            success_url: None,
        };
        let listener_config = ListenerConfig {
            name: "portal-test".to_owned(),
            address: "127.0.0.1:0".parse().expect("address"),
            protocols: vec![InboundProtocol::Http],
            auth: None,
            allow_configured_users: false,
            allowed_users: Vec::new(),
            proxy_auth_enabled: Some(false),
            local_users: Vec::new(),
            captive_portal_enabled: true,
            captive_portal: Some("guest".to_owned()),
            mitm_enabled: false,
            mitm_profile: None,
            shadowsocks: None,
        };
        let ingress = IngressConfig {
            listeners: vec![listener_config.clone()],
            captive_portals: vec![portal.clone()],
            portal_delivery: Default::default(),
            sniff_timeout_ms: 5_000,
            max_header_bytes: 32_768,
            max_connections: 16,
            io_buffer_bytes: 16_384,
            connect_timeout_seconds: 1,
        };
        let firewall = FirewallConfig {
            kill_switch: true,
            default_action: RouteAction::Direct,
            default_acl_action: usque_gateway_core::config::AclAction::Allow,
            mesh_ingress_default_action: usque_gateway_core::config::AclAction::Allow,
            objects: NetworkObjects {
                ip_groups: vec![],
                domain_groups: vec![],
                port_groups: vec![],
                region_groups: vec![],
            },
            rules: vec![],
            log_capacity: 16,
        };
        let policy = Arc::new(PolicyEngine::new(&firewall, EventLog::new(16)));
        let router = GatewayRouter::dynamic(
            policy,
            crate::EgressRegistry::new(Duration::from_secs(1)),
            crate::MitigatorRegistry::new(None),
            Some(identity.clone()),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind portal");
        let address = listener.local_addr().expect("portal address");
        let server_router = router.clone();
        let server = tokio::spawn(async move {
            for _ in 0..6 {
                let (stream, peer) = listener.accept().await.expect("accept client");
                crate::http::handle(
                    BufReader::new(stream),
                    peer,
                    &listener_config,
                    &ingress,
                    server_router.clone(),
                )
                .await
                .expect("portal request");
            }
        });
        let unauthorized =
            portal_request(address, "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n").await;
        assert!(unauthorized.starts_with("HTTP/1.1 200 OK"));
        assert!(unauthorized.contains("Guest test portal"));
        assert!(unauthorized.contains("<h1>Guest test portal</h1>"));
        assert!(unauthorized.contains("action=\"/__usque_portal/login?portal=guest\""));
        let bad_body = "username=guest&password=incorrect-password&terms=on";
        let bad = portal_request(address, &format!("POST /__usque_portal/login HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n{bad_body}", bad_body.len())).await;
        assert!(bad.starts_with("HTTP/1.1 401 Unauthorized"));
        let body = "username=guest&password=guest-portal-password&terms=on";
        let login = portal_request(address, &format!("POST /__usque_portal/login HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n{body}", body.len())).await;
        assert!(login.starts_with("HTTP/1.1 303 See Other"));
        assert!(
            identity
                .portal_authorized("guest", "127.0.0.1".parse().expect("client"), &[])
                .expect("grant")
                .is_some()
        );
        let success = portal_request(
            address,
            "GET /__usque_portal/success HTTP/1.1\r\nHost: example.test\r\n\r\n",
        )
        .await;
        assert!(success.starts_with("HTTP/1.1 200 OK"));
        assert!(success.contains("You’re connected"));
        let logout = portal_request(
            address,
            "GET /__usque_portal/logout HTTP/1.1\r\nHost: example.test\r\n\r\n",
        )
        .await;
        assert!(logout.starts_with("HTTP/1.1 303 See Other"));
        let logged_out = portal_request(
            address,
            "GET /__usque_portal/success HTTP/1.1\r\nHost: example.test\r\n\r\n",
        )
        .await;
        assert!(logged_out.contains("Guest test portal"));
        assert!(!logged_out.contains("You’re connected"));
        server.await.expect("portal server");
        let direct_ingress = IngressConfig {
            listeners: Vec::new(),
            captive_portals: vec![portal.clone()],
            portal_delivery: usque_gateway_core::config::PortalDeliveryConfig {
                listen: None,
                tls_listen: None,
                certificate_path: None,
                private_key_path: None,
                public_url: Some(
                    "https://portal.test/__usque_portal/"
                        .parse()
                        .expect("portal URL"),
                ),
            },
            sniff_timeout_ms: 5_000,
            max_header_bytes: 32_768,
            max_connections: 16,
            io_buffer_bytes: 16_384,
            connect_timeout_seconds: 1,
        };
        let direct_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind direct portal");
        let direct_address = direct_listener.local_addr().expect("direct portal address");
        let direct_router = router.clone();
        let direct_server = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, peer) = direct_listener
                    .accept()
                    .await
                    .expect("accept direct client");
                crate::portal_delivery::serve_direct(
                    stream,
                    peer,
                    &direct_ingress,
                    direct_router.clone(),
                    false,
                )
                .await
                .expect("direct request");
            }
        });
        let api = portal_request(
            direct_address,
            "GET /.well-known/captive-portal?portal=guest HTTP/1.1\r\nHost: portal.test\r\n\r\n",
        )
        .await;
        assert!(api.starts_with("HTTP/1.1 200 OK"));
        assert!(api.contains("Content-Type: application/captive+json"));
        assert!(api.contains("\"captive\":true"));
        let probe = portal_request(
            direct_address,
            "GET /canonical.html HTTP/1.1\r\nHost: detectportal.firefox.com\r\n\r\n",
        )
        .await;
        assert!(probe.starts_with("HTTP/1.1 302 Found"));
        assert!(probe.contains("Location: https://portal.test/__usque_portal/?portal=guest"));
        direct_server.await.expect("direct portal server");
        drop(router);
        drop(identity);
        std::fs::remove_dir_all(directory).expect("remove test identity store");
    }

    async fn portal_request(address: SocketAddr, request: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect portal");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .await
            .expect("read response");
        String::from_utf8(response).expect("UTF-8 response")
    }
}
