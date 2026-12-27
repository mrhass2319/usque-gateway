mod mitm;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{
        Extension, Path, Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::{
    Config,
    config::{
        AccessConfig, FirewallConfig, FirewallRule, IdentityConfig, MeshConfig, SecretRef,
        TunnelConfig, TunnelKind, WebConfig, ingest_secret,
    },
    flow::FlowEvent,
};
use usque_gateway_firewall::{LogSummary, PolicyEngine};
use usque_gateway_identity::{AuthSession, Role};
use usque_gateway_masque::{
    CloudflareProfile, DexTestStatus, OpenVpnStatus, TelemetryStatus, TunnelStatus, WireGuardStatus,
};
use usque_gateway_supervisor::{
    RuntimeContext, ServiceStatus, SupervisorHandle, mitm_service_name,
};

#[derive(Clone)]
pub(crate) struct WebState {
    pub(crate) runtime: RuntimeContext,
    supervisor: SupervisorHandle,
    policy: Arc<PolicyEngine>,
    config: Arc<RwLock<Config>>,
    profiles: Arc<RwLock<HashMap<String, CloudflareProfile>>>,
    config_update: Arc<Mutex<()>>,
    resources: Arc<Mutex<usque_gateway_supervisor::ProcessMonitor>>,
    login_limiter: Arc<Mutex<crate::session::LoginLimiter>>,
    secure_cookie: bool,
    active_requests: Arc<AtomicU64>,
}

pub struct WebServer {
    address: SocketAddr,
    cancellation: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
    active_requests: Arc<AtomicU64>,
}

impl WebServer {
    pub async fn new(
        config: &WebConfig,
        runtime: RuntimeContext,
        supervisor: SupervisorHandle,
        cancellation: CancellationToken,
    ) -> Result<Self, anyhow::Error> {
        let active_requests = Arc::new(AtomicU64::new(0));
        let state = WebState {
            policy: runtime.policy().clone(),
            config: runtime.shared_config(),
            runtime,
            supervisor,
            profiles: Arc::new(RwLock::new(HashMap::new())),
            config_update: Arc::new(Mutex::new(())),
            resources: Arc::new(Mutex::new(usque_gateway_supervisor::ProcessMonitor::new())),
            login_limiter: Arc::new(Mutex::new(crate::session::LoginLimiter::new())),
            secure_cookie: config.tls.is_some(),
            active_requests: Arc::clone(&active_requests),
        };
        let app = Router::new()
            .route("/", get(index))
            .route("/api/v1/auth/login", post(login))
            .route("/api/v1/auth/logout", post(logout))
            .route("/api/v1/auth/session", get(session_info))
            .route("/api/v1/users", get(list_users).post(create_user))
            .route(
                "/api/v1/users/{username}",
                put(update_user).delete(delete_user),
            )
            .route(
                "/api/v1/captive-users",
                get(list_captive_users).post(create_captive_user),
            )
            .route(
                "/api/v1/captive-users/{username}",
                put(update_captive_user).delete(delete_captive_user),
            )
            .route("/api/v1/captive-grants", get(list_captive_grants))
            .route("/api/v1/captive-grants/revoke", post(revoke_captive_grant))
            .route("/api/v1/objects", get(list_objects).post(upload_object))
            .route("/api/v1/objects/{name}", delete(delete_object))
            .route("/api/v1/portal-assets/{name}", get(portal_asset))
            .route("/api/v1/application-icons/{slug}", get(application_icon))
            .route("/api/v1/status", get(status))
            .route("/api/v1/tunnels", get(tunnels))
            .route("/api/v1/tunnels/{id}/reconnect", post(reconnect))
            .route(
                "/api/v1/tunnels/{id}/connection",
                post(set_tunnel_connection),
            )
            .route("/api/v1/tunnels/{id}/enroll", post(enroll_tunnel))
            .route("/api/v1/tunnels/{id}/rotate-keys", post(rotate_tunnel_keys))
            .route(
                "/api/v1/tunnels/{id}",
                put(update_tunnel).delete(delete_tunnel),
            )
            .route("/api/v1/cloudflare/tunnels", post(setup_tunnel))
            .route("/api/v1/cloudflare/profiles", get(cloudflare_profiles))
            .route("/api/v1/cloudflare/control/{id}", get(cloudflare_control))
            .route(
                "/api/v1/cloudflare/inventory/{id}",
                get(cloudflare_inventory),
            )
            .route("/api/v1/cloudflare/routes/{id}", post(create_mesh_route))
            .route(
                "/api/v1/cloudflare/routes/{id}/{route}",
                put(update_mesh_route).delete(delete_mesh_route),
            )
            .route(
                "/api/v1/cloudflare/registration/{id}",
                delete(delete_cloudflare_registration),
            )
            .route(
                "/api/v1/cloudflare/account-api",
                post(configure_account_api),
            )
            .route(
                "/api/v1/cloudflare/diagnostics",
                get(cloudflare_diagnostics),
            )
            .route(
                "/api/v1/cloudflare/diagnostics/{id}/connectivity",
                post(cloudflare_connectivity),
            )
            .route(
                "/api/v1/cloudflare/diagnostics/{id}/speed-test",
                post(cloudflare_speed_test),
            )
            .route("/api/v1/cloudflare/dex", get(cloudflare_dex))
            .route("/api/v1/dns/stats", get(crate::dns::stats))
            .route("/api/v1/cloudflare/dex/{tunnel}/{test}", post(run_dex_test))
            .route("/api/v1/service/restart", post(restart_service))
            .route("/api/v1/services", get(services))
            .route("/api/v1/services/{name}/{action}", post(control_service))
            .route("/api/v1/system/resources", get(system_resources))
            .route("/api/v1/gateway/interfaces", get(gateway_interfaces))
            .route("/api/v1/wireguard", get(wireguard_status))
            .route("/api/v1/openvpn", get(openvpn_status).post(setup_openvpn))
            .route("/api/v1/logs", get(logs))
            .route("/api/v1/flows", get(flows))
            .route("/api/v1/insights", get(insights))
            .route("/api/v1/logs/stream", get(log_stream))
            .route("/api/v1/config", get(get_config).put(update_config))
            .route("/api/v1/firewall", get(get_firewall).put(update_firewall))
            .route("/api/v1/firewall/reorder", post(reorder_firewall_rules))
            .route("/api/v1/firewall/rules", post(create_firewall_rule))
            .route(
                "/api/v1/firewall/rules/{id}",
                put(update_firewall_rule).delete(delete_firewall_rule),
            )
            .route(
                "/api/v1/firewall/rules/{id}/enabled",
                post(set_firewall_rule_enabled),
            )
            .route("/api/v1/firewall/kill-switch", post(set_kill_switch))
            .route("/api/v1/firewall/audit", get(firewall_audit))
            .route("/api/v1/secrets", post(add_secret))
            .nest("/api/v1/mitm", mitm::router(state.clone()))
            .layer(middleware::from_fn_with_state(state.clone(), authenticate))
            .with_state(state.clone());
        let address = config.listen;
        let task = if let Some(tls) = &config.tls {
            let certificate_path = state
                .runtime
                .identity()
                .materialize(&tls.certificate_path)?;
            let private_key_path = state
                .runtime
                .identity()
                .materialize(&tls.private_key_path)?;
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(
                certificate_path,
                private_key_path,
            )
            .await?;
            let handle = axum_server::Handle::new();
            let shutdown = handle.clone();
            let server_cancellation = cancellation.clone();
            tokio::spawn(async move {
                server_cancellation.cancelled().await;
                shutdown.graceful_shutdown(Some(Duration::from_secs(5)));
            });
            tokio::spawn(async move {
                if let Err(error) = axum_server::bind_rustls(address, tls)
                    .handle(handle)
                    .serve(app.into_make_service())
                    .await
                {
                    tracing::error!(%error, "HTTPS Web GUI server failed");
                }
            })
        } else {
            let listener = tokio::net::TcpListener::bind(address).await?;
            let server_cancellation = cancellation.clone();
            tokio::spawn(async move {
                let server = axum::serve(listener, app)
                    .with_graceful_shutdown(server_cancellation.cancelled_owned());
                if let Err(error) = server.await {
                    tracing::error!(%error, "Web GUI server failed");
                }
            })
        };
        Ok(Self {
            address,
            cancellation,
            task: Some(task),
            active_requests,
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn resource_usage(&self) -> BTreeMap<String, u64> {
        BTreeMap::from([(
            "active_requests".to_owned(),
            self.active_requests.load(Ordering::Relaxed),
        )])
    }
    pub fn health(&self) -> Result<(), String> {
        if self
            .task
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
        {
            Err("web administration server stopped unexpectedly".to_owned())
        } else {
            Ok(())
        }
    }
    pub async fn shutdown(mut self) {
        self.cancellation.cancel();
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(6), task).await;
        }
    }
}

struct ActiveRequest(Arc<AtomicU64>);
impl ActiveRequest {
    fn new(counter: Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}
impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn authenticate(
    State(state): State<WebState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let _active = ActiveRequest::new(state.active_requests.clone());
    if matches!(request.uri().path(), "/" | "/api/v1/auth/login") {
        return security_headers(next.run(request).await, state.secure_cookie);
    }
    let session = crate::session::cookie_token(request.headers());
    let session = match session {
        Some(token) => state.runtime.identity().session(&token).ok().flatten(),
        None => None,
    };
    let Some(session) = session else {
        return security_headers(
            (
                StatusCode::UNAUTHORIZED,
                "session expired or authentication required",
            )
                .into_response(),
            state.secure_cookie,
        );
    };
    if request.uri().path() != "/api/v1/auth/logout"
        && session.role == Role::Viewer
        && !matches!(
            request.method(),
            &axum::http::Method::GET | &axum::http::Method::HEAD
        )
    {
        return security_headers(
            (StatusCode::FORBIDDEN, "viewer role is read-only").into_response(),
            state.secure_cookie,
        );
    }
    request.extensions_mut().insert(session);
    security_headers(next.run(request).await, state.secure_cookie)
}

fn security_headers(mut response: Response, secure_transport: bool) -> Response {
    response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'".parse().expect("static CSP"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        "nosniff".parse().expect("static header"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        "no-referrer".parse().expect("static header"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        "no-store".parse().expect("static header"),
    );
    if secure_transport {
        response.headers_mut().insert(
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=31536000".parse().expect("static header"),
        );
    }
    response
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn applies_security_headers_to_tls_and_plaintext_responses() {
        let secure = security_headers(Response::new(axum::body::Body::empty()), true);
        assert_eq!(
            secure
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            secure
                .headers()
                .get(header::REFERRER_POLICY)
                .and_then(|value| value.to_str().ok()),
            Some("no-referrer")
        );
        assert_eq!(
            secure
                .headers()
                .get(header::STRICT_TRANSPORT_SECURITY)
                .and_then(|value| value.to_str().ok()),
            Some("max-age=31536000")
        );
        let plaintext = security_headers(Response::new(axum::body::Body::empty()), false);
        assert!(
            !plaintext
                .headers()
                .contains_key(header::STRICT_TRANSPORT_SECURITY)
        );
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    username: String,
    password: String,
}

async fn login(
    State(state): State<WebState>,
    Json(input): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    if input.username.len() > 64 || input.password.len() > 1024 {
        return Err((StatusCode::BAD_REQUEST, "invalid credentials".to_owned()));
    }
    let key = input.username.to_ascii_lowercase();
    if !state.login_limiter.lock().await.allowed(&key) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed attempts; retry later".to_owned(),
        ));
    }
    let identity = Arc::clone(state.runtime.identity());
    let username = input.username;
    let password = input.password;
    let session =
        tokio::task::spawn_blocking(move || identity.authenticate_web(&username, &password))
            .await
            .map_err(api_internal)?
            .map_err(api_internal)?;
    let Some(session) = session else {
        state.login_limiter.lock().await.failed(&key);
        return Err((
            StatusCode::UNAUTHORIZED,
            "invalid username or password".to_owned(),
        ));
    };
    state.login_limiter.lock().await.succeeded(&key);
    let token = state
        .runtime
        .identity()
        .create_session(&session.username)
        .map_err(api_internal)?;
    let mut response = Json(session).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        crate::session::session_cookie(&token, state.secure_cookie),
    );
    Ok(response)
}

async fn logout(State(state): State<WebState>, headers: HeaderMap) -> Response {
    if let Some(token) = crate::session::cookie_token(&headers) {
        let _ = state.runtime.identity().delete_session(&token);
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        crate::session::clear_cookie(state.secure_cookie),
    );
    response
}

async fn session_info(Extension(session): Extension<AuthSession>) -> Json<AuthSession> {
    Json(session)
}

fn require_admin(session: &AuthSession) -> Result<(), ApiError> {
    if session.role == Role::Admin {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            "administrator role required".to_owned(),
        ))
    }
}

async fn list_users(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
) -> Result<Json<Vec<usque_gateway_identity::User>>, ApiError> {
    require_admin(&session)?;
    state
        .runtime
        .identity()
        .list_users()
        .map(Json)
        .map_err(api_internal)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateUserRequest {
    username: String,
    password: String,
    role: Role,
}

async fn create_user(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
    Json(input): Json<CreateUserRequest>,
) -> Result<Json<usque_gateway_identity::User>, ApiError> {
    require_admin(&session)?;
    let user = state
        .runtime
        .identity()
        .create_user(&input.username, &input.password, input.role)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    state.policy.log().emit(FlowEvent::system(
        "service",
        &format!("User {} created by {}", user.username, session.username),
    ));
    Ok(Json(user))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateUserRequest {
    role: Option<Role>,
    enabled: Option<bool>,
    password: Option<String>,
}

async fn update_user(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
    Path(username): Path<String>,
    Json(input): Json<UpdateUserRequest>,
) -> Result<Json<usque_gateway_identity::User>, ApiError> {
    require_admin(&session)?;
    let existing = state
        .runtime
        .identity()
        .user(&username)
        .map_err(api_internal)?
        .ok_or((StatusCode::NOT_FOUND, "unknown user".to_owned()))?;
    let removing_admin = existing.role == Role::Admin
        && existing.enabled
        && (input.role.is_some_and(|role| role != Role::Admin) || input.enabled == Some(false));
    if removing_admin
        && state
            .runtime
            .identity()
            .admin_count()
            .map_err(api_internal)?
            <= 1
    {
        return Err((
            StatusCode::CONFLICT,
            "cannot remove the last enabled administrator".to_owned(),
        ));
    }
    let user = state
        .runtime
        .identity()
        .update_user(
            &username,
            input.role,
            input.enabled,
            input.password.as_deref(),
        )
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    state.policy.log().emit(FlowEvent::system(
        "service",
        &format!("User {} updated by {}", username, session.username),
    ));
    Ok(Json(user))
}

async fn delete_user(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
    Path(username): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_admin(&session)?;
    if session.username == username {
        return Err((
            StatusCode::CONFLICT,
            "cannot delete the active administrator account".to_owned(),
        ));
    }
    let existing = state
        .runtime
        .identity()
        .user(&username)
        .map_err(api_internal)?
        .ok_or((StatusCode::NOT_FOUND, "unknown user".to_owned()))?;
    if existing.role == Role::Admin
        && existing.enabled
        && state
            .runtime
            .identity()
            .admin_count()
            .map_err(api_internal)?
            <= 1
    {
        return Err((
            StatusCode::CONFLICT,
            "cannot delete the last enabled administrator".to_owned(),
        ));
    }
    state
        .runtime
        .identity()
        .delete_user(&username)
        .map_err(api_internal)?;
    state.policy.log().emit(FlowEvent::system(
        "service",
        &format!("User {} deleted by {}", username, session.username),
    ));
    Ok(StatusCode::NO_CONTENT)
}

async fn list_captive_users(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
) -> Result<Json<Vec<usque_gateway_identity::CaptiveUser>>, ApiError> {
    require_admin(&session)?;
    state
        .runtime
        .identity()
        .list_captive_users()
        .map(Json)
        .map_err(api_internal)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateCaptiveUserRequest {
    username: String,
    password: String,
}

async fn create_captive_user(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
    Json(input): Json<CreateCaptiveUserRequest>,
) -> Result<Json<usque_gateway_identity::CaptiveUser>, ApiError> {
    require_admin(&session)?;
    let user = state
        .runtime
        .identity()
        .create_captive_user(&input.username, &input.password)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    state.policy.log().emit(FlowEvent::system(
        "service",
        &format!(
            "Captive portal user {} created by {}",
            user.username, session.username
        ),
    ));
    Ok(Json(user))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateCaptiveUserRequest {
    enabled: Option<bool>,
    password: Option<String>,
}

async fn update_captive_user(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
    Path(username): Path<String>,
    Json(input): Json<UpdateCaptiveUserRequest>,
) -> Result<Json<usque_gateway_identity::CaptiveUser>, ApiError> {
    require_admin(&session)?;
    let user = state
        .runtime
        .identity()
        .update_captive_user(&username, input.enabled, input.password.as_deref())
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    state.policy.log().emit(FlowEvent::system(
        "service",
        &format!(
            "Captive portal user {} updated by {}; existing client authorizations revoked",
            username, session.username
        ),
    ));
    Ok(Json(user))
}

async fn delete_captive_user(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
    Path(username): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_admin(&session)?;
    if !state
        .runtime
        .identity()
        .delete_captive_user(&username)
        .map_err(api_internal)?
    {
        return Err((
            StatusCode::NOT_FOUND,
            "unknown captive portal user".to_owned(),
        ));
    }
    state.policy.log().emit(FlowEvent::system(
        "service",
        &format!(
            "Captive portal user {} deleted by {}",
            username, session.username
        ),
    ));
    Ok(StatusCode::NO_CONTENT)
}

async fn list_captive_grants(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
) -> Result<Json<Vec<usque_gateway_identity::PortalGrant>>, ApiError> {
    require_admin(&session)?;
    state
        .runtime
        .identity()
        .list_portal_grants()
        .map(Json)
        .map_err(api_internal)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeCaptiveGrantRequest {
    portal_id: String,
    client_ip: IpAddr,
}

async fn revoke_captive_grant(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
    Json(input): Json<RevokeCaptiveGrantRequest>,
) -> Result<StatusCode, ApiError> {
    require_admin(&session)?;
    if !state
        .runtime
        .identity()
        .revoke_portal_grant(&input.portal_id, input.client_ip)
        .map_err(api_internal)?
    {
        return Err((
            StatusCode::NOT_FOUND,
            "captive portal authorization not found".to_owned(),
        ));
    }
    state.policy.log().emit(FlowEvent::system(
        "service",
        &format!(
            "Captive portal authorization for {} on {} revoked by {}",
            input.client_ip, input.portal_id, session.username
        ),
    ));
    Ok(StatusCode::NO_CONTENT)
}

async fn application_icon(
    State(state): State<WebState>,
    Path(slug): Path<String>,
) -> Result<Response, ApiError> {
    let contents = state
        .runtime
        .identity()
        .application_icon(&slug)
        .map_err(api_internal)?
        .ok_or((
            StatusCode::NOT_FOUND,
            "application icon not found".to_owned(),
        ))?;
    Ok((
        [
            (header::CONTENT_TYPE, "image/svg+xml"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        contents.to_vec(),
    )
        .into_response())
}

async fn portal_asset(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    require_admin(&session)?;
    let metadata = state
        .runtime
        .identity()
        .list_objects()
        .map_err(api_internal)?
        .into_iter()
        .find(|object| object.name == name && object.kind == "image")
        .ok_or((StatusCode::NOT_FOUND, "portal image not found".to_owned()))?;
    let contents = state
        .runtime
        .identity()
        .object(&metadata.name)
        .map_err(api_internal)?
        .ok_or((StatusCode::NOT_FOUND, "portal image not found".to_owned()))?;
    let mime = portal_image_mime(&contents).ok_or((
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "portal images must be PNG, JPEG, GIF, or WebP".to_owned(),
    ))?;
    Ok((
        [
            (header::CONTENT_TYPE, mime),
            (header::CACHE_CONTROL, "private, max-age=60"),
        ],
        contents.to_vec(),
    )
        .into_response())
}

fn portal_image_mime(contents: &[u8]) -> Option<&'static str> {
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

async fn list_objects(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
) -> Result<Json<Vec<usque_gateway_identity::ObjectMetadata>>, ApiError> {
    require_admin(&session)?;
    state
        .runtime
        .identity()
        .list_objects()
        .map(Json)
        .map_err(api_internal)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObjectUpload {
    name: String,
    kind: String,
    contents: String,
    encoding: Option<String>,
}

async fn upload_object(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
    Json(input): Json<ObjectUpload>,
) -> Result<Json<Mutation>, ApiError> {
    require_admin(&session)?;
    let contents = match input.encoding.as_deref() {
        None => {
            if input.contents.is_empty() || input.contents.len() > 2 * 1024 * 1024 {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "object contents must contain 1-2097152 bytes".to_owned(),
                ));
            }
            input.contents.into_bytes()
        }
        Some("base64") if input.kind == "image" => {
            use base64::Engine as _;
            if input.contents.is_empty() || input.contents.len() > 3 * 1024 * 1024 {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "encoded image contents must contain 1-3145728 bytes".to_owned(),
                ));
            }
            base64::engine::general_purpose::STANDARD
                .decode(input.contents.as_bytes())
                .map_err(|_| {
                    (
                        StatusCode::BAD_REQUEST,
                        "invalid base64 image contents".to_owned(),
                    )
                })?
        }
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                "base64 encoding is supported only for portal images".to_owned(),
            ));
        }
    };
    if contents.is_empty() || contents.len() > 2 * 1024 * 1024 {
        return Err((
            StatusCode::BAD_REQUEST,
            "decoded object contents must contain 1-2097152 bytes".to_owned(),
        ));
    }
    if input.kind == "image" && portal_image_mime(&contents).is_none() {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "portal images must be PNG, JPEG, GIF, or WebP".to_owned(),
        ));
    }
    state
        .runtime
        .identity()
        .put_object(&input.name, &input.kind, &contents)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    state.policy.log().emit(FlowEvent::system(
        "service",
        &format!("Object {} uploaded by {}", input.name, session.username),
    ));
    Ok(Json(Mutation {
        status: format!("Object {} stored encrypted", input.name),
        restart_required: false,
    }))
}

async fn delete_object(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_admin(&session)?;
    let config = state.config.read().await.clone();
    if object_in_use(&config, &name) {
        return Err((
            StatusCode::CONFLICT,
            "object is referenced by the active configuration".to_owned(),
        ));
    }
    state
        .runtime
        .identity()
        .delete_object(&name)
        .map_err(api_internal)?;
    state.policy.log().emit(FlowEvent::system(
        "service",
        &format!("Object {} deleted by {}", name, session.username),
    ));
    Ok(StatusCode::NO_CONTENT)
}

fn object_in_use(config: &Config, name: &str) -> bool {
    let reference = format!("object://{name}");
    let mut paths = Vec::new();
    if let Some(tls) = &config.web.tls {
        paths.extend([tls.certificate_path.clone(), tls.private_key_path.clone()]);
    }
    for listener in [&config.dns.dot_listen, &config.dns.doh_listen]
        .into_iter()
        .flatten()
    {
        paths.extend([
            listener.certificate_path.clone(),
            listener.private_key_path.clone(),
        ]);
    }
    paths.extend(config.mitigation.ca_certificate_path.clone());
    paths.extend(config.mitigation.ca_private_key_path.clone());
    paths.extend(config.mitigation.upstream_ca_certificate_paths.clone());
    paths.extend(
        config
            .openvpn
            .profiles
            .iter()
            .map(|profile| profile.config_path.clone()),
    );
    paths.extend(config.ingress.portal_delivery.certificate_path.clone());
    paths.extend(config.ingress.portal_delivery.private_key_path.clone());
    for portal in &config.ingress.captive_portals {
        paths.extend(portal.logo_object.clone());
        paths.extend(portal.background_object.clone());
    }
    for tunnel in &config.masque.tunnels {
        paths.extend([
            tunnel.identity.certificate_path.clone(),
            tunnel.identity.private_key_path.clone(),
        ]);
    }
    paths.iter().any(|path| path.to_string_lossy() == reference)
}

#[derive(Serialize)]
struct Status {
    service: &'static str,
    version: &'static str,
    kill_switch: bool,
    logs: LogSummary,
}
async fn status(State(state): State<WebState>) -> Json<Status> {
    Json(Status {
        service: "usque-gateway",
        version: env!("CARGO_PKG_VERSION"),
        kill_switch: state.policy.kill_switch().await,
        logs: state.policy.log().summary(),
    })
}
#[derive(Debug, Serialize)]
struct HostInterface {
    name: String,
    addresses: Vec<String>,
    up: bool,
}

#[cfg(target_os = "linux")]
async fn gateway_interfaces() -> Result<Json<Vec<HostInterface>>, ApiError> {
    let links = std::process::Command::new("ip")
        .args(["-o", "link", "show"])
        .output()
        .map_err(api_internal)?;
    let addresses = std::process::Command::new("ip")
        .args(["-o", "addr", "show"])
        .output()
        .map_err(api_internal)?;
    if !links.status.success() || !addresses.status.success() {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not inspect host interfaces".to_owned(),
        ));
    }
    Ok(Json(parse_host_interfaces(
        &String::from_utf8_lossy(&links.stdout),
        &String::from_utf8_lossy(&addresses.stdout),
    )))
}

#[cfg(not(target_os = "linux"))]
async fn gateway_interfaces() -> Result<Json<Vec<HostInterface>>, ApiError> {
    Ok(Json(Vec::new()))
}

fn parse_host_interfaces(links: &str, addresses: &str) -> Vec<HostInterface> {
    let mut addresses_by_name = HashMap::new();
    for line in addresses.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 4 {
            continue;
        }
        let name = fields[1]
            .trim_end_matches(':')
            .split('@')
            .next()
            .unwrap_or(fields[1]);
        for (family, address) in fields.iter().zip(fields.iter().skip(1)) {
            if matches!(*family, "inet" | "inet6") {
                addresses_by_name
                    .entry(name.to_string())
                    .or_insert_with(Vec::new)
                    .push(address.to_string());
            }
        }
    }
    let mut interfaces = links
        .lines()
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 3 {
                return None;
            }
            let name = fields[1]
                .trim_end_matches(':')
                .split('@')
                .next()
                .unwrap_or(fields[1]);
            if name == "lo" || name.starts_with("usque-") || name == "CloudflareWARP" {
                return None;
            }
            Some(HostInterface {
                name: name.to_owned(),
                addresses: addresses_by_name.remove(name).unwrap_or_default(),
                up: fields[2].contains("UP"),
            })
        })
        .collect::<Vec<_>>();
    interfaces.sort_by(|left, right| left.name.cmp(&right.name));
    interfaces
}

async fn tunnels(State(state): State<WebState>) -> Json<Vec<TunnelStatus>> {
    Json(match state.runtime.masque() {
        Some(pool) => pool.statuses().await,
        None => Vec::new(),
    })
}
async fn reconnect(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let pool = state
        .runtime
        .masque()
        .clone()
        .ok_or((StatusCode::NOT_FOUND, "MASQUE pool unavailable".to_owned()))?;
    if let Err(error) = pool.reconnect(&id).await {
        let configured = state
            .config
            .read()
            .await
            .masque
            .tunnels
            .iter()
            .any(|tunnel| tunnel.id == id);
        return Err(if configured {
            (
                StatusCode::CONFLICT,
                "tunnel is saved but not active; restart the service first".to_owned(),
            )
        } else {
            (StatusCode::NOT_FOUND, error.to_string())
        });
    }
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectionRequest {
    enabled: bool,
}
async fn set_tunnel_connection(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(input): Json<ConnectionRequest>,
) -> Result<Json<Mutation>, ApiError> {
    let pool = state
        .runtime
        .masque()
        .clone()
        .ok_or((StatusCode::NOT_FOUND, "MASQUE pool unavailable".to_owned()))?;
    let mut current = state.config.read().await.clone();
    let tunnel = current
        .masque
        .tunnels
        .iter_mut()
        .find(|tunnel| tunnel.id == id)
        .ok_or((StatusCode::NOT_FOUND, "unknown tunnel".to_owned()))?;
    tunnel.enabled = input.enabled;
    current
        .validate()
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    persist(&state, &current).await.map_err(api_internal)?;
    pool.set_enabled(&id, input.enabled)
        .await
        .map_err(api_internal)?;
    *state.config.write().await = current;
    Ok(Json(Mutation {
        status: if input.enabled {
            "tunnel enabled and connecting".to_owned()
        } else {
            "tunnel disconnected and removed from load balancing".to_owned()
        },
        restart_required: false,
    }))
}

type ApiError = (StatusCode, String);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WarpSetupRequest {
    name: String,
    profile: Option<String>,
    mode: Option<String>,
    endpoint: Option<SocketAddr>,
    sni: Option<String>,
    mesh_token: Option<String>,
    organization: Option<String>,
    access_client_id: Option<String>,
    access_client_secret: Option<String>,
    access_assertion: Option<String>,
}

#[derive(Serialize)]
struct SetupResponse {
    status: String,
    restart_required: bool,
    profiles: Vec<CloudflareProfile>,
}

async fn setup_tunnel(
    State(state): State<WebState>,
    Json(request): Json<WarpSetupRequest>,
) -> Result<Json<SetupResponse>, ApiError> {
    let id = normalize_id(&request.name)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    let mut current = state.config.read().await.clone();
    if current.masque.tunnels.iter().any(|tunnel| tunnel.id == id)
        || current.masque.tunnels.len() >= 10
    {
        return Err((
            StatusCode::CONFLICT,
            "tunnel ID exists or the 10-tunnel limit was reached".to_owned(),
        ));
    }
    let prefix = format!("USQUE_{}", id.replace('-', "_").to_ascii_uppercase());
    let access = if request.access_client_id.is_some()
        || request.access_client_secret.is_some()
        || request.access_assertion.is_some()
    {
        Some(AccessConfig {
            organization: request.organization.clone(),
            client_id: ingest_optional_secret(
                request.access_client_id.as_deref(),
                &format!("{prefix}_ACCESS_CLIENT_ID"),
            )
            .map_err(api_internal)?,
            client_secret: ingest_optional_secret(
                request.access_client_secret.as_deref(),
                &format!("{prefix}_ACCESS_CLIENT_SECRET"),
            )
            .map_err(api_internal)?,
            assertion: ingest_optional_secret(
                request.access_assertion.as_deref(),
                &format!("{prefix}_ACCESS_ASSERTION"),
            )
            .map_err(api_internal)?,
        })
    } else {
        None
    };
    let connector_token = if request.mode.as_deref() == Some("mesh") {
        let value = request
            .mesh_token
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or((
                StatusCode::BAD_REQUEST,
                "a Mesh connector token is required".to_owned(),
            ))?;
        ingest_secret(&format!("{prefix}_MESH_TOKEN"), value).map_err(api_internal)?;
        persist_secret(&state, &format!("{prefix}_MESH_TOKEN"), value).map_err(api_internal)?;
        Some(SecretRef {
            env: format!("{prefix}_MESH_TOKEN"),
        })
    } else {
        None
    };
    let mut tunnel = TunnelConfig {
        id: id.clone(),
        profile: request.profile.unwrap_or_else(|| request.name.clone()),
        enabled: true,
        kind: if request.mode.as_deref() == Some("mesh") {
            TunnelKind::Mesh(MeshConfig {
                source_networks: current.gateway.local_networks.clone(),
                install_default_routes: true,
                install_baseline_firewall: true,
                nat_mode: false,
                connector_token,
            })
        } else {
            TunnelKind::Standard
        },
        endpoint: request
            .endpoint
            .unwrap_or_else(|| SocketAddr::from(([162, 159, 198, 2], 443))),
        sni: request
            .sni
            .unwrap_or_else(|| "speed.cloudflare.com".to_owned()),
        connect_authority: "cloudflareaccess.com".to_owned(),
        connect_path: "/".to_owned(),
        weight: 1,
        identity: IdentityConfig {
            certificate_path: PathBuf::from(format!("object://{id}-cert.pem")),
            private_key_path: PathBuf::from(format!("object://{id}-key.pem")),
            endpoint_public_key_base64: String::new(),
            device_id: String::new(),
            device_token: SecretRef {
                env: format!("{prefix}_DEVICE_TOKEN"),
            },
            account_tag: None,
            access,
        },
        assigned_ipv4: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        assigned_ipv6: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let material = usque_gateway_masque::enroll(&tunnel)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    state
        .runtime
        .identity()
        .put_object(
            &format!("{id}-cert.pem"),
            "certificate",
            material.certificate_pem.as_bytes(),
        )
        .map_err(api_internal)?;
    state
        .runtime
        .identity()
        .put_object(
            &format!("{id}-key.pem"),
            "private_key",
            material.private_key_pem.as_bytes(),
        )
        .map_err(api_internal)?;
    ingest_secret(
        &tunnel.identity.device_token.env,
        material.device_token.as_str(),
    )
    .map_err(api_internal)?;
    persist_secret(
        &state,
        &tunnel.identity.device_token.env,
        material.device_token.as_str(),
    )
    .map_err(api_internal)?;
    for (value, name) in [
        (
            request.access_client_id.as_deref(),
            format!("{prefix}_ACCESS_CLIENT_ID"),
        ),
        (
            request.access_client_secret.as_deref(),
            format!("{prefix}_ACCESS_CLIENT_SECRET"),
        ),
        (
            request.access_assertion.as_deref(),
            format!("{prefix}_ACCESS_ASSERTION"),
        ),
    ] {
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            persist_secret(&state, &name, value).map_err(api_internal)?;
        }
    }
    tunnel.identity.device_id = material.device_id;
    tunnel.identity.endpoint_public_key_base64 = material.endpoint_public_key_base64;
    tunnel.identity.account_tag = material.account_tag;
    tunnel.endpoint = material.endpoint;
    tunnel.assigned_ipv4 = material.assigned_ipv4;
    tunnel.assigned_ipv6 = material.assigned_ipv6;
    if let Some(profile) = material.profile.as_ref() {
        tunnel.profile = profile.id.clone();
    }
    let profiles = material.profile.into_iter().collect();
    current.masque.enabled = true;
    current.masque.tunnels.push(tunnel.clone());
    if let Some(pool) = state.runtime.masque() {
        current
            .validate()
            .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
        persist(&state, &current).await.map_err(api_internal)?;
        *state.config.write().await = current;
        pool.add_tunnel(tunnel.clone())
            .await
            .map_err(api_internal)?;
        if let Some(telemetry) = state.runtime.telemetry().await {
            telemetry.add_tunnel(tunnel.clone());
        }
        if let Some(dex) = state.runtime.dex().await {
            dex.add_tunnel(tunnel);
        }
        Ok(Json(SetupResponse {
            status: "Cloudflare tunnel created and started".to_owned(),
            restart_required: false,
            profiles,
        }))
    } else {
        let mutation = commit_config(&state, current, &format!("setup_tunnel:{id}")).await?;
        Ok(Json(SetupResponse {
            status: mutation.status,
            restart_required: mutation.restart_required,
            profiles,
        }))
    }
}

async fn update_tunnel(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(tunnel): Json<TunnelConfig>,
) -> Result<Json<Mutation>, ApiError> {
    if tunnel.id != id {
        return Err((
            StatusCode::BAD_REQUEST,
            "tunnel ID cannot be changed".to_owned(),
        ));
    }
    let mut current = state.config.read().await.clone();
    let slot = current
        .masque
        .tunnels
        .iter_mut()
        .find(|tunnel| tunnel.id == id)
        .ok_or((StatusCode::NOT_FOUND, "unknown tunnel".to_owned()))?;
    *slot = tunnel;
    commit_config(&state, current, &format!("update_tunnel:{id}"))
        .await
        .map(Json)
}

async fn delete_tunnel(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<Json<Mutation>, ApiError> {
    let mut current = state.config.read().await.clone();
    let before = current.masque.tunnels.len();
    current.masque.tunnels.retain(|tunnel| tunnel.id != id);
    if current.masque.tunnels.len() == before {
        return Err((StatusCode::NOT_FOUND, "unknown tunnel".to_owned()));
    }
    if current.masque.tunnels.is_empty() {
        current.masque.enabled = false;
    }
    commit_config(&state, current, &format!("delete_tunnel:{id}"))
        .await
        .map(Json)
}

fn cloudflare_tunnel(config: &Config, id: &str) -> Result<TunnelConfig, ApiError> {
    config
        .masque
        .tunnels
        .iter()
        .find(|tunnel| tunnel.id == id)
        .cloned()
        .ok_or((
            StatusCode::NOT_FOUND,
            "unknown Cloudflare tunnel".to_owned(),
        ))
}

async fn cloudflare_control(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<Json<usque_gateway_masque::RegistrationControl>, ApiError> {
    let config = state.config.read().await.clone();
    let tunnel = cloudflare_tunnel(&config, &id)?;
    let control = usque_gateway_masque::registration_control(&tunnel)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(control))
}

async fn cloudflare_inventory(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<Json<usque_gateway_masque::AccountInventory>, ApiError> {
    let config = state.config.read().await.clone();
    let tunnel = cloudflare_tunnel(&config, &id)?;
    let inventory = usque_gateway_masque::inventory(&config.masque, &tunnel)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(inventory))
}

async fn create_mesh_route(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(route): Json<usque_gateway_masque::MeshRoute>,
) -> Result<Json<Mutation>, ApiError> {
    let config = state.config.read().await.clone();
    let tunnel = cloudflare_tunnel(&config, &id)?;
    usque_gateway_masque::create_route(&config.masque, &tunnel, &route)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(Mutation {
        status: "Cloudflare Mesh route created".to_owned(),
        restart_required: false,
    }))
}

async fn update_mesh_route(
    State(state): State<WebState>,
    Path((id, route_id)): Path<(String, String)>,
    Json(route): Json<usque_gateway_masque::MeshRoute>,
) -> Result<Json<Mutation>, ApiError> {
    let config = state.config.read().await.clone();
    let tunnel = cloudflare_tunnel(&config, &id)?;
    usque_gateway_masque::update_route(&config.masque, &tunnel, &route_id, &route)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(Mutation {
        status: "Cloudflare Mesh route updated".to_owned(),
        restart_required: false,
    }))
}

async fn delete_mesh_route(
    State(state): State<WebState>,
    Path((id, route_id)): Path<(String, String)>,
) -> Result<Json<Mutation>, ApiError> {
    let config = state.config.read().await.clone();
    let tunnel = cloudflare_tunnel(&config, &id)?;
    usque_gateway_masque::delete_route(&config.masque, &tunnel, &route_id)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(Mutation {
        status: "Cloudflare Mesh route deleted".to_owned(),
        restart_required: false,
    }))
}

async fn delete_cloudflare_registration(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<Json<Mutation>, ApiError> {
    let config = state.config.read().await.clone();
    let tunnel = cloudflare_tunnel(&config, &id)?;
    usque_gateway_masque::delete_registration(&tunnel)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(Mutation {
        status:
            "Cloudflare registration deleted remotely; remove the local tunnel to complete cleanup"
                .to_owned(),
        restart_required: false,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountApiCredential {
    token: String,
}
async fn configure_account_api(
    State(state): State<WebState>,
    Json(input): Json<AccountApiCredential>,
) -> Result<Json<Mutation>, ApiError> {
    let addresses = usque_gateway_masque::account_api_addresses()
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    ingest_secret("USQUE_CLOUDFLARE_API_TOKEN", &input.token)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    persist_secret(&state, "USQUE_CLOUDFLARE_API_TOKEN", &input.token).map_err(api_internal)?;
    let mut current = state.config.read().await.clone();
    current.masque.cloudflare_api_token = Some(SecretRef {
        env: "USQUE_CLOUDFLARE_API_TOKEN".to_owned(),
    });
    current
        .gateway
        .bypass_ips
        .extend(addresses.into_iter().map(ipnet::IpNet::from));
    current.gateway.bypass_ips.sort();
    current.gateway.bypass_ips.dedup();
    commit_config(&state, current, "configure_account_api")
        .await
        .map(Json)
}

async fn cloudflare_diagnostics(State(state): State<WebState>) -> Json<Vec<TelemetryStatus>> {
    Json(match state.runtime.telemetry().await {
        Some(pool) => pool.statuses().await,
        None => Vec::new(),
    })
}

async fn cloudflare_connectivity(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<Json<usque_gateway_masque::DiagnosticResult>, ApiError> {
    let pool = state
        .runtime
        .masque()
        .clone()
        .ok_or((StatusCode::NOT_FOUND, "MASQUE pool unavailable".to_owned()))?;
    let config = state.config.read().await.clone();
    let tunnel = cloudflare_tunnel(&config, &id)?;
    let result = usque_gateway_masque::connectivity_check(&tunnel, &pool)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpeedTestRequest {
    bytes: usize,
}
async fn cloudflare_speed_test(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(input): Json<SpeedTestRequest>,
) -> Result<Json<usque_gateway_masque::DiagnosticResult>, ApiError> {
    let pool = state
        .runtime
        .masque()
        .clone()
        .ok_or((StatusCode::NOT_FOUND, "MASQUE pool unavailable".to_owned()))?;
    let config = state.config.read().await.clone();
    let tunnel = cloudflare_tunnel(&config, &id)?;
    let result = usque_gateway_masque::speed_test(&tunnel, &pool, input.bytes)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(result))
}

async fn cloudflare_dex(State(state): State<WebState>) -> Json<Vec<DexTestStatus>> {
    Json(match state.runtime.dex().await {
        Some(pool) => pool.statuses().await,
        None => Vec::new(),
    })
}

async fn run_dex_test(
    State(state): State<WebState>,
    Path((tunnel, test)): Path<(String, String)>,
) -> Result<Json<Mutation>, ApiError> {
    let dex = state
        .runtime
        .dex()
        .await
        .ok_or((StatusCode::NOT_FOUND, "DEX engine unavailable".to_owned()))?;
    dex.run_now(&tunnel, &test)
        .await
        .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    Ok(Json(Mutation {
        status: "DEX test completed and result uploaded".to_owned(),
        restart_required: false,
    }))
}

#[derive(Serialize)]
struct ProfilesResponse {
    profiles: Vec<CloudflareProfile>,
    errors: Vec<String>,
}
async fn cloudflare_profiles(State(state): State<WebState>) -> Json<ProfilesResponse> {
    let tunnels = state.config.read().await.masque.tunnels.clone();
    let mut cached = state.profiles.write().await;
    let mut refresh_failed = false;
    for tunnel in tunnels
        .iter()
        .filter(|tunnel| !tunnel.identity.device_id.is_empty())
    {
        match usque_gateway_masque::registration(tunnel).await {
            Ok(value) => {
                if let Some(profile) =
                    usque_gateway_masque::profile_from_registration(&value, &tunnel.id)
                {
                    cached.insert(format!("{}:{}", tunnel.id, profile.id), profile);
                }
            }
            Err(error) => {
                refresh_failed = true;
                tracing::warn!(tunnel = %tunnel.id, %error, "Cloudflare profile refresh failed");
            }
        }
    }
    let mut profiles = cached.values().cloned().collect::<Vec<_>>();
    profiles.sort_by(|a, b| a.name.cmp(&b.name));
    let errors = if refresh_failed {
        vec!["Profile refresh temporarily unavailable; showing cached assignments.".to_owned()]
    } else {
        Vec::new()
    };
    Json(ProfilesResponse { profiles, errors })
}

async fn restart_service(State(state): State<WebState>) -> Json<Mutation> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(750)).await;
        if let Err(error) = state.supervisor.restart_all().await {
            tracing::error!(%error, "managed service restart failed");
        }
    });
    Json(Mutation {
        status: "managed service restart scheduled".to_owned(),
        restart_required: false,
    })
}

async fn services(State(state): State<WebState>) -> Result<Json<Vec<ServiceStatus>>, ApiError> {
    state.supervisor.list().await.map(Json).map_err(api_control)
}

async fn system_resources(
    State(state): State<WebState>,
) -> Json<usque_gateway_supervisor::ProcessResourceUsage> {
    Json(state.resources.lock().await.sample())
}

async fn control_service(
    State(state): State<WebState>,
    Path((name, action)): Path<(String, String)>,
) -> Result<Json<Mutation>, ApiError> {
    if !matches!(action.as_str(), "start" | "stop" | "restart") {
        return Err((
            StatusCode::BAD_REQUEST,
            "action must be start, stop, or restart".to_owned(),
        ));
    }
    if name == "web-gui" && action != "start" {
        let supervisor = state.supervisor.clone();
        let operation = action.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let result = if operation == "stop" {
                supervisor.stop("web-gui").await
            } else {
                supervisor.restart("web-gui").await
            };
            if let Err(error) = result {
                tracing::error!(%error, "web administration service control failed");
            }
        });
        return Ok(Json(Mutation {
            status: format!("web-gui {action} scheduled"),
            restart_required: false,
        }));
    }
    match action.as_str() {
        "start" => state.supervisor.start(&name).await.map_err(api_control)?,
        "stop" => state.supervisor.stop(&name).await.map_err(api_control)?,
        _ => state.supervisor.restart(&name).await.map_err(api_control)?,
    };
    Ok(Json(Mutation {
        status: format!("{name} {action} completed"),
        restart_required: false,
    }))
}

fn api_control(error: String) -> ApiError {
    (StatusCode::CONFLICT, error)
}

fn normalize_id(name: &str) -> Result<String, anyhow::Error> {
    let id = name
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '-'
            }
        })
        .collect::<String>();
    let id = id.trim_matches('-').to_owned();
    if id.is_empty() || id.len() > 32 {
        anyhow::bail!("name must contain alphanumeric characters and at most 32 characters");
    }
    Ok(id)
}
fn ingest_optional_secret(
    value: Option<&str>,
    name: &str,
) -> Result<Option<SecretRef>, anyhow::Error> {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        ingest_secret(name, value)?;
        Ok(Some(SecretRef {
            env: name.to_owned(),
        }))
    } else {
        Ok(None)
    }
}
fn persist_secret(state: &WebState, name: &str, value: &str) -> Result<(), anyhow::Error> {
    state.runtime.identity().put_secret(name, value)
}
fn api_internal(error: impl std::fmt::Display) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
}

async fn enroll_tunnel(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<Json<Mutation>, ApiError> {
    update_enrollment(state, id, false).await
}

async fn rotate_tunnel_keys(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<Json<Mutation>, ApiError> {
    update_enrollment(state, id, true).await
}

async fn update_enrollment(
    state: WebState,
    id: String,
    rotate: bool,
) -> Result<Json<Mutation>, ApiError> {
    let tunnel = state
        .config
        .read()
        .await
        .masque
        .tunnels
        .iter()
        .find(|tunnel| tunnel.id == id)
        .cloned()
        .ok_or((StatusCode::NOT_FOUND, "unknown tunnel".to_owned()))?;
    let material = if rotate {
        usque_gateway_masque::rotate_keys(&tunnel).await
    } else {
        usque_gateway_masque::enroll(&tunnel).await
    }
    .map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))?;
    let certificate_name = tunnel
        .identity
        .certificate_path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .ok_or((
            StatusCode::BAD_REQUEST,
            "invalid certificate reference".to_owned(),
        ))?;
    let key_name = tunnel
        .identity
        .private_key_path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .ok_or((
            StatusCode::BAD_REQUEST,
            "invalid private key reference".to_owned(),
        ))?;
    state
        .runtime
        .identity()
        .put_object(
            &certificate_name,
            "certificate",
            material.certificate_pem.as_bytes(),
        )
        .map_err(api_internal)?;
    state
        .runtime
        .identity()
        .put_object(
            &key_name,
            "private_key",
            material.private_key_pem.as_bytes(),
        )
        .map_err(api_internal)?;
    ingest_secret(
        &tunnel.identity.device_token.env,
        material.device_token.as_str(),
    )
    .map_err(api_internal)?;
    persist_secret(
        &state,
        &tunnel.identity.device_token.env,
        material.device_token.as_str(),
    )
    .map_err(api_internal)?;
    let mut current = state.config.read().await.clone();
    let target = current
        .masque
        .tunnels
        .iter_mut()
        .find(|tunnel| tunnel.id == id)
        .ok_or((StatusCode::NOT_FOUND, "unknown tunnel".to_owned()))?;
    target.identity.certificate_path = PathBuf::from(format!("object://{certificate_name}"));
    target.identity.private_key_path = PathBuf::from(format!("object://{key_name}"));
    target.identity.device_id = material.device_id.clone();
    target.identity.endpoint_public_key_base64 = material.endpoint_public_key_base64.clone();
    target.identity.account_tag = material.account_tag;
    if let Some(profile) = material.profile {
        target.profile = profile.id;
    }
    target.endpoint = material.endpoint;
    target.assigned_ipv4 = material.assigned_ipv4;
    target.assigned_ipv6 = material.assigned_ipv6;
    current
        .validate()
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    persist(&state, &current).await.map_err(api_internal)?;
    *state.config.write().await = current;
    if let Some(pool) = state.runtime.masque() {
        pool.reconnect(&id).await.map_err(api_internal)?;
    }
    Ok(Json(Mutation {
        status: if rotate {
            "registration and API keys rotated; tunnel reconnected".to_owned()
        } else {
            "API certificate renewed and tunnel reconnected".to_owned()
        },
        restart_required: false,
    }))
}

async fn wireguard_status(State(state): State<WebState>) -> Json<Vec<WireGuardStatus>> {
    Json(match state.runtime.wireguard() {
        Some(pool) => pool.statuses().await,
        None => Vec::new(),
    })
}
async fn openvpn_status(State(state): State<WebState>) -> Json<Vec<OpenVpnStatus>> {
    Json(match state.runtime.openvpn() {
        Some(pool) => pool.statuses().await,
        None => Vec::new(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenVpnSetupRequest {
    name: String,
    interface: String,
    config: String,
    clients: Vec<String>,
}
async fn setup_openvpn(
    State(state): State<WebState>,
    Json(request): Json<OpenVpnSetupRequest>,
) -> Result<Json<Mutation>, ApiError> {
    if request.config.is_empty()
        || request.config.len() > 128 * 1024
        || request.config.contains('\0')
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "OpenVPN configuration must contain between 1 and 131072 bytes without NUL characters"
                .to_owned(),
        ));
    }
    let name = normalize_id(&request.name)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    state
        .runtime
        .identity()
        .put_object(
            &format!("{name}.ovpn"),
            "openvpn",
            request.config.as_bytes(),
        )
        .map_err(api_internal)?;
    let path = PathBuf::from(format!("object://{name}.ovpn"));
    let mut current = state.config.read().await.clone();
    current
        .openvpn
        .profiles
        .retain(|profile| profile.name != name);
    current
        .openvpn
        .profiles
        .push(usque_gateway_core::config::OpenVpnProfile {
            name: name.clone(),
            interface: request.interface,
            config_path: path,
            clients: request.clients,
        });
    current.openvpn.enabled = true;
    commit_config(&state, current, &format!("setup_openvpn:{name}"))
        .await
        .map(Json)
}

#[derive(Debug, Clone, Serialize)]
struct FlowRow {
    #[serde(flatten)]
    event: FlowEvent,
    service: String,
    risk: &'static str,
    direction: &'static str,
    action_label: &'static str,
    in_interface: String,
    out_interface: String,
    events: u64,
}

#[derive(Debug, Clone, Serialize)]
struct RankedItem {
    name: String,
    flows: u64,
    bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
struct FlowSummary {
    total: u64,
    low: u64,
    suspicious: u64,
    concerning: u64,
    bytes_sent: u64,
    bytes_received: u64,
}

#[derive(Debug, Clone, Serialize)]
struct FlowResponse {
    flows: Vec<FlowRow>,
    total: usize,
    page: usize,
    per_page: usize,
    pages: usize,
    summary: FlowSummary,
    top_destinations: Vec<RankedItem>,
    top_clients: Vec<RankedItem>,
    top_apps: Vec<RankedItem>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FlowQuery {
    category: Option<String>,
    search: Option<String>,
    source: Option<String>,
    destination: Option<String>,
    action: Option<String>,
    risk: Option<String>,
    minutes: Option<u64>,
    page: Option<usize>,
    per_page: Option<usize>,
    sort: Option<String>,
    direction: Option<String>,
}

async fn flows(
    State(state): State<WebState>,
    Query(query): Query<FlowQuery>,
) -> Result<Json<FlowResponse>, ApiError> {
    let minutes = query.minutes.unwrap_or(1_440).clamp(1, 43_200);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let since = now.saturating_sub(minutes.saturating_mul(60));
    let events = state
        .runtime
        .identity()
        .flow_events_since(since)
        .map_err(api_internal)?;
    Ok(Json(build_flow_response(events, query)))
}

fn group_flow_events(events: Vec<FlowEvent>) -> Vec<FlowRow> {
    let mut grouped = HashMap::new();
    for event in events {
        let row = grouped.entry(event.flow_id).or_insert_with(|| {
            let mut initial = event.clone();
            initial.bytes_sent = 0;
            initial.bytes_received = 0;
            initial.packets_sent = 0;
            initial.packets_received = 0;
            FlowRow {
                service: service_name(&event),
                risk: risk_name(&event),
                direction: if event.ingress == "mesh-ingress" {
                    "ingress"
                } else if event.ingress.starts_with("web") || event.ingress == "application" {
                    "local"
                } else {
                    "egress"
                },
                action_label: if event.action == "reject" {
                    "block"
                } else {
                    "allow"
                },
                in_interface: event.ingress.clone(),
                out_interface: event.tunnel_id.clone().unwrap_or_else(|| {
                    if event.action == "direct" {
                        "direct".to_owned()
                    } else {
                        "pending".to_owned()
                    }
                }),
                events: 0,
                event: initial,
            }
        });
        row.events += 1;
        row.event.bytes_sent = row.event.bytes_sent.saturating_add(event.bytes_sent);
        row.event.bytes_received = row
            .event
            .bytes_received
            .saturating_add(event.bytes_received);
        if event.timestamp > row.event.timestamp {
            let sent = row.event.bytes_sent;
            let received = row.event.bytes_received;
            row.event = event.clone();
            row.event.bytes_sent = sent;
            row.event.bytes_received = received;
        }
        if row.event.tunnel_id.is_none() && event.tunnel_id.is_some() {
            row.out_interface = event.tunnel_id.clone().expect("tunnel ID is present");
            row.event.tunnel_id = event.tunnel_id.clone();
        }
        if event.action == "reject" {
            row.action_label = "block";
        }
        let next_risk = risk_name(&event);
        let rank = |risk| match risk {
            "concerning" => 2,
            "suspicious" => 1,
            _ => 0,
        };
        if rank(next_risk) > rank(row.risk) {
            row.risk = next_risk;
        }
    }
    grouped.into_values().collect()
}

fn build_flow_response(events: Vec<FlowEvent>, query: FlowQuery) -> FlowResponse {
    let grouped = group_flow_events(events);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let minutes = query.minutes.unwrap_or(1_440).clamp(1, 43_200);
    let cutoff = now.saturating_sub(minutes.saturating_mul(60));
    let category = query.category.unwrap_or_default();
    let search = query.search.unwrap_or_default().to_ascii_lowercase();
    let source = query.source.unwrap_or_default().to_ascii_lowercase();
    let destination = query.destination.unwrap_or_default().to_ascii_lowercase();
    let action = query.action.unwrap_or_default();
    let risk = query.risk.unwrap_or_default();
    let mut filtered = grouped
        .into_iter()
        .filter(|row| {
            let timestamp = row.event.timestamp.parse::<u64>().unwrap_or(0);
            (category.is_empty() || category == "all" || row.event.category == category)
                && timestamp >= cutoff
                && (action.is_empty()
                    || action == "all"
                    || (action == "blocked" && row.action_label == "block"))
                && (risk.is_empty()
                    || risk == "all"
                    || risk.split(',').any(|value| value == row.risk))
                && (source.is_empty()
                    || row
                        .event
                        .client
                        .to_string()
                        .to_ascii_lowercase()
                        .contains(&source))
                && (destination.is_empty()
                    || row
                        .event
                        .target
                        .host()
                        .to_ascii_lowercase()
                        .contains(&destination))
                && (search.is_empty()
                    || format!(
                        "{} {} {} {} {} {} {}",
                        row.event.client,
                        row.event.target.host(),
                        row.event.action,
                        row.event.rule_id,
                        row.event.ingress,
                        row.out_interface,
                        row.service
                    )
                    .to_ascii_lowercase()
                    .contains(&search))
        })
        .collect::<Vec<_>>();
    let ascending = query.direction.as_deref() == Some("asc");
    let sort = query.sort.unwrap_or_else(|| "timestamp".to_owned());
    filtered.sort_by(|left, right| {
        let ordering = match sort.as_str() {
            "source" => left
                .event
                .client
                .to_string()
                .cmp(&right.event.client.to_string()),
            "destination" => left.event.target.host().cmp(&right.event.target.host()),
            "service" => left.service.cmp(&right.service),
            "risk" => left.risk.cmp(right.risk),
            "action" => left.action_label.cmp(right.action_label),
            "bytes" => (left.event.bytes_sent + left.event.bytes_received)
                .cmp(&(right.event.bytes_sent + right.event.bytes_received)),
            _ => left.event.timestamp.cmp(&right.event.timestamp),
        };
        if ascending {
            ordering
        } else {
            ordering.reverse()
        }
    });
    let summary = flow_summary(&filtered);
    let top_destinations = ranked(&filtered, |row| row.event.target.host());
    let top_clients = ranked(&filtered, |row| row.event.client.ip().to_string());
    let top_apps = ranked(&filtered, |row| {
        row.event
            .classification
            .clone()
            .unwrap_or_else(|| row.service.clone())
    });
    let total = filtered.len();
    let per_page = query.per_page.unwrap_or(50).clamp(1, 100);
    let pages = total.div_ceil(per_page).max(1);
    let page = query.page.unwrap_or(1).clamp(1, pages);
    let start = (page - 1) * per_page;
    let flows = filtered.into_iter().skip(start).take(per_page).collect();
    FlowResponse {
        flows,
        total,
        page,
        per_page,
        pages,
        summary,
        top_destinations,
        top_clients,
        top_apps,
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct InsightsQuery {
    minutes: Option<u64>,
    metric: Option<String>,
    anchor: Option<String>,
    clients: Option<String>,
}

#[derive(Debug, Serialize)]
struct InsightsPoint {
    timestamp: u64,
    download: u64,
    upload: u64,
}

#[derive(Debug, Serialize)]
struct InsightApplication {
    name: String,
    total: u64,
    download: u64,
    upload: u64,
    top_client: String,
    top_client_bytes: u64,
    clients: usize,
}

#[derive(Debug, Serialize)]
struct InsightsResponse {
    minutes: u64,
    metric: String,
    anchor: String,
    total: u64,
    download: u64,
    upload: u64,
    series: Vec<InsightsPoint>,
    applications: Vec<InsightApplication>,
    clients: Vec<String>,
}

#[derive(Default)]
struct InsightAggregate {
    total: u64,
    download: u64,
    upload: u64,
    top_client: String,
    top_client_bytes: u64,
    clients: HashMap<String, u64>,
}

async fn insights(
    State(state): State<WebState>,
    Query(query): Query<InsightsQuery>,
) -> Result<Json<InsightsResponse>, ApiError> {
    let minutes = query.minutes.unwrap_or(1_440).clamp(1, 43_200);
    let metric = query.metric.unwrap_or_else(|| "total".to_owned());
    if !matches!(metric.as_str(), "total" | "download" | "upload") {
        return Err((
            StatusCode::BAD_REQUEST,
            "metric must be total, download, or upload".to_owned(),
        ));
    }
    let anchor = query.anchor.unwrap_or_else(|| "applications".to_owned());
    if !matches!(anchor.as_str(), "applications" | "clients") {
        return Err((
            StatusCode::BAD_REQUEST,
            "anchor must be applications or clients".to_owned(),
        ));
    }
    let selected = query
        .clients
        .unwrap_or_default()
        .split(',')
        .filter(|client| !client.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let since = now.saturating_sub(minutes.saturating_mul(60));
    let events = state
        .runtime
        .identity()
        .flow_events_since(since)
        .map_err(api_internal)?;
    let all_flows = group_flow_events(events);
    let clients = insight_rows(
        &all_flows,
        |row| Some(row.event.client.ip().to_string()),
        &metric,
    )
    .into_iter()
    .map(|row| row.name)
    .collect::<Vec<_>>();
    let flows = all_flows
        .iter()
        .filter(|row| selected.is_empty() || selected.contains(&row.event.client.ip().to_string()))
        .cloned()
        .collect::<Vec<_>>();
    let applications = if anchor == "clients" {
        insight_rows(
            &flows,
            |row| Some(row.event.client.ip().to_string()),
            &metric,
        )
    } else {
        insight_rows(&flows, recognized_application, &metric)
    };
    let total = flows
        .iter()
        .map(|row| {
            row.event
                .bytes_sent
                .saturating_add(row.event.bytes_received)
        })
        .sum::<u64>();
    let download = flows
        .iter()
        .map(|row| row.event.bytes_received)
        .sum::<u64>();
    let upload = flows.iter().map(|row| row.event.bytes_sent).sum::<u64>();
    let bucket_seconds = minutes.saturating_mul(60).div_ceil(24).max(1);
    let series = (0..24_u64)
        .map(|index| {
            let bucket_start = since.saturating_add(index.saturating_mul(bucket_seconds));
            let bucket_end = bucket_start.saturating_add(bucket_seconds);
            let flows = flows
                .iter()
                .filter(|row| {
                    let timestamp = row.event.timestamp.parse::<u64>().unwrap_or(0);
                    timestamp >= bucket_start && timestamp < bucket_end
                })
                .collect::<Vec<_>>();
            InsightsPoint {
                timestamp: bucket_start,
                download: flows.iter().map(|row| row.event.bytes_received).sum(),
                upload: flows.iter().map(|row| row.event.bytes_sent).sum(),
            }
        })
        .collect();
    Ok(Json(InsightsResponse {
        minutes,
        metric,
        anchor,
        total,
        download,
        upload,
        series,
        applications,
        clients,
    }))
}

fn recognized_application(row: &FlowRow) -> Option<String> {
    let name = row.event.classification.as_deref()?.trim();
    let normalized = name.to_ascii_lowercase();
    if name.is_empty()
        || matches!(
            normalized.as_str(),
            "tcp" | "udp" | "icmp" | "http" | "https" | "ssl/tls" | "quic" | "other"
        )
        || normalized.starts_with("tcp/")
        || normalized.starts_with("udp/")
        || normalized.starts_with("ip protocol")
    {
        return None;
    }
    Some(name.to_owned())
}

fn insight_rows(
    flows: &[FlowRow],
    name: impl Fn(&FlowRow) -> Option<String>,
    metric: &str,
) -> Vec<InsightApplication> {
    let mut groups: HashMap<String, InsightAggregate> = HashMap::new();
    for row in flows {
        let bytes = row
            .event
            .bytes_sent
            .saturating_add(row.event.bytes_received);
        if bytes == 0 {
            continue;
        }
        let Some(name) = name(row) else { continue };
        let client = row.event.client.ip().to_string();
        let group = groups.entry(name).or_default();
        group.total = group.total.saturating_add(bytes);
        group.download = group.download.saturating_add(row.event.bytes_received);
        group.upload = group.upload.saturating_add(row.event.bytes_sent);
        let client_total = group.clients.entry(client.clone()).or_default();
        *client_total = client_total.saturating_add(bytes);
        if *client_total > group.top_client_bytes {
            group.top_client = client;
            group.top_client_bytes = *client_total;
        }
    }
    let mut rows = groups
        .into_iter()
        .map(|(name, group)| InsightApplication {
            name,
            total: group.total,
            download: group.download,
            upload: group.upload,
            top_client: group.top_client,
            top_client_bytes: group.top_client_bytes,
            clients: group.clients.len(),
        })
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        let key = |row: &InsightApplication| match metric {
            "download" => row.download,
            "upload" => row.upload,
            _ => row.total,
        };
        key(right)
            .cmp(&key(left))
            .then_with(|| left.name.cmp(&right.name))
    });
    rows.truncate(100);
    rows
}

fn service_name(event: &FlowEvent) -> String {
    match event.ip_protocol {
        1 => return "ICMP".to_owned(),
        47 => return "GRE".to_owned(),
        50 => return "ESP".to_owned(),
        51 => return "AH".to_owned(),
        58 => return "ICMPv6".to_owned(),
        89 => return "OSPF".to_owned(),
        112 => return "VRRP".to_owned(),
        132 => return "SCTP".to_owned(),
        number if !matches!(number, 6 | 17) => return format!("IP protocol {number}"),
        _ => {}
    }
    match event.target.port() {
        7 => "Echo".to_owned(),
        9 => "Discard".to_owned(),
        13 => "Daytime".to_owned(),
        17 => "QOTD".to_owned(),
        19 => "Chargen".to_owned(),
        20 | 21 => "FTP".to_owned(),
        37 => "Time".to_owned(),
        42 => "WINS".to_owned(),
        43 => "WHOIS".to_owned(),
        49 => "TACACS".to_owned(),
        70 => "Gopher".to_owned(),
        79 => "Finger".to_owned(),
        88 => "Kerberos".to_owned(),
        92 => "NPP".to_owned(),
        95 => "DCP".to_owned(),
        101 => "Hostname".to_owned(),
        107 => "RTelnet".to_owned(),
        109 => "POP2".to_owned(),
        111 => "RPCBind".to_owned(),
        113 => "Ident".to_owned(),
        119 => "NNTP".to_owned(),
        177 => "XDMCP".to_owned(),
        199 => "SMUX".to_owned(),
        220 => "IMAP3".to_owned(),
        259 | 260 => "ESRO".to_owned(),
        264 => "BGMP".to_owned(),
        280 => "HTTP Mgmt".to_owned(),
        401 => "UPS".to_owned(),
        427 => "SLP".to_owned(),
        464 => "Kerberos kpasswd".to_owned(),
        502 => "Modbus".to_owned(),
        543 => "Kerberos klogin".to_owned(),
        544 => "Kerberos krcmd".to_owned(),
        548 => "AFP".to_owned(),
        554 => "RTSP".to_owned(),
        556 => "RFS".to_owned(),
        560 => "RMonitor".to_owned(),
        563 => "NSEE".to_owned(),
        564 => "9P".to_owned(),
        565 => "WhoAmI".to_owned(),
        566 => "StreetTalk".to_owned(),
        567 => "Banyan".to_owned(),
        568 => "DPA".to_owned(),
        569 => "MS SNMP".to_owned(),
        570 | 571 => "Meter".to_owned(),
        572 => "Sonar".to_owned(),
        573 => "Banyan VIP".to_owned(),
        574 => "FTP Agent".to_owned(),
        575 => "Vemmi".to_owned(),
        576 => "IPCD".to_owned(),
        577 => "VNAS".to_owned(),
        578 => "IPDD".to_owned(),
        579 => "DECBSRV".to_owned(),
        580 => "SNTP Heartbeat".to_owned(),
        581 => "BDP".to_owned(),
        582 => "SCC".to_owned(),
        583 => "TIP".to_owned(),
        586 => "Password Server".to_owned(),
        593 => "Team HTTPS".to_owned(),
        601 => "Reliable Syslog".to_owned(),
        639 => "MSDP".to_owned(),
        641 => "Repcmd".to_owned(),
        647 => "DHCP Failover".to_owned(),
        648 => "RRP".to_owned(),
        649 => "Cadview".to_owned(),
        650 => "BNet".to_owned(),
        652 => "DTCP".to_owned(),
        653 => "SwiftMQ".to_owned(),
        654 => "MediaComm".to_owned(),
        655 => "Sync".to_owned(),
        656 => "XIC".to_owned(),
        657 => "RMC".to_owned(),
        658 => "TradeRouter".to_owned(),
        659 => "SRMP".to_owned(),
        660 => "EVS".to_owned(),
        661 => "HAAP".to_owned(),
        662 => "Senip".to_owned(),
        663 => "NMP".to_owned(),
        664 => "SecureAux".to_owned(),
        666 => "Doom".to_owned(),
        749 => "Kerberos Admin".to_owned(),
        1701 => "L2TP".to_owned(),
        1812 | 1813 => "RADIUS".to_owned(),
        2000 | 2001 => "Cisco SCCP".to_owned(),
        4500 => "IPsec NAT-T".to_owned(),
        5190 => "AIM".to_owned(),
        5269 => "XMPP Server".to_owned(),
        5280 => "XMPP BOSH".to_owned(),
        6000..=6009 => "X11".to_owned(),
        7000..=7009 => "AFS".to_owned(),
        7070 => "RealServer".to_owned(),
        8883 => "MQTT TLS".to_owned(),
        8888 => "HTTP Alternate".to_owned(),
        22 => "SSH".to_owned(),
        23 => "Telnet".to_owned(),
        25 | 465 | 587 => "SMTP".to_owned(),
        53 => "DNS".to_owned(),
        67 | 68 | 546 | 547 => "DHCP".to_owned(),
        69 => "TFTP".to_owned(),
        80 | 8000 | 8008 | 8080 | 8081 | 8443 => "HTTP".to_owned(),
        110 | 995 => "POP3".to_owned(),
        123 => "NTP".to_owned(),
        137 | 138 | 139 | 445 => "SMB / NetBIOS".to_owned(),
        143 | 993 => "IMAP".to_owned(),
        161 | 162 => "SNMP".to_owned(),
        179 => "BGP".to_owned(),
        389 | 636 => "LDAP".to_owned(),
        443 => "HTTPS".to_owned(),
        500 => "IKE / IPsec".to_owned(),
        514 => "Syslog".to_owned(),
        515 => "LPD".to_owned(),
        520 | 521 => "RIP".to_owned(),
        530 => "RPC".to_owned(),
        631 => "IPP".to_owned(),
        853 => "DoT".to_owned(),
        873 => "rsync".to_owned(),
        1080 => "SOCKS".to_owned(),
        1194 => "OpenVPN".to_owned(),
        1433 => "SQL Server".to_owned(),
        1521 => "Oracle DB".to_owned(),
        1723 => "PPTP".to_owned(),
        1883 => "MQTT".to_owned(),
        2049 => "NFS".to_owned(),
        2375 | 2376 => "Docker".to_owned(),
        3000 => "HTTP Dev".to_owned(),
        3128 => "HTTP Proxy".to_owned(),
        3306 => "MySQL".to_owned(),
        3389 => "RDP".to_owned(),
        3478 | 3479 | 5349 => "STUN / TURN".to_owned(),
        5060 | 5061 => "SIP".to_owned(),
        5222 | 5223 => "XMPP".to_owned(),
        5432 => "PostgreSQL".to_owned(),
        5672 => "AMQP".to_owned(),
        5900 => "VNC".to_owned(),
        6379 => "Redis".to_owned(),
        6443 => "Kubernetes".to_owned(),
        6660..=6669 => "IRC".to_owned(),
        6881..=6999 => "BitTorrent".to_owned(),
        9000 => "HTTP Alt".to_owned(),
        9092 => "Kafka".to_owned(),
        9200 => "Elasticsearch".to_owned(),
        9418 => "Git".to_owned(),
        11211 => "Memcached".to_owned(),
        25565 => "Minecraft".to_owned(),
        27015..=27050 => "Steam / Game".to_owned(),
        port => format!("{:?} / {port}", event.protocol).to_uppercase(),
    }
}

fn risk_name(event: &FlowEvent) -> &'static str {
    let classification = event
        .classification
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if event.action == "reject"
        || classification.contains("malicious")
        || classification.contains("threat")
    {
        "concerning"
    } else if classification.contains("suspicious") {
        "suspicious"
    } else {
        "low"
    }
}

fn flow_summary(flows: &[FlowRow]) -> FlowSummary {
    let mut summary = FlowSummary::default();
    for row in flows {
        summary.total += 1;
        match row.risk {
            "concerning" => summary.concerning += 1,
            "suspicious" => summary.suspicious += 1,
            _ => summary.low += 1,
        }
        summary.bytes_sent = summary.bytes_sent.saturating_add(row.event.bytes_sent);
        summary.bytes_received = summary
            .bytes_received
            .saturating_add(row.event.bytes_received);
    }
    summary
}

fn ranked(flows: &[FlowRow], name: impl Fn(&FlowRow) -> String) -> Vec<RankedItem> {
    let mut groups = HashMap::new();
    for row in flows {
        let entry = groups.entry(name(row)).or_insert((0_u64, 0_u64));
        entry.0 += 1;
        entry.1 = entry
            .1
            .saturating_add(row.event.bytes_sent)
            .saturating_add(row.event.bytes_received);
    }
    let mut items = groups
        .into_iter()
        .map(|(name, (flows, bytes))| RankedItem { name, flows, bytes })
        .collect::<Vec<_>>();
    items.sort_by(|left, right| {
        right
            .bytes
            .cmp(&left.bytes)
            .then_with(|| right.flows.cmp(&left.flows))
            .then_with(|| left.name.cmp(&right.name))
    });
    items.truncate(5);
    items
}

#[cfg(test)]
mod flow_tests {
    use super::*;
    use usque_gateway_core::{FlowMetadata, Protocol, TargetAddress};

    fn event(action: &str, timestamp: u64) -> FlowEvent {
        let flow = FlowMetadata::new(
            Protocol::Tcp,
            "test-proxy",
            SocketAddr::from(([192, 168, 50, 10], 50000)),
            TargetAddress::Domain {
                host: "example.com".to_owned(),
                port: 443,
            },
        );
        let mut event = FlowEvent::decision(&flow, action, "test-rule");
        event.timestamp = timestamp.to_string();
        event
    }

    #[test]
    fn config_diffs_target_only_affected_services() {
        let base: Config = serde_yaml::from_str(include_str!("../../../config.example.yaml"))
            .expect("template config");
        let mut firewall = base.clone();
        firewall.firewall.log_capacity += 1;
        let changes = ConfigChanges::between(&base, &firewall);
        assert!(changes.firewall);
        assert!(changes.services.is_empty());

        let mut dns = base.clone();
        dns.dns.timeout_seconds += 1;
        assert_eq!(ConfigChanges::between(&base, &dns).services, ["dns"]);

        let mut masque = base.clone();
        masque.masque.reconnect_delay_ms += 1;
        let services = ConfigChanges::between(&base, &masque).services;
        assert!(services.contains(&"mesh-ingress".to_owned()));
        assert!(services.contains(&"gateway-tun".to_owned()));
        assert!(!services.contains(&"proxy-ingress".to_owned()));

        let mut mitigation = base.clone();
        mitigation.mitigation.max_capture_bytes += 1;
        let changes = ConfigChanges::between(&base, &mitigation);
        assert!(changes.rebuild_mitigator);
        assert!(changes.services.is_empty());
    }

    #[test]
    fn config_diffs_track_dynamic_mitm_service_sets_and_assignments() {
        let profile = |id: &str| {
            serde_json::from_value::<usque_gateway_core::config::MitmProfile>(serde_json::json!({
                "id": id, "name": id,
            }))
            .expect("profile defaults")
        };
        let mut base: Config = serde_yaml::from_str(include_str!("../../../config.example.yaml"))
            .expect("template config");
        base.mitigation.profiles.clear();
        let mut created = base.clone();
        created.mitigation.profiles = vec![profile("alpha"), profile("beta")];
        let changes = ConfigChanges::between(&base, &created);
        assert_eq!(
            changes.mitm_upserts,
            BTreeSet::from(["alpha".to_owned(), "beta".to_owned()])
        );
        assert!(changes.mitm_removals.is_empty());
        assert!(changes.services.is_empty());

        let mut edited = created.clone();
        edited.mitigation.profiles[0].name = "Edited".to_owned();
        let changes = ConfigChanges::between(&created, &edited);
        assert_eq!(changes.mitm_upserts, BTreeSet::from(["alpha".to_owned()]));

        let mut deleted = edited.clone();
        deleted
            .mitigation
            .profiles
            .retain(|profile| profile.id != "alpha");
        let changes = ConfigChanges::between(&edited, &deleted);
        assert!(changes.mitm_upserts.is_empty());
        assert_eq!(changes.mitm_removals, BTreeSet::from(["alpha".to_owned()]));

        let mut transparent = deleted.clone();
        transparent.mitigation.transparent.enabled = true;
        transparent.mitigation.transparent.default_profile = Some("beta".to_owned());
        let changes = ConfigChanges::between(&deleted, &transparent);
        assert!(changes.rebuild_mitigator);
        assert!(changes.mitm_upserts.is_empty());
        assert!(changes.services.is_empty());

        let mut listener = transparent.clone();
        listener.ingress.listeners[0].mitm_enabled = true;
        listener.ingress.listeners[0].mitm_profile = Some("beta".to_owned());
        let changes = ConfigChanges::between(&transparent, &listener);
        assert_eq!(changes.services, ["proxy-ingress"]);
        assert!(changes.mitm_upserts.is_empty());

        let mut globals = listener.clone();
        globals.mitigation.capture.max_body_bytes += 1;
        assert_eq!(
            ConfigChanges::between(&listener, &globals).mitm_upserts,
            BTreeSet::from(["beta".to_owned()])
        );
    }

    #[test]
    fn viewer_config_redacts_mitm_rules_profiles_and_listener_assignments() {
        let mut admin: Config = serde_yaml::from_str(include_str!("../../../config.example.yaml"))
            .expect("template config");
        admin.mitigation.profiles = vec![
            serde_json::from_value(serde_json::json!({
                "id": "private", "name": "Private", "modifications": [{
                    "id": "secret-rule", "direction": "request",
                    "action": {"type": "set_header", "name": "x-secret", "value": "sensitive"}
                }]
            }))
            .expect("profile"),
        ];
        admin.ingress.listeners[0].mitm_enabled = true;
        admin.ingress.listeners[0].mitm_profile = Some("private".to_owned());
        let viewer = config_for_session(admin.clone(), Role::Viewer);
        assert!(viewer.mitigation.profiles.is_empty());
        assert!(viewer.mitigation.rules.is_empty());
        assert!(viewer.mitigation.ca_private_key_path.is_none());
        assert!(!viewer.ingress.listeners[0].mitm_enabled);
        assert!(viewer.ingress.listeners[0].mitm_profile.is_none());
        assert_eq!(
            viewer.ingress.listeners.len(),
            admin.ingress.listeners.len()
        );
        let unchanged = config_for_session(admin.clone(), Role::Admin);
        assert_eq!(unchanged.mitigation.profiles[0].id, "private");
        assert_eq!(
            unchanged.ingress.listeners[0].mitm_profile.as_deref(),
            Some("private")
        );
    }

    #[test]
    fn aggregates_flow_bytes_risk_and_pages() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut accepted = event("tunnel", now - 20);
        accepted.bytes_sent = 10;
        accepted.tunnel_id = Some("edge-a".to_owned());
        let mut closed = accepted.clone();
        closed.action = "closed".to_owned();
        closed.bytes_sent = 20;
        closed.bytes_received = 30;
        let rejected = event("reject", now - 10);
        let response = build_flow_response(
            vec![rejected, closed, accepted],
            FlowQuery {
                per_page: Some(1),
                ..FlowQuery::default()
            },
        );
        assert_eq!(response.summary.total, 2);
        assert_eq!(response.summary.concerning, 1);
        assert_eq!(response.pages, 2);
        assert_eq!(response.flows.len(), 1);
        assert_eq!(response.flows[0].action_label, "block");
        assert_eq!(response.top_clients[0].flows, 2);
        let second = build_flow_response(Vec::new(), FlowQuery::default());
        assert_eq!(second.pages, 1);
    }

    #[test]
    fn parses_physical_and_vlan_interfaces() {
        let links = "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n3: eth0.60: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n4: usque-mi0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1280\n";
        let addresses = "2: eth0 inet 192.0.2.55/24 brd 192.0.2.255 scope global eth0\n3: eth0.60 inet 198.51.100.55/24 brd 198.51.100.255 scope global eth0.60\n";
        let interfaces = parse_host_interfaces(links, addresses);
        assert_eq!(interfaces.len(), 2);
        assert_eq!(interfaces[0].name, "eth0");
        assert_eq!(interfaces[0].addresses, ["192.0.2.55/24"]);
        assert_eq!(interfaces[1].name, "eth0.60");
        assert_eq!(interfaces[1].addresses, ["198.51.100.55/24"]);
        assert!(interfaces.iter().all(|interface| interface.up));
    }

    #[test]
    fn insights_aggregate_bytes_clients_and_top_client_share() {
        let mut first = event("closed", 100);
        first.classification = Some("YouTube".to_owned());
        first.bytes_sent = 100;
        first.bytes_received = 300;
        let mut second = event("closed", 101);
        second.classification = Some("YouTube".to_owned());
        second.bytes_sent = 50;
        second.bytes_received = 50;
        second.client = SocketAddr::from(([192, 168, 50, 20], 50001));
        let rows = insight_rows(
            &group_flow_events(vec![first, second]),
            |row| {
                Some(
                    row.event
                        .classification
                        .clone()
                        .unwrap_or_else(|| row.service.clone()),
                )
            },
            "total",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].total, 500);
        assert_eq!(rows[0].download, 350);
        assert_eq!(rows[0].upload, 150);
        assert_eq!(rows[0].clients, 2);
        assert_eq!(rows[0].top_client_bytes, 400);
        assert_eq!(rows[0].top_client, "192.168.50.10");
    }

    #[test]
    fn clients_deduplicate_by_ip_and_generic_applications_are_excluded() {
        let mut first = event("closed", 100);
        first.bytes_sent = 100;
        first.bytes_received = 100;
        let mut second = event("closed", 101);
        second.bytes_sent = 50;
        second.bytes_received = 50;
        second.client = SocketAddr::from(([192, 168, 50, 10], 50001));
        let rows = insight_rows(
            &group_flow_events(vec![first, second]),
            |row| Some(row.event.client.ip().to_string()),
            "total",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].clients, 1);
        assert_eq!(rows[0].total, 300);
        assert_eq!(rows[0].top_client, "192.168.50.10");

        let mut generic = event("closed", 102);
        generic.bytes_sent = 100;
        generic.bytes_received = 100;
        assert!(recognized_application(&group_flow_events(vec![generic.clone()])[0]).is_none());
        assert_eq!(service_name(&generic), "HTTPS");
        generic.target = TargetAddress::Ip(SocketAddr::from(([192, 168, 50, 1], 88)));
        assert_eq!(service_name(&generic), "Kerberos");
    }

    #[test]
    fn system_and_network_categories_do_not_overlap() {
        let network = event("tunnel", 100);
        let system = FlowEvent::system("service", "Transparent Gateway started");
        assert!(log_category_matches(&network, "network"));
        assert!(!log_category_matches(&network, "system"));
        assert!(log_category_matches(&system, "system"));
        assert!(!log_category_matches(&system, "network"));
    }
}

fn log_category_matches(event: &FlowEvent, category: &str) -> bool {
    match category {
        "network" => matches!(
            event.category.as_str(),
            "routing" | "firewall" | "masque_wireguard"
        ),
        "system" => matches!(event.category.as_str(), "application" | "service" | "web"),
        "all" | "" => true,
        category => event.category == category,
    }
}

#[derive(Default, Deserialize)]
struct LogFilter {
    category: Option<String>,
    search: Option<String>,
}
async fn logs(
    State(state): State<WebState>,
    Query(filter): Query<LogFilter>,
) -> Json<Vec<FlowEvent>> {
    let category = filter.category.unwrap_or_default();
    let search = filter.search.unwrap_or_default().to_ascii_lowercase();
    Json(
        state
            .policy
            .log()
            .recent(500)
            .into_iter()
            .map(|event| event.as_ref().clone())
            .filter(|event| {
                log_category_matches(event, &category)
                    && (search.is_empty()
                        || format!(
                            "{} {} {} {} {} {} {} {}",
                            event.client,
                            event.target.host(),
                            event.action,
                            event.rule_id,
                            event.ingress,
                            event.tunnel_id.as_deref().unwrap_or_default(),
                            event.reason.as_deref().unwrap_or_default(),
                            event.category
                        )
                        .to_ascii_lowercase()
                        .contains(&search))
            })
            .take(250)
            .collect(),
    )
}

async fn get_config(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
) -> Json<Config> {
    Json(config_for_session(
        state.config.read().await.clone(),
        session.role,
    ))
}

fn config_for_session(mut config: Config, role: Role) -> Config {
    if role == Role::Viewer {
        config.mitigation = usque_gateway_core::config::MitigationConfig {
            enabled: false,
            trust_service_enabled: false,
            ..usque_gateway_core::config::MitigationConfig::default()
        };
        for listener in &mut config.ingress.listeners {
            listener.mitm_enabled = false;
            listener.mitm_profile = None;
        }
    }
    config
}

#[derive(Debug, Serialize)]
struct Mutation {
    status: String,
    restart_required: bool,
}
async fn update_config(
    State(state): State<WebState>,
    Json(config): Json<Config>,
) -> Result<Json<Mutation>, ApiError> {
    commit_config(&state, config, "replace_config")
        .await
        .map(Json)
}

async fn get_firewall(
    State(state): State<WebState>,
) -> Json<usque_gateway_firewall::PolicySnapshot> {
    Json(state.policy.snapshot().await)
}

async fn update_firewall(
    State(state): State<WebState>,
    Json(config): Json<FirewallConfig>,
) -> Result<Json<Mutation>, ApiError> {
    let mut current = state.config.read().await.clone();
    current.firewall = config;
    commit_config(&state, current, "replace_policy")
        .await
        .map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReorderRulesRequest {
    kind: usque_gateway_core::config::RuleKind,
    rule_ids: Vec<String>,
}

async fn reorder_firewall_rules(
    State(state): State<WebState>,
    Json(input): Json<ReorderRulesRequest>,
) -> Result<Json<Mutation>, ApiError> {
    let mut current = state.config.read().await.clone();
    reorder_rules(&mut current.firewall, input.kind, &input.rule_ids)
        .map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    commit_config(&state, current, &format!("reorder_rules:{:?}", input.kind))
        .await
        .map(Json)
}

fn reorder_rules(
    config: &mut FirewallConfig,
    kind: usque_gateway_core::config::RuleKind,
    rule_ids: &[String],
) -> Result<(), String> {
    let mut expected = config
        .rules
        .iter()
        .filter(|rule| rule.kind == kind)
        .map(|rule| rule.id.clone())
        .collect::<Vec<_>>();
    let mut requested = rule_ids.to_vec();
    expected.sort_unstable();
    requested.sort_unstable();
    if expected != requested {
        return Err(
            "reorder must include every rule in the selected section exactly once".to_owned(),
        );
    }
    for (index, id) in rule_ids.iter().enumerate() {
        let priority = u32::try_from(index + 1)
            .map_err(|_| "too many rules to assign priorities".to_owned())?;
        let rule = config
            .rules
            .iter_mut()
            .find(|rule| rule.kind == kind && rule.id == *id)
            .ok_or_else(|| format!("unknown firewall rule {id}"))?;
        rule.priority = priority;
    }
    Ok(())
}

#[cfg(test)]
mod reorder_tests {
    use super::*;
    use usque_gateway_core::{
        RouteAction,
        config::{AclAction, NetworkObjects, RuleKind},
    };

    fn rule(id: &str, kind: RuleKind, priority: u32) -> FirewallRule {
        FirewallRule {
            id: id.to_owned(),
            priority,
            enabled: true,
            kind,
            action: RouteAction::Direct,
            proxy_list: vec![],
            protocols: vec![],
            sources: vec![],
            custom_sources: vec![],
            destinations: vec![],
            custom_destinations: vec![],
            domain_groups: vec![],
            custom_domains: vec![],
            port_groups: vec![],
            custom_ports: vec![],
            region_groups: vec![],
            match_opposite_source: false,
            match_opposite_destination: false,
            match_opposite_port: false,
            log: true,
            tunnel_pool: None,
        }
    }

    fn config() -> FirewallConfig {
        FirewallConfig {
            kill_switch: false,
            default_action: RouteAction::Direct,
            default_acl_action: AclAction::Allow,
            mesh_ingress_default_action: AclAction::Reject,
            objects: NetworkObjects {
                ip_groups: vec![],
                domain_groups: vec![],
                port_groups: vec![],
                region_groups: vec![],
            },
            rules: vec![
                rule("first", RuleKind::Route, 10),
                rule("second", RuleKind::Route, 20),
                rule("acl", RuleKind::Acl, 90),
            ],
            log_capacity: 16,
        }
    }

    #[test]
    fn reorders_only_the_selected_kind_and_preserves_defaults() {
        let mut config = config();
        reorder_rules(
            &mut config,
            RuleKind::Route,
            &["second".to_owned(), "first".to_owned()],
        )
        .expect("reorder");
        assert_eq!(
            config
                .rules
                .iter()
                .find(|rule| rule.id == "second")
                .map(|rule| rule.priority),
            Some(1)
        );
        assert_eq!(
            config
                .rules
                .iter()
                .find(|rule| rule.id == "first")
                .map(|rule| rule.priority),
            Some(2)
        );
        assert_eq!(
            config
                .rules
                .iter()
                .find(|rule| rule.id == "acl")
                .map(|rule| rule.priority),
            Some(90)
        );
        assert_eq!(config.default_action, RouteAction::Direct);
        assert_eq!(config.default_acl_action, AclAction::Allow);
        assert_eq!(config.mesh_ingress_default_action, AclAction::Reject);
    }

    #[test]
    fn rejects_incomplete_duplicate_and_cross_section_orders() {
        let mut config = config();
        assert!(
            reorder_rules(
                &mut config,
                RuleKind::Route,
                &["first".to_owned(), "first".to_owned()]
            )
            .is_err()
        );
        assert!(reorder_rules(&mut config, RuleKind::Route, &["first".to_owned()]).is_err());
        assert!(
            reorder_rules(
                &mut config,
                RuleKind::Route,
                &["first".to_owned(), "acl".to_owned()]
            )
            .is_err()
        );
        assert!(config.rules.iter().all(|rule| rule.priority != 1));
    }
}

async fn create_firewall_rule(
    State(state): State<WebState>,
    Json(rule): Json<FirewallRule>,
) -> Result<Json<Mutation>, ApiError> {
    let mut current = state.config.read().await.clone();
    if current
        .firewall
        .rules
        .iter()
        .any(|existing| existing.id == rule.id)
    {
        return Err((
            StatusCode::CONFLICT,
            format!("firewall rule {} already exists", rule.id),
        ));
    }
    let action = format!("create_rule:{}", rule.id);
    current.firewall.rules.push(rule);
    commit_config(&state, current, &action).await.map(Json)
}

async fn update_firewall_rule(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(rule): Json<FirewallRule>,
) -> Result<Json<Mutation>, ApiError> {
    if id != rule.id {
        return Err((
            StatusCode::BAD_REQUEST,
            "firewall rule ID cannot be changed".to_owned(),
        ));
    }
    let mut current = state.config.read().await.clone();
    let slot = current
        .firewall
        .rules
        .iter_mut()
        .find(|existing| existing.id == id)
        .ok_or((StatusCode::NOT_FOUND, "unknown firewall rule".to_owned()))?;
    *slot = rule;
    commit_config(&state, current, &format!("update_rule:{id}"))
        .await
        .map(Json)
}

async fn delete_firewall_rule(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<Json<Mutation>, ApiError> {
    let mut current = state.config.read().await.clone();
    let before = current.firewall.rules.len();
    current.firewall.rules.retain(|rule| rule.id != id);
    if current.firewall.rules.len() == before {
        return Err((StatusCode::NOT_FOUND, "unknown firewall rule".to_owned()));
    }
    commit_config(&state, current, &format!("delete_rule:{id}"))
        .await
        .map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnabledRequest {
    enabled: bool,
}

async fn set_firewall_rule_enabled(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(input): Json<EnabledRequest>,
) -> Result<Json<Mutation>, ApiError> {
    let mut current = state.config.read().await.clone();
    let rule = current
        .firewall
        .rules
        .iter_mut()
        .find(|rule| rule.id == id)
        .ok_or((StatusCode::NOT_FOUND, "unknown firewall rule".to_owned()))?;
    rule.enabled = input.enabled;
    commit_config(
        &state,
        current,
        &format!("set_rule_enabled:{id}:{}", input.enabled),
    )
    .await
    .map(Json)
}

async fn set_kill_switch(
    State(state): State<WebState>,
    Json(input): Json<EnabledRequest>,
) -> Result<Json<Mutation>, ApiError> {
    let mut current = state.config.read().await.clone();
    current.firewall.kill_switch = input.enabled;
    commit_config(
        &state,
        current,
        &format!("set_kill_switch:{}", input.enabled),
    )
    .await
    .map(Json)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AuditQuery {
    limit: Option<usize>,
}

async fn firewall_audit(
    State(state): State<WebState>,
    Query(query): Query<AuditQuery>,
) -> Json<Vec<usque_gateway_firewall::AuditEvent>> {
    Json(
        state
            .policy
            .audit()
            .recent(query.limit.unwrap_or(100).clamp(1, 1000))
            .into_iter()
            .map(|event| event.as_ref().clone())
            .collect(),
    )
}

#[derive(Default)]
struct ConfigChanges {
    services: Vec<String>,
    firewall: bool,
    rebuild_mitigator: bool,
    mitm_upserts: BTreeSet<String>,
    mitm_removals: BTreeSet<String>,
    ingress_timeout: bool,
    portal_policy: bool,
    process_restart: bool,
}

impl ConfigChanges {
    fn between(previous: &Config, next: &Config) -> Self {
        let objects = changed(&previous.firewall.objects, &next.firewall.objects);
        let previous_profiles = previous.mitigation.profiles_including_legacy();
        let next_profiles = next.mitigation.profiles_including_legacy();
        let previous_ids = previous_profiles
            .iter()
            .map(|profile| profile.id.clone())
            .collect::<BTreeSet<_>>();
        let next_ids = next_profiles
            .iter()
            .map(|profile| profile.id.clone())
            .collect::<BTreeSet<_>>();
        let mut previous_globals = previous.mitigation.clone();
        let mut next_globals = next.mitigation.clone();
        previous_globals.profiles.clear();
        next_globals.profiles.clear();
        previous_globals.transparent = Default::default();
        next_globals.transparent = Default::default();
        let globals = changed(&previous_globals, &next_globals) || objects;
        let mut mitm_upserts = BTreeSet::new();
        if globals {
            mitm_upserts.extend(next_ids.iter().cloned());
        } else {
            for profile in &next_profiles {
                if previous_profiles
                    .iter()
                    .find(|previous| previous.id == profile.id)
                    .is_none_or(|previous| changed(previous, profile))
                {
                    mitm_upserts.insert(profile.id.clone());
                }
            }
        }
        let mitm_removals = previous_ids.difference(&next_ids).cloned().collect();
        let mut changes = Self {
            firewall: changed(&previous.firewall, &next.firewall),
            rebuild_mitigator: objects || changed(&previous.mitigation, &next.mitigation),
            mitm_upserts,
            mitm_removals,
            ingress_timeout: previous.ingress.connect_timeout_seconds
                != next.ingress.connect_timeout_seconds,
            portal_policy: changed(
                &previous.ingress.captive_portals,
                &next.ingress.captive_portals,
            ) || previous.gateway.captive_portal_enabled
                != next.gateway.captive_portal_enabled
                || previous.gateway.captive_portal != next.gateway.captive_portal,
            process_restart: changed(&previous.daemon, &next.daemon),
            ..Self::default()
        };
        if objects {
            changes
                .services
                .extend(["dns".to_owned(), "wireguard".to_owned()]);
        }
        if changed(&previous.masque, &next.masque) {
            changes
                .services
                .extend(["mesh-ingress".to_owned(), "gateway-tun".to_owned()]);
        }
        if changed(&previous.gateway, &next.gateway) {
            changes.services.extend([
                "mesh-ingress".to_owned(),
                "gateway-tun".to_owned(),
                "proxy-ingress".to_owned(),
            ]);
        }
        if changed(&previous.wireguard, &next.wireguard) {
            changes
                .services
                .extend(["wireguard".to_owned(), "gateway-tun".to_owned()]);
        }
        if changed(&previous.openvpn, &next.openvpn) {
            changes.services.push("openvpn".to_owned());
        }
        if changed(&previous.ingress, &next.ingress) {
            changes.services.push("proxy-ingress".to_owned());
        }
        if changed(&previous.dns, &next.dns) {
            changes.services.push("dns".to_owned());
        }
        if changed(&previous.web, &next.web) {
            changes.services.push("web-gui".to_owned());
        }
        changes.services.sort();
        changes.services.dedup();
        changes
    }
}

fn changed<T: Serialize>(previous: &T, next: &T) -> bool {
    match (serde_yaml::to_string(previous), serde_yaml::to_string(next)) {
        (Ok(previous), Ok(next)) => previous != next,
        _ => true,
    }
}

async fn commit_config(
    state: &WebState,
    config: Config,
    operation: &str,
) -> Result<Mutation, ApiError> {
    let _guard = state.config_update.lock().await;
    commit_config_locked(state, config, operation).await
}

async fn commit_config_scoped(
    state: WebState,
    expected_revision: Option<&str>,
    operation: &str,
    mutate: impl FnOnce(&mut Config) -> Result<(), ApiError>,
) -> Result<Mutation, ApiError> {
    let _guard = state.config_update.lock().await;
    let mut config = state.config.read().await.clone();
    let actual_revision = mitm::config_revision(&config);
    if expected_revision.is_some_and(|expected| expected != actual_revision) {
        return Err((
            StatusCode::CONFLICT,
            "configuration revision is stale; reload before applying changes".to_owned(),
        ));
    }
    mutate(&mut config)?;
    commit_config_locked(&state, config, operation).await
}

async fn commit_config_locked(
    state: &WebState,
    config: Config,
    operation: &str,
) -> Result<Mutation, ApiError> {
    if let Err(error) = config.validate() {
        let revision = state.policy.snapshot().await.revision;
        state.policy.audit().record(
            "web-api",
            operation,
            revision,
            false,
            Some(error.to_string()),
        );
        return Err((StatusCode::BAD_REQUEST, error.to_string()));
    }
    let previous = state.config.read().await.clone();
    let changes = ConfigChanges::between(&previous, &config);
    let previous_policy = state.policy.snapshot().await;
    if changes.rebuild_mitigator {
        state
            .runtime
            .rebuild_mitigator(&config)
            .await
            .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    }
    if changes.firewall
        && let Err(error) = state
            .policy
            .apply(&config.firewall, "web-api", operation)
            .await
    {
        if changes.rebuild_mitigator {
            let _ = state.runtime.rebuild_mitigator(&previous).await;
        }
        return Err((StatusCode::BAD_REQUEST, error.to_string()));
    }
    if changes.ingress_timeout {
        state
            .runtime
            .egress()
            .set_connect_timeout(Duration::from_secs(config.ingress.connect_timeout_seconds));
    }
    *state.config.write().await = config.clone();
    if changes.portal_policy {
        state
            .runtime
            .identity()
            .clear_portal_grants()
            .map_err(api_internal)?;
    }
    let mut immediate = changes.services.clone();
    let restart_web = immediate.iter().any(|name| name == "web-gui");
    immediate.retain(|name| name != "web-gui");
    if let Err(error) = state.supervisor.reload(&immediate).await {
        let rollback_error = rollback_config(state, &previous, &previous_policy).await;
        return Err((
            StatusCode::CONFLICT,
            rollback_message(error, rollback_error),
        ));
    }
    if let Err(error) = persist(state, &config).await {
        let rollback_error = rollback_config(state, &previous, &previous_policy).await;
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            rollback_message(error.to_string(), rollback_error),
        ));
    }
    if restart_web {
        let supervisor = state.supervisor.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if let Err(error) = supervisor.reload(&["web-gui".to_owned()]).await {
                tracing::error!(%error, "web administration reload failed");
            }
        });
    }
    let mut affected = changes.services.clone();
    affected.extend(changes.mitm_upserts.iter().map(|id| mitm_service_name(id)));
    affected.extend(changes.mitm_removals.iter().map(|id| mitm_service_name(id)));
    affected.sort();
    affected.dedup();
    let status = if affected.is_empty() {
        "configuration applied without service restarts".to_owned()
    } else {
        format!(
            "configuration applied; affected services reconciled: {}",
            affected.join(", ")
        )
    };
    Ok(Mutation {
        status,
        restart_required: changes.process_restart,
    })
}

async fn rollback_config(
    state: &WebState,
    previous: &Config,
    previous_policy: &usque_gateway_firewall::PolicySnapshot,
) -> Option<String> {
    let current = state.config.read().await.clone();
    let changes = ConfigChanges::between(&current, previous);
    let mut errors = Vec::new();
    if changes.rebuild_mitigator
        && let Err(error) = state.runtime.rebuild_mitigator(previous).await
    {
        errors.push(error.to_string());
    }
    if changes.firewall {
        state.policy.rollback(previous_policy, "web-api").await;
    }
    if changes.ingress_timeout {
        state
            .runtime
            .egress()
            .set_connect_timeout(Duration::from_secs(
                previous.ingress.connect_timeout_seconds,
            ));
    }
    *state.config.write().await = previous.clone();
    let services = changes
        .services
        .iter()
        .filter(|name| name.as_str() != "web-gui")
        .cloned()
        .collect::<Vec<_>>();
    if let Err(error) = state.supervisor.reload(&services).await {
        errors.push(error);
    }
    if errors.is_empty() {
        None
    } else {
        Some(errors.join("; "))
    }
}

fn rollback_message(error: String, rollback_error: Option<String>) -> String {
    match rollback_error {
        Some(rollback) => format!("{error}; rollback also failed: {rollback}"),
        None => format!("{error}; previous configuration restored"),
    }
}
async fn persist(state: &WebState, config: &Config) -> Result<(), anyhow::Error> {
    state.runtime.identity().save_config(config).map(|_| ())
}

#[derive(Deserialize)]
struct SecretInput {
    name: String,
    value: String,
}
async fn add_secret(
    State(state): State<WebState>,
    Json(input): Json<SecretInput>,
) -> Result<Json<Mutation>, ApiError> {
    if !input.name.starts_with("USQUE_") {
        return Err((
            StatusCode::BAD_REQUEST,
            "secret names must start with USQUE_".to_owned(),
        ));
    }
    persist_secret(&state, &input.name, &input.value)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    Ok(Json(Mutation {
        status: "stored in the encrypted identity database".to_owned(),
        restart_required: false,
    }))
}

async fn log_stream(State(state): State<WebState>, ws: WebSocketUpgrade) -> impl IntoResponse {
    let receiver = state.policy.log().subscribe();
    ws.on_upgrade(move |socket| stream_logs(socket, receiver))
}
async fn stream_logs(
    mut socket: WebSocket,
    mut receiver: tokio::sync::broadcast::Receiver<Arc<FlowEvent>>,
) {
    loop {
        match receiver.recv().await {
            Ok(event) => {
                let Ok(json) = serde_json::to_string(event.as_ref()) else {
                    continue;
                };
                if socket.send(Message::Text(json.into())).await.is_err() {
                    break;
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}
async fn index() -> Html<String> {
    Html(
        include_str!("index.html")
            .replace("/*STYLE*/", include_str!("style.css"))
            .replace("/*MITM_STYLE*/", "")
            .replace("/*DNS_SCRIPT*/", include_str!("dns.js"))
            .replace("/*SCRIPT*/", include_str!("app.js"))
            .replace("/*MITM_SCRIPT*/", include_str!("mitm.js"))
            .replace("/*PORTAL_SCRIPT*/", include_str!("portal.js")),
    )
}
