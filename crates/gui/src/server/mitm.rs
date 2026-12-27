use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{
        Extension, Path, Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use base64::Engine as _;
use futures::stream;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use usque_gateway_core::config::{MitigationConfig, MitmProfile, TransparentMitmConfig};
use usque_gateway_identity::{
    AuthSession, IdentityStore, MITM_CA_ALGORITHM, MitmBodyKind, MitmBodyRecord, MitmFlowQuery,
    MitmFlowRecord, MitmHeader, MitmMessageKind, MitmPayloadVariant, MitmRetentionPolicy,
    MitmSavedResponse, MitmSavedResponseMatcher, Role,
};
use usque_gateway_proxy::{
    InterceptAction, InterceptEdit, mitm_ca::MitmCa, upstream_ca::parse_upstream_root,
};
use usque_gateway_supervisor::mitm_service_name;
use uuid::Uuid;

use super::{ApiError, Mutation, WebState, api_control, commit_config_scoped};

const MAX_PAGE_SIZE: usize = 100;
const MAX_CHILDREN_PER_REQUEST: usize = 500;
const MAX_EDIT_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_JSON_BODY_BYTES: usize = 16 * 1024 * 1024;
const EXPORT_BATCH_SIZE: usize = 100;

pub(super) fn router(state: WebState) -> Router<WebState> {
    Router::new()
        .route("/profiles", get(profiles).post(create_profile))
        .route("/profiles/{id}", put(update_profile).delete(delete_profile))
        .route("/profiles/{id}/duplicate", post(duplicate_profile))
        .route("/profiles/{id}/enabled", post(set_profile_enabled))
        .route("/profiles/{id}/service/{action}", post(control_profile))
        .route("/transparent", get(transparent).put(update_transparent))
        .route("/settings", get(settings).put(update_settings))
        .route("/settings/upstream-ca/inspect", post(inspect_upstream_ca))
        .route("/settings/upstream-ca/import", post(import_upstream_ca))
        .route("/settings/purge", post(purge))
        .route("/ca", get(ca_metadata))
        .route("/ca/generate", post(generate_ca))
        .route("/ca/rotate", post(rotate_ca))
        .route("/ca/certificate", get(ca_certificate))
        .route("/flows", get(flows))
        .route("/flows/export", get(export_flows))
        .route("/flows/stream", get(flow_stream))
        .route("/flows/{id}", get(flow_detail))
        .route("/flows/{id}/content", get(flow_content))
        .route("/intercepts", get(intercepts))
        .route("/intercepts/{token}/resume", post(resume_intercept))
        .route(
            "/saved-responses",
            get(saved_responses).post(create_saved_response),
        )
        .route(
            "/saved-responses/{id}",
            get(saved_response)
                .put(update_saved_response)
                .delete(delete_saved_response),
        )
        .layer(axum::extract::DefaultBodyLimit::max(32 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(state, mitm_access))
}

async fn mitm_access(
    State(state): State<WebState>,
    Extension(session): Extension<AuthSession>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    if let Err(error) = require_mitm_admin(&session) {
        return error.into_response();
    }
    let websocket = is_websocket_upgrade(request.headers());
    if (!matches!(request.method(), &Method::GET | &Method::HEAD) || websocket)
        && let Err(error) = require_same_origin(&request, state.secure_cookie)
    {
        return error.into_response();
    }
    next.run(request).await
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
}

fn require_mitm_admin(session: &AuthSession) -> Result<(), ApiError> {
    if session.role == Role::Admin {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            "administrator role required".to_owned(),
        ))
    }
}

fn require_same_origin(
    request: &axum::extract::Request,
    secure_transport: bool,
) -> Result<(), ApiError> {
    let headers = request.headers();
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .ok_or((
            StatusCode::FORBIDDEN,
            "same-origin mutation requires Origin".to_owned(),
        ))?;
    let authority_error = || {
        (
            StatusCode::FORBIDDEN,
            "same-origin mutation requires Host or HTTP/2 authority".to_owned(),
        )
    };
    let host = match (headers.get(header::HOST), request.uri().authority()) {
        (Some(host), Some(authority)) if host.as_bytes() != authority.as_str().as_bytes() => {
            return Err((
                StatusCode::FORBIDDEN,
                "request Host and authority do not match".to_owned(),
            ));
        }
        (Some(host), _) => host.to_str().map_err(|_| authority_error())?,
        (None, Some(authority)) if request.version() == axum::http::Version::HTTP_2 => {
            authority.as_str()
        }
        _ => return Err(authority_error()),
    };
    let scheme = if secure_transport { "https" } else { "http" };
    let default_port = if secure_transport { 443 } else { 80 };
    let host_has_port = if host.starts_with('[') {
        host.contains("]:")
    } else {
        host.contains(':')
    };
    let valid = origin == format!("{scheme}://{host}")
        || (!host_has_port && origin == format!("{scheme}://{host}:{default_port}"));
    if valid {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            "cross-origin mutation rejected".to_owned(),
        ))
    }
}

pub(crate) fn config_revision(config: &usque_gateway_core::Config) -> String {
    let encoded = serde_json::to_vec(config).unwrap_or_default();
    hex(&Sha256::digest(encoded))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn bad(message: impl Into<String>) -> ApiError {
    (StatusCode::BAD_REQUEST, message.into())
}

fn not_found(message: impl Into<String>) -> ApiError {
    (StatusCode::NOT_FOUND, message.into())
}

fn conflict(message: impl Into<String>) -> ApiError {
    (StatusCode::CONFLICT, message.into())
}

fn storage_error(error: impl std::fmt::Display) -> ApiError {
    tracing::warn!(error = %error, "MITM storage operation failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "MITM storage operation failed".to_owned(),
    )
}

fn crypto_error(error: impl std::fmt::Display) -> ApiError {
    tracing::warn!(error = %error, "MITM certificate operation failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "MITM certificate operation failed".to_owned(),
    )
}

async fn blocking<T>(
    operation: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> Result<T, ApiError>
where
    T: Send + 'static,
{
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(storage_error)?
        .map_err(storage_error)
}

#[derive(Serialize)]
struct ProfilesResponse {
    profiles: Vec<Value>,
    services: HashMap<String, Value>,
    revision: String,
}

async fn profiles(State(state): State<WebState>) -> Result<Json<ProfilesResponse>, ApiError> {
    let config = state.config.read().await.clone();
    let revision = config_revision(&config);
    let storage = blocking({
        let identity = Arc::clone(state.runtime.identity());
        move || identity.list_mitm_profile_storage_stats()
    })
    .await?;
    let mut services = HashMap::new();
    let mut profiles = Vec::new();
    for profile in config.mitigation.profiles_including_legacy() {
        let id = profile.id.clone();
        let status = profile_status(&state, &id, &storage).await?;
        services.insert(id, status.clone());
        let mut value = serde_json::to_value(profile).map_err(storage_error)?;
        value
            .as_object_mut()
            .expect("profile object")
            .insert("service".to_owned(), status);
        profiles.push(value);
    }
    Ok(Json(ProfilesResponse {
        profiles,
        services,
        revision,
    }))
}

async fn profile_status(
    state: &WebState,
    id: &str,
    storage: &[usque_gateway_identity::MitmProfileStorageStats],
) -> Result<Value, ApiError> {
    let mut value = if let Some(service) = state.runtime.mitigators().service(id) {
        serde_json::to_value(service.status().await).map_err(storage_error)?
    } else {
        let name = mitm_service_name(id);
        let status = state
            .supervisor
            .list()
            .await
            .map_err(api_control)?
            .into_iter()
            .find(|status| status.name == name)
            .ok_or_else(|| not_found("MITM profile service is unavailable"))?;
        serde_json::to_value(status).map_err(storage_error)?
    };
    let object = value
        .as_object_mut()
        .ok_or_else(|| storage_error("invalid service status"))?;
    let resources = object.entry("resources").or_insert_with(|| json!({}));
    if !resources.is_object() {
        *resources = json!({});
    }
    if let Some(stats) = storage.iter().find(|stats| stats.profile_id == id) {
        object.insert(
            "stored_bytes".to_owned(),
            json!(stats.ciphertext_bytes + stats.saved_response_bytes),
        );
        object.insert("stored_flows".to_owned(), json!(stats.flows));
        object.insert("stored_messages".to_owned(), json!(stats.messages));
        object.insert("stored_packets".to_owned(), json!(stats.packets));
    } else {
        object.insert("stored_bytes".to_owned(), json!(0));
    }
    Ok(value)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileUpdate {
    profile: MitmProfile,
    revision: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DuplicateProfile {
    id: String,
    name: String,
    revision: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileEnabled {
    enabled: bool,
    revision: Option<String>,
}

async fn create_profile(
    State(state): State<WebState>,
    Json(profile): Json<MitmProfile>,
) -> Result<Json<Mutation>, ApiError> {
    let id = profile.id.clone();
    commit_config_scoped(
        state.clone(),
        None,
        &format!("create_mitm_profile:{id}"),
        move |config| {
            if config
                .mitigation
                .profiles
                .iter()
                .any(|existing| existing.id == profile.id)
            {
                return Err(conflict("MITM profile ID already exists"));
            }
            validate_saved_assignments(&state, &profile)?;
            config.mitigation.profiles.push(profile);
            Ok(())
        },
    )
    .await
    .map(Json)
}

async fn update_profile(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(input): Json<ProfileUpdate>,
) -> Result<Json<Mutation>, ApiError> {
    commit_config_scoped(
        state.clone(),
        input.revision.as_deref(),
        &format!("update_mitm_profile:{id}"),
        move |config| {
            let index = config
                .mitigation
                .profiles
                .iter()
                .position(|profile| profile.id == id)
                .ok_or_else(|| not_found("unknown MITM profile"))?;
            if input.profile.id != id && profile_in_use(config, &id) {
                return Err(conflict("an assigned MITM profile cannot be renamed"));
            }
            if input.profile.id != id && !input.profile.saved_responses.is_empty() {
                return Err(conflict(
                    "a profile with saved-response assignments cannot be renamed",
                ));
            }
            if input.profile.id != id
                && config
                    .mitigation
                    .profiles
                    .iter()
                    .any(|profile| profile.id == input.profile.id)
            {
                return Err(conflict("MITM profile ID already exists"));
            }
            validate_saved_assignments(&state, &input.profile)?;
            config.mitigation.profiles[index] = input.profile;
            Ok(())
        },
    )
    .await
    .map(Json)
}

async fn duplicate_profile(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(input): Json<DuplicateProfile>,
) -> Result<Json<Mutation>, ApiError> {
    let created = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let created_in_mutation = Arc::clone(&created);
    let cleanup_state = state.clone();
    let result = commit_config_scoped(
        state.clone(),
        input.revision.as_deref(),
        &format!("duplicate_mitm_profile:{id}"),
        move |config| {
            let source = config
                .mitigation
                .profiles
                .iter()
                .find(|profile| profile.id == id)
                .cloned()
                .ok_or_else(|| not_found("unknown MITM profile"))?;
            if config
                .mitigation
                .profiles
                .iter()
                .any(|profile| profile.id == input.id)
            {
                return Err(conflict("MITM profile ID already exists"));
            }
            let mut duplicate = source;
            duplicate.id = input.id;
            duplicate.name = input.name;
            duplicate.enabled = false;
            for rule in &mut duplicate.saved_responses {
                let original = state
                    .runtime
                    .identity()
                    .mitm_saved_response(&rule.saved_response_id)
                    .map_err(storage_error)?
                    .ok_or_else(|| bad("unknown saved response assignment"))?;
                let mut copy = original;
                copy.id = Uuid::new_v4().to_string();
                copy.profile_id = duplicate.id.clone();
                copy.updated_at = now();
                let retention = retention_policy(&config.mitigation.retention);
                check_saved_response_quota(state.runtime.identity(), &copy, None, &retention)?;
                let result = state
                    .runtime
                    .identity()
                    .put_mitm_saved_response(
                        &copy,
                        config.mitigation.capture.max_body_bytes,
                        &retention,
                    )
                    .map_err(storage_error)?;
                if result.cleanup.saved_responses != 0 {
                    return Err(conflict(
                        "saved-response quota enforcement would remove existing records",
                    ));
                }
                if !result.stored {
                    return Err(conflict(
                        "duplicated saved response exceeded its configured quota",
                    ));
                }
                rule.saved_response_id = copy.id.clone();
                created_in_mutation
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(copy.id);
            }
            config.mitigation.profiles.push(duplicate);
            Ok(())
        },
    )
    .await;
    if result.is_err() {
        for id in created
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
        {
            let _ = cleanup_state
                .runtime
                .identity()
                .delete_mitm_saved_response(id);
        }
    }
    result.map(Json)
}

async fn set_profile_enabled(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(input): Json<ProfileEnabled>,
) -> Result<Json<Mutation>, ApiError> {
    commit_config_scoped(
        state.clone(),
        input.revision.as_deref(),
        &format!("set_mitm_profile_enabled:{id}"),
        move |config| {
            let profile = config
                .mitigation
                .profiles
                .iter_mut()
                .find(|profile| profile.id == id)
                .ok_or_else(|| not_found("unknown MITM profile"))?;
            profile.enabled = input.enabled;
            Ok(())
        },
    )
    .await
    .map(Json)
}

async fn delete_profile(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<Json<Mutation>, ApiError> {
    commit_config_scoped(
        state.clone(),
        None,
        &format!("delete_mitm_profile:{id}"),
        move |config| {
            if profile_in_use(config, &id) {
                return Err(conflict("an assigned MITM profile cannot be deleted"));
            }
            let before = config.mitigation.profiles.len();
            config
                .mitigation
                .profiles
                .retain(|profile| profile.id != id);
            if config.mitigation.profiles.len() == before {
                return Err(not_found("unknown MITM profile"));
            }
            Ok(())
        },
    )
    .await
    .map(Json)
}

fn profile_in_use(config: &usque_gateway_core::Config, id: &str) -> bool {
    config
        .ingress
        .listeners
        .iter()
        .any(|listener| listener.mitm_profile.as_deref() == Some(id))
        || config.mitigation.transparent.default_profile.as_deref() == Some(id)
        || config
            .mitigation
            .transparent
            .rules
            .iter()
            .any(|rule| rule.profile == id)
}

fn validate_saved_assignments(state: &WebState, profile: &MitmProfile) -> Result<(), ApiError> {
    for assignment in &profile.saved_responses {
        let response = state
            .runtime
            .identity()
            .mitm_saved_response(&assignment.saved_response_id)
            .map_err(storage_error)?
            .ok_or_else(|| {
                bad(format!(
                    "unknown saved response {}",
                    assignment.saved_response_id
                ))
            })?;
        if response.profile_id != profile.id {
            return Err(bad("saved response belongs to a different MITM profile"));
        }
    }
    Ok(())
}

async fn control_profile(
    State(state): State<WebState>,
    Path((id, action)): Path<(String, String)>,
) -> Result<Json<Mutation>, ApiError> {
    if !matches!(action.as_str(), "start" | "stop" | "restart") {
        return Err(bad("action must be start, stop, or restart"));
    }
    if !state
        .config
        .read()
        .await
        .mitigation
        .profiles_including_legacy()
        .iter()
        .any(|profile| profile.id == id)
    {
        return Err(not_found("unknown MITM profile"));
    }
    let name = mitm_service_name(&id);
    let supervised = state
        .supervisor
        .list()
        .await
        .map_err(api_control)?
        .iter()
        .any(|status| status.name == name);
    if supervised {
        match action.as_str() {
            "start" => state.supervisor.start(&name).await.map_err(api_control)?,
            "stop" => state.supervisor.stop(&name).await.map_err(api_control)?,
            _ => state.supervisor.restart(&name).await.map_err(api_control)?,
        };
    } else {
        let service = state
            .runtime
            .mitigators()
            .service(&id)
            .ok_or_else(|| not_found("MITM profile service is unavailable"))?;
        match action.as_str() {
            "start" => {
                service
                    .start()
                    .await
                    .map_err(|error| conflict(error.to_string()))?;
            }
            "stop" => service.stop().await,
            _ => {
                service
                    .restart()
                    .await
                    .map_err(|error| conflict(error.to_string()))?;
            }
        }
    }
    Ok(Json(Mutation {
        status: format!("MITM profile {id} {action} completed"),
        restart_required: false,
    }))
}

#[derive(Serialize)]
struct TransparentResponse {
    transparent: TransparentMitmConfig,
    devices: Vec<Value>,
    revision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransparentUpdate {
    transparent: TransparentMitmConfig,
    revision: Option<String>,
}

async fn transparent(State(state): State<WebState>) -> Result<Json<TransparentResponse>, ApiError> {
    let config = state.config.read().await.clone();
    let revision = config_revision(&config);
    let devices = known_devices(&state).await?;
    Ok(Json(TransparentResponse {
        transparent: config.mitigation.transparent,
        devices,
        revision,
    }))
}

async fn update_transparent(
    State(state): State<WebState>,
    Json(input): Json<TransparentUpdate>,
) -> Result<Json<Mutation>, ApiError> {
    commit_config_scoped(
        state.clone(),
        input.revision.as_deref(),
        "update_transparent_mitm",
        move |config| {
            config.mitigation.transparent = input.transparent;
            Ok(())
        },
    )
    .await
    .map(Json)
}

async fn known_devices(state: &WebState) -> Result<Vec<Value>, ApiError> {
    let identity = Arc::clone(state.runtime.identity());
    let since = now().saturating_sub(7 * 24 * 60 * 60);
    let events = blocking(move || identity.flow_events_since(since)).await?;
    let mut devices = BTreeMap::new();
    for event in events.into_iter().rev() {
        let ip = event.original_source.to_string();
        devices.entry(ip.clone()).or_insert_with(|| {
            json!({
                "name": event.mac_label,
                "ip": ip,
                "mac": event.source_mac,
                "interface": event.ingress,
                "last_seen": event.timestamp,
            })
        });
        if devices.len() >= 1000 {
            break;
        }
    }
    Ok(devices.into_values().collect())
}

#[derive(Serialize)]
struct SettingsResponse {
    settings: MitigationConfig,
    resources: Value,
    upstream_roots: Vec<Value>,
    revision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsUpdate {
    settings: MitigationConfig,
    revision: Option<String>,
}

async fn settings(State(state): State<WebState>) -> Result<Json<SettingsResponse>, ApiError> {
    let config = state.config.read().await.clone();
    let revision = config_revision(&config);
    let resources = resource_stats(&state).await?;
    let identity = Arc::clone(state.runtime.identity());
    let paths = config.mitigation.upstream_ca_certificate_paths.clone();
    let upstream_roots = blocking(move || {
        paths
            .into_iter()
            .map(|path| {
                let reference = path.to_string_lossy().into_owned();
                let stored = reference.strip_prefix("object://");
                let mut value = match stored {
                    Some(name) => match identity.object(name)? {
                        Some(contents) => match parse_upstream_root(&contents) {
                            Ok(root) => json!({"status": "valid", "certificate": root.metadata}),
                            Err(_) => json!({
                                "status": "invalid",
                                "error": "The stored root failed validation"
                            }),
                        },
                        None => json!({
                            "status": "missing",
                            "error": "The stored root is missing"
                        }),
                    },
                    None => json!({
                        "status": "external",
                        "error": "Externally managed filesystem root"
                    }),
                };
                value
                    .as_object_mut()
                    .expect("upstream root status object")
                    .insert("reference".to_owned(), json!(reference));
                Ok(value)
            })
            .collect::<anyhow::Result<Vec<_>>>()
    })
    .await?;
    let mut settings = config.mitigation;
    settings.profiles = Vec::new();
    settings.transparent = TransparentMitmConfig::default();
    Ok(Json(SettingsResponse {
        settings,
        resources,
        upstream_roots,
        revision,
    }))
}

async fn update_settings(
    State(state): State<WebState>,
    Json(input): Json<SettingsUpdate>,
) -> Result<Json<Mutation>, ApiError> {
    if !input.settings.profiles.is_empty()
        || super::changed(
            &input.settings.transparent,
            &TransparentMitmConfig::default(),
        )
    {
        return Err(bad(
            "settings updates cannot replace profiles or transparent assignments",
        ));
    }
    commit_config_scoped(
        state.clone(),
        input.revision.as_deref(),
        "update_mitm_settings",
        move |config| {
            let profiles = std::mem::take(&mut config.mitigation.profiles);
            let transparent = std::mem::take(&mut config.mitigation.transparent);
            config.mitigation = input.settings;
            config.mitigation.profiles = profiles;
            config.mitigation.transparent = transparent;
            Ok(())
        },
    )
    .await
    .map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamCaInput {
    pem: String,
    confirmed_fingerprint_sha256: Option<String>,
    revision: Option<String>,
}

async fn inspect_upstream_ca(
    Json(input): Json<UpstreamCaInput>,
) -> Result<Json<usque_gateway_proxy::upstream_ca::UpstreamRootMetadata>, ApiError> {
    if input.confirmed_fingerprint_sha256.is_some() || input.revision.is_some() {
        return Err(bad("inspection accepts only a PEM certificate"));
    }
    let root = parse_upstream_root(input.pem.as_bytes()).map_err(|error| bad(error.to_string()))?;
    Ok(Json(root.metadata))
}

async fn import_upstream_ca(
    State(state): State<WebState>,
    Json(input): Json<UpstreamCaInput>,
) -> Result<Json<Mutation>, ApiError> {
    let root = parse_upstream_root(input.pem.as_bytes()).map_err(|error| bad(error.to_string()))?;
    let confirmed = input
        .confirmed_fingerprint_sha256
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| bad("explicit SHA-256 fingerprint confirmation is required"))?;
    if confirmed.len() != 64
        || !confirmed.bytes().all(|byte| byte.is_ascii_hexdigit())
        || confirmed != root.metadata.fingerprint_sha256
    {
        return Err(bad(
            "the confirmed fingerprint does not match this certificate; inspect it again",
        ));
    }
    let _guard = state.config_update.lock().await;
    let current = state.config.read().await.clone();
    if input
        .revision
        .as_deref()
        .is_some_and(|expected| expected != config_revision(&current))
    {
        return Err(conflict(
            "configuration revision is stale; reload before applying changes",
        ));
    }
    let name = format!("mitm-upstream-{}.pem", root.metadata.fingerprint_sha256);
    let reference = std::path::PathBuf::from(format!("object://{name}"));
    if current
        .mitigation
        .upstream_ca_certificate_paths
        .contains(&reference)
    {
        return Err(conflict("this upstream root CA is already trusted"));
    }
    if current.mitigation.upstream_ca_certificate_paths.len() >= 32 {
        return Err(conflict(
            "the maximum of 32 upstream CA paths is configured",
        ));
    }
    let identity = state.runtime.identity();
    let stored = match identity.object(&name).map_err(storage_error)? {
        Some(existing) if existing.as_slice() == root.pem.as_bytes() => false,
        Some(_) => {
            return Err(conflict(
                "the fingerprint-derived object name belongs to different certificate data",
            ));
        }
        None => {
            identity
                .put_object(&name, "ca_certificate", root.pem.as_bytes())
                .map_err(storage_error)?;
            true
        }
    };
    let mut updated = current;
    updated
        .mitigation
        .upstream_ca_certificate_paths
        .push(reference);
    let result = super::commit_config_locked(&state, updated, "import_mitm_upstream_root").await;
    if result.is_err() && stored {
        if let Err(error) = identity.delete_object(&name) {
            tracing::warn!(%error, "failed to clean up an unreferenced upstream CA after import failure");
        }
    }
    result.map(Json)
}

async fn resource_stats(state: &WebState) -> Result<Value, ApiError> {
    let identity = Arc::clone(state.runtime.identity());
    let stats = blocking(move || {
        let aggregate = identity.mitm_storage_stats()?;
        let profiles = identity.list_mitm_profile_storage_stats()?;
        Ok((aggregate, profiles))
    })
    .await?;
    let mut profile_values = BTreeMap::new();
    let configured = state
        .config
        .read()
        .await
        .mitigation
        .profiles_including_legacy();
    for profile in configured {
        let mut value = stats
            .1
            .iter()
            .find(|stats| stats.profile_id == profile.id)
            .map(|stats| serde_json::to_value(stats).map_err(storage_error))
            .transpose()?
            .unwrap_or_else(|| json!({"profile_id": profile.id, "stored_bytes": 0}));
        if let Some(stored) = stats.1.iter().find(|stats| stats.profile_id == profile.id) {
            value["stored_bytes"] = json!(stored.ciphertext_bytes + stored.saved_response_bytes);
        }
        if let Some(service) = state.runtime.mitigators().service(&profile.id) {
            let status = serde_json::to_value(service.status().await).map_err(storage_error)?;
            merge_objects(&mut value, status);
        }
        profile_values.insert(profile.id, value);
    }
    Ok(json!({
        "aggregate": {
            "stored_bytes": stats.0.ciphertext_bytes + stats.0.saved_response_bytes,
            "capture_bytes": stats.0.ciphertext_bytes,
            "saved_response_bytes": stats.0.saved_response_bytes,
            "flows": stats.0.flows,
            "messages": stats.0.messages,
            "packets": stats.0.packets,
            "saved_responses": stats.0.saved_responses,
            "retention_deletions": stats.0.deleted.flows,
        },
        "profiles": profile_values,
        "storage": stats.0,
    }))
}

fn merge_objects(target: &mut Value, source: Value) {
    if let (Some(target), Some(source)) = (target.as_object_mut(), source.as_object()) {
        for (key, value) in source {
            target.insert(key.clone(), value.clone());
        }
    }
}

#[derive(Serialize)]
struct CaResponse {
    ca: Value,
}

async fn ca_metadata(State(state): State<WebState>) -> Result<Json<CaResponse>, ApiError> {
    let identity = Arc::clone(state.runtime.identity());
    let metadata = blocking(move || identity.mitm_ca_metadata()).await?;
    let ca = metadata.map_or_else(
        || json!({"exists": false}),
        |metadata| {
            json!({
                "exists": true,
                "generation": metadata.generation,
                "algorithm": metadata.algorithm,
                "fingerprint_sha256": metadata.certificate_sha256,
                "not_before": metadata.not_before,
                "not_after": metadata.not_after,
                "created_at": metadata.created_at,
                "subject": "Usque Gateway installation CA",
            })
        },
    );
    Ok(Json(CaResponse { ca }))
}

async fn generate_ca(State(state): State<WebState>) -> Result<Json<Mutation>, ApiError> {
    change_ca(&state, false).await.map(Json)
}

async fn rotate_ca(State(state): State<WebState>) -> Result<Json<Mutation>, ApiError> {
    change_ca(&state, true).await.map(Json)
}

async fn change_ca(state: &WebState, rotate: bool) -> Result<Mutation, ApiError> {
    let _guard = state.config_update.lock().await;
    let identity = Arc::clone(state.runtime.identity());
    let previous = identity.mitm_ca_material().map_err(storage_error)?;
    if previous.is_some() && !rotate {
        return Err(conflict("the installation CA already exists"));
    }
    if rotate && previous.is_none() {
        return Err(not_found("installation CA has not been generated"));
    }
    let ca = tokio::task::spawn_blocking(MitmCa::generate)
        .await
        .map_err(crypto_error)?
        .map_err(crypto_error)?;
    let validated =
        MitmCa::from_der(ca.certificate_der(), &ca.private_key_pkcs8()).map_err(crypto_error)?;
    let key = validated.private_key_pkcs8();
    let new_metadata = identity
        .put_mitm_ca(
            validated.certificate_der(),
            &key,
            validated.not_before().unix_timestamp().max(0) as u64,
            validated.not_after().unix_timestamp().max(0) as u64,
            MITM_CA_ALGORITHM,
        )
        .map_err(crypto_error)?;
    let config = state.config.read().await.clone();
    let reconciled = async {
        state
            .runtime
            .rebuild_mitigator(&config)
            .await
            .map_err(|error| conflict(error.to_string()))?;
        verify_ca_generation(state, &config, &new_metadata).await
    }
    .await;
    if let Err(error) = reconciled {
        if let Some(previous) = previous {
            let restored = restore_ca_snapshot(&identity, previous);
            let rollback = state.runtime.rebuild_mitigator(&config).await;
            return match (restored, rollback) {
                (Ok(_), Ok(())) => Err(conflict(format!("{}; previous CA restored", error.1))),
                _ => Err(conflict(format!("{}; CA rollback also failed", error.1))),
            };
        }
        return Err(error);
    }
    Ok(Mutation {
        status: if rotate {
            "installation CA rotated; services and downloads verified at the new generation"
        } else {
            "installation CA generated in encrypted identity storage"
        }
        .to_owned(),
        restart_required: false,
    })
}

async fn verify_ca_generation(
    state: &WebState,
    config: &usque_gateway_core::Config,
    expected: &usque_gateway_identity::MitmCaMetadata,
) -> Result<(), ApiError> {
    let actual = state
        .runtime
        .identity()
        .mitm_ca_metadata()
        .map_err(storage_error)?
        .ok_or_else(|| conflict("installation CA is missing after reconciliation"))?;
    if actual.generation != expected.generation
        || actual.certificate_sha256 != expected.certificate_sha256
    {
        return Err(conflict(
            "active CA does not match the reconciled generation",
        ));
    }
    if config.mitigation.enabled {
        for profile in config
            .mitigation
            .profiles_including_legacy()
            .into_iter()
            .filter(|profile| profile.enabled)
        {
            let handle = state
                .runtime
                .mitigators()
                .profile(&profile.id)
                .ok_or_else(|| {
                    conflict(format!("MITM profile {} has no active handle", profile.id))
                })?;
            let fingerprint = handle
                .ca_fingerprint_sha256()
                .replace(':', "")
                .to_ascii_lowercase();
            if handle.ca_generation() != expected.generation
                || fingerprint != expected.certificate_sha256
            {
                return Err(conflict(format!(
                    "MITM profile {} did not adopt the new CA",
                    profile.id
                )));
            }
        }
    }
    Ok(())
}

fn restore_ca_snapshot(
    identity: &IdentityStore,
    previous: usque_gateway_identity::MitmCaMaterial,
) -> Result<usque_gateway_identity::MitmCaMetadata, ApiError> {
    MitmCa::from_der(&previous.certificate_der, &previous.private_key_pkcs8)
        .map_err(crypto_error)?;
    identity
        .put_mitm_ca(
            &previous.certificate_der,
            &previous.private_key_pkcs8,
            previous.metadata.not_before,
            previous.metadata.not_after,
            MITM_CA_ALGORITHM,
        )
        .map_err(crypto_error)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CaDownloadQuery {
    format: String,
}

async fn ca_certificate(
    State(state): State<WebState>,
    Query(query): Query<CaDownloadQuery>,
) -> Result<Response, ApiError> {
    let identity = Arc::clone(state.runtime.identity());
    let format = query.format;
    let (body, content_type, filename) =
        tokio::task::spawn_blocking(move || -> Result<_, ApiError> {
            match format.as_str() {
                "pem" | "der" | "cer" => {
                    let der = identity
                        .mitm_ca_certificate()
                        .map_err(storage_error)?
                        .ok_or_else(|| not_found("installation CA has not been generated"))?;
                    if format == "pem" {
                        Ok((
                            pem(&der).into_bytes(),
                            "application/x-pem-file",
                            "mitmproxy-ca-cert.pem",
                        ))
                    } else {
                        Ok((der, "application/pkix-cert", "mitmproxy-ca-cert.cer"))
                    }
                }
                "p12" => {
                    let material = identity
                        .mitm_ca_material()
                        .map_err(storage_error)?
                        .ok_or_else(|| not_found("installation CA has not been generated"))?;
                    let ca =
                        MitmCa::from_der(&material.certificate_der, &material.private_key_pkcs8)
                            .map_err(crypto_error)?;
                    Ok((
                        ca.certificate_pkcs12("").map_err(crypto_error)?,
                        "application/x-pkcs12",
                        "mitmproxy-ca-cert.p12",
                    ))
                }
                _ => Err(bad("format must be pem, der, cer, or p12")),
            }
        })
        .await
        .map_err(storage_error)??;
    download_response(body, content_type, filename)
}

fn pem(der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut output = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        output.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        output.push('\n');
    }
    output.push_str("-----END CERTIFICATE-----\n");
    output
}

fn download_response(
    body: Vec<u8>,
    content_type: &str,
    filename: &str,
) -> Result<Response, ApiError> {
    let length = HeaderValue::from_str(&body.len().to_string()).map_err(storage_error)?;
    let disposition = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
        .map_err(storage_error)?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_str(content_type).map_err(storage_error)?,
            ),
            (header::CONTENT_LENGTH, length),
            (header::CONTENT_DISPOSITION, disposition),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        body,
    )
        .into_response())
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FlowFilters {
    cursor: Option<String>,
    limit: Option<usize>,
    profile: Option<String>,
    profile_id: Option<String>,
    listener: Option<String>,
    listener_id: Option<String>,
    client_ip: Option<String>,
    device: Option<String>,
    mac: Option<String>,
    source_mac: Option<String>,
    destination_mac: Option<String>,
    application: Option<String>,
    host: Option<String>,
    url: Option<String>,
    api_path: Option<String>,
    api_method: Option<String>,
    method: Option<String>,
    status: Option<String>,
    modified: Option<bool>,
    replayed: Option<bool>,
    minutes: Option<u64>,
    started_after: Option<u64>,
    started_before: Option<u64>,
}

impl FlowFilters {
    fn query(&self, cursor: Option<String>) -> Result<MitmFlowQuery, ApiError> {
        if self
            .limit
            .is_some_and(|limit| limit == 0 || limit > MAX_PAGE_SIZE)
        {
            return Err(bad("limit must contain 1-100 records"));
        }
        let status = match self
            .status
            .as_deref()
            .map(str::trim)
            .filter(|status| !status.is_empty())
        {
            None => None,
            Some("failed") => None,
            Some(value) if value.len() == 3 && value.ends_with("xx") => None,
            Some(value) => Some(
                value
                    .parse::<u16>()
                    .map_err(|_| bad("invalid HTTP status filter"))?,
            ),
        };
        let started_after = self.started_after.or_else(|| {
            self.minutes
                .filter(|minutes| *minutes > 0)
                .map(|minutes| now().saturating_sub(minutes.min(43_200) * 60))
        });
        Ok(MitmFlowQuery {
            cursor,
            limit: self.limit.or(Some(MAX_PAGE_SIZE)),
            profile_id: self.profile.clone().or_else(|| self.profile_id.clone()),
            listener_id: self.listener.clone().or_else(|| self.listener_id.clone()),
            client_ip: self.client_ip.clone(),
            source_mac: self.source_mac.clone().or_else(|| self.mac.clone()),
            destination_mac: self.destination_mac.clone(),
            application: self.application.clone(),
            host: self.host.clone(),
            url_contains: None,
            path_contains: self.api_path.clone(),
            method: self.api_method.clone().or_else(|| self.method.clone()),
            status,
            modified: self.modified,
            replayed: self.replayed,
            started_after,
            started_before: self.started_before,
        })
    }
}

fn extended_filter_match(flow: &MitmFlowRecord, filters: &FlowFilters) -> bool {
    if let Some(device) = filters
        .device
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let device = device.to_ascii_lowercase();
        let matches = [
            flow.source_mac.as_deref(),
            flow.destination_mac.as_deref(),
            flow.interface.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|value| value.to_ascii_lowercase().contains(&device))
            || flow
                .source
                .is_some_and(|source| source.to_string().contains(&device));
        if !matches {
            return false;
        }
    }
    if let Some(search) = filters
        .url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let search = search.to_ascii_lowercase();
        let matches = [
            flow.url.as_deref(),
            flow.host.as_deref(),
            flow.sni.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|value| value.to_ascii_lowercase().contains(&search));
        if !matches {
            return false;
        }
    }
    match filters.status.as_deref().map(str::trim) {
        Some("failed") => flow.error.is_some(),
        Some(value) if value.len() == 3 && value.ends_with("xx") => {
            let expected = value.as_bytes()[0];
            flow.status
                .is_some_and(|status| (status / 100) as u8 == expected - b'0')
        }
        _ => true,
    }
}

fn list_filtered_page(
    identity: &IdentityStore,
    filters: &FlowFilters,
) -> Result<usque_gateway_identity::MitmFlowPage, ApiError> {
    let mut query = filters.query(filters.cursor.clone())?;
    loop {
        let page = identity.list_mitm_flows(&query).map_err(storage_error)?;
        let flows = page
            .flows
            .into_iter()
            .filter(|flow| extended_filter_match(flow, filters))
            .collect::<Vec<_>>();
        let finished = page.next_cursor.is_none();
        if !flows.is_empty() || finished {
            return Ok(usque_gateway_identity::MitmFlowPage {
                flows,
                next_cursor: page.next_cursor,
            });
        }
        query.cursor = page.next_cursor;
    }
}

#[derive(Serialize)]
struct FlowsResponse {
    flows: Vec<MitmFlowRecord>,
    next_cursor: Option<String>,
    total: Option<u64>,
}

async fn flows(
    State(state): State<WebState>,
    Query(filters): Query<FlowFilters>,
) -> Result<Json<FlowsResponse>, ApiError> {
    filters.query(filters.cursor.clone())?;
    let identity = Arc::clone(state.runtime.identity());
    let page = tokio::task::spawn_blocking(move || list_filtered_page(&identity, &filters))
        .await
        .map_err(storage_error)??;
    Ok(Json(FlowsResponse {
        flows: page.flows,
        next_cursor: page.next_cursor,
        total: None,
    }))
}

async fn flow_detail(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let identity = Arc::clone(state.runtime.identity());
    let value = blocking(move || {
        let flow = identity
            .mitm_flow(&id)?
            .ok_or_else(|| anyhow::anyhow!("unknown MITM flow"))?;
        flow_value(&identity, &flow, true)
    })
    .await
    .map_err(|error| {
        if error.0 == StatusCode::INTERNAL_SERVER_ERROR
            && error.1 == "MITM storage operation failed"
        {
            not_found("unknown MITM flow")
        } else {
            error
        }
    })?;
    Ok(Json(value))
}

fn flow_value(
    identity: &IdentityStore,
    flow: &MitmFlowRecord,
    include_packets: bool,
) -> anyhow::Result<Value> {
    let messages = identity.mitm_messages(&flow.id, None, MAX_CHILDREN_PER_REQUEST)?;
    let mut value = serde_json::to_value(flow)?;
    let object = value.as_object_mut().expect("flow object");
    object.insert("messages".to_owned(), serde_json::to_value(&messages)?);
    object.insert(
        "stream".to_owned(),
        serde_json::to_value(
            messages
                .iter()
                .filter(|message| message.kind == MitmMessageKind::StreamChunk)
                .collect::<Vec<_>>(),
        )?,
    );
    object.insert(
        "websocket_messages".to_owned(),
        serde_json::to_value(
            messages
                .iter()
                .filter(|message| {
                    matches!(
                        message.kind,
                        MitmMessageKind::WebSocketFrame | MitmMessageKind::WebSocketMessage
                    )
                })
                .collect::<Vec<_>>(),
        )?,
    );
    for (kind, name) in [
        (MitmMessageKind::HttpRequest, "request"),
        (MitmMessageKind::HttpResponse, "response"),
    ] {
        if let Some(message) = messages.iter().find(|message| message.kind == kind) {
            object.insert(
                format!("{name}_message"),
                json!({
                    "original": {"headers": message.original_headers},
                    "forwarded": {"headers": message.headers},
                }),
            );
            object.insert(
                format!("{name}_headers"),
                serde_json::to_value(&message.headers)?,
            );
        }
    }
    if include_packets {
        let metadata = identity.mitm_packets(&flow.id, None, 100)?;
        let mut packets = Vec::with_capacity(metadata.len());
        for item in metadata {
            let mut value = serde_json::to_value(&item)?;
            if let Some(packet) = identity.mitm_packet(&flow.id, item.sequence)? {
                let bytes = &packet.data[..packet.data.len().min(65_536)];
                let object = value.as_object_mut().expect("packet object");
                object.insert("payload_hex".to_owned(), json!(hex(bytes)));
                object.insert("payload_ascii".to_owned(), json!(ascii(bytes)));
            }
            packets.push(value);
        }
        object.insert("packets".to_owned(), Value::Array(packets));
    }
    Ok(value)
}

fn ascii(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '.'
            }
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentQuery {
    part: String,
    #[serde(default = "forwarded")]
    variant: String,
    #[serde(default = "text")]
    format: String,
    sequence: Option<u64>,
    kind: Option<String>,
}

fn forwarded() -> String {
    "forwarded".to_owned()
}
fn text() -> String {
    "text".to_owned()
}

async fn flow_content(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Query(query): Query<ContentQuery>,
) -> Result<Response, ApiError> {
    if !matches!(query.variant.as_str(), "original" | "forwarded")
        || !matches!(
            query.format.as_str(),
            "text" | "json" | "hex" | "raw" | "base64"
        )
        || !matches!(
            query.part.as_str(),
            "request"
                | "response"
                | "request_body"
                | "response_body"
                | "request_headers"
                | "response_headers"
                | "message"
                | "websocket"
                | "stream"
                | "udp"
                | "datagram"
        )
    {
        return Err(bad("invalid content part, variant, or format"));
    }
    let identity = Arc::clone(state.runtime.identity());
    let filename = format!("mitm-{id}-{}-{}.bin", query.part, query.variant);
    let raw = query.format == "raw";
    let format = query.format.clone();
    let content = tokio::task::spawn_blocking(move || load_content(&identity, &id, &query))
        .await
        .map_err(storage_error)??;
    if raw {
        return download_response(
            content.data,
            content
                .content_type
                .as_deref()
                .unwrap_or("application/octet-stream"),
            &filename,
        );
    }
    let mut output = match format.as_str() {
        "hex" => json!({"content": hex(&content.data), "hex": hex(&content.data)}),
        "base64" => {
            json!({"base64": base64::engine::general_purpose::STANDARD.encode(&content.data)})
        }
        "json" => match serde_json::from_slice::<Value>(&content.data) {
            Ok(value) => {
                json!({"content": serde_json::to_string_pretty(&value).map_err(storage_error)?})
            }
            Err(_) => json!({"content": String::from_utf8_lossy(&content.data)}),
        },
        _ => json!({"content": String::from_utf8_lossy(&content.data)}),
    };
    merge_objects(
        &mut output,
        json!({
            "truncated": content.truncated,
            "original_len": content.original_len,
            "content_type": content.content_type,
        }),
    );
    Ok(Json(output).into_response())
}

fn load_content(
    identity: &IdentityStore,
    id: &str,
    query: &ContentQuery,
) -> Result<MitmBodyRecord, ApiError> {
    identity
        .mitm_flow(id)
        .map_err(storage_error)?
        .ok_or_else(|| not_found("unknown MITM flow"))?;
    let variant = if query.variant == "original" {
        MitmPayloadVariant::Original
    } else {
        MitmPayloadVariant::Forwarded
    };
    if query.sequence.is_some()
        || query.kind.is_some()
        || matches!(
            query.part.as_str(),
            "message" | "websocket" | "stream" | "udp" | "datagram"
        )
    {
        let sequence = query
            .sequence
            .ok_or_else(|| bad("sequence is required for message content"))?;
        let kind = message_body_kind(query.kind.as_deref().unwrap_or(&query.part))?;
        return identity
            .mitm_body(id, sequence, kind, variant)
            .map_err(storage_error)?
            .ok_or_else(|| not_found("captured message content not found"));
    }
    let part = query
        .part
        .strip_suffix("_body")
        .or_else(|| query.part.strip_suffix("_headers"))
        .unwrap_or(&query.part);
    let kind = match part {
        "request" => MitmBodyKind::Request,
        "response" => MitmBodyKind::Response,
        _ => return Err(bad("content part must be request or response")),
    };
    if query.part.ends_with("_headers") {
        let message_kind = if kind == MitmBodyKind::Request {
            MitmMessageKind::HttpRequest
        } else {
            MitmMessageKind::HttpResponse
        };
        let messages = identity
            .mitm_messages(id, None, MAX_CHILDREN_PER_REQUEST)
            .map_err(storage_error)?;
        let headers = messages
            .iter()
            .find(|message| message.kind == message_kind)
            .map(|message| {
                if variant == MitmPayloadVariant::Original {
                    message.original_headers.clone()
                } else {
                    message.headers.clone()
                }
            })
            .unwrap_or_default();
        let data = if query.format == "json" {
            serde_json::to_vec_pretty(&headers).map_err(storage_error)?
        } else {
            headers
                .iter()
                .map(|header| format!("{}: {}\r\n", header.name, header.value))
                .collect::<String>()
                .into_bytes()
        };
        return Ok(MitmBodyRecord {
            flow_id: id.to_owned(),
            sequence: 0,
            kind,
            variant,
            content_type: Some("text/plain; charset=utf-8".to_owned()),
            original_len: data.len() as u64,
            truncated: false,
            data,
        });
    }
    let message_kind = if kind == MitmBodyKind::Request {
        MitmMessageKind::HttpRequest
    } else {
        MitmMessageKind::HttpResponse
    };
    let messages = identity
        .mitm_messages(id, None, MAX_CHILDREN_PER_REQUEST)
        .map_err(storage_error)?;
    let sequence = messages
        .iter()
        .find(|message| message.kind == message_kind)
        .and_then(|message| message.body_sequence)
        .unwrap_or(1);
    Ok(identity
        .mitm_body(id, sequence, kind, variant)
        .map_err(storage_error)?
        .unwrap_or_else(|| MitmBodyRecord {
            flow_id: id.to_owned(),
            sequence,
            kind,
            variant,
            content_type: None,
            original_len: 0,
            truncated: false,
            data: Vec::new(),
        }))
}

fn message_body_kind(value: &str) -> Result<MitmBodyKind, ApiError> {
    match value {
        "request" | "request_body" => Ok(MitmBodyKind::Request),
        "response" | "response_body" => Ok(MitmBodyKind::Response),
        "message" | "websocket" | "websocket_frame" => Ok(MitmBodyKind::Message),
        "stream" | "stream_chunk" => Ok(MitmBodyKind::Stream),
        "udp" | "datagram" | "udp_datagram" => Ok(MitmBodyKind::Datagram),
        _ => Err(bad("unknown captured message kind")),
    }
}

#[derive(Serialize)]
struct InterceptsResponse {
    intercepts: Vec<Value>,
}

async fn intercepts(State(state): State<WebState>) -> Result<Json<InterceptsResponse>, ApiError> {
    let config = state.config.read().await.clone();
    let mut intercepts = Vec::new();
    for profile in config.mitigation.profiles_including_legacy() {
        let Some(service) = state.runtime.mitigators().service(&profile.id) else {
            continue;
        };
        let Some(handle) = service.handle().await else {
            continue;
        };
        for pending in handle.pending_intercepts() {
            let id = pending.token.clone();
            intercepts.push(json!({
                "id": id,
                "intercept_id": pending.token,
                "flow_id": pending.flow_id,
                "sequence": pending.sequence,
                "profile_id": profile.id,
                "profile": profile.name,
                "direction": pending.direction,
                "method": pending.method,
                "url": pending.url,
                "status": pending.status,
                "headers": redact_pending_headers(&pending.headers),
                "body_bytes": pending.body.len(),
                "expires_at": pending.expires_at,
                "status_text": "pending",
            }));
            if intercepts.len() >= 4096 {
                return Ok(Json(InterceptsResponse { intercepts }));
            }
        }
    }
    Ok(Json(InterceptsResponse { intercepts }))
}

const REDACTED_HEADER: &str = "[redacted]";

fn redact_pending_headers(headers: &[MitmHeader]) -> Vec<MitmHeader> {
    headers
        .iter()
        .map(|header| MitmHeader {
            name: header.name.clone(),
            value: if sensitive_header(&header.name) {
                REDACTED_HEADER.to_owned()
            } else {
                header.value.clone()
            },
        })
        .collect()
}

fn sensitive_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "api-key"
            | "x-api-key"
            | "token"
    ) || name.ends_with("-token")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumeRequest {
    action: String,
    edits: Option<InterceptEdits>,
    saved_response_id: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct InterceptEdits {
    method: Option<String>,
    url: Option<String>,
    status: Option<u16>,
    headers: Option<Value>,
    body: Option<String>,
    body_encoding: Option<String>,
    saved_response_id: Option<String>,
}

async fn resume_intercept(
    State(state): State<WebState>,
    Path(token): Path<String>,
    Json(input): Json<ResumeRequest>,
) -> Result<Json<Mutation>, ApiError> {
    if token.len() > 128 || !matches!(input.action.as_str(), "continue" | "drop") {
        return Err(bad("invalid intercept token or action"));
    }
    let config = state.config.read().await.clone();
    let mut owner = None;
    for profile in config.mitigation.profiles_including_legacy() {
        if let Some(service) = state.runtime.mitigators().service(&profile.id)
            && let Some(handle) = service.handle().await
            && handle
                .pending_intercepts()
                .iter()
                .any(|pending| pending.token == token)
        {
            owner = Some(handle);
            break;
        }
    }
    let handle = owner.ok_or_else(|| conflict("intercept token is unknown or already consumed"))?;
    let original_headers = handle
        .pending_intercepts()
        .into_iter()
        .find(|pending| pending.token == token)
        .map(|pending| pending.headers)
        .ok_or_else(|| conflict("intercept token is unknown or already consumed"))?;
    let action = if input.action == "drop" {
        InterceptAction::Drop
    } else if let Some(id) = input
        .saved_response_id
        .or_else(|| {
            input
                .edits
                .as_ref()
                .and_then(|edits| edits.saved_response_id.clone())
        })
        .filter(|id| !id.is_empty())
    {
        InterceptAction::SavedResponse {
            saved_response_id: id,
        }
    } else if let Some(edits) = input.edits {
        InterceptAction::Edit {
            edit: parse_intercept_edit(edits, &original_headers)?,
        }
    } else {
        InterceptAction::Continue
    };
    handle
        .resume_intercept(&token, action)
        .map_err(|error| conflict(error.to_string()))?;
    Ok(Json(Mutation {
        status: "intercept resumed".to_owned(),
        restart_required: false,
    }))
}

fn parse_intercept_edit(
    edits: InterceptEdits,
    original_headers: &[MitmHeader],
) -> Result<InterceptEdit, ApiError> {
    let headers = edits
        .headers
        .map(|value| {
            let mut edited = parse_headers(value)?;
            for header in &mut edited {
                if header.value == REDACTED_HEADER
                    && sensitive_header(&header.name)
                    && let Some(original) = original_headers
                        .iter()
                        .find(|original| original.name.eq_ignore_ascii_case(&header.name))
                {
                    header.value = original.value.clone();
                }
            }
            Ok::<_, ApiError>(edited)
        })
        .transpose()?;
    let body = match (edits.body, edits.body_encoding.as_deref()) {
        (None, _) | (_, None | Some("none")) => None,
        (Some(body), Some("text")) if body.len() <= MAX_EDIT_BODY_BYTES => Some(body.into_bytes()),
        (Some(body), Some("hex")) if body.len() <= MAX_EDIT_BODY_BYTES * 2 => {
            Some(decode_hex(&body)?)
        }
        (Some(_), Some("text" | "hex")) => return Err(bad("intercept body exceeds 16 MiB")),
        _ => return Err(bad("body_encoding must be text or hex")),
    };
    Ok(InterceptEdit {
        method: edits.method,
        url: edits.url,
        status: edits.status,
        headers,
        body,
    })
}

fn parse_headers(value: Value) -> Result<Vec<MitmHeader>, ApiError> {
    let pairs = match value {
        Value::Array(values) => values
            .into_iter()
            .map(|value| {
                if let Ok(header) = serde_json::from_value::<MitmHeader>(value.clone()) {
                    return Ok(header);
                }
                let array = value
                    .as_array()
                    .filter(|array| array.len() == 2)
                    .ok_or_else(|| bad("invalid header entry"))?;
                Ok(MitmHeader {
                    name: array[0]
                        .as_str()
                        .ok_or_else(|| bad("invalid header name"))?
                        .to_owned(),
                    value: array[1]
                        .as_str()
                        .ok_or_else(|| bad("invalid header value"))?
                        .to_owned(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        Value::Object(values) => values
            .into_iter()
            .map(|(name, value)| {
                Ok(MitmHeader {
                    name,
                    value: value
                        .as_str()
                        .ok_or_else(|| bad("header values must be strings"))?
                        .to_owned(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(bad("headers must be an object or array")),
    };
    if pairs.len() > 256
        || pairs.iter().any(|header| {
            header.name.is_empty()
                || header.name.len() > 256
                || header.value.len() > 65_536
                || header.name.bytes().any(|byte| {
                    !byte.is_ascii_alphanumeric() && !b"!#$%&'*+-.^_`|~".contains(&byte)
                })
                || header
                    .value
                    .bytes()
                    .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
        })
    {
        return Err(bad("invalid or excessive headers"));
    }
    Ok(pairs)
}

fn decode_hex(value: &str) -> Result<Vec<u8>, ApiError> {
    if !value.len().is_multiple_of(2) {
        return Err(bad("hex value must contain complete octets"));
    }
    (0..value.len())
        .step_by(2)
        .map(|offset| {
            u8::from_str_radix(&value[offset..offset + 2], 16)
                .map_err(|_| bad("invalid hexadecimal value"))
        })
        .collect()
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SavedResponseInput {
    id: Option<String>,
    profile_id: Option<String>,
    name: String,
    flow_id: Option<String>,
    matcher: Option<SavedMatcherInput>,
    response: Option<SavedResponseBodyInput>,
    status: Option<u16>,
    headers: Option<Value>,
    body_base64: Option<String>,
    revision: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SavedMatcherInput {
    method: Option<String>,
    scheme: Option<String>,
    authority: Option<String>,
    port: Option<u16>,
    path: Option<String>,
    query: Option<String>,
    client_ip: Option<String>,
    request_body_sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedResponseBodyInput {
    status: u16,
    headers: Value,
    body_base64: String,
}

async fn saved_responses(State(state): State<WebState>) -> Result<Json<Value>, ApiError> {
    let identity = Arc::clone(state.runtime.identity());
    let responses = blocking(move || identity.list_mitm_saved_responses(None)).await?;
    let mut output = Vec::with_capacity(responses.len());
    for metadata in responses {
        let mut value = serde_json::to_value(metadata).map_err(storage_error)?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| storage_error("invalid saved-response metadata"))?;
        let body_bytes = object.remove("body_len").unwrap_or_else(|| json!(0));
        object.insert("body_bytes".to_owned(), body_bytes);
        output.push(value);
    }
    Ok(Json(json!({"saved_responses": output})))
}

fn saved_response_value(response: &MitmSavedResponse) -> Value {
    json!({
        "id": response.id,
        "profile_id": response.profile_id,
        "name": response.name,
        "created_at": response.created_at,
        "updated_at": response.updated_at,
        "matcher": response.matcher,
        "response": {
            "status": response.status,
            "headers": response.headers,
            "body_bytes": response.body.len(),
            "body_base64": base64::engine::general_purpose::STANDARD.encode(&response.body),
        }
    })
}

async fn saved_response(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let identity = Arc::clone(state.runtime.identity());
    let response = blocking(move || identity.mitm_saved_response(&id))
        .await?
        .ok_or_else(|| not_found("unknown saved response"))?;
    Ok(Json(saved_response_value(&response)))
}

async fn create_saved_response(
    State(state): State<WebState>,
    Json(input): Json<SavedResponseInput>,
) -> Result<Json<Mutation>, ApiError> {
    let id = input
        .id
        .clone()
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let save_and_serve = input.flow_id.is_some();
    let revision = input.revision.clone();
    let response = build_saved_response(&state, id.clone(), input, None).await?;
    if save_and_serve {
        let response_id = response.id.clone();
        let cleanup_state = state.clone();
        let result = commit_config_scoped(
            state.clone(),
            revision.as_deref(),
            "save_and_serve_mitm_response",
            move |config| {
                let index = config
                    .mitigation
                    .profiles
                    .iter()
                    .position(|profile| profile.id == response.profile_id)
                    .ok_or_else(|| not_found("unknown MITM profile"))?;
                let profile = &config.mitigation.profiles[index];
                let retention = retention_policy(
                    profile
                        .retention
                        .as_ref()
                        .unwrap_or(&config.mitigation.retention),
                );
                let max_body = profile
                    .capture
                    .as_ref()
                    .unwrap_or(&config.mitigation.capture)
                    .max_body_bytes;
                let identity = state.runtime.identity();
                check_saved_response_quota(identity, &response, None, &retention)?;
                let result = identity
                    .put_mitm_saved_response(&response, max_body, &retention)
                    .map_err(storage_error)?;
                if result.cleanup.saved_responses != 0 {
                    return Err(conflict(
                        "saved-response quota enforcement would remove existing records",
                    ));
                }
                if !result.stored {
                    return Err(conflict("saved response exceeded its configured quota"));
                }
                config.mitigation.profiles[index]
                    .saved_responses
                    .push(exact_saved_response_rule(&response));
                Ok(())
            },
        )
        .await;
        if result.is_err() {
            let _ = cleanup_state
                .runtime
                .identity()
                .delete_mitm_saved_response(&response_id);
        }
        result?;
    } else {
        let _guard = state.config_update.lock().await;
        store_saved_response(&state, response, None).await?;
    }
    Ok(Json(Mutation {
        status: if save_and_serve {
            "saved response stored and enabled for exact replay"
        } else {
            "saved response stored encrypted"
        }
        .to_owned(),
        restart_required: false,
    }))
}

fn exact_saved_response_rule(
    response: &MitmSavedResponse,
) -> usque_gateway_core::config::MitmSavedResponseRule {
    let scheme = match response.matcher.scheme.as_str() {
        "http" => usque_gateway_core::config::MitmScheme::Http,
        _ => usque_gateway_core::config::MitmScheme::Https,
    };
    let default_port = match scheme {
        usque_gateway_core::config::MitmScheme::Http => 80,
        usque_gateway_core::config::MitmScheme::Https => 443,
    };
    usque_gateway_core::config::MitmSavedResponseRule {
        id: format!("replay-{}", Uuid::new_v4()),
        saved_response_id: response.id.clone(),
        enabled: true,
        matcher: usque_gateway_core::config::SavedResponseMatcher {
            method: Some(response.matcher.method.clone()),
            scheme: Some(scheme),
            authority: Some(response.matcher.authority.clone()),
            port: Some(response.matcher.port.unwrap_or(default_port)),
            path: Some(response.matcher.path.clone()),
            query: response.matcher.query.clone(),
            body: None,
            device: None,
        },
        apply_response_modifications: false,
    }
}

async fn update_saved_response(
    State(state): State<WebState>,
    Path(id): Path<String>,
    Json(input): Json<SavedResponseInput>,
) -> Result<Json<Mutation>, ApiError> {
    let _guard = state.config_update.lock().await;
    let identity = Arc::clone(state.runtime.identity());
    let lookup_id = id.clone();
    let existing = blocking(move || identity.mitm_saved_response(&lookup_id))
        .await?
        .ok_or_else(|| not_found("unknown saved response"))?;
    if input.id.as_deref().is_some_and(|input_id| input_id != id) {
        return Err(bad("saved response ID cannot be changed"));
    }
    if input
        .profile_id
        .as_ref()
        .is_some_and(|profile| profile != &existing.profile_id)
    {
        let config = state.config.read().await;
        if config
            .mitigation
            .profiles
            .iter()
            .flat_map(|profile| &profile.saved_responses)
            .any(|rule| rule.saved_response_id == id)
        {
            return Err(conflict(
                "a referenced saved response cannot change profile",
            ));
        }
    }
    let response = build_saved_response(&state, id, input, Some(existing.clone())).await?;
    store_saved_response(&state, response, Some(existing)).await?;
    Ok(Json(Mutation {
        status: "saved response updated".to_owned(),
        restart_required: false,
    }))
}

async fn build_saved_response(
    state: &WebState,
    id: String,
    input: SavedResponseInput,
    existing: Option<MitmSavedResponse>,
) -> Result<MitmSavedResponse, ApiError> {
    if id.len() > 128 || input.name.trim().is_empty() || input.name.len() > 120 {
        return Err(bad(
            "saved response requires a bounded ID and nonempty name",
        ));
    }
    let from_flow = if let Some(flow_id) = input.flow_id.as_deref() {
        let identity = Arc::clone(state.runtime.identity());
        let flow_id = flow_id.to_owned();
        Some(
            tokio::task::spawn_blocking(move || {
                let flow = identity
                    .mitm_flow(&flow_id)
                    .map_err(storage_error)?
                    .ok_or_else(|| not_found("unknown MITM flow"))?;
                let (request_message, response_message) = select_flow_exchange(&identity, &flow)?;
                if response_message.truncated {
                    return Err(conflict("the captured response metadata is truncated"));
                }
                let sequence = response_message
                    .body_sequence
                    .ok_or_else(|| conflict("the flow has no captured response body record"))?;
                let body = identity
                    .mitm_body(
                        &flow.id,
                        sequence,
                        MitmBodyKind::Response,
                        MitmPayloadVariant::Forwarded,
                    )
                    .map_err(storage_error)?
                    .ok_or_else(|| conflict("the flow has no captured response body record"))?;
                if body.truncated || body.original_len != body.data.len() as u64 {
                    return Err(conflict(
                        "a complete nontruncated response body is required",
                    ));
                }
                Ok((flow, request_message, response_message, body))
            })
            .await
            .map_err(storage_error)??,
        )
    } else {
        None
    };
    let flow = from_flow.as_ref().map(|(flow, _, _, _)| flow);
    let request = from_flow.as_ref().map(|(_, request, _, _)| request);
    let message = from_flow.as_ref().map(|(_, _, message, _)| message);
    let profile_id = input
        .profile_id
        .or_else(|| flow.map(|flow| flow.profile_id.clone()))
        .or_else(|| {
            existing
                .as_ref()
                .map(|response| response.profile_id.clone())
        })
        .ok_or_else(|| bad("profile_id or flow_id is required"))?;
    if !state
        .config
        .read()
        .await
        .mitigation
        .profiles_including_legacy()
        .iter()
        .any(|profile| profile.id == profile_id)
    {
        return Err(bad("unknown MITM profile"));
    }
    let matcher_input = if let Some(flow) = flow {
        flow_request_matcher(flow, request)?
    } else {
        input.matcher.unwrap_or_default()
    };
    let scheme = matcher_input
        .scheme
        .or_else(|| {
            flow.map(|flow| {
                if flow.protocol == "http1"
                    || flow
                        .url
                        .as_deref()
                        .is_some_and(|url| url.starts_with("http:"))
                {
                    "http"
                } else {
                    "https"
                }
                .to_owned()
            })
        })
        .or_else(|| {
            existing
                .as_ref()
                .map(|response| response.matcher.scheme.clone())
        })
        .unwrap_or_else(|| "https".to_owned());
    if !matches!(scheme.as_str(), "http" | "https") || matcher_input.port == Some(0) {
        return Err(bad("saved response scheme or port is invalid"));
    }
    let matcher = MitmSavedResponseMatcher {
        method: matcher_input
            .method
            .or_else(|| flow.and_then(|flow| flow.method.clone()))
            .or_else(|| {
                existing
                    .as_ref()
                    .map(|response| response.matcher.method.clone())
            })
            .unwrap_or_else(|| "GET".to_owned())
            .to_ascii_uppercase(),
        scheme,
        authority: matcher_input
            .authority
            .or_else(|| flow.and_then(|flow| flow.host.clone()))
            .or_else(|| {
                existing
                    .as_ref()
                    .map(|response| response.matcher.authority.clone())
            })
            .unwrap_or_default(),
        port: matcher_input
            .port
            .or_else(|| existing.as_ref().and_then(|response| response.matcher.port)),
        path: matcher_input
            .path
            .or_else(|| flow.and_then(|flow| flow.api_path.clone()))
            .or_else(|| {
                existing
                    .as_ref()
                    .map(|response| response.matcher.path.clone())
            })
            .unwrap_or_else(|| "/".to_owned()),
        query: matcher_input
            .query
            .or_else(|| flow.and_then(|flow| flow.query.clone()))
            .or_else(|| {
                existing
                    .as_ref()
                    .and_then(|response| response.matcher.query.clone())
            }),
        client_ip: matcher_input.client_ip.or_else(|| {
            existing
                .as_ref()
                .and_then(|response| response.matcher.client_ip.clone())
        }),
        request_body_sha256: matcher_input.request_body_sha256.or_else(|| {
            existing
                .as_ref()
                .and_then(|response| response.matcher.request_body_sha256.clone())
        }),
    };
    if matcher.authority.is_empty()
        || !matcher.path.starts_with('/')
        || matcher.path.contains(['\r', '\n', '#'])
    {
        return Err(bad(
            "saved response requires an authority and normalized path",
        ));
    }
    let body_input = input.response;
    let status = body_input
        .as_ref()
        .map(|response| response.status)
        .or(input.status)
        .or_else(|| message.and_then(|message| message.status))
        .or_else(|| existing.as_ref().map(|response| response.status))
        .unwrap_or(200);
    if !(200..=599).contains(&status) {
        return Err(bad("saved response status must be between 200 and 599"));
    }
    let headers_value = body_input
        .as_ref()
        .map(|response| response.headers.clone())
        .or(input.headers);
    let headers = match headers_value {
        Some(value) => parse_headers(value)?,
        None => message
            .map(|message| message.headers.clone())
            .or_else(|| existing.as_ref().map(|response| response.headers.clone()))
            .unwrap_or_default(),
    };
    let encoded_body = body_input
        .map(|response| response.body_base64)
        .or(input.body_base64);
    let body = match encoded_body {
        Some(body) if body.len() <= (MAX_JSON_BODY_BYTES * 4 / 3 + 4) => {
            base64::engine::general_purpose::STANDARD
                .decode(body)
                .map_err(|_| bad("invalid base64 response body"))?
        }
        Some(_) => return Err(bad("saved response body exceeds 16 MiB")),
        None => from_flow
            .map(|(_, _, _, body)| body.data)
            .or_else(|| existing.map(|response| response.body))
            .unwrap_or_default(),
    };
    if body.len() > MAX_EDIT_BODY_BYTES {
        return Err(bad("saved response body exceeds 16 MiB"));
    }
    let timestamp = now();
    Ok(MitmSavedResponse {
        id,
        profile_id,
        name: input.name,
        created_at: timestamp,
        updated_at: timestamp,
        matcher,
        status,
        headers,
        body,
    })
}

fn select_flow_exchange(
    identity: &IdentityStore,
    flow: &MitmFlowRecord,
) -> Result<
    (
        usque_gateway_identity::MitmMessageRecord,
        usque_gateway_identity::MitmMessageRecord,
    ),
    ApiError,
> {
    let mut after = None;
    let mut request_count = 0_u64;
    let mut response_count = 0_u64;
    let mut only_request = None;
    let mut only_response = None;
    let mut candidates = Vec::new();
    loop {
        let messages = identity
            .mitm_messages(&flow.id, after, MAX_CHILDREN_PER_REQUEST)
            .map_err(storage_error)?;
        let Some(last) = messages.last() else { break };
        after = Some(last.sequence);
        for message in messages {
            match message.kind {
                MitmMessageKind::HttpRequest => {
                    request_count += 1;
                    only_request = Some(message.clone());
                    let method_matches = flow.method.as_ref().is_none_or(|method| {
                        message
                            .method
                            .as_ref()
                            .is_some_and(|actual| actual.eq_ignore_ascii_case(method))
                    });
                    let url_matches = flow
                        .url
                        .as_ref()
                        .is_none_or(|url| message.url.as_ref() == Some(url));
                    if method_matches && url_matches {
                        candidates.push(message);
                    }
                }
                MitmMessageKind::HttpResponse => {
                    response_count += 1;
                    only_response = Some(message);
                }
                _ => {}
            }
        }
    }
    if request_count == 0 || response_count == 0 {
        return Err(conflict("the flow has no complete captured HTTP exchange"));
    }
    if request_count == 1 && response_count == 1 {
        return Ok((
            only_request.expect("single request"),
            only_response.expect("single response"),
        ));
    }
    if candidates.len() != 1 {
        return Err(conflict(
            "multi-exchange flow has no unique correlated request",
        ));
    }
    let request = candidates.remove(0);
    let mut after = None;
    let mut response = None;
    'responses: loop {
        let messages = identity
            .mitm_messages(&flow.id, after, MAX_CHILDREN_PER_REQUEST)
            .map_err(storage_error)?;
        let Some(last) = messages.last() else { break };
        after = Some(last.sequence);
        for message in messages {
            if message.sequence <= request.sequence {
                continue;
            }
            match message.kind {
                MitmMessageKind::HttpRequest => break 'responses,
                MitmMessageKind::HttpResponse => {
                    if response.is_some() {
                        return Err(conflict("multiple responses match the selected request"));
                    }
                    response = Some(message);
                }
                _ => {}
            }
        }
        if response.is_some() {
            break;
        }
    }
    let response = response.ok_or_else(|| conflict("no response follows the selected request"))?;
    Ok((request, response))
}

fn flow_request_matcher(
    flow: &MitmFlowRecord,
    request: Option<&usque_gateway_identity::MitmMessageRecord>,
) -> Result<SavedMatcherInput, ApiError> {
    let url = request
        .and_then(|message| message.url.as_deref())
        .filter(|url| url.contains("://"))
        .or(flow.url.as_deref())
        .ok_or_else(|| conflict("the flow has no absolute request URL"))?;
    let (scheme, remainder) = url
        .split_once("://")
        .ok_or_else(|| conflict("the flow has no absolute request URL"))?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") || remainder.contains('#') {
        return Err(conflict(
            "the flow URL must be absolute HTTP(S) without a fragment",
        ));
    }
    let authority_end = remainder.find(['/', '?']).unwrap_or(remainder.len());
    let authority = &remainder[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(conflict("the flow URL has an invalid authority"));
    }
    let default_port = if scheme == "http" { 80 } else { 443 };
    let (host, port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| conflict("invalid IPv6 authority"))?;
        let host = &authority[1..close];
        let suffix = &authority[close + 1..];
        let port = if suffix.is_empty() {
            default_port
        } else {
            suffix
                .strip_prefix(':')
                .ok_or_else(|| conflict("invalid authority port"))?
                .parse::<u16>()
                .map_err(|_| conflict("invalid authority port"))?
        };
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err(conflict("IPv6 authorities require brackets"));
        }
        (
            host,
            port.parse::<u16>()
                .map_err(|_| conflict("invalid authority port"))?,
        )
    } else {
        (authority, default_port)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || port == 0 {
        return Err(conflict("invalid authority host or port"));
    }
    let path_and_query = &remainder[authority_end..];
    let (path, query) = if path_and_query.is_empty() {
        ("/", None)
    } else if let Some(query) = path_and_query.strip_prefix('?') {
        ("/", Some(query.to_owned()))
    } else {
        path_and_query
            .split_once('?')
            .map(|(path, query)| (path, Some(query.to_owned())))
            .unwrap_or((path_and_query, None))
    };
    if !path.starts_with('/') {
        return Err(conflict("the flow URL has no normalized path"));
    }
    Ok(SavedMatcherInput {
        method: Some(
            request
                .and_then(|message| message.method.clone())
                .or_else(|| flow.method.clone())
                .ok_or_else(|| conflict("the flow has no request method"))?
                .to_ascii_uppercase(),
        ),
        scheme: Some(scheme),
        authority: Some(host),
        port: Some(port),
        path: Some(path.to_owned()),
        query,
        client_ip: None,
        request_body_sha256: None,
    })
}

async fn store_saved_response(
    state: &WebState,
    response: MitmSavedResponse,
    previous: Option<MitmSavedResponse>,
) -> Result<(), ApiError> {
    let config = state.config.read().await.clone();
    let profile = config
        .mitigation
        .profiles_including_legacy()
        .into_iter()
        .find(|profile| profile.id == response.profile_id)
        .ok_or_else(|| bad("unknown MITM profile"))?;
    let retention = retention_policy(
        profile
            .retention
            .as_ref()
            .unwrap_or(&config.mitigation.retention),
    );
    let max_body = profile
        .capture
        .as_ref()
        .unwrap_or(&config.mitigation.capture)
        .max_body_bytes;
    let identity = Arc::clone(state.runtime.identity());
    let result = tokio::task::spawn_blocking(move || {
        check_saved_response_quota(&identity, &response, previous.as_ref(), &retention)?;
        let result = identity
            .put_mitm_saved_response(&response, max_body, &retention)
            .map_err(storage_error)?;
        if result.cleanup.saved_responses != 0 {
            return Err(conflict(
                "saved-response quota enforcement would remove existing records",
            ));
        }
        Ok(result)
    })
    .await
    .map_err(storage_error)??;
    if !result.stored {
        return Err(conflict("saved response exceeded its configured quota"));
    }
    Ok(())
}

fn check_saved_response_quota(
    identity: &IdentityStore,
    response: &MitmSavedResponse,
    previous: Option<&MitmSavedResponse>,
    retention: &MitmRetentionPolicy,
) -> Result<(), ApiError> {
    if previous.is_none()
        && identity
            .mitm_saved_response(&response.id)
            .map_err(storage_error)?
            .is_some()
    {
        return Err(conflict("saved response ID already exists"));
    }
    let stats = identity.mitm_storage_stats().map_err(storage_error)?;
    let previous_count = u64::from(previous.is_some());
    let previous_bytes = previous
        .map(saved_response_ciphertext_size)
        .transpose()?
        .unwrap_or(0);
    let count = stats
        .saved_responses
        .saturating_sub(previous_count)
        .saturating_add(1);
    let bytes = stats
        .saved_response_bytes
        .saturating_sub(previous_bytes)
        .saturating_add(saved_response_ciphertext_size(response)?);
    if count > retention.max_saved_responses || bytes > retention.max_saved_response_bytes {
        return Err(conflict(
            "saved response exceeds its configured quota; existing responses were not changed",
        ));
    }
    Ok(())
}

fn saved_response_ciphertext_size(response: &MitmSavedResponse) -> Result<u64, ApiError> {
    let metadata = serde_json::to_vec(response).map_err(storage_error)?;
    Ok((4 + metadata.len() + response.body.len() + 29) as u64)
}

fn retention_policy(
    config: &usque_gateway_core::config::MitmRetentionConfig,
) -> MitmRetentionPolicy {
    MitmRetentionPolicy {
        max_age_seconds: config.retention_seconds,
        max_flows: config.max_flows as u64,
        max_messages: config.max_messages as u64,
        max_packets: config.max_packets as u64,
        max_ciphertext_bytes: config.max_stored_bytes,
        max_saved_responses: config.saved_response_max_count as u64,
        max_saved_response_bytes: config.saved_response_max_bytes,
        cleanup_batch_size: config.cleanup_batch_size,
    }
}

async fn delete_saved_response(
    State(state): State<WebState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let config = state.config.read().await;
    if config
        .mitigation
        .profiles
        .iter()
        .flat_map(|profile| &profile.saved_responses)
        .any(|rule| rule.saved_response_id == id)
    {
        return Err(conflict("saved response is assigned to a MITM profile"));
    }
    drop(config);
    let identity = Arc::clone(state.runtime.identity());
    let removed = blocking(move || identity.delete_mitm_saved_response(&id)).await?;
    if !removed {
        return Err(not_found("unknown saved response"));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PurgeRequest {
    profile_id: Option<String>,
    older_than_seconds: Option<u64>,
}

async fn purge(
    State(state): State<WebState>,
    Json(input): Json<PurgeRequest>,
) -> Result<Json<Value>, ApiError> {
    let identity = Arc::clone(state.runtime.identity());
    let report = blocking(move || {
        if input.older_than_seconds == Some(0) {
            return match input.profile_id.as_deref() {
                Some(profile) => identity.purge_mitm_profile(profile),
                None => identity.purge_mitm_flows(),
            };
        }
        if let Some(age) = input.older_than_seconds {
            let cutoff = now().saturating_sub(age);
            let mut total = usque_gateway_identity::MitmCleanupReport::default();
            loop {
                let page = identity.list_mitm_flows(&MitmFlowQuery {
                    limit: Some(EXPORT_BATCH_SIZE),
                    profile_id: input.profile_id.clone(),
                    started_before: Some(cutoff),
                    ..MitmFlowQuery::default()
                })?;
                if page.flows.is_empty() {
                    break;
                }
                for flow in page.flows {
                    identity.delete_mitm_flow(&flow.id)?;
                    total.flows += 1;
                }
            }
            return Ok(total);
        }
        match input.profile_id.as_deref() {
            Some(profile) => identity.purge_mitm_profile(profile),
            None => identity.purge_mitm_flows(),
        }
    })
    .await?;
    Ok(Json(
        json!({"status": "matching MITM captures purged; saved responses retained", "deleted": report}),
    ))
}

async fn flow_stream(State(state): State<WebState>, upgrade: WebSocketUpgrade) -> Response {
    upgrade.on_upgrade(move |socket| stream_flows(socket, state))
}

async fn stream_flows(mut socket: WebSocket, state: WebState) {
    let mut receivers = Vec::new();
    let mut resync = tokio::time::interval(Duration::from_secs(10));
    resync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        while receivers.len() < 128 {
            let config = state.config.read().await.clone();
            let mut added = false;
            for profile in config.mitigation.profiles_including_legacy() {
                if receivers
                    .iter()
                    .any(|(id, _): &(String, _)| id == &profile.id)
                {
                    continue;
                }
                if let Some(handle) = state.runtime.mitigators().profile(&profile.id) {
                    receivers.push((profile.id.clone(), handle.subscribe()));
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        tokio::select! {
            _ = resync.tick() => {
                if !send_ws_json(&mut socket, &json!({"type": "resync", "cursor": now()})).await {
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                let mut lagged = false;
                for (_, receiver) in &mut receivers {
                    loop {
                        match receiver.try_recv() {
                            Ok(flow) => {
                                let message = json!({"type": "flow", "cursor": format!("{}:{}", flow.started_at, flow.id), "flow": flow});
                                if serde_json::to_vec(&message).is_ok_and(|bytes| bytes.len() <= 65_536)
                                    && !send_ws_json(&mut socket, &message).await
                                {
                                    return;
                                }
                            }
                            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
                            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                                lagged = true;
                                break;
                            }
                            Err(tokio::sync::broadcast::error::TryRecvError::Closed) => break,
                        }
                    }
                }
                if lagged && !send_ws_json(&mut socket, &json!({"type": "lagged", "lagged": true, "cursor": now()})).await {
                    break;
                }
            }
        }
    }
}

async fn send_ws_json(socket: &mut WebSocket, value: &Value) -> bool {
    let Ok(text) = serde_json::to_string(value) else {
        return true;
    };
    matches!(
        tokio::time::timeout(
            Duration::from_secs(2),
            socket.send(Message::Text(text.into()))
        )
        .await,
        Ok(Ok(()))
    )
}

#[derive(Deserialize)]
struct ExportFilters {
    format: String,
    #[serde(flatten)]
    filters: FlowFilters,
}

async fn export_flows(
    State(state): State<WebState>,
    Query(input): Query<ExportFilters>,
) -> Result<Response, ApiError> {
    if !matches!(input.format.as_str(), "jsonl" | "har" | "pcap") {
        return Err(bad("format must be jsonl, har, or pcap"));
    }
    let query = input.filters.query(None)?;
    let filters = input.filters;
    let identity = Arc::clone(state.runtime.identity());
    let format = input.format;
    let export_format = format.clone();
    let (sender, receiver) = mpsc::channel::<Result<Bytes, std::io::Error>>(2);
    tokio::task::spawn_blocking(move || {
        let result = run_export(identity, query, &filters, &export_format, &sender);
        if let Err(error) = result {
            let _ = sender.blocking_send(Err(std::io::Error::other(error.1)));
        }
    });
    let body = Body::from_stream(stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|item| (item, receiver))
    }));
    let content_type = match format.as_str() {
        "jsonl" => "application/x-ndjson",
        "har" => "application/json",
        _ => "application/vnd.tcpdump.pcap",
    };
    let filename = format!("usque-mitm-flows.{format}");
    let mut response = Response::new(body);
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .map_err(storage_error)?,
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

fn run_export(
    identity: Arc<IdentityStore>,
    mut query: MitmFlowQuery,
    filters: &FlowFilters,
    format: &str,
    sender: &mpsc::Sender<Result<Bytes, std::io::Error>>,
) -> Result<(), ApiError> {
    query.cursor = None;
    query.limit = Some(EXPORT_BATCH_SIZE);
    if format == "har" {
        send_export(sender, br#"{"log":{"version":"1.2","creator":{"name":"usque-gateway","version":"0.1"},"entries":["#)?;
    } else if format == "pcap" {
        let mut header = Vec::with_capacity(24);
        header.extend_from_slice(&0xa1b2c3d4_u32.to_le_bytes());
        header.extend_from_slice(&2_u16.to_le_bytes());
        header.extend_from_slice(&4_u16.to_le_bytes());
        header.extend_from_slice(&0_i32.to_le_bytes());
        header.extend_from_slice(&0_u32.to_le_bytes());
        header.extend_from_slice(&65_535_u32.to_le_bytes());
        header.extend_from_slice(&101_u32.to_le_bytes());
        send_export(sender, &header)?;
    }
    let mut first = true;
    loop {
        let page = identity.list_mitm_flows(&query).map_err(storage_error)?;
        for flow in page.flows {
            if !extended_filter_match(&flow, filters) {
                continue;
            }
            match format {
                "jsonl" => export_jsonl_flow(&identity, &flow, sender)?,
                "har" => export_har_flow(&identity, &flow, sender, &mut first)?,
                "pcap" => export_packets(&identity, &flow, sender)?,
                _ => return Err(bad("unsupported export format")),
            }
        }
        let Some(cursor) = page.next_cursor else {
            break;
        };
        query.cursor = Some(cursor);
    }
    if format == "har" {
        send_export(sender, b"]}}")?;
    }
    Ok(())
}

fn send_export(
    sender: &mpsc::Sender<Result<Bytes, std::io::Error>>,
    bytes: &[u8],
) -> Result<(), ApiError> {
    sender
        .blocking_send(Ok(Bytes::copy_from_slice(bytes)))
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "export client disconnected".to_owned(),
            )
        })
}

fn export_jsonl_flow(
    identity: &IdentityStore,
    flow: &MitmFlowRecord,
    sender: &mpsc::Sender<Result<Bytes, std::io::Error>>,
) -> Result<(), ApiError> {
    send_jsonl(
        sender,
        &json!({"schema": "usque-mitm-flow-v1", "type": "flow", "flow": flow}),
    )?;
    let mut after = None;
    loop {
        let messages = identity
            .mitm_messages(&flow.id, after, MAX_CHILDREN_PER_REQUEST)
            .map_err(storage_error)?;
        let Some(last) = messages.last() else { break };
        after = Some(last.sequence);
        for message in messages {
            if let Some(sequence) = message.body_sequence {
                let kind = match message.kind {
                    MitmMessageKind::HttpRequest => MitmBodyKind::Request,
                    MitmMessageKind::HttpResponse => MitmBodyKind::Response,
                    MitmMessageKind::WebSocketFrame | MitmMessageKind::WebSocketMessage => {
                        MitmBodyKind::Message
                    }
                    MitmMessageKind::StreamChunk => MitmBodyKind::Stream,
                    MitmMessageKind::UdpDatagram => MitmBodyKind::Datagram,
                };
                for variant in [MitmPayloadVariant::Original, MitmPayloadVariant::Forwarded] {
                    if let Some(body) = identity
                        .mitm_body(&flow.id, sequence, kind, variant)
                        .map_err(storage_error)?
                    {
                        send_jsonl(
                            sender,
                            &json!({
                                "schema": "usque-mitm-flow-v1", "type": "body", "flow_id": flow.id,
                                "sequence": sequence, "kind": kind, "variant": variant,
                                "content_type": body.content_type, "original_len": body.original_len,
                                "truncated": body.truncated, "base64": base64::engine::general_purpose::STANDARD.encode(body.data),
                            }),
                        )?;
                    }
                }
            }
            send_jsonl(
                sender,
                &json!({"schema": "usque-mitm-flow-v1", "type": "message", "flow_id": flow.id, "message": message}),
            )?;
        }
    }
    let mut after = None;
    loop {
        let packets = identity
            .mitm_packets(&flow.id, after, MAX_CHILDREN_PER_REQUEST)
            .map_err(storage_error)?;
        let Some(last) = packets.last() else { break };
        after = Some(last.sequence);
        for metadata in packets {
            if let Some(packet) = identity
                .mitm_packet(&flow.id, metadata.sequence)
                .map_err(storage_error)?
            {
                send_jsonl(
                    sender,
                    &json!({
                        "schema": "usque-mitm-flow-v1", "type": "packet", "flow_id": flow.id,
                        "sequence": packet.sequence, "timestamp": packet.timestamp, "direction": packet.direction,
                        "source": packet.source, "destination": packet.destination, "protocol": packet.protocol,
                        "tcp_flags": packet.tcp_flags, "tcp_sequence": packet.tcp_sequence,
                        "original_len": packet.original_len, "truncated": packet.truncated,
                        "base64": base64::engine::general_purpose::STANDARD.encode(packet.data),
                    }),
                )?;
            }
        }
    }
    Ok(())
}

fn send_jsonl(
    sender: &mpsc::Sender<Result<Bytes, std::io::Error>>,
    value: &Value,
) -> Result<(), ApiError> {
    let mut line = serde_json::to_vec(value).map_err(storage_error)?;
    line.push(b'\n');
    send_export(sender, &line)
}

fn export_har_flow(
    identity: &IdentityStore,
    flow: &MitmFlowRecord,
    sender: &mpsc::Sender<Result<Bytes, std::io::Error>>,
    first: &mut bool,
) -> Result<(), ApiError> {
    let mut after = None;
    let mut pending = None;
    let mut emitted = false;
    loop {
        let messages = identity
            .mitm_messages(&flow.id, after, MAX_CHILDREN_PER_REQUEST)
            .map_err(storage_error)?;
        let Some(last) = messages.last() else { break };
        after = Some(last.sequence);
        for message in messages {
            match message.kind {
                MitmMessageKind::HttpRequest => {
                    if let Some(previous) = pending.take() {
                        emit_har_exchange(identity, flow, Some(&previous), None, sender, first)?;
                        emitted = true;
                    }
                    pending = Some(message);
                }
                MitmMessageKind::HttpResponse => {
                    emit_har_exchange(
                        identity,
                        flow,
                        pending.take().as_ref(),
                        Some(&message),
                        sender,
                        first,
                    )?;
                    emitted = true;
                }
                _ => {}
            }
        }
    }
    if let Some(pending) = pending {
        emit_har_exchange(identity, flow, Some(&pending), None, sender, first)?;
        emitted = true;
    }
    if !emitted {
        emit_har_exchange(identity, flow, None, None, sender, first)?;
    }
    Ok(())
}

fn emit_har_exchange(
    identity: &IdentityStore,
    flow: &MitmFlowRecord,
    request: Option<&usque_gateway_identity::MitmMessageRecord>,
    response: Option<&usque_gateway_identity::MitmMessageRecord>,
    sender: &mpsc::Sender<Result<Bytes, std::io::Error>>,
    first: &mut bool,
) -> Result<(), ApiError> {
    if !*first {
        send_export(sender, b",")?;
    }
    *first = false;
    let entry = har_exchange(identity, flow, request, response)?;
    send_export(sender, &serde_json::to_vec(&entry).map_err(storage_error)?)
}

fn har_exchange(
    identity: &IdentityStore,
    flow: &MitmFlowRecord,
    request: Option<&usque_gateway_identity::MitmMessageRecord>,
    response: Option<&usque_gateway_identity::MitmMessageRecord>,
) -> Result<Value, ApiError> {
    let request_body = request
        .and_then(|message| message.body_sequence)
        .map(|sequence| {
            identity.mitm_body(
                &flow.id,
                sequence,
                MitmBodyKind::Request,
                MitmPayloadVariant::Forwarded,
            )
        })
        .transpose()
        .map_err(storage_error)?
        .flatten();
    let response_body = response
        .and_then(|message| message.body_sequence)
        .map(|sequence| {
            identity.mitm_body(
                &flow.id,
                sequence,
                MitmBodyKind::Response,
                MitmPayloadVariant::Forwarded,
            )
        })
        .transpose()
        .map_err(storage_error)?
        .flatten();
    let headers = |message: Option<&usque_gateway_identity::MitmMessageRecord>| {
        message
            .map(|message| message.headers.clone())
            .unwrap_or_default()
    };
    let body_json = |body: Option<MitmBodyRecord>| {
        body.map(|body| json!({
        "size": body.original_len, "mimeType": body.content_type.unwrap_or_else(|| "application/octet-stream".to_owned()),
        "text": base64::engine::general_purpose::STANDARD.encode(body.data), "encoding": "base64",
        "_truncated": body.truncated,
    }))
    };
    let started = request.map_or(flow.started_at, |message| message.timestamp);
    let elapsed = response.map_or_else(
        || {
            flow.timings
                .ended_at
                .or(flow.timings.response_at)
                .unwrap_or(flow.started_at)
                .saturating_sub(flow.started_at)
        },
        |response| response.timestamp.saturating_sub(started),
    ) * 1000;
    Ok(json!({
        "startedDateTime": rfc3339(started), "time": elapsed,
        "request": {
            "method": request.and_then(|message| message.method.clone()).or_else(|| flow.method.clone()).unwrap_or_else(|| "GET".to_owned()),
            "url": request.and_then(|message| message.url.clone()).or_else(|| flow.url.clone()).unwrap_or_default(),
            "httpVersion": flow.protocol, "headers": headers(request), "queryString": [], "cookies": [],
            "headersSize": -1, "bodySize": flow.request_bytes, "postData": body_json(request_body),
        },
        "response": {
            "status": response.and_then(|message| message.status).or(flow.status).unwrap_or(0), "statusText": "",
            "httpVersion": flow.protocol, "headers": headers(response), "cookies": [],
            "content": body_json(response_body).unwrap_or_else(|| json!({"size": 0, "mimeType": "application/octet-stream", "text": ""})),
            "redirectURL": "", "headersSize": -1, "bodySize": flow.response_bytes,
        },
        "cache": {}, "timings": {"send": 0, "wait": elapsed, "receive": 0},
        "_usque": {"id": flow.id, "profile_id": flow.profile_id, "request_sequence": request.map(|message| message.sequence),
            "response_sequence": response.map(|message| message.sequence), "truncated": flow.truncated,
            "modified": flow.modified, "replayed": flow.replayed},
    }))
}

fn rfc3339(timestamp: u64) -> String {
    let timestamp = timestamp.min(253_402_300_799);
    let days = (timestamp / 86_400) as i64;
    let seconds = timestamp % 86_400;
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600,
        seconds % 3600 / 60,
        seconds % 60
    )
}

fn export_packets(
    identity: &IdentityStore,
    flow: &MitmFlowRecord,
    sender: &mpsc::Sender<Result<Bytes, std::io::Error>>,
) -> Result<(), ApiError> {
    let mut after = None;
    loop {
        let metadata = identity
            .mitm_packets(&flow.id, after, MAX_CHILDREN_PER_REQUEST)
            .map_err(storage_error)?;
        let Some(last) = metadata.last() else { break };
        after = Some(last.sequence);
        for item in metadata {
            let Some(packet) = identity
                .mitm_packet(&flow.id, item.sequence)
                .map_err(storage_error)?
            else {
                continue;
            };
            let mut record = Vec::with_capacity(16 + packet.data.len());
            record.extend_from_slice(&packet.timestamp.to_le_bytes());
            record.extend_from_slice(&0_u32.to_le_bytes());
            record.extend_from_slice(&(packet.data.len() as u32).to_le_bytes());
            record.extend_from_slice(
                &(packet
                    .original_len
                    .max(packet.data.len() as u64)
                    .min(u64::from(u32::MAX)) as u32)
                    .to_le_bytes(),
            );
            record.extend_from_slice(&packet.data);
            send_export(sender, &record)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use usque_gateway_identity::{
        MitmDirection, MitmMessageRecord, MitmPacketDirection, MitmPacketRecord,
    };
    use usque_gateway_supervisor::Supervisor;

    struct ApiFixture {
        state: WebState,
        supervisor: usque_gateway_supervisor::SupervisorHandle,
        task: tokio::task::JoinHandle<()>,
        directory: std::path::PathBuf,
    }

    impl ApiFixture {
        async fn new() -> Self {
            let directory = std::env::temp_dir().join(format!("usque-gui-api-{}", Uuid::new_v4()));
            let identity = IdentityStore::open(&directory).expect("open API identity store");
            let mut config: usque_gateway_core::Config =
                serde_yaml::from_str(include_str!("../../../../config.example.yaml"))
                    .expect("template config");
            config.mitigation.profiles.clear();
            config.mitigation.rules.clear();
            config.mitigation.transparent = TransparentMitmConfig::default();
            config.ingress.listeners.truncate(1);
            config.ingress.listeners[0].protocols =
                vec![usque_gateway_core::config::InboundProtocol::Http];
            config.ingress.listeners[0].auth = None;
            config.ingress.listeners[0].local_users.clear();
            config.ingress.listeners[0].allow_configured_users = false;
            config.ingress.listeners[0].proxy_auth_enabled = Some(false);
            config.ingress.listeners[0].captive_portal_enabled = false;
            config.ingress.listeners[0].captive_portal = None;
            config.ingress.listeners[0].shadowsocks = None;
            config.ingress.captive_portals.clear();
            config.masque.tunnels.clear();
            config.masque.enabled = false;
            config.wireguard.profiles.clear();
            config.wireguard.enabled = false;
            config.openvpn.profiles.clear();
            config.openvpn.enabled = false;
            let policy = Arc::new(usque_gateway_firewall::PolicyEngine::new(
                &config.firewall,
                usque_gateway_firewall::EventLog::new(128),
            ));
            let runtime = usque_gateway_supervisor::RuntimeContext::new(
                config,
                Arc::clone(&policy),
                identity,
            )
            .await
            .expect("create runtime");
            let (supervisor, supervisor_handle) = Supervisor::new(Duration::from_secs(2));
            runtime.set_supervisor(supervisor_handle.clone());
            let task = tokio::spawn(supervisor.run());
            let state = WebState {
                policy,
                config: runtime.shared_config(),
                runtime,
                supervisor: supervisor_handle.clone(),
                profiles: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
                config_update: Arc::new(tokio::sync::Mutex::new(())),
                resources: Arc::new(tokio::sync::Mutex::new(
                    usque_gateway_supervisor::ProcessMonitor::new(),
                )),
                login_limiter: Arc::new(tokio::sync::Mutex::new(
                    crate::session::LoginLimiter::new(),
                )),
                secure_cookie: false,
                active_requests: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            };
            Self {
                state,
                supervisor: supervisor_handle,
                task,
                directory,
            }
        }

        async fn shutdown(self) {
            self.supervisor
                .shutdown()
                .await
                .expect("shutdown supervisor");
            self.task.await.expect("supervisor task");
            let _ = std::fs::remove_dir_all(self.directory);
        }
    }

    fn test_profile(id: &str) -> MitmProfile {
        serde_json::from_value(json!({"id": id, "name": id, "enabled": false}))
            .expect("profile defaults")
    }

    fn saved_input(id: &str, profile_id: &str, body: &[u8]) -> SavedResponseInput {
        SavedResponseInput {
            id: Some(id.to_owned()),
            profile_id: Some(profile_id.to_owned()),
            name: id.to_owned(),
            matcher: Some(SavedMatcherInput {
                method: Some("GET".to_owned()),
                scheme: Some("https".to_owned()),
                authority: Some("example.com".to_owned()),
                port: Some(443),
                path: Some("/".to_owned()),
                query: None,
                client_ip: None,
                request_body_sha256: None,
            }),
            response: Some(SavedResponseBodyInput {
                status: 200,
                headers: json!([]),
                body_base64: base64::engine::general_purpose::STANDARD.encode(body),
            }),
            ..SavedResponseInput::default()
        }
    }

    fn captured_response(
        identity: &IdentityStore,
        id: &str,
        profile_id: &str,
        url: &str,
        body: Option<(&[u8], bool)>,
    ) {
        let mut flow = MitmFlowRecord::new(id, profile_id, now());
        flow.url = Some(url.to_owned());
        flow.method = Some("POST".to_owned());
        flow.host = Some("example.com".to_owned());
        flow.api_path = Some("/v1/items".to_owned());
        flow.query = Some("x=1".to_owned());
        flow.status = Some(200);
        flow.protocol = "http1".to_owned();
        let retention = MitmRetentionPolicy::default();
        identity
            .put_mitm_flow(&flow, &retention)
            .expect("store response flow");
        identity
            .put_mitm_message(
                &MitmMessageRecord {
                    flow_id: id.to_owned(),
                    sequence: 0,
                    timestamp: now(),
                    kind: MitmMessageKind::HttpRequest,
                    direction: MitmDirection::ClientToServer,
                    headers: Vec::new(),
                    original_headers: Vec::new(),
                    method: flow.method.clone(),
                    url: flow.api_path.as_ref().map(|path| format!("{path}?x=1")),
                    status: None,
                    body_sequence: None,
                    truncated: false,
                },
                &retention,
            )
            .expect("store request message");
        identity
            .put_mitm_message(
                &MitmMessageRecord {
                    flow_id: id.to_owned(),
                    sequence: 1,
                    timestamp: now(),
                    kind: MitmMessageKind::HttpResponse,
                    direction: MitmDirection::ServerToClient,
                    headers: vec![MitmHeader {
                        name: "content-type".to_owned(),
                        value: "application/json".to_owned(),
                    }],
                    original_headers: Vec::new(),
                    method: None,
                    url: None,
                    status: Some(200),
                    body_sequence: body.map(|_| 1),
                    truncated: false,
                },
                &retention,
            )
            .expect("store response message");
        if let Some((data, truncated)) = body {
            identity
                .put_mitm_body(
                    &MitmBodyRecord {
                        flow_id: id.to_owned(),
                        sequence: 1,
                        kind: MitmBodyKind::Response,
                        variant: MitmPayloadVariant::Forwarded,
                        content_type: Some("application/json".to_owned()),
                        original_len: data.len() as u64,
                        truncated,
                        data: data.to_vec(),
                    },
                    1024,
                    &retention,
                )
                .expect("store response body");
        }
    }

    fn seeded_store() -> (Arc<IdentityStore>, MitmFlowRecord, std::path::PathBuf) {
        let directory = std::env::temp_dir().join(format!("usque-gui-mitm-{}", Uuid::new_v4()));
        let identity = IdentityStore::open(&directory).expect("open encrypted identity store");
        let mut flow = MitmFlowRecord::new("flow-export", "profile-test", now());
        flow.service_id = "mitm-profile:profile-test".to_owned();
        flow.source = Some("192.168.50.10:50000".parse().expect("source"));
        flow.host = Some("example.com".to_owned());
        flow.url = Some("https://example.com/api".to_owned());
        flow.method = Some("POST".to_owned());
        flow.api_path = Some("/api".to_owned());
        flow.status = Some(201);
        flow.protocol = "http1".to_owned();
        flow.truncated = true;
        let retention = MitmRetentionPolicy::default();
        identity
            .put_mitm_flow(&flow, &retention)
            .expect("store flow");
        for (sequence, kind, method, status) in [
            (
                1,
                MitmMessageKind::HttpRequest,
                Some("POST".to_owned()),
                None,
            ),
            (2, MitmMessageKind::HttpResponse, None, Some(201)),
            (
                3,
                MitmMessageKind::HttpRequest,
                Some("GET".to_owned()),
                None,
            ),
            (4, MitmMessageKind::HttpResponse, None, Some(202)),
        ] {
            identity
                .put_mitm_message(
                    &MitmMessageRecord {
                        flow_id: flow.id.clone(),
                        sequence,
                        timestamp: now(),
                        kind,
                        direction: if sequence == 1 {
                            MitmDirection::ClientToServer
                        } else {
                            MitmDirection::ServerToClient
                        },
                        headers: vec![MitmHeader {
                            name: "content-type".to_owned(),
                            value: "application/json".to_owned(),
                        }],
                        original_headers: vec![MitmHeader {
                            name: "x-original".to_owned(),
                            value: sequence.to_string(),
                        }],
                        method,
                        url: (sequence == 1).then(|| flow.url.clone().expect("URL")),
                        status,
                        body_sequence: Some(sequence),
                        truncated: false,
                    },
                    &retention,
                )
                .expect("store message");
        }
        identity
            .put_mitm_body(
                &MitmBodyRecord {
                    flow_id: flow.id.clone(),
                    sequence: 1,
                    kind: MitmBodyKind::Request,
                    variant: MitmPayloadVariant::Forwarded,
                    content_type: Some("application/json".to_owned()),
                    original_len: 11,
                    truncated: false,
                    data: br#"{"key":1}"#.to_vec(),
                },
                1024,
                &retention,
            )
            .expect("store request body");
        identity
            .put_mitm_body(
                &MitmBodyRecord {
                    flow_id: flow.id.clone(),
                    sequence: 2,
                    kind: MitmBodyKind::Response,
                    variant: MitmPayloadVariant::Forwarded,
                    content_type: Some("application/json".to_owned()),
                    original_len: 11,
                    truncated: true,
                    data: br#"{"ok":1}"#.to_vec(),
                },
                1024,
                &retention,
            )
            .expect("store response body");
        identity
            .put_mitm_message(
                &MitmMessageRecord {
                    flow_id: flow.id.clone(),
                    sequence: 5,
                    timestamp: now(),
                    kind: MitmMessageKind::StreamChunk,
                    direction: MitmDirection::ClientToServer,
                    headers: Vec::new(),
                    original_headers: Vec::new(),
                    method: None,
                    url: None,
                    status: None,
                    body_sequence: Some(5),
                    truncated: false,
                },
                &retention,
            )
            .expect("store stream message");
        identity
            .put_mitm_body(
                &MitmBodyRecord {
                    flow_id: flow.id.clone(),
                    sequence: 5,
                    kind: MitmBodyKind::Stream,
                    variant: MitmPayloadVariant::Original,
                    content_type: Some("application/octet-stream".to_owned()),
                    original_len: 6,
                    truncated: false,
                    data: b"stream".to_vec(),
                },
                1024,
                &retention,
            )
            .expect("store stream body");
        identity
            .put_mitm_packet(
                &MitmPacketRecord {
                    flow_id: flow.id.clone(),
                    sequence: 1,
                    timestamp: now(),
                    direction: MitmPacketDirection::Outbound,
                    source: flow.source,
                    destination: "192.0.2.1:443".parse().ok(),
                    protocol: Some(6),
                    tcp_flags: Some(0x18),
                    tcp_sequence: Some(42),
                    original_len: 8,
                    truncated: false,
                    data: b"\x45packet".to_vec(),
                },
                1024,
                &retention,
            )
            .expect("store raw packet");
        (identity, flow, directory)
    }

    async fn export(identity: Arc<IdentityStore>, format: &'static str) -> Vec<u8> {
        let (sender, mut receiver) = mpsc::channel(16);
        let task = tokio::task::spawn_blocking(move || {
            run_export(
                identity,
                MitmFlowQuery::default(),
                &FlowFilters::default(),
                format,
                &sender,
            )
        });
        let mut output = Vec::new();
        while let Some(item) = receiver.recv().await {
            output.extend_from_slice(&item.expect("export chunk"));
        }
        task.await.expect("export task").expect("export data");
        output
    }

    #[allow(unused_must_use)]
    #[tokio::test]
    async fn profile_api_commits_revisions_and_reconciles_real_services() {
        let fixture = ApiFixture::new().await;
        create_profile(State(fixture.state.clone()), Json(test_profile("alpha")))
            .await
            .expect("create profile");
        let listed = profiles(State(fixture.state.clone()))
            .await
            .expect("list profiles");
        assert_eq!(listed.profiles.len(), 1);
        assert_eq!(listed.services["alpha"]["state"], "disabled");
        let persisted = fixture
            .state
            .runtime
            .identity()
            .load_config()
            .expect("load config")
            .expect("persisted config");
        assert_eq!(persisted.mitigation.profiles[0].id, "alpha");

        let mut edited = test_profile("alpha");
        edited.name = "Edited".to_owned();
        let stale = update_profile(
            State(fixture.state.clone()),
            Path("alpha".to_owned()),
            Json(ProfileUpdate {
                profile: edited.clone(),
                revision: Some("stale".to_owned()),
            }),
        )
        .await
        .expect_err("stale revision");
        assert_eq!(stale.0, StatusCode::CONFLICT);
        update_profile(
            State(fixture.state.clone()),
            Path("alpha".to_owned()),
            Json(ProfileUpdate {
                profile: edited,
                revision: Some(listed.revision.clone()),
            }),
        )
        .await
        .expect("update current revision");
        duplicate_profile(
            State(fixture.state.clone()),
            Path("alpha".to_owned()),
            Json(DuplicateProfile {
                id: "copy".to_owned(),
                name: "Copy".to_owned(),
                revision: None,
            }),
        )
        .await
        .expect("duplicate profile");
        let listed = profiles(State(fixture.state.clone()))
            .await
            .expect("list duplicated profiles");
        assert_eq!(listed.profiles.len(), 2);
        let supervised = fixture.supervisor.list().await.expect("service list");
        assert_eq!(
            supervised
                .iter()
                .filter(|status| status.name.starts_with("mitm-profile:"))
                .count(),
            2
        );
        assert_eq!(
            supervised
                .iter()
                .filter(|status| status.name == "mitm-profile:alpha")
                .count(),
            1
        );

        delete_profile(State(fixture.state.clone()), Path("copy".to_owned()))
            .await
            .expect("delete copy");
        delete_profile(State(fixture.state.clone()), Path("alpha".to_owned()))
            .await
            .expect("delete original");
        let supervised = fixture.supervisor.list().await.expect("empty service list");
        assert!(
            !supervised
                .iter()
                .any(|status| status.name.starts_with("mitm-profile:"))
        );
        let persisted = fixture
            .state
            .runtime
            .identity()
            .load_config()
            .expect("load config")
            .expect("persisted config");
        assert!(persisted.mitigation.profiles.is_empty());
        fixture.shutdown().await;
    }

    #[allow(unused_must_use)]
    #[tokio::test]
    async fn ca_api_generates_rotates_and_downloads_only_public_material() {
        let fixture = ApiFixture::new().await;
        generate_ca(State(fixture.state.clone()))
            .await
            .expect("generate CA");
        let metadata = ca_metadata(State(fixture.state.clone()))
            .await
            .expect("CA metadata");
        assert_eq!(metadata.ca["generation"], 1);
        assert_eq!(metadata.ca["algorithm"], MITM_CA_ALGORITHM);
        let der = ca_certificate(
            State(fixture.state.clone()),
            Query(CaDownloadQuery {
                format: "der".to_owned(),
            }),
        )
        .await
        .expect("DER download");
        assert_eq!(der.headers()[header::CACHE_CONTROL], "no-store");
        let der = axum::body::to_bytes(der.into_body(), 1024 * 1024)
            .await
            .expect("DER body")
            .to_vec();
        assert_eq!(
            der,
            fixture
                .state
                .runtime
                .identity()
                .mitm_ca_certificate()
                .expect("stored CA")
                .expect("CA exists")
        );
        let pem = ca_certificate(
            State(fixture.state.clone()),
            Query(CaDownloadQuery {
                format: "pem".to_owned(),
            }),
        )
        .await
        .expect("PEM download");
        let pem = axum::body::to_bytes(pem.into_body(), 1024 * 1024)
            .await
            .expect("PEM body")
            .to_vec();
        assert!(pem.starts_with(b"-----BEGIN CERTIFICATE-----"));
        assert!(!String::from_utf8_lossy(&pem).contains("PRIVATE KEY"));
        let p12 = ca_certificate(
            State(fixture.state.clone()),
            Query(CaDownloadQuery {
                format: "p12".to_owned(),
            }),
        )
        .await
        .expect("PKCS12 download");
        assert_eq!(p12.headers()[header::CONTENT_TYPE], "application/x-pkcs12");
        assert!(
            !axum::body::to_bytes(p12.into_body(), 1024 * 1024)
                .await
                .expect("PKCS12 body")
                .is_empty()
        );
        let mut enabled = test_profile("alpha");
        enabled.enabled = true;
        create_profile(State(fixture.state.clone()), Json(enabled))
            .await
            .expect("create enabled profile");
        let current = settings(State(fixture.state.clone()))
            .await
            .expect("settings");
        let mut updated = current.settings.clone();
        updated.enabled = true;
        update_settings(
            State(fixture.state.clone()),
            Json(SettingsUpdate {
                settings: updated,
                revision: Some(current.revision.clone()),
            }),
        )
        .await
        .expect("enable MITM");
        assert_eq!(
            fixture
                .state
                .runtime
                .mitigators()
                .profile("alpha")
                .expect("active profile")
                .ca_generation(),
            1
        );
        rotate_ca(State(fixture.state.clone()))
            .await
            .expect("rotate CA");
        let metadata = ca_metadata(State(fixture.state.clone()))
            .await
            .expect("rotated metadata");
        assert_eq!(metadata.ca["generation"], 2);
        assert_ne!(metadata.ca["certificate_sha256"], "");
        assert_eq!(
            fixture
                .state
                .runtime
                .mitigators()
                .profile("alpha")
                .expect("rotated profile")
                .ca_generation(),
            2
        );
        let download = ca_certificate(
            State(fixture.state.clone()),
            Query(CaDownloadQuery {
                format: "der".to_owned(),
            }),
        )
        .await
        .expect("new generation download");
        let download = axum::body::to_bytes(download.into_body(), 1024 * 1024)
            .await
            .expect("download body");
        assert_eq!(
            download.as_ref(),
            fixture
                .state
                .runtime
                .identity()
                .mitm_ca_certificate()
                .expect("CA")
                .expect("exists")
        );
        fixture.shutdown().await;
    }

    #[allow(unused_must_use)]
    #[tokio::test]
    async fn upstream_root_import_requires_exact_confirmation_and_is_visible_in_settings() {
        let fixture = ApiFixture::new().await;
        let ca = MitmCa::generate().expect("test upstream root");
        let pem = ca.certificate_pem();
        let inspected = inspect_upstream_ca(Json(UpstreamCaInput {
            pem: pem.clone(),
            confirmed_fingerprint_sha256: None,
            revision: None,
        }))
        .await
        .expect("inspect test root")
        .0;
        let mut wrong = inspected.fingerprint_sha256.clone();
        wrong.replace_range(..1, if wrong.starts_with('0') { "1" } else { "0" });
        import_upstream_ca(
            State(fixture.state.clone()),
            Json(UpstreamCaInput {
                pem: pem.clone(),
                confirmed_fingerprint_sha256: Some(wrong),
                revision: None,
            }),
        )
        .await
        .expect_err("incorrect confirmation must not add trust");
        import_upstream_ca(
            State(fixture.state.clone()),
            Json(UpstreamCaInput {
                pem: pem.clone(),
                confirmed_fingerprint_sha256: None,
                revision: None,
            }),
        )
        .await
        .expect_err("missing confirmation must not add trust");
        assert!(
            fixture
                .state
                .config
                .read()
                .await
                .mitigation
                .upstream_ca_certificate_paths
                .is_empty()
        );
        import_upstream_ca(
            State(fixture.state.clone()),
            Json(UpstreamCaInput {
                pem: pem.clone(),
                confirmed_fingerprint_sha256: Some(
                    inspected.fingerprint_sha256.to_ascii_uppercase(),
                ),
                revision: None,
            }),
        )
        .await
        .expect("confirmed test root import");
        let expected_name = format!("mitm-upstream-{}.pem", inspected.fingerprint_sha256);
        assert_eq!(
            fixture
                .state
                .runtime
                .identity()
                .object(&expected_name)
                .expect("read encrypted object")
                .expect("stored root")
                .as_slice(),
            pem.as_bytes()
        );
        let current = settings(State(fixture.state.clone()))
            .await
            .expect("read root settings")
            .0;
        assert_eq!(current.upstream_roots.len(), 1);
        assert_eq!(current.upstream_roots[0]["status"], "valid");
        assert_eq!(
            current.upstream_roots[0]["certificate"]["fingerprint_sha256"],
            inspected.fingerprint_sha256
        );
        import_upstream_ca(
            State(fixture.state.clone()),
            Json(UpstreamCaInput {
                pem,
                confirmed_fingerprint_sha256: Some(inspected.fingerprint_sha256),
                revision: None,
            }),
        )
        .await
        .expect_err("duplicate trust must be rejected");
        fixture.shutdown().await;
    }

    #[allow(unused_must_use)]
    #[tokio::test]
    async fn failed_upstream_root_import_removes_only_the_new_unreferenced_object() {
        let fixture = ApiFixture::new().await;
        let mut broken = fixture.state.config.read().await.clone();
        let mut profile = test_profile("broken");
        profile.enabled = true;
        broken.mitigation.enabled = true;
        broken.mitigation.generate_ca = false;
        broken.mitigation.ca_certificate_path =
            Some(std::path::PathBuf::from("object://missing-ca-certificate"));
        broken.mitigation.ca_private_key_path =
            Some(std::path::PathBuf::from("object://missing-ca-key"));
        broken.mitigation.profiles.push(profile);
        *fixture.state.config.write().await = broken;

        let ca = MitmCa::generate().expect("test upstream root");
        let pem = ca.certificate_pem();
        let inspected = inspect_upstream_ca(Json(UpstreamCaInput {
            pem: pem.clone(),
            confirmed_fingerprint_sha256: None,
            revision: None,
        }))
        .await
        .expect("inspect test root")
        .0;
        let name = format!("mitm-upstream-{}.pem", inspected.fingerprint_sha256);
        import_upstream_ca(
            State(fixture.state.clone()),
            Json(UpstreamCaInput {
                pem,
                confirmed_fingerprint_sha256: Some(inspected.fingerprint_sha256),
                revision: None,
            }),
        )
        .await
        .expect_err("profile reconciliation must reject missing legacy CA objects");
        assert!(
            fixture
                .state
                .runtime
                .identity()
                .object(&name)
                .expect("lookup root")
                .is_none()
        );
        assert!(
            fixture
                .state
                .config
                .read()
                .await
                .mitigation
                .upstream_ca_certificate_paths
                .is_empty()
        );
        fixture.shutdown().await;
    }

    #[allow(unused_must_use)]
    #[tokio::test]
    async fn failed_rotation_restores_previous_ca_snapshot() {
        let fixture = ApiFixture::new().await;
        generate_ca(State(fixture.state.clone()))
            .await
            .expect("generate CA");
        let original = fixture
            .state
            .runtime
            .identity()
            .mitm_ca_certificate()
            .expect("CA")
            .expect("exists");
        let mut broken = fixture.state.config.read().await.clone();
        let mut profile = test_profile("broken");
        profile.enabled = true;
        broken.mitigation.enabled = true;
        broken.mitigation.profiles.push(profile);
        broken.mitigation.upstream_ca_certificate_paths =
            vec![std::path::PathBuf::from("object://missing-root")];
        *fixture.state.config.write().await = broken;
        rotate_ca(State(fixture.state.clone()))
            .await
            .expect_err("reconciliation failure");
        let restored = fixture
            .state
            .runtime
            .identity()
            .mitm_ca_certificate()
            .expect("CA")
            .expect("restored");
        assert_eq!(restored, original);
        fixture.shutdown().await;
    }

    #[allow(unused_must_use)]
    #[tokio::test]
    async fn save_and_serve_requires_complete_body_and_atomically_adds_exact_rule() {
        let fixture = ApiFixture::new().await;
        create_profile(State(fixture.state.clone()), Json(test_profile("alpha")))
            .await
            .expect("create profile");
        let identity = fixture.state.runtime.identity();
        captured_response(
            identity,
            "missing",
            "alpha",
            "https://example.com/v1/items?x=1",
            None,
        );
        let error = create_saved_response(
            State(fixture.state.clone()),
            Json(SavedResponseInput {
                name: "Missing".to_owned(),
                flow_id: Some("missing".to_owned()),
                ..SavedResponseInput::default()
            }),
        )
        .await
        .expect_err("missing body");
        assert_eq!(error.0, StatusCode::CONFLICT);
        captured_response(
            identity,
            "truncated",
            "alpha",
            "https://example.com/v1/items?x=1",
            Some((b"{}", true)),
        );
        create_saved_response(
            State(fixture.state.clone()),
            Json(SavedResponseInput {
                name: "Truncated".to_owned(),
                flow_id: Some("truncated".to_owned()),
                ..SavedResponseInput::default()
            }),
        )
        .await
        .expect_err("truncated body");
        assert!(
            saved_responses(State(fixture.state.clone()))
                .await
                .expect("empty saved list")["saved_responses"]
                .as_array()
                .expect("list")
                .is_empty()
        );

        captured_response(
            identity,
            "complete",
            "alpha",
            "https://Example.COM:8443/v1/items?x=1",
            Some((br#"{"ok":true}"#, false)),
        );
        create_saved_response(
            State(fixture.state.clone()),
            Json(SavedResponseInput {
                name: "Complete".to_owned(),
                flow_id: Some("complete".to_owned()),
                ..SavedResponseInput::default()
            }),
        )
        .await
        .expect("save and serve");
        let listed = saved_responses(State(fixture.state.clone()))
            .await
            .expect("saved list");
        let saved = &listed["saved_responses"][0];
        assert!(saved.get("body_base64").is_none());
        assert!(saved.get("response").is_none());
        assert_eq!(saved["body_bytes"], 11);
        let id = saved["id"].as_str().expect("saved ID").to_owned();
        let full = saved_response(State(fixture.state.clone()), Path(id.clone()))
            .await
            .expect("single saved response");
        assert_eq!(
            full["response"]["body_base64"],
            base64::engine::general_purpose::STANDARD.encode(br#"{"ok":true}"#)
        );
        let stored = identity
            .mitm_saved_response(&id)
            .expect("stored response")
            .expect("response exists");
        assert_eq!(stored.matcher.scheme, "https");
        assert_eq!(stored.matcher.authority, "example.com");
        assert_eq!(stored.matcher.port, Some(8443));
        assert_eq!(stored.matcher.path, "/v1/items");
        assert_eq!(stored.matcher.query.as_deref(), Some("x=1"));
        let config = fixture.state.config.read().await.clone();
        let rule = config.mitigation.profiles[0]
            .saved_responses
            .last()
            .expect("enabled replay rule");
        assert!(rule.enabled);
        assert_eq!(rule.saved_response_id, id);
        assert!(matches!(
            rule.matcher.scheme,
            Some(usque_gateway_core::config::MitmScheme::Https)
        ));
        assert_eq!(rule.matcher.port, Some(8443));
        drop(config);

        create_saved_response(
            State(fixture.state.clone()),
            Json(SavedResponseInput {
                name: "Stale".to_owned(),
                flow_id: Some("complete".to_owned()),
                revision: Some("stale".to_owned()),
                ..SavedResponseInput::default()
            }),
        )
        .await
        .expect_err("stale save");
        let listed = saved_responses(State(fixture.state.clone()))
            .await
            .expect("unchanged saved list");
        assert_eq!(listed["saved_responses"].as_array().expect("list").len(), 1);
        fixture.shutdown().await;
    }

    #[allow(unused_must_use)]
    #[tokio::test]
    async fn purge_honors_age_and_profile_without_deleting_saved_responses() {
        let fixture = ApiFixture::new().await;
        let identity = fixture.state.runtime.identity();
        let retention = MitmRetentionPolicy::default();
        for (id, profile, started) in [
            ("old-a", "a", now() - 7_200),
            ("recent-a", "a", now()),
            ("old-b", "b", now() - 7_200),
        ] {
            identity
                .put_mitm_flow(&MitmFlowRecord::new(id, profile, started), &retention)
                .expect("store purge flow");
        }
        identity
            .put_mitm_saved_response(
                &MitmSavedResponse {
                    id: "saved".to_owned(),
                    profile_id: "a".to_owned(),
                    name: "Saved".to_owned(),
                    created_at: now(),
                    updated_at: now(),
                    matcher: MitmSavedResponseMatcher {
                        method: "GET".to_owned(),
                        scheme: "https".to_owned(),
                        authority: "example.com".to_owned(),
                        port: Some(443),
                        path: "/".to_owned(),
                        query: None,
                        client_ip: None,
                        request_body_sha256: None,
                    },
                    status: 200,
                    headers: Vec::new(),
                    body: b"saved".to_vec(),
                },
                1024,
                &retention,
            )
            .expect("store saved response");
        purge(
            State(fixture.state.clone()),
            Json(PurgeRequest {
                profile_id: Some("a".to_owned()),
                older_than_seconds: Some(3_600),
            }),
        )
        .await
        .expect("filtered purge");
        assert!(identity.mitm_flow("old-a").expect("old A").is_none());
        assert!(identity.mitm_flow("recent-a").expect("recent A").is_some());
        assert!(identity.mitm_flow("old-b").expect("old B").is_some());
        assert!(
            identity
                .mitm_saved_response("saved")
                .expect("saved response")
                .is_some()
        );
        fixture.shutdown().await;
    }

    #[allow(unused_must_use)]
    #[tokio::test]
    async fn multi_exchange_save_uses_correlated_response_or_rejects_ambiguity() {
        let fixture = ApiFixture::new().await;
        create_profile(State(fixture.state.clone()), Json(test_profile("alpha")))
            .await
            .expect("create profile");
        let identity = fixture.state.runtime.identity();
        let url_a = "https://a.example/one";
        let url_b = "https://b.example:8443/two?x=2";
        let mut flow = MitmFlowRecord::new("multi", "alpha", now());
        flow.method = Some("POST".to_owned());
        flow.url = Some(url_b.to_owned());
        identity
            .put_mitm_flow(&flow, &MitmRetentionPolicy::default())
            .expect("store multi flow");
        for (sequence, kind, method, url, status) in [
            (
                1,
                MitmMessageKind::HttpRequest,
                Some("GET"),
                Some(url_a),
                None,
            ),
            (2, MitmMessageKind::HttpResponse, None, None, Some(200)),
            (
                3,
                MitmMessageKind::HttpRequest,
                Some("POST"),
                Some(url_b),
                None,
            ),
            (4, MitmMessageKind::HttpResponse, None, None, Some(202)),
        ] {
            identity
                .put_mitm_message(
                    &MitmMessageRecord {
                        flow_id: flow.id.clone(),
                        sequence,
                        timestamp: now(),
                        kind,
                        direction: if sequence % 2 == 1 {
                            MitmDirection::ClientToServer
                        } else {
                            MitmDirection::ServerToClient
                        },
                        headers: Vec::new(),
                        original_headers: Vec::new(),
                        method: method.map(str::to_owned),
                        url: url.map(str::to_owned),
                        status,
                        body_sequence: (sequence % 2 == 0).then_some(sequence),
                        truncated: false,
                    },
                    &MitmRetentionPolicy::default(),
                )
                .expect("store exchange");
        }
        for (sequence, body) in [(2, b"A".as_slice()), (4, b"B".as_slice())] {
            identity
                .put_mitm_body(
                    &MitmBodyRecord {
                        flow_id: flow.id.clone(),
                        sequence,
                        kind: MitmBodyKind::Response,
                        variant: MitmPayloadVariant::Forwarded,
                        content_type: None,
                        original_len: 1,
                        truncated: false,
                        data: body.to_vec(),
                    },
                    1024,
                    &MitmRetentionPolicy::default(),
                )
                .expect("store exchange body");
        }
        create_saved_response(
            State(fixture.state.clone()),
            Json(SavedResponseInput {
                name: "B".to_owned(),
                flow_id: Some("multi".to_owned()),
                ..SavedResponseInput::default()
            }),
        )
        .await
        .expect("save correlated exchange");
        let saved = identity
            .list_mitm_saved_responses(None)
            .expect("saved list");
        let saved = identity
            .mitm_saved_response(&saved[0].id)
            .expect("saved")
            .expect("exists");
        assert_eq!(saved.body, b"B");
        assert_eq!(saved.status, 202);
        assert_eq!(saved.matcher.authority, "b.example");
        assert_eq!(saved.matcher.port, Some(8443));
        assert_eq!(saved.matcher.path, "/two");
        assert_eq!(saved.matcher.query.as_deref(), Some("x=2"));

        let mut ambiguous = MitmFlowRecord::new("ambiguous", "alpha", now());
        ambiguous.method = Some("POST".to_owned());
        ambiguous.url = Some(url_b.to_owned());
        identity
            .put_mitm_flow(&ambiguous, &MitmRetentionPolicy::default())
            .expect("store ambiguous flow");
        for sequence in 1..=3 {
            let kind = if sequence == 3 {
                MitmMessageKind::HttpResponse
            } else {
                MitmMessageKind::HttpRequest
            };
            identity
                .put_mitm_message(
                    &MitmMessageRecord {
                        flow_id: ambiguous.id.clone(),
                        sequence,
                        timestamp: now(),
                        kind,
                        direction: MitmDirection::ClientToServer,
                        headers: Vec::new(),
                        original_headers: Vec::new(),
                        method: Some("POST".to_owned()),
                        url: Some(url_b.to_owned()),
                        status: (sequence == 3).then_some(202),
                        body_sequence: None,
                        truncated: false,
                    },
                    &MitmRetentionPolicy::default(),
                )
                .expect("store duplicate request");
        }
        create_saved_response(
            State(fixture.state.clone()),
            Json(SavedResponseInput {
                name: "Ambiguous".to_owned(),
                flow_id: Some("ambiguous".to_owned()),
                ..SavedResponseInput::default()
            }),
        )
        .await
        .expect_err("ambiguous exchange");
        assert_eq!(
            identity
                .list_mitm_saved_responses(None)
                .expect("saved list")
                .len(),
            1
        );
        fixture.shutdown().await;
    }

    #[allow(unused_must_use)]
    #[tokio::test]
    async fn profile_moves_and_saved_quota_never_disable_replay_or_evict_records() {
        let fixture = ApiFixture::new().await;
        create_profile(State(fixture.state.clone()), Json(test_profile("alpha")))
            .await
            .expect("create alpha");
        create_profile(State(fixture.state.clone()), Json(test_profile("beta")))
            .await
            .expect("create beta");
        create_saved_response(
            State(fixture.state.clone()),
            Json(saved_input("saved", "alpha", b"body")),
        )
        .await
        .expect("create saved response");
        update_saved_response(
            State(fixture.state.clone()),
            Path("saved".to_owned()),
            Json(saved_input("saved", "beta", b"body")),
        )
        .await
        .expect("move unreferenced response");
        assert_eq!(
            fixture
                .state
                .runtime
                .identity()
                .mitm_saved_response("saved")
                .expect("saved")
                .expect("exists")
                .profile_id,
            "beta"
        );
        update_saved_response(
            State(fixture.state.clone()),
            Path("saved".to_owned()),
            Json(saved_input("saved", "unknown", b"body")),
        )
        .await
        .expect_err("unknown profile");
        assert_eq!(
            fixture
                .state
                .runtime
                .identity()
                .mitm_saved_response("saved")
                .expect("saved")
                .expect("exists")
                .profile_id,
            "beta"
        );

        let referenced = fixture
            .state
            .runtime
            .identity()
            .mitm_saved_response("saved")
            .expect("saved")
            .expect("exists");
        commit_config_scoped(
            fixture.state.clone(),
            None,
            "test_reference_saved",
            move |config| {
                config.mitigation.profiles[1]
                    .saved_responses
                    .push(exact_saved_response_rule(&referenced));
                Ok(())
            },
        )
        .await
        .expect("reference saved response");
        update_saved_response(
            State(fixture.state.clone()),
            Path("saved".to_owned()),
            Json(saved_input("saved", "alpha", b"body")),
        )
        .await
        .expect_err("referenced move");
        assert_eq!(
            fixture
                .state
                .runtime
                .identity()
                .mitm_saved_response("saved")
                .expect("saved")
                .expect("exists")
                .profile_id,
            "beta"
        );

        commit_config_scoped(fixture.state.clone(), None, "test_saved_quota", |config| {
            config.mitigation.retention.saved_response_max_count = 1;
            Ok(())
        })
        .await
        .expect("set count quota");
        create_saved_response(
            State(fixture.state.clone()),
            Json(saved_input("second", "alpha", b"second")),
        )
        .await
        .expect_err("non-destructive quota");
        assert!(
            fixture
                .state
                .runtime
                .identity()
                .mitm_saved_response("saved")
                .expect("saved")
                .is_some()
        );
        assert!(
            fixture
                .state
                .runtime
                .identity()
                .mitm_saved_response("second")
                .expect("second")
                .is_none()
        );
        fixture.shutdown().await;
    }

    #[tokio::test]
    async fn exports_real_encrypted_records_as_jsonl_har_and_raw_pcap() {
        let (identity, flow, directory) = seeded_store();
        let jsonl = export(Arc::clone(&identity), "jsonl").await;
        let records = jsonl
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice::<Value>(line).expect("JSONL record"))
            .collect::<Vec<_>>();
        assert!(
            records
                .iter()
                .any(|record| record["type"] == "flow" && record["flow"]["id"] == flow.id)
        );
        assert!(
            records
                .iter()
                .any(|record| record["type"] == "body" && record["truncated"] == true)
        );
        assert!(
            records
                .iter()
                .any(|record| record["type"] == "packet" && record["base64"] == "RXBhY2tldA==")
        );

        let har = export(Arc::clone(&identity), "har").await;
        let har: Value = serde_json::from_slice(&har).expect("valid HAR");
        let entry = &har["log"]["entries"][0];
        assert_eq!(entry["request"]["method"], "POST");
        assert_eq!(entry["response"]["status"], 201);
        assert_eq!(entry["response"]["content"]["encoding"], "base64");
        assert_eq!(entry["response"]["content"]["_truncated"], true);
        assert_eq!(
            har["log"]["entries"].as_array().expect("HAR entries").len(),
            2
        );
        assert_eq!(har["log"]["entries"][1]["response"]["status"], 202);
        assert!(
            entry["startedDateTime"]
                .as_str()
                .is_some_and(|value| value.ends_with('Z') && value.contains('T'))
        );
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");

        let detail = flow_value(&identity, &flow, false).expect("flow detail");
        assert_eq!(
            detail["request_message"]["original"]["headers"][0]["name"],
            "x-original"
        );
        assert_eq!(
            detail["request_message"]["forwarded"]["headers"][0]["name"],
            "content-type"
        );
        let stream = load_content(
            &identity,
            &flow.id,
            &ContentQuery {
                part: "stream".to_owned(),
                variant: "original".to_owned(),
                format: "raw".to_owned(),
                sequence: Some(5),
                kind: Some("stream_chunk".to_owned()),
            },
        )
        .expect("stream content");
        assert_eq!(stream.data, b"stream");
        assert!(
            load_content(
                &identity,
                &flow.id,
                &ContentQuery {
                    part: "websocket".to_owned(),
                    variant: "forwarded".to_owned(),
                    format: "raw".to_owned(),
                    sequence: Some(99),
                    kind: None,
                }
            )
            .is_err()
        );

        let pcap = export(Arc::clone(&identity), "pcap").await;
        assert_eq!(&pcap[..4], &[0xd4, 0xc3, 0xb2, 0xa1]);
        assert_eq!(
            u32::from_le_bytes(pcap[20..24].try_into().expect("link type")),
            101
        );
        assert!(pcap.ends_with(b"\x45packet"));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn admin_role_and_strict_same_origin_are_enforced() {
        for role in [Role::Viewer, Role::ProxyUser] {
            let session = AuthSession {
                username: "test".to_owned(),
                role,
            };
            assert_eq!(
                require_mitm_admin(&session)
                    .expect_err("role must be rejected")
                    .0,
                StatusCode::FORBIDDEN
            );
        }
        let admin = AuthSession {
            username: "admin".to_owned(),
            role: Role::Admin,
        };
        assert!(require_mitm_admin(&admin).is_ok());

        let validate = |headers: HeaderMap, secure_transport: bool| {
            let mut request = axum::extract::Request::builder()
                .method(Method::POST)
                .uri("/api/v1/mitm/ca/generate")
                .body(Body::empty())
                .expect("request");
            *request.headers_mut() = headers;
            require_same_origin(&request, secure_transport)
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            HeaderValue::from_static("gateway.example:8443"),
        );
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://gateway.example:8443"),
        );
        assert!(validate(headers.clone(), true).is_ok());
        assert!(validate(headers.clone(), false).is_err());
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://attacker.example"),
        );
        assert_eq!(
            validate(headers.clone(), true).expect_err("cross origin").0,
            StatusCode::FORBIDDEN
        );
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        assert!(is_websocket_upgrade(&headers));
        assert!(!is_websocket_upgrade(&HeaderMap::new()));
        headers.remove(header::ORIGIN);
        assert!(validate(headers, true).is_err());
    }

    #[test]
    fn http2_authority_is_accepted_only_for_the_matching_origin() {
        let mut request = axum::extract::Request::builder()
            .method(Method::POST)
            .version(axum::http::Version::HTTP_2)
            .uri("https://gateway.example:8443/api/v1/mitm/ca/generate")
            .header(header::ORIGIN, "https://gateway.example:8443")
            .body(Body::empty())
            .expect("HTTP/2 request without Host");
        assert!(require_same_origin(&request, true).is_ok());
        assert!(require_same_origin(&request, false).is_err());
        request.headers_mut().insert(
            header::ORIGIN,
            HeaderValue::from_static("https://attacker.example"),
        );
        assert_eq!(
            require_same_origin(&request, true)
                .expect_err("cross-origin HTTP/2 request")
                .0,
            StatusCode::FORBIDDEN
        );
        request.headers_mut().insert(
            header::ORIGIN,
            HeaderValue::from_static("https://gateway.example:8443"),
        );
        *request.version_mut() = axum::http::Version::HTTP_11;
        assert!(require_same_origin(&request, true).is_err());
        *request.version_mut() = axum::http::Version::HTTP_2;
        request.headers_mut().insert(
            header::HOST,
            HeaderValue::from_static("gateway.example:8443"),
        );
        *request.uri_mut() = "https://attacker.example/api/v1/mitm/ca/generate"
            .parse()
            .expect("mismatched authority");
        assert!(require_same_origin(&request, true).is_err());
    }

    #[test]
    fn revision_and_extended_filters_cover_sensitive_config_changes() {
        let mut config: usque_gateway_core::Config =
            serde_yaml::from_str(include_str!("../../../../config.example.yaml"))
                .expect("template config");
        let original = config_revision(&config);
        config.mitigation.capture.redact_sensitive = !config.mitigation.capture.redact_sensitive;
        assert_ne!(config_revision(&config), original);

        let mut flow = MitmFlowRecord::new("filtered", "profile", now());
        flow.status = Some(404);
        flow.source_mac = Some("aa:bb:cc:dd:ee:ff".to_owned());
        let filters = FlowFilters {
            status: Some("4xx".to_owned()),
            device: Some("dd:ee".to_owned()),
            ..FlowFilters::default()
        };
        assert!(extended_filter_match(&flow, &filters));
        flow.error = None;
        assert!(!extended_filter_match(
            &flow,
            &FlowFilters {
                status: Some("failed".to_owned()),
                ..FlowFilters::default()
            }
        ));
        flow.error = Some("failed".to_owned());
        assert!(extended_filter_match(
            &flow,
            &FlowFilters {
                status: Some("failed".to_owned()),
                ..FlowFilters::default()
            }
        ));
    }

    #[test]
    fn host_filters_and_redacted_intercept_edits_preserve_semantics() {
        let mut flow = MitmFlowRecord::new("host-only", "profile", now());
        flow.host = Some("example.com".to_owned());
        let filters = FlowFilters {
            url: Some("example.com".to_owned()),
            ..FlowFilters::default()
        };
        let query = filters.query(None).expect("query");
        assert!(query.host.is_none());
        assert!(query.url_contains.is_none());
        assert!(extended_filter_match(&flow, &filters));

        let original = vec![
            MitmHeader {
                name: "authorization".to_owned(),
                value: "secret".to_owned(),
            },
            MitmHeader {
                name: "x-test".to_owned(),
                value: "old".to_owned(),
            },
        ];
        let redacted = redact_pending_headers(&original);
        assert_eq!(redacted[0].value, REDACTED_HEADER);
        assert_eq!(redacted[1].value, "old");
        let edit = parse_intercept_edit(
            InterceptEdits {
                headers: Some(serde_json::to_value(redacted).expect("headers")),
                ..InterceptEdits::default()
            },
            &original,
        )
        .expect("unchanged redacted edit");
        let headers = edit.headers.expect("headers");
        assert_eq!(headers[0].value, "secret");
        assert_eq!(headers[1].value, "old");
    }

    #[test]
    fn assigned_profiles_cannot_be_deleted() {
        let mut config: usque_gateway_core::Config =
            serde_yaml::from_str(include_str!("../../../../config.example.yaml"))
                .expect("template config");
        config.ingress.listeners[0].mitm_profile = Some("assigned".to_owned());
        assert!(profile_in_use(&config, "assigned"));
        config.ingress.listeners[0].mitm_profile = None;
        config.mitigation.transparent.default_profile = Some("assigned".to_owned());
        assert!(profile_in_use(&config, "assigned"));
        config.mitigation.transparent.default_profile = None;
        assert!(!profile_in_use(&config, "assigned"));
    }
}
