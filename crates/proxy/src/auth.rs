use subtle::ConstantTimeEq;
use usque_gateway_core::config::{ListenerConfig, ProxyAuthConfig};

use crate::GatewayRouter;

pub fn authenticate(
    router: &GatewayRouter,
    config: &ListenerConfig,
    username: &str,
    password: &str,
) -> bool {
    if config
        .proxy_auth_enabled
        .unwrap_or(config.auth.is_some() || !config.local_users.is_empty())
    {
        if let Some(auth) = &config.auth
            && authenticate_local(auth, username, password)
        {
            return true;
        }
        if config
            .local_users
            .iter()
            .any(|auth| authenticate_local(auth, username, password))
        {
            return true;
        }
    }
    config.allow_configured_users
        && router
            .authenticate_configured_user(username, password, &config.allowed_users)
            .ok()
            .flatten()
            .is_some()
}

pub async fn authenticate_async(
    router: GatewayRouter,
    config: ListenerConfig,
    username: String,
    password: String,
) -> bool {
    tokio::task::spawn_blocking(move || authenticate(&router, &config, &username, &password))
        .await
        .unwrap_or(false)
}

fn authenticate_local(auth: &ProxyAuthConfig, username: &str, password: &str) -> bool {
    let Ok(expected) = auth.password.resolve() else {
        return false;
    };
    let valid_username = username.as_bytes().ct_eq(auth.username.as_bytes());
    let valid_password = password.as_bytes().ct_eq(expected.as_bytes());
    bool::from(valid_username & valid_password)
}
