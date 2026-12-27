use std::{net::SocketAddr, time::Duration};

use axum::{
    Router,
    body::Bytes,
    extract::{ConnectInfo, Query, State},
    http::{StatusCode, header},
    response::Response,
    routing::get,
};
use base64::{
    Engine as _,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use usque_gateway_core::config::DnsHttpListener;

use crate::server::DnsForwarder;

#[derive(Deserialize)]
struct GetQuery {
    dns: String,
}

pub async fn serve(
    config: DnsHttpListener,
    forwarder: DnsForwarder,
    cancellation: CancellationToken,
) -> Result<(), anyhow::Error> {
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(
        config.certificate_path,
        config.private_key_path,
    )
    .await?;
    let app = Router::new()
        .route("/dns-query", get(handle_get).post(handle_post))
        .layer(axum::extract::DefaultBodyLimit::max(
            forwarder.max_message_bytes(),
        ))
        .with_state(forwarder);
    let handle = axum_server::Handle::new();
    let shutdown = handle.clone();
    tokio::spawn(async move {
        cancellation.cancelled().await;
        shutdown.graceful_shutdown(Some(Duration::from_secs(5)));
    });
    axum_server::bind_rustls(config.address, tls)
        .handle(handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}

async fn handle_get(
    State(forwarder): State<DnsForwarder>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    Query(query): Query<GetQuery>,
) -> Response {
    let decoded = URL_SAFE_NO_PAD
        .decode(query.dns.as_bytes())
        .or_else(|_| URL_SAFE.decode(query.dns.as_bytes()));
    match decoded {
        Ok(message) => respond(forwarder, Bytes::from(message), client).await,
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

async fn handle_post(
    State(forwarder): State<DnsForwarder>,
    ConnectInfo(client): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    respond(forwarder, body, client).await
}

async fn respond(forwarder: DnsForwarder, query: Bytes, client: SocketAddr) -> Response {
    match forwarder.query(query, client).await {
        Ok(response) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/dns-message")],
            response,
        )
            .into_response(),
        Err(error) => {
            tracing::debug!(%client, %error, "DoH query failed");
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

use axum::response::IntoResponse;
