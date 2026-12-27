use axum::{Json, extract::State};

use crate::server::WebState;

pub async fn stats(
    State(state): State<WebState>,
) -> Json<usque_gateway_dns::server::DnsStatsSnapshot> {
    Json(
        state
            .runtime
            .dns()
            .await
            .map(|dns| dns.stats())
            .unwrap_or_default(),
    )
}
