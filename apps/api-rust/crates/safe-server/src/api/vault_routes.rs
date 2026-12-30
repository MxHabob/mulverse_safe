use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use chrono::{DateTime, Utc};
use safe_infra::repositories::VaultItemRecord;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::auth_routes::{extract_claims, map_repo_error};
use crate::state::AppState;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct VaultItemDto {
    pub id: String,
    pub kind: String,
    pub ciphertext: String,
    pub nonce: String,
    pub version: i64,
    pub deleted: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Deserialize, ToSchema)]
pub struct VaultSyncRequest {
    pub items: Vec<VaultItemDto>,
    #[serde(default)]
    pub expected_epoch: Option<u64>,
}

#[derive(Serialize, ToSchema)]
pub struct VaultSyncResponse {
    pub server_epoch: u64,
    pub items: Vec<VaultItemDto>,
}

#[utoipa::path(
    post,
    path = "/api/v1/vault/sync",
    request_body = VaultSyncRequest,
    responses(
        (status = 200, description = "Zero-knowledge encrypted vault items", body = VaultSyncResponse),
        (status = 401, description = "Unauthorized"),
        (status = 409, description = "Multi-device epoch or version conflict")
    )
)]
pub async fn sync_vault(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<VaultSyncRequest>,
) -> Result<Json<VaultSyncResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let incoming: Vec<VaultItemRecord> = payload
        .items
        .into_iter()
        .map(|i| VaultItemRecord {
            id: i.id,
            kind: i.kind,
            ciphertext: i.ciphertext,
            nonce: i.nonce,
            version: i.version,
            deleted: i.deleted,
            updated_at: i.updated_at,
        })
        .collect();

    let synced = state
        .vault
        .sync_vault_checked(claims.sub, claims.org_id, payload.expected_epoch, incoming)
        .await
        .map_err(map_repo_error)?;

    Ok(Json(VaultSyncResponse {
        server_epoch: synced.server_epoch,
        items: synced
            .items
            .into_iter()
            .map(|i| VaultItemDto {
                id: i.id,
                kind: i.kind,
                ciphertext: i.ciphertext,
                nonce: i.nonce,
                version: i.version,
                deleted: i.deleted,
                updated_at: i.updated_at,
            })
            .collect(),
    }))
}

pub fn router() -> Router<AppState> {
    Router::new().route("/vault/sync", post(sync_vault))
}
