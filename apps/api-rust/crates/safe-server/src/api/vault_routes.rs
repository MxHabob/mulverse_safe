use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use safe_crypto::vault_head::{SignedVaultHead, VaultStateHead};
use safe_infra::repositories::{VaultItemRecord, VaultSyncResult};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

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

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct VaultStateHeadDto {
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub vault_id: Uuid,
    #[serde(default)]
    pub device_id: Uuid,
    /// 64-char hex-encoded SHA-256 hash of parent canonical head (all zeros for genesis).
    #[serde(default)]
    pub parent_head_hash_hex: String,
    pub vault_epoch: u64,
    pub key_version: u32,
    pub item_count: u64,
    /// 64-char hex-encoded 32-byte SHA-256 Merkle root over encrypted vault items.
    pub merkle_root_hex: String,
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SignedVaultHeadDto {
    pub head: VaultStateHeadDto,
    /// Hex-encoded `MQG1` hybrid signature (`Ed25519 + ML-DSA-65/87`) over canonical head bytes.
    pub mqg1_signature_hex: String,
}

impl TryFrom<SignedVaultHeadDto> for SignedVaultHead {
    type Error = (StatusCode, Json<serde_json::Value>);

    fn try_from(dto: SignedVaultHeadDto) -> Result<Self, Self::Error> {
        let root_bytes = hex::decode(dto.head.merkle_root_hex.trim()).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid merkle_root_hex" })),
            )
        })?;
        let merkle_root: [u8; 32] = root_bytes.try_into().map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "merkle_root_hex must be 32 bytes" })),
            )
        })?;
        let parent_trimmed = dto.head.parent_head_hash_hex.trim();
        let parent_head_hash: [u8; 32] = if parent_trimmed.is_empty() {
            [0u8; 32]
        } else {
            let parent_bytes = hex::decode(parent_trimmed).map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "invalid parent_head_hash_hex" })),
                )
            })?;
            parent_bytes.try_into().map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "parent_head_hash_hex must be 32 bytes" })),
                )
            })?
        };
        Ok(Self {
            head: VaultStateHead {
                org_id: dto.head.org_id,
                user_id: dto.head.user_id,
                vault_id: dto.head.vault_id,
                device_id: dto.head.device_id,
                parent_head_hash,
                vault_epoch: dto.head.vault_epoch,
                key_version: dto.head.key_version,
                item_count: dto.head.item_count,
                merkle_root,
                updated_at_unix: dto.head.updated_at_unix,
            },
            mqg1_signature_hex: dto.mqg1_signature_hex,
        })
    }
}

impl From<SignedVaultHead> for SignedVaultHeadDto {
    fn from(signed: SignedVaultHead) -> Self {
        Self {
            head: VaultStateHeadDto {
                org_id: signed.head.org_id,
                user_id: signed.head.user_id,
                vault_id: signed.head.vault_id,
                device_id: signed.head.device_id,
                parent_head_hash_hex: hex::encode(signed.head.parent_head_hash),
                vault_epoch: signed.head.vault_epoch,
                key_version: signed.head.key_version,
                item_count: signed.head.item_count,
                merkle_root_hex: hex::encode(signed.head.merkle_root),
                updated_at_unix: signed.head.updated_at_unix,
            },
            mqg1_signature_hex: signed.mqg1_signature_hex,
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct VaultSyncRequest {
    pub items: Vec<VaultItemDto>,
    #[serde(default)]
    pub expected_epoch: Option<u64>,
    #[serde(default)]
    pub signed_vault_head: Option<SignedVaultHeadDto>,
    #[serde(default)]
    pub identity_mqv1_hex: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct VaultSyncResponse {
    pub server_epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_vault_head: Option<SignedVaultHeadDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_mqv1_hex: Option<String>,
    pub items: Vec<VaultItemDto>,
}

#[utoipa::path(
    post,
    path = "/api/v1/vault/sync",
    request_body = VaultSyncRequest,
    responses(
        (status = 200, description = "Zero-knowledge encrypted vault items & signed monotonic vault head", body = VaultSyncResponse),
        (status = 400, description = "Invalid signed vault head"),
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

    let signed_head = payload
        .signed_vault_head
        .map(SignedVaultHead::try_from)
        .transpose()?;

    let synced = state
        .vault
        .sync_vault_with_head(
            claims.sub,
            claims.org_id,
            payload.expected_epoch,
            signed_head,
            payload.identity_mqv1_hex,
            incoming,
        )
        .await
        .map_err(map_repo_error)?;

    Ok(Json(map_sync_response(synced)))
}

#[utoipa::path(
    get,
    path = "/api/v1/vault/state",
    responses(
        (status = 200, description = "Read-only encrypted vault state and signed monotonic head", body = VaultSyncResponse),
        (status = 401, description = "Unauthorized")
    )
)]
pub async fn get_vault_state(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<VaultSyncResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let synced = state
        .vault
        .get_vault_state(claims.sub, claims.org_id)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(map_sync_response(synced)))
}

fn map_sync_response(synced: VaultSyncResult) -> VaultSyncResponse {
    VaultSyncResponse {
        server_epoch: synced.server_epoch,
        signed_vault_head: synced.signed_vault_head.map(SignedVaultHeadDto::from),
        identity_mqv1_hex: synced.identity_mqv1_hex,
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
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/vault/sync", post(sync_vault))
        .route("/vault/state", get(get_vault_state))
}
