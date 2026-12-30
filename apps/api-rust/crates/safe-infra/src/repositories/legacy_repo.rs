use chrono::{DateTime, Duration, Utc};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::RepoError;
use crate::entities::{legacy_heirs, legacy_plans, legacy_unlock_requests, users};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyHeirInput {
    pub email: String,
    pub name: String,
    pub share_index: i32,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyHeirDto {
    pub id: String,
    pub email: String,
    pub name: String,
    pub share_index: i32,
    pub role: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyUnlockRequestDto {
    pub id: String,
    pub plan_id: String,
    pub heir_email: String,
    pub verification_method: String,
    pub status: String,
    pub owner_was_active: bool,
    pub unlock_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyPlanDto {
    pub id: String,
    pub mode: String,
    pub threshold: i32,
    pub total_shares: i32,
    pub silence_days: i32,
    pub grace_hours: i32,
    pub last_owner_heartbeat_at: DateTime<Utc>,
    pub status: String,
    pub key_version: i32,
    pub manifest_json: Option<String>,
    pub manifest_mqg1: Option<String>,
    pub heirs: Vec<LegacyHeirDto>,
    pub pending_requests: Vec<LegacyUnlockRequestDto>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeirGrantSummaryDto {
    pub plan_id: String,
    pub owner_email: String,
    pub mode: String,
    pub share_index: i32,
    pub role: String,
    pub silence_days: i32,
    pub grace_hours: i32,
    pub owner_silent_days: i64,
    pub latest_request: Option<LegacyUnlockRequestDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyClaimPayload {
    pub plan_id: String,
    pub status: String,
    pub unlock_at: DateTime<Utc>,
    pub owner_was_active: bool,
    pub wrapped_vmk: Option<String>,
    pub wrapped_vmk_nonce: Option<String>,
    pub share_c_ciphertext: Option<String>,
    pub manifest_json: Option<String>,
    pub manifest_mqg1: Option<String>,
}

#[derive(Clone)]
pub struct LegacyRepository {
    db: DatabaseConnection,
}

impl LegacyRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn setup_plan(
        &self,
        owner_user_id: Uuid,
        org_id: Uuid,
        mode: String,
        wrapped_vmk: String,
        wrapped_vmk_nonce: String,
        share_c_ciphertext: Option<String>,
        silence_days: i32,
        grace_hours: i32,
        heirs: Vec<LegacyHeirInput>,
    ) -> Result<LegacyPlanDto, RepoError> {
        self.setup_plan_with_manifest(
            owner_user_id,
            org_id,
            mode,
            wrapped_vmk,
            wrapped_vmk_nonce,
            share_c_ciphertext,
            silence_days,
            grace_hours,
            heirs,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn setup_plan_with_manifest(
        &self,
        owner_user_id: Uuid,
        org_id: Uuid,
        mode: String,
        wrapped_vmk: String,
        wrapped_vmk_nonce: String,
        share_c_ciphertext: Option<String>,
        silence_days: i32,
        grace_hours: i32,
        heirs: Vec<LegacyHeirInput>,
        manifest_json: Option<String>,
        manifest_mqg1: Option<String>,
    ) -> Result<LegacyPlanDto, RepoError> {
        // Zero-Knowledge 2-of-3 invariant: permanently prohibit `single_digital`
        // and reject any plaintext Shamir share (`MQH1`, `MSPQV-SH1`, `MVL1`).
        safe_crypto::legacy::reject_plaintext_share_on_server(
            &mode,
            share_c_ciphertext.as_deref(),
        )
        .map_err(|e| RepoError::Validation(e.to_string()))?;

        if heirs.is_empty() {
            return Err(RepoError::Validation(
                "At least one heir must be specified".to_string(),
            ));
        }
        if heirs.len() > 3 {
            return Err(RepoError::Validation(
                "2-of-3 legacy plan accepts at most 3 heirs".to_string(),
            ));
        }
        if mode == "dual_heir" && heirs.len() < 2 {
            return Err(RepoError::Validation(
                "dual_heir 2-of-3 plan requires at least two distinct designated heirs".to_string(),
            ));
        }

        // Strict uniqueness and bounds validation on heir emails & Shamir share indices (1..=3).
        let mut seen_emails = std::collections::HashSet::new();
        let mut seen_indices = std::collections::HashSet::new();
        for heir in &heirs {
            let normalized = heir.email.trim().to_lowercase();
            if normalized.is_empty() || !normalized.contains('@') {
                return Err(RepoError::Validation(
                    "Each designated heir must have a valid email address".to_string(),
                ));
            }
            if !seen_emails.insert(normalized) {
                return Err(RepoError::Validation(
                    "Duplicate heir email addresses are prohibited in 2-of-3 quorum".to_string(),
                ));
            }
            if !(1..=3).contains(&heir.share_index) {
                return Err(RepoError::Validation(format!(
                    "Invalid share_index {} (must be in 1..=3)",
                    heir.share_index
                )));
            }
            if !seen_indices.insert(heir.share_index) {
                return Err(RepoError::Validation(format!(
                    "Duplicate share_index {} across heirs",
                    heir.share_index
                )));
            }
        }

        if let Some(ref sig_hex) = manifest_mqg1 {
            let raw = hex::decode(sig_hex.trim()).map_err(|_| {
                RepoError::Validation("manifest_mqg1 must be valid hex".to_string())
            })?;
            if raw.len() < 4 || &raw[0..4] != b"MQG1" {
                return Err(RepoError::Validation(
                    "manifest_mqg1 must be a canonical MQG1 hybrid signature".to_string(),
                ));
            }
        }

        let owner_id_str = owner_user_id.to_string();
        let org_id_str = org_id.to_string();
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let plan_id = Uuid::new_v4().to_string();
        let txn = self.db.begin().await?;

        // Revoke any existing active plan for this owner
        let existing_plans = legacy_plans::Entity::find()
            .filter(legacy_plans::Column::OwnerUserId.eq(&owner_id_str))
            .filter(legacy_plans::Column::Status.eq("active"))
            .all(&txn)
            .await?;

        let mut next_key_version = 1;
        for plan in existing_plans {
            next_key_version = next_key_version.max(plan.key_version + 1);
            let mut active: legacy_plans::ActiveModel = plan.into();
            active.status = Set("revoked".to_string());
            active.updated_at = Set(now_str.clone());
            active.update(&txn).await?;
        }

        legacy_plans::ActiveModel {
            id: Set(plan_id.clone()),
            owner_user_id: Set(owner_id_str),
            organization_id: Set(org_id_str),
            mode: Set(mode.clone()),
            wrapped_vmk: Set(wrapped_vmk),
            wrapped_vmk_nonce: Set(wrapped_vmk_nonce),
            share_c_ciphertext: Set(share_c_ciphertext),
            threshold: Set(2),
            total_shares: Set(3),
            silence_days: Set(silence_days.clamp(7, 365)),
            grace_hours: Set(grace_hours.clamp(12, 336)),
            last_owner_heartbeat_at: Set(now_str.clone()),
            status: Set("active".to_string()),
            key_version: Set(next_key_version),
            manifest_json: Set(manifest_json.clone()),
            manifest_mqg1: Set(manifest_mqg1.clone()),
            created_at: Set(now_str.clone()),
            updated_at: Set(now_str.clone()),
        }
        .insert(&txn)
        .await?;

        let mut saved_heirs = Vec::with_capacity(heirs.len());
        for heir in heirs {
            let normalized_email = heir.email.trim().to_lowercase();
            let heir_id = Uuid::new_v4().to_string();
            let matched_user = users::Entity::find()
                .filter(users::Column::Email.eq(&normalized_email))
                .one(&txn)
                .await?;

            legacy_heirs::ActiveModel {
                id: Set(heir_id.clone()),
                plan_id: Set(plan_id.clone()),
                heir_email: Set(normalized_email.clone()),
                heir_name: Set(heir.name.trim().to_string()),
                heir_user_id: Set(matched_user.map(|u| u.id)),
                share_index: Set(heir.share_index),
                role: Set(heir.role.clone()),
                status: Set("pending".to_string()),
                accepted_at: Set(None),
                created_at: Set(now_str.clone()),
            }
            .insert(&txn)
            .await?;

            saved_heirs.push(LegacyHeirDto {
                id: heir_id,
                email: normalized_email,
                name: heir.name.trim().to_string(),
                share_index: heir.share_index,
                role: heir.role,
                status: "pending".to_string(),
            });
        }

        txn.commit().await?;

        Ok(LegacyPlanDto {
            id: plan_id,
            mode,
            threshold: 2,
            total_shares: 3,
            silence_days: silence_days.clamp(7, 365),
            grace_hours: grace_hours.clamp(12, 336),
            last_owner_heartbeat_at: now,
            status: "active".to_string(),
            key_version: next_key_version,
            manifest_json,
            manifest_mqg1,
            heirs: saved_heirs,
            pending_requests: vec![],
            created_at: now,
        })
    }

    pub async fn get_owner_plan(
        &self,
        owner_user_id: Uuid,
    ) -> Result<Option<LegacyPlanDto>, RepoError> {
        let owner_id_str = owner_user_id.to_string();
        let Some(plan) = legacy_plans::Entity::find()
            .filter(legacy_plans::Column::OwnerUserId.eq(&owner_id_str))
            .filter(legacy_plans::Column::Status.eq("active"))
            .order_by_desc(legacy_plans::Column::CreatedAt)
            .one(&self.db)
            .await?
        else {
            return Ok(None);
        };

        let heirs = legacy_heirs::Entity::find()
            .filter(legacy_heirs::Column::PlanId.eq(&plan.id))
            .all(&self.db)
            .await?;

        let requests = legacy_unlock_requests::Entity::find()
            .filter(legacy_unlock_requests::Column::PlanId.eq(&plan.id))
            .filter(legacy_unlock_requests::Column::Status.eq("pending"))
            .order_by_desc(legacy_unlock_requests::Column::CreatedAt)
            .all(&self.db)
            .await?;

        Ok(Some(LegacyPlanDto {
            id: plan.id,
            mode: plan.mode,
            threshold: plan.threshold,
            total_shares: plan.total_shares,
            silence_days: plan.silence_days,
            grace_hours: plan.grace_hours,
            last_owner_heartbeat_at: parse_ts(&plan.last_owner_heartbeat_at)?,
            status: plan.status,
            key_version: plan.key_version,
            manifest_json: plan.manifest_json,
            manifest_mqg1: plan.manifest_mqg1,
            heirs: heirs
                .into_iter()
                .map(|h| LegacyHeirDto {
                    id: h.id,
                    email: h.heir_email,
                    name: h.heir_name,
                    share_index: h.share_index,
                    role: h.role,
                    status: h.status,
                })
                .collect(),
            pending_requests: requests
                .into_iter()
                .map(map_unlock_request)
                .collect::<Result<Vec<_>, _>>()?,
            created_at: parse_ts(&plan.created_at)?,
        }))
    }

    pub async fn record_heartbeat(&self, owner_user_id: Uuid) -> Result<(), RepoError> {
        let owner_id_str = owner_user_id.to_string();
        let now_str = Utc::now().to_rfc3339();
        let plans = legacy_plans::Entity::find()
            .filter(legacy_plans::Column::OwnerUserId.eq(&owner_id_str))
            .filter(legacy_plans::Column::Status.eq("active"))
            .all(&self.db)
            .await?;

        for plan in plans {
            let mut active: legacy_plans::ActiveModel = plan.into();
            active.last_owner_heartbeat_at = Set(now_str.clone());
            active.updated_at = Set(now_str.clone());
            active.update(&self.db).await?;
        }
        Ok(())
    }

    pub async fn revoke_plan(&self, owner_user_id: Uuid, plan_id: &str) -> Result<(), RepoError> {
        let owner_id_str = owner_user_id.to_string();
        let now_str = Utc::now().to_rfc3339();
        let plan = legacy_plans::Entity::find_by_id(plan_id.to_string())
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("Legacy plan not found".to_string()))?;

        if plan.owner_user_id != owner_id_str {
            return Err(RepoError::Unauthorized(
                "Only the plan owner can revoke it".to_string(),
            ));
        }

        let txn = self.db.begin().await?;
        let mut active: legacy_plans::ActiveModel = plan.into();
        active.status = Set("revoked".to_string());
        active.updated_at = Set(now_str.clone());
        active.update(&txn).await?;

        let pending = legacy_unlock_requests::Entity::find()
            .filter(legacy_unlock_requests::Column::PlanId.eq(plan_id))
            .filter(legacy_unlock_requests::Column::Status.eq("pending"))
            .all(&txn)
            .await?;

        for req in pending {
            let mut active_req: legacy_unlock_requests::ActiveModel = req.into();
            active_req.status = Set("rejected".to_string());
            active_req.resolved_at = Set(Some(now_str.clone()));
            active_req.update(&txn).await?;
        }

        txn.commit().await?;
        Ok(())
    }

    async fn resolve_user_email(&self, user_id: Uuid) -> Result<String, RepoError> {
        let user = users::Entity::find_by_id(user_id.to_string())
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::Unauthorized("User account not found".to_string()))?;
        Ok(user.email.trim().to_lowercase())
    }

    pub async fn list_heir_grants(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<HeirGrantSummaryDto>, RepoError> {
        let normalized = self.resolve_user_email(user_id).await?;
        let heirs = legacy_heirs::Entity::find()
            .filter(legacy_heirs::Column::HeirEmail.eq(&normalized))
            .all(&self.db)
            .await?;

        let now = Utc::now();
        let mut grants = Vec::new();
        for heir in heirs {
            let Some(plan) = legacy_plans::Entity::find_by_id(&heir.plan_id)
                .one(&self.db)
                .await?
            else {
                continue;
            };
            if plan.status != "active" {
                continue;
            }
            let owner = users::Entity::find_by_id(&plan.owner_user_id)
                .one(&self.db)
                .await?;
            let owner_email = owner.map(|u| u.email).unwrap_or_default();
            let last_hb = parse_ts(&plan.last_owner_heartbeat_at)?;
            let silent_days = (now - last_hb).num_days().max(0);

            let latest_req = legacy_unlock_requests::Entity::find()
                .filter(legacy_unlock_requests::Column::PlanId.eq(&plan.id))
                .filter(legacy_unlock_requests::Column::HeirEmail.eq(&normalized))
                .order_by_desc(legacy_unlock_requests::Column::CreatedAt)
                .one(&self.db)
                .await?;

            grants.push(HeirGrantSummaryDto {
                plan_id: plan.id,
                owner_email,
                mode: plan.mode,
                share_index: heir.share_index,
                role: heir.role,
                silence_days: plan.silence_days,
                grace_hours: plan.grace_hours,
                owner_silent_days: silent_days,
                latest_request: latest_req.map(map_unlock_request).transpose()?,
            });
        }

        Ok(grants)
    }

    pub async fn request_unlock(
        &self,
        heir_user_id: Uuid,
        plan_id: &str,
    ) -> Result<LegacyClaimPayload, RepoError> {
        let normalized = self.resolve_user_email(heir_user_id).await?;
        let plan = legacy_plans::Entity::find_by_id(plan_id.to_string())
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("Legacy plan not found".to_string()))?;

        if plan.status != "active" {
            return Err(RepoError::Validation(
                "Legacy plan is not active".to_string(),
            ));
        }

        let _heir = legacy_heirs::Entity::find()
            .filter(legacy_heirs::Column::PlanId.eq(plan_id))
            .filter(legacy_heirs::Column::HeirEmail.eq(&normalized))
            .one(&self.db)
            .await?
            .ok_or_else(|| {
                RepoError::Unauthorized("Not a designated heir for this plan".to_string())
            })?;

        let now = Utc::now();
        let last_hb = parse_ts(&plan.last_owner_heartbeat_at)?;
        let silent_days = (now - last_hb).num_days();
        let owner_was_active = silent_days < i64::from(plan.silence_days);

        let (status, unlock_at, verification_method) = if owner_was_active {
            (
                "pending".to_string(),
                now + Duration::hours(i64::from(plan.grace_hours)),
                "quorum_2of3".to_string(),
            )
        } else {
            (
                "approved".to_string(),
                now,
                "inactivity_silence".to_string(),
            )
        };

        let req_id = Uuid::new_v4().to_string();
        let now_str = now.to_rfc3339();
        legacy_unlock_requests::ActiveModel {
            id: Set(req_id),
            plan_id: Set(plan.id.clone()),
            heir_email: Set(normalized),
            verification_method: Set(verification_method),
            status: Set(status.clone()),
            owner_was_active: Set(if owner_was_active { 1 } else { 0 }),
            unlock_at: Set(unlock_at.to_rfc3339()),
            resolved_at: Set(if owner_was_active {
                None
            } else {
                Some(now_str.clone())
            }),
            created_at: Set(now_str),
        }
        .insert(&self.db)
        .await?;

        Ok(LegacyClaimPayload {
            plan_id: plan.id,
            status: status.clone(),
            unlock_at,
            owner_was_active,
            wrapped_vmk: if status == "approved" {
                Some(plan.wrapped_vmk)
            } else {
                None
            },
            wrapped_vmk_nonce: if status == "approved" {
                Some(plan.wrapped_vmk_nonce)
            } else {
                None
            },
            share_c_ciphertext: if status == "approved" {
                plan.share_c_ciphertext
            } else {
                None
            },
            manifest_json: if status == "approved" {
                plan.manifest_json
            } else {
                None
            },
            manifest_mqg1: if status == "approved" {
                plan.manifest_mqg1
            } else {
                None
            },
        })
    }

    pub async fn reject_unlock(
        &self,
        owner_user_id: Uuid,
        request_id: &str,
    ) -> Result<(), RepoError> {
        let owner_id_str = owner_user_id.to_string();
        let req = legacy_unlock_requests::Entity::find_by_id(request_id.to_string())
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("Unlock request not found".to_string()))?;

        let plan = legacy_plans::Entity::find_by_id(&req.plan_id)
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("Legacy plan not found".to_string()))?;

        if plan.owner_user_id != owner_id_str {
            return Err(RepoError::Unauthorized(
                "Only the owner can reject an unlock request".to_string(),
            ));
        }

        let now_str = Utc::now().to_rfc3339();
        let mut active_req: legacy_unlock_requests::ActiveModel = req.into();
        active_req.status = Set("rejected".to_string());
        active_req.resolved_at = Set(Some(now_str.clone()));
        active_req.update(&self.db).await?;

        let mut active_plan: legacy_plans::ActiveModel = plan.into();
        active_plan.last_owner_heartbeat_at = Set(now_str.clone());
        active_plan.updated_at = Set(now_str);
        active_plan.update(&self.db).await?;

        Ok(())
    }

    pub async fn claim_share(
        &self,
        heir_user_id: Uuid,
        plan_id: &str,
    ) -> Result<LegacyClaimPayload, RepoError> {
        let normalized = self.resolve_user_email(heir_user_id).await?;
        let plan = legacy_plans::Entity::find_by_id(plan_id.to_string())
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("Legacy plan not found".to_string()))?;

        // Security fix: revoked/inactive plans MUST NEVER release wrapped material!
        if plan.status != "active" {
            return Err(RepoError::Unauthorized(
                "Legacy plan is no longer active".to_string(),
            ));
        }

        // Verify caller is still a designated heir on this plan
        let _heir = legacy_heirs::Entity::find()
            .filter(legacy_heirs::Column::PlanId.eq(plan_id))
            .filter(legacy_heirs::Column::HeirEmail.eq(&normalized))
            .one(&self.db)
            .await?
            .ok_or_else(|| {
                RepoError::Unauthorized("Not a designated heir for this plan".to_string())
            })?;

        let req = legacy_unlock_requests::Entity::find()
            .filter(legacy_unlock_requests::Column::PlanId.eq(plan_id))
            .filter(legacy_unlock_requests::Column::HeirEmail.eq(&normalized))
            .order_by_desc(legacy_unlock_requests::Column::CreatedAt)
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("No unlock request found".to_string()))?;

        if req.status == "rejected" {
            return Err(RepoError::Unauthorized(
                "Unlock request was rejected by owner".to_string(),
            ));
        }

        let now = Utc::now();
        let unlock_at = parse_ts(&req.unlock_at)?;
        let grace_elapsed = req.status == "approved" || now >= unlock_at;

        // Enforce 2-of-3 quorum in dual_heir mode before releasing wrapped material
        let quorum_met = if plan.mode == "dual_heir" && req.owner_was_active != 0 {
            let active_reqs = legacy_unlock_requests::Entity::find()
                .filter(legacy_unlock_requests::Column::PlanId.eq(plan_id))
                .filter(legacy_unlock_requests::Column::Status.ne("rejected"))
                .all(&self.db)
                .await?;
            let mut distinct_heirs = std::collections::HashSet::new();
            for r in active_reqs {
                distinct_heirs.insert(r.heir_email.to_lowercase());
            }
            distinct_heirs.len() >= (plan.threshold.max(2) as usize)
        } else {
            true
        };

        let is_ready = grace_elapsed && quorum_met;

        if is_ready && req.status != "approved" {
            let mut active_req: legacy_unlock_requests::ActiveModel = req.into();
            active_req.status = Set("approved".to_string());
            active_req.resolved_at = Set(Some(now.to_rfc3339()));
            active_req.update(&self.db).await?;
        }

        Ok(LegacyClaimPayload {
            plan_id: plan.id,
            status: if is_ready {
                "approved".to_string()
            } else {
                "pending".to_string()
            },
            unlock_at,
            owner_was_active: !is_ready,
            wrapped_vmk: if is_ready {
                Some(plan.wrapped_vmk)
            } else {
                None
            },
            wrapped_vmk_nonce: if is_ready {
                Some(plan.wrapped_vmk_nonce)
            } else {
                None
            },
            share_c_ciphertext: if is_ready {
                plan.share_c_ciphertext
            } else {
                None
            },
            manifest_json: if is_ready {
                plan.manifest_json
            } else {
                None
            },
            manifest_mqg1: if is_ready {
                plan.manifest_mqg1
            } else {
                None
            },
        })
    }
}

fn parse_ts(raw: &str) -> Result<DateTime<Utc>, RepoError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| RepoError::Internal(e.to_string()))
}

fn map_unlock_request(
    req: legacy_unlock_requests::Model,
) -> Result<LegacyUnlockRequestDto, RepoError> {
    Ok(LegacyUnlockRequestDto {
        id: req.id,
        plan_id: req.plan_id,
        heir_email: req.heir_email,
        verification_method: req.verification_method,
        status: req.status,
        owner_was_active: req.owner_was_active != 0,
        unlock_at: parse_ts(&req.unlock_at)?,
        created_at: parse_ts(&req.created_at)?,
    })
}
