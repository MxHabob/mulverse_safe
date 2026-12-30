pub mod audit_repo;
pub mod auth_repo;
pub mod legacy_repo;
pub mod mobile_repo;
pub mod vault_repo;

pub use audit_repo::AuditRepository;
pub use auth_repo::{
    AccessClaims, AuthRepository, AuthSessionResult, EmailCodeChallengeResult,
    UserOrganizationSummary,
};
pub use legacy_repo::{
    HeirGrantSummaryDto, LegacyClaimPayload, LegacyHeirDto, LegacyHeirInput, LegacyPlanDto,
    LegacyRepository, LegacyUnlockRequestDto,
};
pub use mobile_repo::MobileRepository;
pub use vault_repo::{VaultItemRecord, VaultRepository, VaultSyncResult};

#[derive(Debug)]
pub enum RepoError {
    Conflict(String),
    Unauthorized(String),
    Validation(String),
    NotFound(String),
    Internal(String),
}

impl From<sea_orm::DbErr> for RepoError {
    fn from(err: sea_orm::DbErr) -> Self {
        Self::Internal(err.to_string())
    }
}
