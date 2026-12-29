use serde::Serialize;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum DomainError {
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Validation failed: {0}")]
    Validation(String),
    #[error("Conflict: {0}")]
    Conflict(String),
    #[error("Business rule violation: {0}")]
    BusinessRule(String),
    #[error("Authentication failed")]
    AuthenticationFailed,
    #[error("Unauthorized: {0}")]
    Unauthorized(String),
    #[error("{message}")]
    AuthPolicy {
        code: String,
        message: String,
        status: u16,
        details: Option<serde_json::Value>,
    },
    #[error("Forbidden: {0}")]
    Forbidden(String),
    #[error("Internal error: {0}")]
    Internal(String),
    #[error("Organization already initialized")]
    AlreadyInitialized,
    #[error("Bootstrap failed: {0}")]
    BootstrapFailed(String),
    #[error("Concurrency conflict: {0}")]
    ConcurrencyConflict(String),
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("License required: {0}")]
    LicenseRequired(String),
    #[error("The application key must be claimed before activation")]
    LicenseKeyRequiresClaim,
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorEnvelope {
    pub code: String,
    pub message: String,
}
