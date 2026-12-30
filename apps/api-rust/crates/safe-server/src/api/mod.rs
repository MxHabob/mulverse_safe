pub mod auth_routes;
pub mod desktop_defense_routes;
pub mod entitlement_routes;
pub mod health_routes;
pub mod legacy_routes;
pub mod license_routes;
pub mod mobile_shield_routes;
pub mod vault_routes;

use crate::state::AppState;
use axum::Router;

pub fn router() -> Router<AppState> {
    Router::new()
        .merge(auth_routes::router())
        .merge(vault_routes::router())
        .merge(legacy_routes::router())
        .merge(entitlement_routes::router())
        .merge(license_routes::router())
        .merge(desktop_defense_routes::router())
        .merge(mobile_shield_routes::router())
}
