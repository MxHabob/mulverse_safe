pub mod desktop_defense_routes;
pub mod entitlement_routes;
pub mod health_routes;
pub mod license_routes;
pub mod mobile_shield_routes;

use axum::Router;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .merge(entitlement_routes::router())
        .merge(license_routes::router())
        .merge(desktop_defense_routes::router())
        .merge(mobile_shield_routes::router())
}
