//! Web server, REST API and dashboard for Illuin.

pub mod api;
pub mod dashboard;
pub mod health;

use axum::Router;
use illuin_storage::Storage;
use std::sync::Arc;

/// Application state shared across handlers.
#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<dyn Storage>,
    pub admin_token: Option<String>,
}

/// Build the full application router.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .merge(health::routes())
        .merge(api::routes(state.clone()))
        .merge(dashboard::routes(state))
}
