//! Embedded zero-CDN Web UI asset routes served directly from the `pathfinder-server` binary.
//!
//! All HTML, CSS, SVG, and Vanilla ES Modules are compiled into the binary via `include_str!`
//! so local desktop, Start9, Umbrel, Tor `.onion`, and public subdomain deployments require
//! zero Node/npm build steps and zero external network requests.

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::state::AppState;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const FAVICON_SVG: &str = include_str!("../ui/favicon.svg");
const STYLES_CSS: &str = include_str!("../ui/styles.css");
const API_JS: &str = include_str!("../ui/api.js");
const SAMPLES_JS: &str = include_str!("../ui/samples.js");
const AUDIT_JS: &str = include_str!("../ui/audit.js");
const TRACE_JS: &str = include_str!("../ui/trace.js");
const PSBT_PLAN_JS: &str = include_str!("../ui/psbt_plan.js");
const APP_JS: &str = include_str!("../ui/app.js");

/// Exact allowlist of embedded static Web UI paths.
pub(crate) fn is_static_ui_path(path: &str) -> bool {
    matches!(
        path,
        "/" | "/favicon.svg"
            | "/assets/styles.css"
            | "/assets/api.js"
            | "/assets/samples.js"
            | "/assets/audit.js"
            | "/assets/trace.js"
            | "/assets/psbt_plan.js"
            | "/assets/app.js"
    )
}

/// Mount the embedded static Web UI routes (`/` and `/assets/*`).
pub(crate) fn ui_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/",
            get(|| async { static_asset("text/html; charset=utf-8", INDEX_HTML) }),
        )
        .route(
            "/favicon.svg",
            get(|| async { static_asset("image/svg+xml", FAVICON_SVG) }),
        )
        .route(
            "/assets/styles.css",
            get(|| async { static_asset("text/css; charset=utf-8", STYLES_CSS) }),
        )
        .route(
            "/assets/api.js",
            get(|| async { static_asset("text/javascript; charset=utf-8", API_JS) }),
        )
        .route(
            "/assets/samples.js",
            get(|| async { static_asset("text/javascript; charset=utf-8", SAMPLES_JS) }),
        )
        .route(
            "/assets/audit.js",
            get(|| async { static_asset("text/javascript; charset=utf-8", AUDIT_JS) }),
        )
        .route(
            "/assets/trace.js",
            get(|| async { static_asset("text/javascript; charset=utf-8", TRACE_JS) }),
        )
        .route(
            "/assets/psbt_plan.js",
            get(|| async { static_asset("text/javascript; charset=utf-8", PSBT_PLAN_JS) }),
        )
        .route(
            "/assets/app.js",
            get(|| async { static_asset("text/javascript; charset=utf-8", APP_JS) }),
        )
}

fn static_asset(content_type: &'static str, body: &'static str) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}
