//! Public status pages and their authenticated management UI.

use crate::{
    auth::{escape_html, AuthContext},
    dashboard::auth_bar,
    AppState,
};
use axum::{
    body::Bytes,
    extract::{Form, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Extension, Router,
};
use illuin_core::{
    Monitor, MonitorState, StatusPage, StatusPageMonitor, StatusTimeline, StatusTimelineBucketState,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use uuid::Uuid;

const STATUS_THEME_COOKIE: &str = "illuin_status_theme";
const STATUS_THEME_MAX_AGE_SECONDS: u64 = 365 * 24 * 60 * 60;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum StatusTheme {
    Auto,
    Light,
    Dark,
    Oled,
}

impl StatusTheme {
    const ALL: [Self; 4] = [Self::Auto, Self::Light, Self::Dark, Self::Oled];

    fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Light => "light",
            Self::Dark => "dark",
            Self::Oled => "oled",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|theme| theme.as_str() == value)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto (operating system)",
            Self::Light => "Light",
            Self::Dark => "Dark",
            Self::Oled => "OLED (true black)",
        }
    }
}

#[derive(Deserialize)]
struct StatusThemeForm {
    theme: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct StatusPageInput {
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    #[serde(default)]
    pub public: bool,
    #[serde(default)]
    pub monitor_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct StatusPageResponse {
    #[serde(flatten)]
    page: StatusPage,
    monitor_ids: Vec<Uuid>,
}

#[derive(Debug, Serialize)]
struct PublicStatusPage {
    name: String,
    slug: String,
    description: Option<String>,
    theme: StatusTheme,
    monitors: Vec<PublicStatusMonitor>,
}

#[derive(Debug, Serialize)]
struct PublicStatusMonitor {
    name: String,
    state: MonitorState,
    uptime_percent: Option<f64>,
    timeline: StatusTimeline,
}

pub fn public_routes(state: AppState) -> Router {
    Router::new()
        .route("/status/{slug}", get(public_page))
        .route("/status/{slug}/theme", post(set_status_theme))
        .with_state(state)
}

pub fn dashboard_routes(state: AppState) -> Router {
    Router::new()
        .route(
            "/dashboard/status-pages",
            get(dashboard_index).post(dashboard_create),
        )
        .route(
            "/dashboard/status-pages/{id}/edit",
            get(dashboard_edit).post(dashboard_update),
        )
        .route(
            "/dashboard/status-pages/{id}/delete",
            post(dashboard_delete),
        )
        .with_state(state)
}

fn log_storage_error(error: anyhow::Error, operation: &str) -> StatusCode {
    tracing::error!(%error, operation, "Status page storage operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

fn normalized_description(description: Option<String>) -> Option<String> {
    description.and_then(|value| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    })
}

fn page_from_input(
    input: &StatusPageInput,
    id: Uuid,
    created_at: jiff::Timestamp,
) -> Result<StatusPage, StatusCode> {
    let page = StatusPage {
        id,
        name: input.name.trim().to_string(),
        slug: input.slug.trim().to_string(),
        description: normalized_description(input.description.clone()),
        public: input.public,
        created_at,
    };
    page.validate().map_err(|errors| {
        tracing::warn!(?errors, "Status page validation failed");
        StatusCode::BAD_REQUEST
    })?;
    Ok(page)
}

async fn ensure_slug_available(
    state: &AppState,
    slug: &str,
    exclude_id: Option<Uuid>,
) -> Result<(), StatusCode> {
    let existing = state
        .storage
        .get_status_page_by_slug(slug)
        .await
        .map_err(|error| log_storage_error(error, "get_status_page_by_slug"))?;
    if existing.is_some_and(|page| Some(page.id) != exclude_id) {
        return Err(StatusCode::CONFLICT);
    }
    Ok(())
}

async fn build_associations(
    state: &AppState,
    page_id: Uuid,
    monitor_ids: &[Uuid],
) -> Result<Vec<StatusPageMonitor>, StatusCode> {
    let unique_ids = monitor_ids.iter().copied().collect::<HashSet<_>>();
    if unique_ids.len() != monitor_ids.len() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let monitors = state
        .storage
        .list_monitors()
        .await
        .map_err(|error| log_storage_error(error, "list_monitors"))?;
    let existing_ids = monitors
        .iter()
        .map(|monitor| monitor.id)
        .collect::<HashSet<_>>();
    if monitor_ids
        .iter()
        .any(|monitor_id| !existing_ids.contains(monitor_id))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    monitor_ids
        .iter()
        .enumerate()
        .map(|(index, monitor_id)| {
            Ok(StatusPageMonitor {
                status_page_id: page_id,
                monitor_id: *monitor_id,
                display_order: u32::try_from(index).map_err(|_| StatusCode::BAD_REQUEST)?,
            })
        })
        .collect()
}

async fn page_response(
    state: &AppState,
    page: StatusPage,
) -> Result<StatusPageResponse, StatusCode> {
    let associations = state
        .storage
        .list_status_page_monitors(page.id)
        .await
        .map_err(|error| log_storage_error(error, "list_status_page_monitors"))?;
    Ok(StatusPageResponse {
        page,
        monitor_ids: associations
            .into_iter()
            .map(|association| association.monitor_id)
            .collect(),
    })
}

pub(crate) async fn list_pages(state: &AppState) -> Result<Vec<StatusPageResponse>, StatusCode> {
    let pages = state
        .storage
        .list_status_pages()
        .await
        .map_err(|error| log_storage_error(error, "list_status_pages"))?;
    let mut responses = Vec::with_capacity(pages.len());
    for page in pages {
        responses.push(page_response(state, page).await?);
    }
    Ok(responses)
}

pub(crate) async fn load_page(
    state: &AppState,
    id: Uuid,
) -> Result<StatusPageResponse, StatusCode> {
    let page = state
        .storage
        .get_status_page(id)
        .await
        .map_err(|error| log_storage_error(error, "get_status_page"))?
        .ok_or(StatusCode::NOT_FOUND)?;
    page_response(state, page).await
}

pub(crate) async fn create_page(
    state: &AppState,
    input: StatusPageInput,
) -> Result<StatusPageResponse, StatusCode> {
    let page = page_from_input(&input, Uuid::new_v4(), jiff::Timestamp::now())?;
    ensure_slug_available(state, &page.slug, None).await?;
    let associations = build_associations(state, page.id, &input.monitor_ids).await?;
    state
        .storage
        .create_status_page(&page, &associations)
        .await
        .map_err(|error| log_storage_error(error, "create_status_page"))?;
    page_response(state, page).await
}

pub(crate) async fn update_page(
    state: &AppState,
    id: Uuid,
    input: StatusPageInput,
) -> Result<StatusPageResponse, StatusCode> {
    let existing = state
        .storage
        .get_status_page(id)
        .await
        .map_err(|error| log_storage_error(error, "get_status_page"))?
        .ok_or(StatusCode::NOT_FOUND)?;
    let page = page_from_input(&input, existing.id, existing.created_at)?;
    ensure_slug_available(state, &page.slug, Some(id)).await?;
    let associations = build_associations(state, page.id, &input.monitor_ids).await?;
    state
        .storage
        .update_status_page(&page, &associations)
        .await
        .map_err(|error| log_storage_error(error, "update_status_page"))?;
    page_response(state, page).await
}

pub(crate) async fn delete_page(state: &AppState, id: Uuid) -> Result<(), StatusCode> {
    state
        .storage
        .get_status_page(id)
        .await
        .map_err(|error| log_storage_error(error, "get_status_page"))?
        .ok_or(StatusCode::NOT_FOUND)?;
    state
        .storage
        .delete_status_page(id)
        .await
        .map_err(|error| log_storage_error(error, "delete_status_page"))
}

async fn build_public_page(
    state: &AppState,
    slug: &str,
    theme: StatusTheme,
) -> Result<Option<PublicStatusPage>, StatusCode> {
    let page = state
        .storage
        .get_status_page_by_slug(slug)
        .await
        .map_err(|error| log_storage_error(error, "get_status_page_by_slug"))?;
    let Some(page) = page.filter(|page| page.public) else {
        return Ok(None);
    };
    let associations = state
        .storage
        .list_status_page_monitors(page.id)
        .await
        .map_err(|error| log_storage_error(error, "list_status_page_monitors"))?;
    let mut monitors = Vec::with_capacity(associations.len());
    let timeline_end = jiff::Timestamp::now();
    for association in associations {
        let Some(monitor) = state
            .storage
            .get_monitor(association.monitor_id)
            .await
            .map_err(|error| log_storage_error(error, "get_monitor"))?
        else {
            continue;
        };
        let current_state = state
            .storage
            .get_monitor_state(monitor.id)
            .await
            .map_err(|error| log_storage_error(error, "get_monitor_state"))?
            .unwrap_or_default();
        let timeline = state
            .storage
            .get_status_timeline(monitor.id, timeline_end)
            .await
            .map_err(|error| log_storage_error(error, "get_status_timeline"))?;
        monitors.push(PublicStatusMonitor {
            name: monitor.name,
            state: current_state,
            uptime_percent: timeline.uptime_percent,
            timeline,
        });
    }
    Ok(Some(PublicStatusPage {
        name: page.name,
        slug: page.slug,
        description: page.description,
        theme,
        monitors,
    }))
}

fn visitor_theme(headers: &HeaderMap) -> StatusTheme {
    headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookies| {
            cookies.split(';').find_map(|cookie| {
                let (name, value) = cookie.trim().split_once('=')?;
                (name == STATUS_THEME_COOKIE)
                    .then(|| StatusTheme::parse(value))
                    .flatten()
            })
        })
        .unwrap_or(StatusTheme::Auto)
}

async fn public_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    match build_public_page(&state, &slug, visitor_theme(&headers)).await {
        Ok(Some(page)) => (
            StatusCode::OK,
            [(header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")],
            Html(render_public_page(&page)),
        )
            .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Html(
                r#"<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Status page not found</title></head><body><main><h1>Status page not found</h1><p>This status page does not exist or is not published.</p></main></body></html>"#,
            ),
        )
            .into_response(),
        Err(status) => status.into_response(),
    }
}

async fn set_status_theme(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Form(form): Form<StatusThemeForm>,
) -> Response {
    let page = state
        .storage
        .get_status_page_by_slug(&slug)
        .await
        .map_err(|error| log_storage_error(error, "get_status_page_by_slug"));
    match page {
        Ok(Some(page)) if page.public => {}
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(status) => return status.into_response(),
    }
    let Some(theme) = StatusTheme::parse(&form.theme) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let secure = if state.auth.secure_cookies {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{STATUS_THEME_COOKIE}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={STATUS_THEME_MAX_AGE_SECONDS}{secure}",
        theme.as_str()
    );
    let mut response = Redirect::to(&format!("/status/{slug}")).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        cookie
            .parse()
            .expect("theme cookie contains valid header characters"),
    );
    response
}

fn overall_status(monitors: &[PublicStatusMonitor]) -> (&'static str, &'static str) {
    if monitors.iter().any(|monitor| monitor.state.is_down()) {
        ("Partial service outage", "outage")
    } else if monitors
        .iter()
        .any(|monitor| monitor.state == MonitorState::Degraded)
    {
        ("Degraded performance", "degraded")
    } else if monitors
        .iter()
        .any(|monitor| monitor.state == MonitorState::Maintenance)
    {
        ("Maintenance in progress", "maintenance")
    } else if monitors.is_empty() {
        ("No monitors published", "neutral")
    } else {
        ("All systems operational", "operational")
    }
}

fn timeline_state(state: StatusTimelineBucketState) -> (&'static str, &'static str) {
    match state {
        StatusTimelineBucketState::Up => ("up", "up"),
        StatusTimelineBucketState::Down => ("down", "down"),
        StatusTimelineBucketState::NoData => ("no-data", "no data"),
    }
}

fn render_timeline(monitor_name: &str, timeline: &StatusTimeline) -> String {
    let bars = timeline
        .buckets
        .iter()
        .map(|bucket| {
            let (class, text) = timeline_state(bucket.state);
            let start = bucket.start.to_string();
            let end = bucket.end.to_string();
            format!(
                "<span class=\"timeline-bucket {}\" data-start=\"{}\" data-end=\"{}\" data-state=\"{}\" title=\"{} to {}: {}\"></span>",
                class,
                escape_html(&start),
                escape_html(&end),
                class,
                escape_html(&start),
                escape_html(&end),
                text,
            )
        })
        .collect::<Vec<_>>()
        .join("");
    let text_buckets = timeline
        .buckets
        .iter()
        .map(|bucket| {
            let (_, text) = timeline_state(bucket.state);
            let start = bucket.start.to_string();
            let end = bucket.end.to_string();
            format!(
                "<li><time datetime=\"{}\">{}</time> to <time datetime=\"{}\">{}</time>: <strong>{}</strong></li>",
                escape_html(&start),
                escape_html(&start),
                escape_html(&end),
                escape_html(&end),
                text,
            )
        })
        .collect::<Vec<_>>()
        .join("");
    let summary = format!(
        "{} up · {} down · {} no data",
        timeline.up_buckets, timeline.down_buckets, timeline.no_data_buckets
    );
    let aria_label = format!("24-hour timeline for {monitor_name}: {summary}");
    format!(
        r#"<div class="monitor-timeline">
  <div class="timeline-meta"><span>90 buckets · 16 minutes each · oldest first</span><span>{}</span></div>
  <div class="timeline-scroll"><div class="timeline" role="img" aria-label="{}">{}</div></div>
  <details class="timeline-details"><summary>Timeline text alternative</summary>
    <p>Each row gives the explicit UTC start and end of one chronological bucket. Public uptime is up buckets divided by up + down buckets; no-data buckets are excluded and the result is rounded to two decimals. No classified buckets means no data.</p>
    <ol class="timeline-text">{}</ol>
  </details>
</div>"#,
        escape_html(&summary),
        escape_html(&aria_label),
        bars,
        text_buckets,
    )
}

fn render_public_monitor(monitor: &PublicStatusMonitor) -> String {
    let state = monitor.state.to_string();
    let (uptime, uptime_label) = monitor.uptime_percent.map_or_else(
        || {
            (
                "No data".to_string(),
                "no retained up/down buckets · last 24 hours",
            )
        },
        |uptime| {
            (
                format!("{uptime:.2}%"),
                "uptime · classified buckets · last 24 hours",
            )
        },
    );
    format!(
        r#"<li class="monitor-row">
  <div><h2>{}</h2><span class="state {}">{}</span></div>
  <p class="uptime"><strong>{}</strong><span>{}</span></p>
  {}
</li>"#,
        escape_html(&monitor.name),
        state,
        escape_html(&state),
        escape_html(&uptime),
        uptime_label,
        render_timeline(&monitor.name, &monitor.timeline),
    )
}

fn render_theme_selector(slug: &str, current: StatusTheme) -> String {
    let options = StatusTheme::ALL
        .into_iter()
        .map(|theme| {
            let selected = if theme == current { " selected" } else { "" };
            format!(
                "<option value=\"{}\"{}>{}</option>",
                theme.as_str(),
                selected,
                theme.label()
            )
        })
        .collect::<Vec<_>>()
        .join("");
    format!(
        r#"<form class="theme-selector" method="post" action="/status/{}/theme">
  <label for="status-theme">Theme</label>
  <select id="status-theme" name="theme">{}</select>
  <button type="submit">Apply</button>
</form>"#,
        escape_html(slug),
        options,
    )
}

fn render_public_page(page: &PublicStatusPage) -> String {
    let (overall_text, overall_class) = overall_status(&page.monitors);
    let description = page
        .description
        .as_ref()
        .map_or_else(String::new, |description| {
            format!("<p class=\"lede\">{}</p>", escape_html(description))
        });
    let monitors = if page.monitors.is_empty() {
        "<p class=\"empty\">No monitors are currently associated with this page.</p>".to_string()
    } else {
        page.monitors
            .iter()
            .map(render_public_monitor)
            .collect::<Vec<_>>()
            .join("")
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en" data-theme="{}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{} · Service status</title>
<style>
:root {{ color-scheme:light; --ink:#102a2d; --paper:#f3f0e7; --accent:#0d6b5c; --on-accent:#ffffff; --line:#c8d2ca; --muted:#526264; --panel:#ffffff; --warning:#a96d14; --up:#217a55; --down:#b83c36; --up-bg:#d8ecdf; --up-ink:#175c3b; --down-bg:#f5dcd8; --down-ink:#8e2f2a; --warning-bg:#f4e8cd; --warning-ink:#77500f; --neutral-bg:#e2e7e2; --timeline-up:#217a55; --timeline-down:#c6534c; --no-data-a:#e2e5e1; --no-data-b:#c8ceca; --focus:#9c4a00; --stripe-warning:#e6a94a; --stripe-down:#c6534c; }}
:root[data-theme="dark"] {{ color-scheme:dark; --ink:#e7efea; --paper:#111a1d; --accent:#6fd3b5; --on-accent:#102a2d; --line:#3c4b4d; --muted:#a8b8b5; --panel:#1b292c; --warning:#e0aa55; --up:#6fd3a5; --down:#ff8f87; --up-bg:#173d32; --up-ink:#a9e7cd; --down-bg:#4a2324; --down-ink:#ffb4ae; --warning-bg:#44351d; --warning-ink:#f0d59d; --neutral-bg:#2b383b; --timeline-up:#6fd3a5; --timeline-down:#ff8f87; --no-data-a:#1d292c; --no-data-b:#415054; --focus:#ffd166; --stripe-warning:#e0aa55; --stripe-down:#ff8f87; }}
:root[data-theme="oled"] {{ color-scheme:dark; --ink:#f2f5f3; --paper:#000000; --accent:#70e1bd; --on-accent:#000000; --line:#2d3b38; --muted:#b5c2bd; --panel:#000000; --warning:#f0bd65; --up:#70e1bd; --down:#ff9a93; --up-bg:#00281d; --up-ink:#a8f0d7; --down-bg:#350000; --down-ink:#ffb3ae; --warning-bg:#302200; --warning-ink:#f5d98e; --neutral-bg:#101010; --timeline-up:#70e1bd; --timeline-down:#ff9a93; --no-data-a:#050505; --no-data-b:#2d3b38; --focus:#ffd166; --stripe-warning:#f0bd65; --stripe-down:#ff9a93; }}
@media (prefers-color-scheme:dark) {{ :root[data-theme="auto"] {{ color-scheme:dark; --ink:#e7efea; --paper:#111a1d; --accent:#6fd3b5; --on-accent:#102a2d; --line:#3c4b4d; --muted:#a8b8b5; --panel:#1b292c; --warning:#e0aa55; --up:#6fd3a5; --down:#ff8f87; --up-bg:#173d32; --up-ink:#a9e7cd; --down-bg:#4a2324; --down-ink:#ffb4ae; --warning-bg:#44351d; --warning-ink:#f0d59d; --neutral-bg:#2b383b; --timeline-up:#6fd3a5; --timeline-down:#ff8f87; --no-data-a:#1d292c; --no-data-b:#415054; --focus:#ffd166; --stripe-warning:#e0aa55; --stripe-down:#ff8f87; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--paper); color:var(--ink); font-family:"Avenir Next","Segoe UI",sans-serif; line-height:1.5; }}
body::before {{ content:""; display:block; height:8px; background:linear-gradient(90deg,var(--accent) 0 65%,var(--stripe-warning) 65% 82%,var(--stripe-down) 82%); }}
a {{ color:var(--accent); }}
a:focus-visible,button:focus-visible,select:focus-visible,summary:focus-visible {{ outline:3px solid var(--focus); outline-offset:4px; }}
main {{ width:min(1080px,calc(100% - 40px)); margin:0 auto; padding:64px 0; }}
header {{ display:grid; grid-template-columns:1.4fr 1fr; gap:48px; align-items:end; padding-bottom:48px; border-bottom:1px solid var(--line); }}
.eyebrow {{ margin:0 0 16px; color:var(--accent); font-size:.75rem; font-weight:800; letter-spacing:.18em; text-transform:uppercase; }}
h1 {{ margin:0; max-width:12ch; font-family:"Iowan Old Style","Palatino Linotype",serif; font-size:clamp(3rem,8vw,6.8rem); font-weight:500; line-height:.92; letter-spacing:-.055em; overflow-wrap:anywhere; }}
.lede {{ max-width:56ch; color:var(--muted); font-size:1.05rem; }}
.overall {{ padding:28px; border:1px solid var(--line); border-radius:2px 28px 2px 2px; background:var(--panel); }}
.overall span {{ display:block; margin-bottom:8px; color:var(--muted); font-size:.75rem; font-weight:700; letter-spacing:.12em; text-transform:uppercase; }}
.overall strong {{ font-size:1.35rem; line-height:1.2; }}
.overall.operational {{ border-left:6px solid var(--up); }} .overall.outage {{ border-left:6px solid var(--down); }}
.overall.degraded,.overall.maintenance {{ border-left:6px solid var(--warning); }}
.theme-selector {{ display:flex; flex-wrap:wrap; align-items:center; gap:12px; margin-top:24px; padding:16px; border:1px solid var(--line); background:var(--panel); }}
.theme-selector label {{ font-size:.8rem; font-weight:800; letter-spacing:.08em; text-transform:uppercase; }}
.theme-selector select {{ padding:8px 32px 8px 10px; border:1px solid var(--line); border-radius:4px; background:var(--paper); color:var(--ink); font:inherit; }}
.theme-selector button {{ padding:8px 14px; border:1px solid var(--accent); border-radius:4px; background:var(--accent); color:var(--on-accent); cursor:pointer; font:inherit; font-weight:750; }}
section {{ padding-top:36px; }}
.section-heading {{ display:flex; justify-content:space-between; gap:16px; align-items:baseline; margin-bottom:16px; }}
.section-heading h2 {{ margin:0; font-size:.8rem; letter-spacing:.14em; text-transform:uppercase; }}
.section-heading span {{ color:var(--muted); font-size:.85rem; }}
ul {{ margin:0; padding:0; list-style:none; border-top:1px solid var(--line); }}
.monitor-row {{ display:grid; grid-template-columns:1fr auto; align-items:center; gap:20px 24px; padding:24px 4px; border-bottom:1px solid var(--line); }}
.monitor-row h2 {{ display:inline; margin:0 16px 0 0; font-size:1.05rem; overflow-wrap:anywhere; }}
.state {{ display:inline-block; padding:3px 9px; border-radius:99px; background:var(--neutral-bg); color:var(--ink); font-size:.7rem; font-weight:800; letter-spacing:.08em; text-transform:uppercase; }}
.state.up {{ background:var(--up-bg); color:var(--up-ink); }} .state.down {{ background:var(--down-bg); color:var(--down-ink); }}
.state.degraded,.state.maintenance {{ background:var(--warning-bg); color:var(--warning-ink); }}
.uptime {{ margin:0; text-align:right; white-space:nowrap; }} .uptime strong {{ display:block; font-size:1.25rem; font-variant-numeric:tabular-nums; }}
.uptime span {{ color:var(--muted); font-size:.75rem; }}
.monitor-timeline {{ grid-column:1/-1; min-width:0; }}
.timeline-meta {{ display:flex; justify-content:space-between; gap:16px; margin-bottom:8px; color:var(--muted); font-size:.72rem; }}
.timeline-scroll {{ overflow-x:auto; padding-bottom:4px; }}
.timeline {{ display:grid; grid-template-columns:repeat(90,minmax(0,1fr)); gap:2px; min-width:720px; height:32px; }}
.timeline-bucket {{ display:block; min-width:0; border-radius:1px; background:var(--timeline-up); }}
.timeline-bucket.down {{ background:var(--timeline-down); }}
.timeline-bucket.no-data {{ background:repeating-linear-gradient(135deg,var(--no-data-a) 0 3px,var(--no-data-b) 3px 5px); }}
.timeline-details {{ margin-top:8px; color:var(--muted); font-size:.75rem; }}
.timeline-details summary {{ width:fit-content; cursor:pointer; color:var(--accent); font-weight:700; }}
.timeline-details p {{ max-width:85ch; }}
.timeline-text {{ max-height:320px; overflow:auto; padding-left:24px; border:0; columns:2; column-gap:32px; font-variant-numeric:tabular-nums; }}
.timeline-text li {{ break-inside:avoid; margin-bottom:4px; }}
.empty {{ padding:32px 0; color:var(--muted); border-bottom:1px solid var(--line); }}
footer {{ display:flex; justify-content:space-between; gap:16px; margin-top:48px; color:var(--muted); font-size:.75rem; }}
code {{ overflow-wrap:anywhere; }}
@media (max-width:700px) {{ main {{ padding:36px 0; }} header {{ grid-template-columns:1fr; gap:28px; }} .monitor-row {{ grid-template-columns:1fr; align-items:start; }} .uptime {{ text-align:left; }} .timeline-meta {{ flex-direction:column; gap:4px; }} .timeline-text {{ columns:1; }} }}
</style>
</head>
<body><main>
<header>
<div><p class="eyebrow">Live service status</p><h1>{}</h1>{}</div>
<div class="overall {}"><span>Current status</span><strong>{}</strong></div>
</header>
{}
<section aria-labelledby="monitors-heading"><div class="section-heading"><h2 id="monitors-heading">Monitored services</h2><span>24-hour uptime</span></div><ul>{}</ul></section>
<footer><span>Powered by Illuin</span><code>/status/{}</code></footer>
</main></body></html>"#,
        page.theme.as_str(),
        escape_html(&page.name),
        escape_html(&page.name),
        description,
        overall_class,
        overall_text,
        render_theme_selector(&page.slug, page.theme),
        monitors,
        escape_html(&page.slug),
    )
}

fn dashboard_layout(title: &str, ctx: &AuthContext, content: &str) -> String {
    format!(
        r#"<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>{} · Illuin</title><style>
:root {{ color-scheme:light; }} * {{ box-sizing:border-box; }} body {{ margin:0; padding:32px; background:#f5f7f8; color:#17242b; font-family:"Avenir Next","Segoe UI",sans-serif; line-height:1.5; }}
main {{ max-width:1040px; margin:auto; }} h1 {{ margin-bottom:8px; }} h2 {{ margin-top:32px; }} a {{ color:#0d6b5c; }}
nav {{ display:flex; gap:20px; margin:20px 0; }} .auth-bar {{ display:flex; justify-content:flex-end; align-items:center; gap:16px; color:#5d6b72; font-size:.9rem; }}
.link-button {{ border:0; background:none; color:#0d6b5c; cursor:pointer; padding:0; text-decoration:underline; }}
.setup-banner {{ margin:16px 0; padding:12px; border:1px solid #d99a35; background:#fff3d6; color:#69460d; }}
.page-list {{ display:grid; gap:12px; padding:0; list-style:none; }} .page-card {{ padding:20px; border:1px solid #d6dee2; border-radius:10px; background:white; }}
.page-card h2 {{ display:inline; margin:0 12px 0 0; font-size:1.15rem; }} .page-card p {{ margin:8px 0; }} .muted {{ color:#64747c; }}
.badge {{ display:inline-block; padding:2px 8px; border-radius:99px; background:#e5ecef; font-size:.75rem; font-weight:700; }} .badge.published {{ background:#d8ecdf; color:#175c3b; }}
form.editor {{ display:grid; gap:16px; max-width:720px; margin-top:20px; padding:24px; border:1px solid #d6dee2; border-radius:10px; background:white; }}
label.field {{ display:grid; gap:6px; font-weight:650; }} input[type=text],textarea {{ width:100%; padding:10px; border:1px solid #b8c5cb; border-radius:6px; font:inherit; }}
textarea {{ min-height:90px; resize:vertical; }} .check {{ display:flex; gap:8px; align-items:center; font-weight:500; }}
.monitor-options {{ display:grid; gap:8px; padding:12px; border:1px solid #d6dee2; border-radius:6px; }} .monitor-option {{ display:flex; gap:8px; align-items:center; }}
button {{ width:fit-content; padding:9px 16px; border:0; border-radius:6px; background:#0d6b5c; color:white; cursor:pointer; font:inherit; font-weight:700; }}
button.danger {{ background:#a43b36; }} .delete-form {{ margin-top:24px; }} .error {{ padding:16px; background:#f5dcd8; color:#8e2f2a; }}
</style></head><body><main><nav><a href="/">Monitors</a><a href="/dashboard/status-pages">Status pages</a></nav>{}<h1>{}</h1>{}</main></body></html>"#,
        escape_html(title),
        auth_bar(ctx),
        escape_html(title),
        content,
    )
}

fn monitor_options(monitors: &[Monitor], selected: &HashSet<Uuid>) -> String {
    if monitors.is_empty() {
        return "<p class=\"muted\">Create a monitor before associating it with a page.</p>"
            .to_string();
    }
    monitors
        .iter()
        .map(|monitor| {
            let checked = if selected.contains(&monitor.id) {
                " checked"
            } else {
                ""
            };
            let group = monitor.group.as_ref().map_or_else(String::new, |group| {
                format!(" <span class=\"muted\">· {}</span>", escape_html(group))
            });
            format!(
                "<label class=\"monitor-option\"><input type=\"checkbox\" name=\"monitor_ids\" value=\"{}\"{}> <span>{}</span>{}</label>",
                monitor.id,
                checked,
                escape_html(&monitor.name),
                group,
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

fn editor_form(action: &str, page: Option<&StatusPageResponse>, monitors: &[Monitor]) -> String {
    let empty = StatusPageResponse {
        page: StatusPage::new(String::new(), String::new(), None, false),
        monitor_ids: Vec::new(),
    };
    let page = page.unwrap_or(&empty);
    let selected = page.monitor_ids.iter().copied().collect::<HashSet<_>>();
    let description = page.page.description.as_deref().unwrap_or("");
    let public_checked = if page.page.public { " checked" } else { "" };
    format!(
        r#"<form class="editor" method="post" action="{}">
<label class="field">Name<input type="text" name="name" value="{}" required maxlength="200"></label>
<label class="field">Slug<input type="text" name="slug" value="{}" required pattern="[a-z0-9]([a-z0-9-]*[a-z0-9])?" maxlength="64"><span class="muted">Lowercase letters, digits, and interior hyphens. Public URL: /status/&lt;slug&gt;</span></label>
<label class="field">Description<textarea name="description">{}</textarea></label>
<fieldset><legend>Monitors (displayed in the order shown below)</legend><div class="monitor-options">{}</div></fieldset>
<label class="check"><input type="checkbox" name="public" value="yes"{}> Published and anonymously readable</label>
<button type="submit">Save status page</button>
</form>"#,
        action,
        escape_html(&page.page.name),
        escape_html(&page.page.slug),
        escape_html(description),
        monitor_options(monitors, &selected),
        public_checked,
    )
}

async fn load_monitors(state: &AppState) -> Result<Vec<Monitor>, StatusCode> {
    state
        .storage
        .list_monitors()
        .await
        .map_err(|error| log_storage_error(error, "list_monitors"))
}

async fn dashboard_index(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let result = async {
        let pages = list_pages(&state).await?;
        let monitors = load_monitors(&state).await?;
        Ok::<_, StatusCode>((pages, monitors))
    }
    .await;
    let (pages, monitors) = match result {
        Ok(value) => value,
        Err(status) => return dashboard_error(status),
    };
    let can_write = ctx.can_write();
    let cards = if pages.is_empty() {
        "<p class=\"muted\">No status pages yet. Create the first one below.</p>".to_string()
    } else {
        format!(
            "<ul class=\"page-list\">{}</ul>",
            pages
                .iter()
                .map(|page| {
                    let publication = if page.page.public {
                        format!(
                            "<span class=\"badge published\">Published</span> <a href=\"/status/{}\">View public page</a>",
                            escape_html(&page.page.slug)
                        )
                    } else {
                        "<span class=\"badge\">Draft</span>".to_string()
                    };
                    let description = page.page.description.as_ref().map_or_else(String::new, |description| {
                        format!("<p>{}</p>", escape_html(description))
                    });
                    let edit_link = if can_write {
                        format!(
                            "<p><a href=\"/dashboard/status-pages/{}/edit\">Edit page</a></p>",
                            page.page.id
                        )
                    } else {
                        String::new()
                    };
                    format!(
                        "<li class=\"page-card\"><h2>{}</h2>{}<p class=\"muted\">/status/{} · {} monitor(s)</p>{}{}</li>",
                        escape_html(&page.page.name),
                        publication,
                        escape_html(&page.page.slug),
                        page.monitor_ids.len(),
                        description,
                        edit_link,
                    )
                })
                .collect::<Vec<_>>()
                .join(""),
        )
    };
    let content = if can_write {
        format!(
            "<p>Publish a curated set of monitor names, current states, and 24-hour uptime percentages.</p>{}<h2>Create status page</h2>{}",
            cards,
            editor_form("/dashboard/status-pages", None, &monitors),
        )
    } else {
        format!(
            "<p>Publish a curated set of monitor names, current states, and 24-hour uptime percentages.</p>{}<p class=\"muted\">Your viewer role is read-only.</p>",
            cards
        )
    };
    (
        StatusCode::OK,
        Html(dashboard_layout("Status pages", &ctx, &content)),
    )
        .into_response()
}

async fn dashboard_edit(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Response {
    let result = async {
        let page = load_page(&state, id).await?;
        let monitors = load_monitors(&state).await?;
        Ok::<_, StatusCode>((page, monitors))
    }
    .await;
    let (page, monitors) = match result {
        Ok(value) => value,
        Err(status) => return dashboard_error(status),
    };
    let action = format!("/dashboard/status-pages/{id}/edit");
    let delete_action = format!("/dashboard/status-pages/{id}/delete");
    let content = format!(
        "{}<form class=\"delete-form\" method=\"post\" action=\"{}\"><button class=\"danger\" type=\"submit\">Delete status page</button></form>",
        editor_form(&action, Some(&page), &monitors),
        delete_action,
    );
    (
        StatusCode::OK,
        Html(dashboard_layout("Edit status page", &ctx, &content)),
    )
        .into_response()
}

fn parse_dashboard_form(body: &Bytes) -> Result<StatusPageInput, StatusCode> {
    let mut name = None;
    let mut slug = None;
    let mut description = None;
    let mut public = false;
    let mut monitor_ids = Vec::new();
    for (key, value) in url::form_urlencoded::parse(body) {
        match key.as_ref() {
            "name" => name = Some(value.into_owned()),
            "slug" => slug = Some(value.into_owned()),
            "description" => description = Some(value.into_owned()),
            "public" => public = true,
            "monitor_ids" => {
                monitor_ids.push(Uuid::parse_str(&value).map_err(|_| StatusCode::BAD_REQUEST)?);
            }
            _ => {}
        }
    }
    Ok(StatusPageInput {
        name: name.ok_or(StatusCode::BAD_REQUEST)?,
        slug: slug.ok_or(StatusCode::BAD_REQUEST)?,
        description,
        public,
        monitor_ids,
    })
}

fn dashboard_error(status: StatusCode) -> Response {
    let message = match status {
        StatusCode::BAD_REQUEST => "Check the page fields and monitor associations.",
        StatusCode::CONFLICT => "That slug is already used by another status page.",
        StatusCode::NOT_FOUND => "The requested status page does not exist.",
        _ => "The status page could not be saved.",
    };
    (
        status,
        Html(format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\"><title>Status page error</title></head><body><main class=\"error\"><h1>Status page error</h1><p>{}</p><p><a href=\"/dashboard/status-pages\">Back to status pages</a></p></main></body></html>",
            escape_html(message)
        )),
    )
        .into_response()
}

async fn dashboard_create(
    State(state): State<AppState>,
    Extension(_ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let input = match parse_dashboard_form(&body) {
        Ok(input) => input,
        Err(status) => return dashboard_error(status),
    };
    match create_page(&state, input).await {
        Ok(_) => Redirect::to("/dashboard/status-pages").into_response(),
        Err(status) => dashboard_error(status),
    }
}

async fn dashboard_update(
    State(state): State<AppState>,
    Extension(_ctx): Extension<AuthContext>,
    Path(id): Path<Uuid>,
    body: Bytes,
) -> Response {
    let input = match parse_dashboard_form(&body) {
        Ok(input) => input,
        Err(status) => return dashboard_error(status),
    };
    match update_page(&state, id, input).await {
        Ok(_) => Redirect::to("/dashboard/status-pages").into_response(),
        Err(status) => dashboard_error(status),
    }
}

async fn dashboard_delete(
    State(state): State<AppState>,
    Extension(_ctx): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Response {
    match delete_page(&state, id).await {
        Ok(()) => Redirect::to("/dashboard/status-pages").into_response(),
        Err(status) => dashboard_error(status),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::{hash_token, SESSION_COOKIE},
        build_router,
        mcp::McpConfig,
        runtime::MonitorRuntime,
    };
    use axum::{
        body::{to_bytes, Body},
        http::{header, Method, Request},
    };
    use illuin_core::{MonitorConfig, MonitorType, User, UserRole};
    use illuin_storage::{SqliteStorage, Storage};
    use serde_json::Value;
    use std::sync::Arc;
    use tower::ServiceExt;

    const ADMIN_TOKEN: &str = "admin-test-token";
    const SESSION_TOKEN: &str = "status-page-test-session";

    async fn test_state() -> (AppState, Arc<SqliteStorage>) {
        let concrete = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        concrete.migrate().await.unwrap();
        let storage: Arc<dyn Storage> = concrete.clone();
        let runtime = Arc::new(MonitorRuntime::new(storage.clone()));
        (
            AppState {
                storage,
                admin_token: Some(ADMIN_TOKEN.to_string()),
                mcp: McpConfig::default(),
                auth: crate::auth::AuthConfig::default(),
                runtime,
            },
            concrete,
        )
    }

    fn monitor(name: &str) -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: name.to_string(),
            monitor_type: MonitorType::Http,
            config: MonitorConfig::Http {
                url: "https://user:url-password@internal.example/secret?token=url-token"
                    .to_string(),
                expected_status: Some(200),
                keyword: Some("internal-keyword".to_string()),
                keyword_inverted: false,
                json_path: Some("$.private".to_string()),
                json_expected: Some("private-value".to_string()),
                follow_redirects: false,
                basic_auth_user: Some("basic-user".to_string()),
                basic_auth_password: Some("basic-password".to_string()),
                headers: vec![(
                    "Authorization".to_string(),
                    "Bearer header-secret".to_string(),
                )],
                version_header: None,
                version_json_path: None,
                expected_version: None,
            },
            interval_seconds: 60,
            timeout_seconds: 30,
            retries: 1,
            enabled: true,
            group: Some("internal-group".to_string()),
            tags: vec!["internal-tag".to_string()],
        }
    }

    async fn create_session(storage: &SqliteStorage) -> String {
        let user = User::new(
            "alice".to_string(),
            "unused-password-hash".to_string(),
            UserRole::Admin,
        );
        storage.create_user(&user).await.unwrap();
        storage
            .create_session(
                &hash_token(SESSION_TOKEN),
                user.id,
                jiff::Timestamp::now() + jiff::Span::new().hours(1),
            )
            .await
            .unwrap();
        format!("{SESSION_COOKIE}={SESSION_TOKEN}")
    }

    fn request(method: Method, uri: &str, body: String, content_type: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap()
    }

    fn authorized(mut request: Request<Body>) -> Request<Body> {
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {ADMIN_TOKEN}").parse().unwrap(),
        );
        request
    }

    fn authenticated(mut request: Request<Body>, cookie: &str) -> Request<Body> {
        request
            .headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        request
    }

    async fn response_body(response: Response) -> String {
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    async fn response_json(response: Response) -> Value {
        serde_json::from_str(&response_body(response).await).unwrap()
    }

    #[tokio::test]
    async fn anonymous_page_is_escaped_and_limited_to_public_fields() {
        let (state, storage) = test_state().await;
        let monitor = monitor("API <script>alert(\"name\")</script> & primary");
        storage.create_monitor(&monitor).await.unwrap();
        storage
            .set_monitor_state(monitor.id, MonitorState::Down)
            .await
            .unwrap();
        let page = StatusPage::new(
            "Status <img src=x onerror=alert(1)>".to_string(),
            "public".to_string(),
            Some("Description <script>alert('description')</script> & details".to_string()),
            true,
        );
        storage
            .create_status_page(
                &page,
                &[StatusPageMonitor {
                    status_page_id: page.id,
                    monitor_id: monitor.id,
                    display_order: 0,
                }],
            )
            .await
            .unwrap();
        let draft = StatusPage::new("Draft".to_string(), "draft".to_string(), None, false);
        storage.create_status_page(&draft, &[]).await.unwrap();

        let public = build_public_page(&state, "public", StatusTheme::Auto)
            .await
            .unwrap()
            .unwrap();
        let public_json = serde_json::to_value(&public).unwrap();
        let monitor_fields = public_json["monitors"][0].as_object().unwrap();
        assert_eq!(monitor_fields.len(), 4);
        assert!(monitor_fields.contains_key("name"));
        assert!(monitor_fields.contains_key("state"));
        assert!(monitor_fields.contains_key("uptime_percent"));
        assert!(monitor_fields.contains_key("timeline"));
        assert_eq!(
            public_json["monitors"][0]["timeline"]["buckets"]
                .as_array()
                .unwrap()
                .len(),
            90
        );

        let app = build_router(state);
        let response = app
            .clone()
            .oneshot(Request::get("/status/public").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let html = response_body(response).await;
        assert!(html.contains("Status &lt;img src=x onerror=alert(1)&gt;"));
        assert!(
            html.contains("API &lt;script&gt;alert(&quot;name&quot;)&lt;/script&gt; &amp; primary")
        );
        assert!(html.contains(
            "Description &lt;script&gt;alert(&#39;description&#39;)&lt;/script&gt; &amp; details"
        ));
        assert!(html.contains("down"));
        assert!(html.contains("last 24 hours"));
        for secret in [
            "internal.example",
            "url-password",
            "url-token",
            "internal-keyword",
            "private-value",
            "basic-user",
            "basic-password",
            "header-secret",
            "internal-group",
            "internal-tag",
            "config_json",
            "headers",
            &monitor.id.to_string(),
        ] {
            assert!(!html.contains(secret), "public HTML leaked {secret}");
            assert!(
                !public_json.to_string().contains(secret),
                "public model leaked {secret}"
            );
        }
        assert!(!html.contains("<script>alert"));
        assert!(!html.contains("<img src=x"));

        for uri in ["/status/draft", "/status/unknown"] {
            let response = app
                .clone()
                .oneshot(Request::get(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            let html = response_body(response).await;
            assert!(html.contains("does not exist or is not published"));
            assert!(!html.contains("Draft"));
        }
    }

    #[test]
    fn timeline_html_has_90_ordered_buckets_accessible_text_and_consistent_summary() {
        let end = "2028-03-01T00:00:00Z".parse().unwrap();
        let mut states = vec![StatusTimelineBucketState::NoData; 90];
        states[0] = StatusTimelineBucketState::Up;
        states[1] = StatusTimelineBucketState::Down;
        let timeline = StatusTimeline::from_bucket_states(end, states).unwrap();
        let page = PublicStatusPage {
            name: "Status <script>alert(1)</script>".to_string(),
            slug: "public".to_string(),
            description: None,
            theme: StatusTheme::Auto,
            monitors: vec![PublicStatusMonitor {
                name: "API <img src=x onerror=alert(1)>".to_string(),
                state: MonitorState::Up,
                uptime_percent: timeline.uptime_percent,
                timeline: timeline.clone(),
            }],
        };

        let html = render_public_page(&page);
        assert_eq!(html.matches("class=\"timeline-bucket").count(), 90);
        assert_eq!(
            html.matches("class=\"timeline-bucket no-data\"").count(),
            88
        );
        assert_eq!(html.matches("<li><time datetime=").count(), 90);
        let starts = html
            .match_indices("data-start=\"")
            .map(|(index, _)| {
                let value = &html[index + "data-start=\"".len()..];
                &value[..value.find('"').unwrap()]
            })
            .collect::<Vec<_>>();
        assert_eq!(starts.len(), 90);
        for (bucket, start) in timeline.buckets.iter().zip(starts) {
            assert_eq!(start, bucket.start.to_string());
        }
        assert!(html.contains("Timeline text alternative"));
        assert!(html.contains("1 up · 1 down · 88 no data"));
        assert!(html.contains("<strong>50.00%</strong>"));
        assert!(html.contains("no-data buckets are excluded"));
        assert!(html.contains("Status &lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("API &lt;img src=x onerror=alert(1)&gt;"));
        assert!(!html.contains("<script>alert"));
        assert!(!html.contains("<img src=x"));
    }

    #[test]
    fn all_theme_attributes_are_embedded_and_external_free() {
        for theme in StatusTheme::ALL {
            let html = render_public_page(&PublicStatusPage {
                name: "Status".to_string(),
                slug: "public".to_string(),
                description: None,
                theme,
                monitors: Vec::new(),
            });
            assert!(html.contains(&format!("data-theme=\"{}\"", theme.as_str())));
            assert!(html.contains(&format!("<option value=\"{}\" selected>", theme.as_str())));
            assert_eq!(html.matches("<option value=").count(), 4);
            assert!(html.contains("@media (prefers-color-scheme:dark)"));
            assert!(html.contains(":root[data-theme=\"dark\"]"));
            assert!(html.contains(":root[data-theme=\"oled\"]"));
            assert!(html.contains("--paper:#000000"));
            assert!(html.contains("--panel:#000000"));
            assert!(html.contains("outline:3px solid var(--focus)"));
            assert!(!html.contains("<script"));
            assert!(!html.contains("<link"));
            assert!(!html.contains("@import"));
            assert!(!html.contains("url("));
            assert!(!html.contains("https://"));
            assert!(!html.contains("http://"));
        }
    }

    #[test]
    fn theme_palettes_meet_text_and_status_contrast_thresholds() {
        fn luminance(hex: &str) -> f64 {
            let channels = [1, 3, 5].map(|index| {
                let value = u8::from_str_radix(&hex[index..index + 2], 16).unwrap() as f64 / 255.0;
                if value <= 0.04045 {
                    value / 12.92
                } else {
                    ((value + 0.055) / 1.055).powf(2.4)
                }
            });
            0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]
        }
        fn contrast(first: &str, second: &str) -> f64 {
            let first = luminance(first);
            let second = luminance(second);
            let (lighter, darker) = if first >= second {
                (first, second)
            } else {
                (second, first)
            };
            (lighter + 0.05) / (darker + 0.05)
        }

        for (ink, paper, muted, accent, on_accent) in [
            ("#102a2d", "#f3f0e7", "#526264", "#0d6b5c", "#ffffff"),
            ("#e7efea", "#111a1d", "#a8b8b5", "#6fd3b5", "#102a2d"),
            ("#f2f5f3", "#000000", "#b5c2bd", "#70e1bd", "#000000"),
        ] {
            assert!(contrast(ink, paper) >= 7.0);
            assert!(contrast(muted, paper) >= 4.5);
            assert!(contrast(accent, paper) >= 4.5);
            assert!(contrast(on_accent, accent) >= 4.5);
        }
        for (foreground, background) in [
            ("#175c3b", "#d8ecdf"),
            ("#8e2f2a", "#f5dcd8"),
            ("#77500f", "#f4e8cd"),
            ("#a9e7cd", "#173d32"),
            ("#ffb4ae", "#4a2324"),
            ("#f0d59d", "#44351d"),
            ("#a8f0d7", "#00281d"),
            ("#ffb3ae", "#350000"),
            ("#f5d98e", "#302200"),
        ] {
            assert!(contrast(foreground, background) >= 4.5);
        }
    }

    #[tokio::test]
    async fn visitor_theme_override_persists_without_authentication() {
        let (mut state, storage) = test_state().await;
        state.auth.secure_cookies = true;
        let page = StatusPage::new("Public".to_string(), "public".to_string(), None, true);
        storage.create_status_page(&page, &[]).await.unwrap();
        let draft = StatusPage::new("Draft".to_string(), "draft".to_string(), None, false);
        storage.create_status_page(&draft, &[]).await.unwrap();
        let app = build_router(state);

        let response = app
            .clone()
            .oneshot(Request::get("/status/public").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("form-action 'self'"));
        assert!(response_body(response)
            .await
            .contains("data-theme=\"auto\""));

        for theme in ["light", "dark", "oled", "auto"] {
            let response = app
                .clone()
                .oneshot(request(
                    Method::POST,
                    "/status/public/theme",
                    format!("theme={theme}"),
                    "application/x-www-form-urlencoded",
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            assert_eq!(response.headers()[header::LOCATION], "/status/public");
            let set_cookie = response.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .to_string();
            assert!(set_cookie.contains(&format!("{STATUS_THEME_COOKIE}={theme}")));
            assert!(set_cookie.contains("Path=/"));
            assert!(set_cookie.contains("HttpOnly"));
            assert!(set_cookie.contains("SameSite=Lax"));
            assert!(set_cookie.contains("Max-Age=31536000"));
            assert!(set_cookie.contains("Secure"));
            let cookie = set_cookie.split(';').next().unwrap().to_string();

            let response = app
                .clone()
                .oneshot(
                    Request::get("/status/public")
                        .header(header::COOKIE, cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let html = response_body(response).await;
            assert!(html.contains(&format!("data-theme=\"{theme}\"")));
            assert!(html.contains(&format!("<option value=\"{theme}\" selected>")));
        }

        let response = app
            .clone()
            .oneshot(request(
                Method::POST,
                "/status/public/theme",
                "theme=blue".to_string(),
                "application/x-www-form-urlencoded",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get(header::SET_COOKIE).is_none());

        for uri in ["/status/draft/theme", "/status/unknown/theme"] {
            let response = app
                .clone()
                .oneshot(request(
                    Method::POST,
                    uri,
                    "theme=dark".to_string(),
                    "application/x-www-form-urlencoded",
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }

        let response = app
            .oneshot(
                Request::get("/status/public")
                    .header(header::COOKIE, "illuin_status_theme=invalid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(response_body(response)
            .await
            .contains("data-theme=\"auto\""));
    }

    #[tokio::test]
    async fn dashboard_crud_reuses_session_authentication() {
        let (state, storage) = test_state().await;
        let monitor = monitor("API & web");
        storage.create_monitor(&monitor).await.unwrap();
        let cookie = create_session(&storage).await;
        let app = build_router(state);

        let response = app
            .clone()
            .oneshot(
                Request::get("/dashboard/status-pages")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/login");

        let create_body = format!(
            "name=Engineering+%26+Operations&slug=engineering&description=Public+%3Cstatus%3E&public=yes&monitor_ids={}",
            monitor.id
        );
        let response = app
            .clone()
            .oneshot(request(
                Method::POST,
                "/dashboard/status-pages",
                create_body,
                "application/x-www-form-urlencoded",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert!(storage.list_status_pages().await.unwrap().is_empty());

        let response = app
            .clone()
            .oneshot(authenticated(
                Request::get("/dashboard/status-pages")
                    .body(Body::empty())
                    .unwrap(),
                &cookie,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response_body(response).await.contains("Create status page"));

        let create_body = format!(
            "name=Engineering+%26+Operations&slug=engineering&description=Public+%3Cstatus%3E&public=yes&monitor_ids={}",
            monitor.id
        );
        let response = app
            .clone()
            .oneshot(authenticated(
                request(
                    Method::POST,
                    "/dashboard/status-pages",
                    create_body,
                    "application/x-www-form-urlencoded",
                ),
                &cookie,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let pages = storage.list_status_pages().await.unwrap();
        assert_eq!(pages.len(), 1);
        assert!(pages[0].public);
        let page_id = pages[0].id;
        assert_eq!(
            storage.list_status_page_monitors(page_id).await.unwrap()[0].monitor_id,
            monitor.id
        );

        let response = app
            .clone()
            .oneshot(authenticated(
                Request::get(format!("/dashboard/status-pages/{page_id}/edit"))
                    .body(Body::empty())
                    .unwrap(),
                &cookie,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let html = response_body(response).await;
        assert!(html.contains("Engineering &amp; Operations"));
        assert!(html.contains("API &amp; web"));
        assert!(html.contains("value=\"engineering\""));
        assert!(html.contains("checked"));

        let response = app
            .clone()
            .oneshot(authenticated(
                request(
                    Method::POST,
                    &format!("/dashboard/status-pages/{page_id}/edit"),
                    "name=Engineering+Updated&slug=engineering&description=Now+a+draft".to_string(),
                    "application/x-www-form-urlencoded",
                ),
                &cookie,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let updated = storage.get_status_page(page_id).await.unwrap().unwrap();
        assert_eq!(updated.name, "Engineering Updated");
        assert!(!updated.public);
        assert!(storage
            .list_status_page_monitors(page_id)
            .await
            .unwrap()
            .is_empty());
        let response = app
            .clone()
            .oneshot(
                Request::get("/status/engineering")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let response = app
            .oneshot(authenticated(
                Request::post(format!("/dashboard/status-pages/{page_id}/delete"))
                    .body(Body::empty())
                    .unwrap(),
                &cookie,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert!(storage.get_status_page(page_id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn rest_crud_matches_dashboard_and_validates_associations() {
        let (state, storage) = test_state().await;
        let monitor = monitor("API");
        storage.create_monitor(&monitor).await.unwrap();
        let app = build_router(state);

        let response = app
            .clone()
            .oneshot(
                Request::get("/api/status-pages")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let create = serde_json::json!({
            "name": "Engineering",
            "slug": "engineering",
            "description": "Public status",
            "public": true,
            "monitor_ids": [monitor.id],
        })
        .to_string();
        let response = app
            .clone()
            .oneshot(authorized(request(
                Method::POST,
                "/api/status-pages",
                create,
                "application/json",
            )))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = response_json(response).await;
        assert_eq!(created["slug"], "engineering");
        assert_eq!(created["public"], true);
        assert_eq!(created["monitor_ids"][0], monitor.id.to_string());
        assert!(created.get("config").is_none());
        let page_id = created["id"].as_str().unwrap().to_string();

        let response = app
            .clone()
            .oneshot(authorized(
                Request::get("/api/status-pages")
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response_json(response).await["pages"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let response = app
            .clone()
            .oneshot(authorized(
                Request::get(format!("/api/status-pages/{page_id}"))
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response_json(response).await["monitor_ids"][0],
            monitor.id.to_string()
        );

        let update = serde_json::json!({
            "name": "Engineering draft",
            "slug": "engineering",
            "description": null,
            "public": false,
            "monitor_ids": [],
        })
        .to_string();
        let response = app
            .clone()
            .oneshot(authorized(request(
                Method::PUT,
                &format!("/api/status-pages/{page_id}"),
                update,
                "application/json",
            )))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let updated = response_json(response).await;
        assert_eq!(updated["name"], "Engineering draft");
        assert_eq!(updated["public"], false);
        assert_eq!(updated["monitor_ids"].as_array().unwrap().len(), 0);

        let invalid = serde_json::json!({
            "name": "Invalid",
            "slug": "invalid",
            "monitor_ids": [Uuid::new_v4()],
        })
        .to_string();
        let response = app
            .clone()
            .oneshot(authorized(request(
                Method::POST,
                "/api/status-pages",
                invalid,
                "application/json",
            )))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(storage.list_status_pages().await.unwrap().len(), 1);

        let duplicate = serde_json::json!({
            "name": "Duplicate",
            "slug": "engineering",
            "monitor_ids": [],
        })
        .to_string();
        let response = app
            .clone()
            .oneshot(authorized(request(
                Method::POST,
                "/api/status-pages",
                duplicate,
                "application/json",
            )))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);

        let response = app
            .clone()
            .oneshot(
                Request::delete(format!("/api/status-pages/{page_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(storage
            .get_status_page(page_id.parse().unwrap())
            .await
            .unwrap()
            .is_some());

        let response = app
            .clone()
            .oneshot(authorized(
                Request::delete(format!("/api/status-pages/{page_id}"))
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = app
            .oneshot(authorized(
                Request::get(format!("/api/status-pages/{page_id}"))
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
