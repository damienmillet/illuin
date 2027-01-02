//! Server-rendered dashboard.

use crate::auth::{escape_html, AuthContext};
use crate::i18n::text;
use crate::monitor_dashboard::{
    confirm_delete_monitor, create_monitor, delete_monitor, edit_monitor, new_monitor,
    pause_monitor, resume_monitor, run_monitor_check, update_monitor,
};
use crate::AppState;
use axum::{
    extract::{Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Extension, Router,
};
use illuin_core::{
    CheckResult, Monitor, MonitorConfig, MonitorFilter, MonitorState, MonitorStatusFilter,
    MonitorType,
};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

const HTMX_JS: &str = include_str!("../assets/htmx-2.0.4.min.js");
const HTMX_LICENSE: &str = include_str!("../assets/HTMX-LICENSE.txt");

fn tr_html(key: &'static str) -> String {
    escape_html(text(key).as_ref())
}

const DASHBOARD_SCRIPT: &str = r#"
(function () {
  var focusedActionId = null;
  document.body.addEventListener("htmx:beforeRequest", function (event) {
    var region = document.getElementById("monitor-status");
    focusedActionId = event.detail.elt.id === "monitor-status" && region && region.contains(document.activeElement)
      ? document.activeElement.id
      : null;
  });
  document.body.addEventListener("htmx:afterSwap", function (event) {
    if (event.detail.target.id !== "monitor-status" || !focusedActionId) { return; }
    var action = document.getElementById(focusedActionId);
    if (!action && document.activeElement === document.body) {
      document.getElementById("refresh-statuses").focus({ preventScroll: true });
    }
    focusedActionId = null;
  });
  document.body.addEventListener("htmx:afterRequest", function (event) {
    if (event.detail.elt.id !== "refresh-statuses") { return; }
    var feedback = document.getElementById("refresh-feedback");
    feedback.textContent = event.detail.successful
      ? feedback.getAttribute("data-success")
      : feedback.getAttribute("data-error");
  });
}());
"#;

pub fn asset_routes() -> Router {
    Router::new()
        .route("/assets/htmx.min.js", get(htmx_js))
        .route("/assets/htmx.LICENSE.txt", get(htmx_license))
}

async fn htmx_js() -> Response {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        HTMX_JS,
    )
        .into_response()
}

async fn htmx_license() -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        HTMX_LICENSE,
    )
        .into_response()
}

/// Dashboard routes.
pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/monitors", get(monitors_page).post(create_monitor))
        .route("/monitors/status", get(monitor_status))
        .route("/monitors/new", get(new_monitor))
        .route(
            "/monitors/{id}/edit",
            get(edit_monitor).post(update_monitor),
        )
        .route(
            "/monitors/{id}/delete",
            get(confirm_delete_monitor).post(delete_monitor),
        )
        .route("/monitors/{id}/pause", post(pause_monitor))
        .route("/monitors/{id}/resume", post(resume_monitor))
        .route("/monitors/{id}/check", post(run_monitor_check))
        .with_state(state)
}

pub(crate) fn auth_bar(ctx: &AuthContext) -> String {
    match ctx {
        AuthContext::Authenticated(user) => {
            let users_link = if user.role.can_manage_users() {
                format!(
                    r#"<a href="/dashboard/users">{}</a>"#,
                    tr_html("auth.manage_users")
                )
            } else {
                String::new()
            };
            let signed_in_as = tr_html("auth.signed_in_as");
            let sign_out = tr_html("auth.sign_out");
            let username = escape_html(&user.username);
            let role = user.role;
            format!(
                r#"<div class="auth-bar">
            <span>{signed_in_as} <strong>{username}</strong> ({role})</span>
            {users_link}
            <form method="post" action="/logout"><button type="submit" class="link-button">{sign_out}</button></form>
        </div>"#
            )
        }
        AuthContext::SetupMode => {
            let title = tr_html("auth.setup_title");
            let description = tr_html("auth.setup_description");
            let create = tr_html("auth.setup_create");
            let suffix = tr_html("auth.setup_suffix");
            format!(
                r#"<div class="setup-banner" role="alert">
            <strong>{title}</strong> {description}
            {create} <code>illuin user add &lt;username&gt;</code> {suffix}
        </div>"#
            )
        }
    }
}

#[derive(Default, Deserialize)]
struct DashboardQuery {
    q: Option<String>,
    group: Option<String>,
    status: Option<String>,
}

impl DashboardQuery {
    fn filter(&self) -> Result<MonitorFilter, StatusCode> {
        let status = self
            .status
            .as_deref()
            .filter(|status| !status.is_empty())
            .map(|status| MonitorStatusFilter::parse(status).ok_or(StatusCode::BAD_REQUEST))
            .transpose()?;
        let group = self.group.as_deref().and_then(|group| match group {
            "" => None,
            "__ungrouped__" => Some(String::new()),
            group => Some(group.to_string()),
        });
        Ok(MonitorFilter {
            q: self.q.clone(),
            group,
            status,
        })
    }
}

fn query_string(query: &DashboardQuery) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    if let Some(q) = &query.q {
        serializer.append_pair("q", q);
    }
    if let Some(group) = &query.group {
        serializer.append_pair("group", group);
    }
    if let Some(status) = &query.status {
        serializer.append_pair("status", status);
    }
    serializer.finish()
}

fn with_query(path: &str, query: &DashboardQuery) -> String {
    let query = query_string(query);
    if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    }
}

async fn index(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Query(query): Query<DashboardQuery>,
) -> Result<Html<String>, StatusCode> {
    let all_monitors = state
        .storage
        .list_monitors()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let cards = load_cards(&state, &query).await?;
    Ok(Html(render_page(&ctx, &all_monitors, &cards, &query)))
}

async fn monitor_status(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Query(query): Query<DashboardQuery>,
) -> Result<Html<String>, StatusCode> {
    let cards = load_cards(&state, &query).await?;
    Ok(Html(render_status_fragment(
        &cards,
        ctx.can_write(),
        &query,
    )))
}

struct MonitorCard {
    monitor: Monitor,
    state: MonitorState,
    latest_check: Option<CheckResult>,
}

async fn load_cards(
    state: &AppState,
    query: &DashboardQuery,
) -> Result<Vec<MonitorCard>, StatusCode> {
    let monitors = state
        .storage
        .list_monitors_filtered(&query.filter()?)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut cards = Vec::with_capacity(monitors.len());
    for monitor in monitors {
        let monitor_state = state
            .storage
            .get_monitor_state(monitor.id)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .unwrap_or_default();
        let latest_check = state
            .storage
            .get_checks(monitor.id, 1)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .into_iter()
            .next();
        cards.push(MonitorCard {
            monitor,
            state: monitor_state,
            latest_check,
        });
    }
    Ok(cards)
}

fn status(monitor: &Monitor, state: MonitorState) -> (&'static str, Cow<'static, str>) {
    if !monitor.enabled {
        return ("paused", text("dashboard.status.paused"));
    }
    match state {
        MonitorState::Up => ("up", text("dashboard.status.up")),
        MonitorState::Down => ("down", text("dashboard.status.down")),
        MonitorState::Degraded => ("degraded", text("dashboard.status.degraded")),
        MonitorState::Maintenance => ("maintenance", text("dashboard.status.maintenance")),
    }
}

fn monitor_type_name(monitor_type: MonitorType) -> Cow<'static, str> {
    match monitor_type {
        MonitorType::Http => text("dashboard.type.http"),
        MonitorType::Tcp => text("dashboard.type.tcp"),
        MonitorType::Icmp => text("dashboard.type.icmp"),
        MonitorType::Tls => text("dashboard.type.tls"),
        MonitorType::StartTls => text("dashboard.type.starttls"),
        MonitorType::Postgres => text("dashboard.type.postgres"),
        MonitorType::Mysql => text("dashboard.type.mysql"),
        MonitorType::Udp => text("dashboard.type.udp"),
        MonitorType::Grpc => text("dashboard.type.grpc"),
        MonitorType::Ntp => text("dashboard.type.ntp"),
        MonitorType::Dns => text("dashboard.type.dns"),
        MonitorType::Push => text("dashboard.type.push"),
    }
}

fn status_filter_name(status: MonitorStatusFilter) -> Cow<'static, str> {
    match status {
        MonitorStatusFilter::Up => text("dashboard.filter.up"),
        MonitorStatusFilter::Down => text("dashboard.filter.down"),
        MonitorStatusFilter::Degraded => text("dashboard.filter.degraded"),
        MonitorStatusFilter::Maintenance => text("dashboard.filter.maintenance"),
        MonitorStatusFilter::Paused => text("dashboard.filter.paused"),
    }
}

fn render_version(card: &MonitorCard) -> String {
    let MonitorConfig::Http {
        version_header,
        version_json_path,
        expected_version,
        ..
    } = &card.monitor.config
    else {
        return String::new();
    };
    if version_header.is_none() && version_json_path.is_none() {
        return String::new();
    }
    let status = card
        .latest_check
        .as_ref()
        .and_then(|result| result.details.extra.get("service_version_status"))
        .map(String::as_str)
        .unwrap_or("unavailable");
    let state = match status {
        "match" | "mismatch" | "missing" | "empty" | "malformed" | "invalid" => status,
        _ => "unavailable",
    };
    let status_text = match state {
        "match" => tr_html("dashboard.version.match"),
        "mismatch" => tr_html("dashboard.version.mismatch"),
        "missing" => tr_html("dashboard.version.missing"),
        "empty" => tr_html("dashboard.version.empty"),
        "malformed" => tr_html("dashboard.version.malformed"),
        "invalid" => tr_html("dashboard.version.invalid"),
        _ => tr_html("dashboard.version.unavailable"),
    };
    let observed = card
        .latest_check
        .as_ref()
        .and_then(|result| result.details.extra.get("service_version_observed"))
        .map(String::as_str)
        .filter(|value| !value.is_empty())
        .map(escape_html)
        .unwrap_or_else(|| tr_html("dashboard.version.unavailable"));
    let expected = card
        .latest_check
        .as_ref()
        .and_then(|result| result.details.extra.get("service_version_expected"))
        .map(String::as_str)
        .or(expected_version.as_deref())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(escape_html)
        .unwrap_or_else(|| tr_html("dashboard.version.unavailable"));
    let label = tr_html("dashboard.version.observed");
    let expected_label = tr_html("dashboard.version.expected");
    format!(
        "<div class=\"monitor-version\" data-version-state=\"{state}\"><span>{label}: {observed}</span> <span>{expected_label}: {expected}</span> <span>{status_text}</span></div>"
    )
}

fn render_groups(cards: &[MonitorCard], can_write: bool) -> String {
    if cards.is_empty() {
        let empty = tr_html("dashboard.filters.empty");
        let clear = tr_html("dashboard.filters.clear");
        return format!(
            r#"<p class="empty-results">{empty} <a id="clear-filters" href="/">{clear}</a>.</p>"#
        );
    }
    let mut groups = BTreeMap::<String, Vec<&MonitorCard>>::new();
    for card in cards {
        groups
            .entry(card.monitor.group.clone().unwrap_or_default())
            .or_default()
            .push(card);
    }
    groups
        .into_iter()
        .map(|(group, cards)| {
            let heading = if group.is_empty() {
                tr_html("dashboard.filters.ungrouped")
            } else {
                escape_html(&group)
            };
            let cards = cards
                .into_iter()
                .map(|card| {
                    let monitor = &card.monitor;
                    let (class, status_text) = status(monitor, card.state);
                    let status_text = escape_html(status_text.as_ref());
                    let name = escape_html(&monitor.name);
                    let monitor_type = escape_html(monitor_type_name(monitor.monitor_type).as_ref());
                    let tags = escape_html(
                        &monitor
                            .tags
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>()
                            .join(", "),
                    );
                    let latency = tr_html("dashboard.actions.latency");
                    let monitor_id = monitor.id;
                    let actions = if can_write {
                        let edit = tr_html("dashboard.actions.edit");
                        let pause = tr_html("dashboard.actions.pause");
                        let resume = tr_html("dashboard.actions.resume");
                        let run_now = tr_html("dashboard.actions.run_now");
                        let delete = tr_html("dashboard.actions.delete");
                        format!(
                            "<div class=\"monitor-actions\"><a id=\"edit-{0}\" href=\"/monitors/{0}/edit\">{edit}</a><form method=\"post\" action=\"/monitors/{0}/pause\"><button id=\"pause-{0}\" type=\"submit\">{pause}</button></form><form method=\"post\" action=\"/monitors/{0}/resume\"><button id=\"resume-{0}\" type=\"submit\">{resume}</button></form><form method=\"post\" action=\"/monitors/{0}/check\"><button id=\"check-{0}\" type=\"submit\">{run_now}</button></form><a id=\"delete-{0}\" href=\"/monitors/{0}/delete\">{delete}</a></div>",
                            monitor.id
                        )
                    } else {
                        String::new()
                    };
                    let version = render_version(card);
                    format!(
                        r#"<article class="monitor-card {class}">
  <div class="monitor-name">{name}</div>
  <div class="monitor-type">{monitor_type}</div>
  <div class="monitor-tags">{tags}</div>
  {version}
  <span class="status-badge {class}">{status_text}</span>
  <a id="latency-{monitor_id}" href="/monitors/{monitor_id}/latency">{latency}</a>
  {actions}
</article>"#
                    )
                })
                .collect::<Vec<_>>()
                .join("");
            format!(
                "<section class=\"monitor-group\" aria-label=\"{}\"><h2>{}</h2><div class=\"monitor-grid\">{}</div></section>",
                heading, heading, cards
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

fn render_refresh_controls(query: &DashboardQuery) -> String {
    let page_url = escape_html(&with_query("/", query));
    let fragment_url = escape_html(&with_query("/monitors/status", query));
    let description = tr_html("dashboard.refresh.description");
    let link = tr_html("dashboard.refresh.link");
    let success = tr_html("dashboard.refresh.success");
    let error = tr_html("dashboard.refresh.error");
    let noscript = tr_html("dashboard.refresh.noscript");
    format!(
        r##"<div class="refresh-controls">
<p id="refresh-description">{description}</p>
<a id="refresh-statuses" class="button" href="{page_url}" hx-get="{fragment_url}" hx-target="#monitor-status" hx-swap="outerHTML">{link}</a>
<span id="refresh-feedback" class="visually-hidden" role="status" aria-live="polite" aria-atomic="true" data-success="{success}" data-error="{error}"></span>
</div>
<noscript><p>{noscript}</p></noscript>"##
    )
}

fn render_status_fragment(
    cards: &[MonitorCard],
    can_write: bool,
    query: &DashboardQuery,
) -> String {
    let fragment_url = escape_html(&with_query("/monitors/status", query));
    let region_label = tr_html("dashboard.refresh.region_label");
    let groups = render_groups(cards, can_write);
    format!(
        r##"<div id="monitor-status" role="region" aria-label="{region_label}" aria-live="off" aria-describedby="refresh-description" hx-get="{fragment_url}" hx-trigger="every 5s" hx-target="#monitor-status" hx-swap="outerHTML" hx-sync="this:replace">{groups}</div>"##
    )
}

fn render_page(
    ctx: &AuthContext,
    all_monitors: &[Monitor],
    cards: &[MonitorCard],
    query: &DashboardQuery,
) -> String {
    let groups = all_monitors
        .iter()
        .filter_map(|monitor| monitor.group.as_ref())
        .collect::<BTreeSet<_>>();
    let group_options = groups
        .into_iter()
        .map(|group| {
            let selected = if query.group.as_deref() == Some(group.as_str()) {
                " selected"
            } else {
                ""
            };
            format!(
                "<option value=\"{}\"{}>{}</option>",
                escape_html(group),
                selected,
                escape_html(group)
            )
        })
        .collect::<Vec<_>>()
        .join("");
    let ungrouped_selected = if query.group.as_deref() == Some("__ungrouped__") {
        " selected"
    } else {
        ""
    };
    let status_options = MonitorStatusFilter::ALL
        .into_iter()
        .map(|status| {
            let selected = if query.status.as_deref() == Some(status.as_str()) {
                " selected"
            } else {
                ""
            };
            let label = escape_html(status_filter_name(status).as_ref());
            format!(
                "<option value=\"{}\"{}>{}</option>",
                status.as_str(),
                selected,
                label
            )
        })
        .collect::<Vec<_>>()
        .join("");
    let q = escape_html(query.q.as_deref().unwrap_or(""));
    let create_link = if ctx.can_write() {
        let label = tr_html("dashboard.create_monitor");
        format!("<p><a href=\"/monitors/new\">{label}</a></p>")
    } else {
        String::new()
    };
    let auth_bar = auth_bar(ctx);
    let page_title = tr_html("dashboard.page_title");
    let heading = tr_html("dashboard.heading");
    let subtitle = tr_html("dashboard.subtitle");
    let manage_status_pages = tr_html("dashboard.manage_status_pages");
    let search_label = tr_html("dashboard.filters.search");
    let group_label = tr_html("dashboard.filters.group");
    let all_groups = tr_html("dashboard.filters.all_groups");
    let ungrouped = tr_html("dashboard.filters.ungrouped");
    let status_label = tr_html("dashboard.filters.status");
    let all_statuses = tr_html("dashboard.filters.all_statuses");
    let apply_filters = tr_html("dashboard.filters.apply");
    let footer_license = tr_html("dashboard.footer_license");
    let refresh_controls = render_refresh_controls(query);
    let status_fragment = render_status_fragment(cards, ctx.can_write(), query);
    let dashboard_script = DASHBOARD_SCRIPT;
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{page_title}</title><script src="/assets/htmx.min.js" defer></script>
<style>
:root {{
  color-scheme:light;
  --ink:#000000;
  --paper:#ffffff;
  --panel:#ffffff;
  --muted:#667085;
  --accent:#2563eb;
  --on-accent:#ffffff;
  --line:#dddddd;
  --control-border:#767676;
  --focus:#2563eb;
  --neutral-ink:#000000;
  --neutral-bg:#e5e7eb;
  --up-ink:#166534;
  --up-bg:#dcfce7;
  --down-ink:#991b1b;
  --down-bg:#fee2e2;
  --warning-ink:#92400e;
  --warning-bg:#fef3c7;
}}
* {{ box-sizing:border-box; }}
body {{ font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; padding:2rem; max-width:1200px; margin:auto; background:var(--paper); color:var(--ink); }}
a {{ color:var(--accent); }}
:focus-visible {{ outline:3px solid var(--focus); outline-offset:3px; }}
button {{ padding:8px 12px; border:1px solid var(--accent); border-radius:4px; background:var(--accent); color:var(--on-accent); font:inherit; cursor:pointer; }}
.auth-bar {{ display:flex; flex-wrap:wrap; justify-content:flex-end; gap:1rem; color:var(--muted); }}
.link-button {{ border:0; border-radius:0; padding:0; background:none; color:var(--accent); cursor:pointer; text-decoration:underline; }}
.setup-banner {{ border:1px solid var(--warning-ink); background:var(--warning-bg); color:var(--warning-ink); padding:1rem; margin:1rem 0; }}
.filters {{ display:grid; grid-template-columns:2fr 1fr 1fr auto; gap:12px; align-items:end; padding:16px; margin:20px 0; border:1px solid var(--line); border-radius:8px; background:var(--panel); }}
.filters label {{ display:grid; gap:4px; font-size:.85rem; font-weight:600; }}
.filters input,.filters select {{ padding:8px; border:1px solid var(--control-border); border-radius:4px; background:var(--paper); color:var(--ink); font:inherit; }}
.filters button {{ padding:8px; }}
.refresh-controls {{ display:flex; gap:16px; align-items:center; margin:20px 0; }}
.refresh-controls p {{ flex:1; }}
.button {{ display:inline-block; border:1px solid var(--accent); border-radius:4px; padding:8px 12px; background:var(--panel); color:var(--accent); text-decoration:none; white-space:nowrap; }}
.visually-hidden {{ position:absolute; width:1px; height:1px; padding:0; margin:-1px; overflow:hidden; clip:rect(0,0,0,0); white-space:nowrap; border:0; }}
.monitor-group {{ margin-top:24px; }}
.monitor-group h2 {{ font-size:1rem; border-bottom:1px solid var(--line); padding-bottom:8px; }}
.monitor-grid {{ display:grid; gap:1rem; grid-template-columns:repeat(auto-fill,minmax(280px,1fr)); }}
.monitor-card {{ border:1px solid var(--line); border-left-width:4px; border-radius:8px; padding:1rem; background:var(--panel); color:var(--ink); }}
.monitor-card.up {{ border-left-color:var(--up-ink); }}
.monitor-card.down {{ border-left-color:var(--down-ink); }}
.monitor-card.degraded,.monitor-card.maintenance {{ border-left-color:var(--warning-ink); }}
.monitor-card.paused {{ border-left-color:var(--muted); }}
.monitor-name {{ font-weight:600; overflow-wrap:anywhere; }}
.monitor-type,.monitor-tags {{ font-size:.85rem; color:var(--muted); overflow-wrap:anywhere; }}
.monitor-version {{ display:flex; flex-wrap:wrap; gap:.35rem 1rem; font-size:.85rem; color:var(--muted); overflow-wrap:anywhere; }}
.status-badge {{ display:inline-block; padding:.15rem .5rem; border-radius:4px; background:var(--neutral-bg); color:var(--neutral-ink); font-size:.75rem; font-weight:600; text-transform:uppercase; }}
.status-badge.up {{ background:var(--up-bg); color:var(--up-ink); }}
.status-badge.down {{ background:var(--down-bg); color:var(--down-ink); }}
.status-badge.degraded,.status-badge.maintenance {{ background:var(--warning-bg); color:var(--warning-ink); }}
.empty-results {{ padding:24px; border:1px dashed var(--control-border); background:var(--panel); }}
@media(max-width:800px) {{ body {{ padding:1rem; }} .filters {{ grid-template-columns:1fr; }} .refresh-controls {{ align-items:flex-start; flex-direction:column; }} .monitor-grid {{ grid-template-columns:1fr; }} }}
@media(prefers-color-scheme:dark) {{ :root {{
  color-scheme:dark;
  --ink:#e7efea;
  --paper:#111a1d;
  --panel:#1b292c;
  --muted:#a8b8b5;
  --accent:#6fd3b5;
  --on-accent:#102a2d;
  --line:#3c4b4d;
  --control-border:#a8b8b5;
  --focus:#ffd166;
  --neutral-ink:#f2f5f3;
  --neutral-bg:#2b383b;
  --up-ink:#a9e7cd;
  --up-bg:#173d32;
  --down-ink:#ffb4ae;
  --down-bg:#4a2324;
  --warning-ink:#f0d59d;
  --warning-bg:#44351d;
}} }}
</style></head><body><h1>{heading}</h1><p>{subtitle}</p>{auth_bar}{create_link}
<p><a href="/dashboard/status-pages">{manage_status_pages}</a></p>
<form class="filters" method="get" action="/">
<label>{search_label}<input type="search" name="q" value="{q}"></label>
<label>{group_label}<select name="group"><option value="">{all_groups}</option><option value="__ungrouped__"{ungrouped_selected}>{ungrouped}</option>{group_options}</select></label>
<label>{status_label}<select name="status"><option value="">{all_statuses}</option>{status_options}</select></label>
<button type="submit">{apply_filters}</button>
</form>
{refresh_controls}
{status_fragment}
<footer><small>HTMX 2.0.4 · <a href="/assets/htmx.LICENSE.txt">{footer_license}</a></small></footer>
<script>{dashboard_script}</script>
</body></html>"#
    )
}

async fn monitors_page(
    State(state): State<AppState>,
    Extension(ctx): Extension<AuthContext>,
    Query(query): Query<DashboardQuery>,
) -> Result<Html<String>, StatusCode> {
    index(State(state), Extension(ctx), Query(query)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, mcp::McpConfig, runtime::MonitorRuntime};
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use illuin_core::{MonitorConfig, MonitorType};
    use illuin_storage::{SqliteStorage, Storage};
    use sha2::{Digest, Sha256};
    use std::sync::Arc;
    use tower::ServiceExt;
    use uuid::Uuid;

    fn monitor() -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: "API <script>alert(1)</script>".to_string(),
            monitor_type: MonitorType::Push,
            config: MonitorConfig::Push { grace_seconds: 30 },
            interval_seconds: 60,
            timeout_seconds: 0,
            retries: 1,
            enabled: true,
            group: Some("Infra <img src=x>".to_string()),
            tags: vec!["prod & eu".to_string()],
        }
    }

    fn card(monitor: Monitor, state: MonitorState) -> MonitorCard {
        MonitorCard {
            monitor,
            state,
            latest_check: None,
        }
    }

    fn attribute(html: &str, id: &str, name: &str) -> String {
        let id_marker = format!("id=\"{id}\"");
        let id_position = html.find(&id_marker).unwrap();
        let tag_start = html[..id_position].rfind('<').unwrap();
        let tag_end = id_position + html[id_position..].find('>').unwrap();
        let tag = &html[tag_start..=tag_end];
        let name_marker = format!("{name}=\"");
        let name_position = tag.find(&name_marker).unwrap() + name_marker.len();
        let value_end = tag[name_position..].find('"').unwrap() + name_position;
        tag[name_position..value_end].to_string()
    }

    #[test]
    fn dashboard_escapes_metadata_and_queries_and_shows_real_states() {
        let monitor = monitor();
        let query = DashboardQuery {
            q: Some("\"><script>alert(2)</script>".to_string()),
            group: None,
            status: None,
        };
        let html = render_page(
            &AuthContext::SetupMode,
            std::slice::from_ref(&monitor),
            &[card(monitor.clone(), MonitorState::Degraded)],
            &query,
        );
        assert!(html.contains("Degraded"));
        assert!(html.contains("API &lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Infra &lt;img src=x&gt;"));
        assert!(html.contains("prod &amp; eu"));
        assert!(!html.contains("<script>alert(1)"));
        assert!(!html.contains("<script>alert(2)"));
        assert!(!html.contains("<img src=x>"));

        let mut paused = monitor;
        paused.enabled = false;
        let html = render_groups(&[card(paused, MonitorState::Up)], false);
        assert!(html.contains("Paused"));
        assert!(html.contains("monitor-card paused"));
    }

    fn palette(html: &str, dark: bool) -> std::collections::BTreeMap<String, String> {
        let style = html
            .split("<style>")
            .nth(1)
            .unwrap()
            .split("</style>")
            .next()
            .unwrap();
        let root = if dark {
            style
                .split("@media(prefers-color-scheme:dark)")
                .nth(1)
                .unwrap()
                .split(":root {")
                .nth(1)
                .unwrap()
        } else {
            style.split(":root {").nth(1).unwrap()
        };
        root.split('}')
            .next()
            .unwrap()
            .split(';')
            .filter_map(|declaration| {
                let (name, value) = declaration.split_once(':')?;
                let name = name.trim();
                name.starts_with("--")
                    .then(|| (name.to_string(), value.trim().to_string()))
            })
            .collect()
    }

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

    #[test]
    fn dashboard_palettes_meet_wcag_contrast_in_light_and_dark() {
        let monitor = monitor();
        let html = render_page(
            &AuthContext::SetupMode,
            std::slice::from_ref(&monitor),
            &[card(monitor.clone(), MonitorState::Up)],
            &DashboardQuery::default(),
        );
        assert!(html.contains("@media(prefers-color-scheme:dark)"));

        for dark in [false, true] {
            let palette = palette(&html, dark);
            for key in [
                "--ink",
                "--paper",
                "--panel",
                "--muted",
                "--accent",
                "--on-accent",
                "--focus",
                "--control-border",
                "--neutral-ink",
                "--neutral-bg",
                "--up-ink",
                "--up-bg",
                "--down-ink",
                "--down-bg",
                "--warning-ink",
                "--warning-bg",
            ] {
                assert!(palette.contains_key(key), "missing {key} (dark={dark})");
            }
            let color = |key: &str| palette.get(key).unwrap().as_str();
            for (foreground, background, minimum) in [
                ("--ink", "--paper", 4.5),
                ("--ink", "--panel", 4.5),
                ("--muted", "--paper", 4.5),
                ("--muted", "--panel", 4.5),
                ("--accent", "--paper", 4.5),
                ("--accent", "--panel", 4.5),
                ("--on-accent", "--accent", 4.5),
                ("--focus", "--paper", 3.0),
                ("--control-border", "--paper", 3.0),
                ("--neutral-ink", "--neutral-bg", 4.5),
                ("--up-ink", "--up-bg", 4.5),
                ("--down-ink", "--down-bg", 4.5),
                ("--warning-ink", "--warning-bg", 4.5),
            ] {
                let ratio = contrast(color(foreground), color(background));
                assert!(
                    ratio >= minimum,
                    "{foreground} on {background} is {ratio:.2}:1, expected {minimum}:1 (dark={dark})"
                );
            }
        }
    }

    #[test]
    fn refresh_markup_preserves_filters_and_accessibility() {
        let monitor = monitor();
        let query = DashboardQuery {
            q: Some("API & \"production\"".to_string()),
            group: Some("Infra/EU".to_string()),
            status: Some("down".to_string()),
        };
        let html = render_page(
            &AuthContext::SetupMode,
            std::slice::from_ref(&monitor),
            &[card(monitor.clone(), MonitorState::Down)],
            &query,
        );

        assert!(html.contains("<script src=\"/assets/htmx.min.js\" defer></script>"));
        assert!(!html.contains("unpkg.com"));
        assert!(!html.contains("src=\"https://"));
        assert!(!html.contains("src=\"http://"));
        assert_eq!(attribute(&html, "monitor-status", "hx-trigger"), "every 5s");
        assert_eq!(attribute(&html, "monitor-status", "aria-live"), "off");
        assert_eq!(
            attribute(&html, "monitor-status", "aria-describedby"),
            "refresh-description"
        );
        assert_eq!(attribute(&html, "refresh-feedback", "role"), "status");
        assert_eq!(attribute(&html, "refresh-feedback", "aria-live"), "polite");
        assert_eq!(attribute(&html, "refresh-feedback", "aria-atomic"), "true");
        assert_eq!(
            attribute(&html, "refresh-feedback", "data-success"),
            "Monitor statuses updated."
        );
        assert_eq!(
            attribute(&html, "refresh-feedback", "data-error"),
            "Monitor statuses could not be updated. Try again."
        );

        let fragment_url = attribute(&html, "monitor-status", "hx-get").replace("&amp;", "&");
        let fragment_url = url::Url::parse(&format!("http://127.0.0.1{fragment_url}")).unwrap();
        let parameters = fragment_url
            .query_pairs()
            .into_owned()
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(parameters.get("q").map(String::as_str), query.q.as_deref());
        assert_eq!(
            parameters.get("group").map(String::as_str),
            query.group.as_deref()
        );
        assert_eq!(
            parameters.get("status").map(String::as_str),
            query.status.as_deref()
        );

        let manual_url = attribute(&html, "refresh-statuses", "href").replace("&amp;", "&");
        let manual_url = url::Url::parse(&format!("http://127.0.0.1{manual_url}")).unwrap();
        let manual_parameters = manual_url
            .query_pairs()
            .into_owned()
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(manual_parameters, parameters);
        assert!(DASHBOARD_SCRIPT.contains("htmx:afterSwap"));
        assert!(
            DASHBOARD_SCRIPT.contains("if (!action && document.activeElement === document.body)")
        );
        assert!(DASHBOARD_SCRIPT.contains(
            "document.getElementById(\"refresh-statuses\").focus({ preventScroll: true })"
        ));
        assert!(DASHBOARD_SCRIPT.contains("htmx:afterRequest"));
        assert!(
            html.find("<form class=\"filters\"").unwrap()
                < html.find("id=\"monitor-status\"").unwrap()
        );
    }

    #[test]
    fn empty_results_are_not_a_nested_live_region() {
        let html = render_groups(&[], false);
        assert!(!html.contains("role=\"status\""));
        assert!(!html.contains("aria-live="));
        assert!(html.contains("No monitors match these filters"));
        assert!(html.contains("id=\"clear-filters\""));
    }

    #[tokio::test]
    async fn http_version_status_is_rendered_from_the_latest_check() {
        let concrete = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        concrete.migrate().await.unwrap();
        let monitor = Monitor {
            id: Uuid::new_v4(),
            name: "Version API".to_string(),
            monitor_type: MonitorType::Http,
            config: MonitorConfig::Http {
                url: "https://example.com/health".to_string(),
                expected_status: Some(200),
                keyword: None,
                keyword_inverted: false,
                json_path: None,
                json_expected: None,
                follow_redirects: true,
                basic_auth_user: None,
                basic_auth_password: None,
                headers: Vec::new(),
                version_header: Some("X-Service-Version".to_string()),
                version_json_path: None,
                expected_version: Some("9.9.9".to_string()),
            },
            interval_seconds: 60,
            timeout_seconds: 2,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        };
        concrete.create_monitor(&monitor).await.unwrap();
        let mut details = illuin_core::CheckDetails {
            state: Some(MonitorState::Degraded),
            ..Default::default()
        };
        details
            .extra
            .insert("service_version_status".to_string(), "mismatch".to_string());
        details.extra.insert(
            "service_version_observed".to_string(),
            "2.0.0<script>".to_string(),
        );
        details
            .extra
            .insert("service_version_expected".to_string(), "1.0.0".to_string());
        concrete
            .record_check(&illuin_core::CheckResult {
                monitor_id: monitor.id,
                timestamp: jiff::Timestamp::now(),
                success: true,
                latency_ms: 1,
                error: Some("Service version mismatch".to_string()),
                cause: Some(illuin_core::IncidentCause::VersionMismatch),
                details,
            })
            .await
            .unwrap();
        concrete
            .set_monitor_state(monitor.id, MonitorState::Degraded)
            .await
            .unwrap();
        let storage: Arc<dyn Storage> = concrete;
        let state = AppState {
            storage: storage.clone(),
            admin_token: None,
            mcp: McpConfig::default(),
            auth: crate::auth::AuthConfig::default(),
            runtime: Arc::new(MonitorRuntime::new(storage)),
        };

        let response = build_router(state)
            .oneshot(
                Request::get("/monitors/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("data-version-state=\"mismatch\""));
        assert!(html.contains("2.0.0&lt;script&gt;"));
        assert!(html.contains("1.0.0"));
        assert!(!html.contains("9.9.9"));
        assert!(html.contains("Mismatch"));
        assert!(!html.contains("2.0.0<script>"));
    }

    #[tokio::test]
    async fn embedded_asset_routes_serve_official_js_and_license() {
        let app = asset_routes();
        let response = app
            .clone()
            .oneshot(
                Request::get("/assets/htmx.min.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(body.as_ref(), HTMX_JS.as_bytes());
        assert_eq!(
            format!("{:x}", Sha256::digest(HTMX_JS.as_bytes())),
            "e209dda5c8235479f3166defc7750e1dbcd5a5c1808b7792fc2e6733768fb447"
        );

        let response = app
            .oneshot(
                Request::get("/assets/htmx.LICENSE.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(body.as_ref(), HTMX_LICENSE.as_bytes());
        assert!(HTMX_LICENSE.contains("Zero-Clause BSD"));
        assert_eq!(
            format!("{:x}", Sha256::digest(HTMX_LICENSE.as_bytes())),
            "d3d2456f76414f2456104660ebd65aff1c04cd7966b942bdabd63f3cdb316a38"
        );
    }

    #[tokio::test]
    async fn status_route_returns_refreshed_filtered_fragment() {
        let concrete = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        concrete.migrate().await.unwrap();
        let mut matching = monitor();
        matching.name = "API".to_string();
        matching.group = Some("Infra".to_string());
        let mut other = monitor();
        other.name = "Worker".to_string();
        other.group = Some("Other".to_string());
        concrete.create_monitor(&matching).await.unwrap();
        concrete.create_monitor(&other).await.unwrap();
        concrete
            .set_monitor_state(matching.id, MonitorState::Down)
            .await
            .unwrap();
        concrete
            .set_monitor_state(other.id, MonitorState::Down)
            .await
            .unwrap();
        let storage: Arc<dyn Storage> = concrete.clone();
        let state = AppState {
            storage: storage.clone(),
            admin_token: None,
            mcp: McpConfig::default(),
            auth: crate::auth::AuthConfig::default(),
            runtime: Arc::new(MonitorRuntime::new(storage)),
        };

        let response = build_router(state.clone())
            .oneshot(
                Request::get("/monitors/status?q=API&group=Infra&status=down")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(!html.contains("<!DOCTYPE html>"));
        assert!(html.contains("API"));
        assert!(!html.contains("Worker"));
        assert!(html.contains(">Down</span>"));
        assert_eq!(attribute(&html, "monitor-status", "hx-trigger"), "every 5s");

        concrete
            .set_monitor_state(matching.id, MonitorState::Up)
            .await
            .unwrap();
        let response = build_router(state.clone())
            .oneshot(
                Request::get("/monitors/status?q=API&group=Infra&status=down")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("No monitors match these filters"));
        assert!(!html.contains(">Down</span>"));

        let response = build_router(state)
            .oneshot(
                Request::get("/monitors/status?q=API&group=Infra&status=up")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("API"));
        assert!(html.contains(">Up</span>"));
        assert!(!html.contains("Worker"));
    }
}
