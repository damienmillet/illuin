//! Server-rendered dashboard.

use crate::auth::{escape_html, AuthContext};
use crate::monitor_dashboard::{
    confirm_delete_monitor, create_monitor, delete_monitor, edit_monitor, new_monitor,
    pause_monitor, resume_monitor, run_monitor_check, update_monitor,
};
use crate::AppState;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::Html,
    routing::{get, post},
    Extension, Router,
};
use illuin_core::{Monitor, MonitorFilter, MonitorState, MonitorStatusFilter};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

/// Dashboard routes.
pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/monitors", get(monitors_page).post(create_monitor))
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
                r#"<a href="/dashboard/users">Manage users</a>"#
            } else {
                ""
            };
            format!(
                r#"<div class="auth-bar">
            <span>Signed in as <strong>{}</strong> ({})</span>
            {}
            <form method="post" action="/logout"><button type="submit" class="link-button">Sign out</button></form>
        </div>"#,
                escape_html(&user.username),
                user.role,
                users_link
            )
        }
        AuthContext::SetupMode => r#"<div class="setup-banner" role="alert">
            <strong>Setup mode:</strong> no user account exists yet, so this dashboard is unprotected.
            Create one with <code>illuin user add &lt;username&gt;</code> on the server to enable authentication.
        </div>"#
            .to_string(),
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
        cards.push((monitor, monitor_state));
    }
    Ok(Html(render_page(&ctx, &all_monitors, &cards, &query)))
}

fn status(monitor: &Monitor, state: MonitorState) -> (&'static str, &'static str) {
    if !monitor.enabled {
        return ("paused", "Paused");
    }
    match state {
        MonitorState::Up => ("up", "Up"),
        MonitorState::Down => ("down", "Down"),
        MonitorState::Degraded => ("degraded", "Degraded"),
        MonitorState::Maintenance => ("maintenance", "Maintenance"),
    }
}

fn render_groups(cards: &[(Monitor, MonitorState)], can_write: bool) -> String {
    if cards.is_empty() {
        return r#"<p class="empty-results" role="status">No monitors match these filters. <a href="/">Clear filters</a>.</p>"#.to_string();
    }
    let mut groups = BTreeMap::<String, Vec<&(Monitor, MonitorState)>>::new();
    for card in cards {
        groups
            .entry(card.0.group.clone().unwrap_or_default())
            .or_default()
            .push(card);
    }
    groups
        .into_iter()
        .map(|(group, cards)| {
            let heading = if group.is_empty() {
                "Ungrouped".to_string()
            } else {
                escape_html(&group)
            };
            let cards = cards
                .into_iter()
                .map(|(monitor, state)| {
                    let (class, text) = status(monitor, *state);
                    let tags = monitor
                        .tags
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    let actions = if can_write {
                        format!(
                            "<div class=\"monitor-actions\"><a href=\"/monitors/{0}/edit\">Edit</a><form method=\"post\" action=\"/monitors/{0}/pause\"><button type=\"submit\">Pause</button></form><form method=\"post\" action=\"/monitors/{0}/resume\"><button type=\"submit\">Resume</button></form><form method=\"post\" action=\"/monitors/{0}/check\"><button type=\"submit\">Run now</button></form><a href=\"/monitors/{0}/delete\">Delete</a></div>",
                            monitor.id
                        )
                    } else {
                        String::new()
                    };
                    format!(
                        r#"<article class="monitor-card {class}">
  <div class="monitor-name">{}</div>
  <div class="monitor-type">{:?}</div>
  <div class="monitor-tags">{}</div>
  <span class="status-badge {class}">{text}</span>
  <a href="/monitors/{}/latency">Latency chart</a>
  {}
</article>"#,
                        escape_html(&monitor.name),
                        monitor.monitor_type,
                        escape_html(&tags),
                        monitor.id,
                        actions,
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

fn render_page(
    ctx: &AuthContext,
    all_monitors: &[Monitor],
    cards: &[(Monitor, MonitorState)],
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
            format!(
                "<option value=\"{}\"{}>{}</option>",
                status.as_str(),
                selected,
                status.as_str()
            )
        })
        .collect::<Vec<_>>()
        .join("");
    let q = escape_html(query.q.as_deref().unwrap_or(""));
    let create_link = if ctx.can_write() {
        "<p><a href=\"/monitors/new\">Create monitor</a></p>"
    } else {
        ""
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Illuin — Uptime Monitor</title><script src="https://unpkg.com/htmx.org@2.0.4"></script>
<style>
:root {{ color-scheme:light dark; }} * {{ box-sizing:border-box; }} body {{ font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; padding:2rem; max-width:1200px; margin:auto; }}
a {{ color:#2563eb; }} .auth-bar {{ display:flex; justify-content:flex-end; gap:1rem; color:#888; }} .link-button {{ border:0; background:none; color:#2563eb; cursor:pointer; text-decoration:underline; }}
.setup-banner {{ border:1px solid #f59e0b; background:#fef3c7; color:#92400e; padding:1rem; margin:1rem 0; }}
.filters {{ display:grid; grid-template-columns:2fr 1fr 1fr auto; gap:12px; align-items:end; padding:16px; margin:20px 0; border:1px solid #ddd; border-radius:8px; }}
.filters label {{ display:grid; gap:4px; font-size:.85rem; font-weight:600; }} .filters input,.filters select,.filters button {{ padding:8px; font:inherit; }}
.monitor-group {{ margin-top:24px; }} .monitor-group h2 {{ font-size:1rem; border-bottom:1px solid #ddd; padding-bottom:8px; }}
.monitor-grid {{ display:grid; gap:1rem; grid-template-columns:repeat(auto-fill,minmax(280px,1fr)); }}
.monitor-card {{ border:1px solid #ddd; border-left-width:4px; border-radius:8px; padding:1rem; }} .monitor-card.up {{ border-left-color:#22c55e; }} .monitor-card.down {{ border-left-color:#ef4444; }}
.monitor-card.degraded,.monitor-card.maintenance {{ border-left-color:#f59e0b; }} .monitor-card.paused {{ border-left-color:#888; }}
.monitor-name {{ font-weight:600; overflow-wrap:anywhere; }} .monitor-type,.monitor-tags {{ font-size:.85rem; color:#888; overflow-wrap:anywhere; }}
.status-badge {{ display:inline-block; padding:.15rem .5rem; border-radius:4px; font-size:.75rem; font-weight:600; text-transform:uppercase; background:#e5e7eb; }}
.status-badge.up {{ background:#dcfce7; color:#166534; }} .status-badge.down {{ background:#fee2e2; color:#991b1b; }} .status-badge.degraded,.status-badge.maintenance {{ background:#fef3c7; color:#92400e; }}
.empty-results {{ padding:24px; border:1px dashed #888; }}
@media(max-width:800px) {{ .filters {{ grid-template-columns:1fr; }} }} @media(prefers-color-scheme:dark) {{ .monitor-card,.filters {{ border-color:#333; }} }}
</style></head><body><h1>Illuin</h1><p>Self-hosted uptime monitor</p>{}{}
<p><a href="/dashboard/status-pages">Manage status pages</a></p>
<form class="filters" method="get" action="/">
<label>Search name, group, or tags<input type="search" name="q" value="{}"></label>
<label>Group<select name="group"><option value="">All groups</option><option value="__ungrouped__"{}>Ungrouped</option>{}</select></label>
<label>Status<select name="status"><option value="">All statuses</option>{}</select></label>
<button type="submit">Apply filters</button>
</form>
{}
</body></html>"#,
        auth_bar(ctx),
        create_link,
        q,
        ungrouped_selected,
        group_options,
        status_options,
        render_groups(cards, ctx.can_write()),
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
    use illuin_core::{MonitorConfig, MonitorType};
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
            &[(monitor.clone(), MonitorState::Degraded)],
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
        let html = render_groups(&[(paused, MonitorState::Up)], false);
        assert!(html.contains("Paused"));
        assert!(html.contains("monitor-card paused"));
    }

    #[test]
    fn empty_results_are_accessible() {
        let html = render_groups(&[], false);
        assert!(html.contains("role=\"status\""));
        assert!(html.contains("No monitors match these filters"));
        assert!(html.contains("Clear filters"));
    }
}
