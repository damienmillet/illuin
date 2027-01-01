//! Server-rendered private latency charts and accessible alternatives.

use crate::{auth::escape_html, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Html,
    routing::get,
    Router,
};
use illuin_core::{LatencySummary, LATENCY_PERIODS_HOURS};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
struct LatencyQuery {
    #[serde(default = "default_period")]
    period_hours: u32,
}

fn default_period() -> u32 {
    24
}

pub fn routes(state: AppState) -> Router {
    Router::new()
        .route("/monitors/{id}/latency", get(latency_page))
        .with_state(state)
}

async fn latency_page(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(query): Query<LatencyQuery>,
) -> Result<Html<String>, StatusCode> {
    if !illuin_core::is_supported_latency_period(query.period_hours) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let monitor = state
        .storage
        .get_monitor(id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let summary = state
        .storage
        .get_latency_summary(id, query.period_hours)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Html(render_latency_page(&monitor.name, &summary)))
}

struct ChartRow {
    label: &'static str,
    samples: u64,
    p50: u64,
    p95: u64,
}

fn chart_rows(summary: &LatencySummary) -> Vec<ChartRow> {
    let mut rows = Vec::new();
    if let (Some(p50), Some(p95)) = (summary.p50_ms, summary.p95_ms) {
        rows.push(ChartRow {
            label: "Total",
            samples: summary.sample_count,
            p50,
            p95,
        });
    }
    for (label, phase) in [
        ("DNS", &summary.dns),
        ("Connect", &summary.connect),
        ("TLS", &summary.tls),
        ("TTFB", &summary.ttfb),
    ] {
        if let Some(phase) = phase {
            rows.push(ChartRow {
                label,
                samples: phase.sample_count,
                p50: phase.p50_ms,
                p95: phase.p95_ms,
            });
        }
    }
    rows
}

fn render_chart(rows: &[ChartRow]) -> String {
    let max = rows.iter().map(|row| row.p95).max().unwrap_or(1).max(1);
    rows.iter()
        .enumerate()
        .map(|(index, row)| {
            let y = 30 + index * 42;
            let p95_width = row.p95.saturating_mul(400) / max;
            let p50_width = row.p50.saturating_mul(400) / max;
            format!(
                "<g><text x=\"0\" y=\"{}\" class=\"label\">{}</text><rect x=\"120\" y=\"{}\" width=\"{}\" height=\"12\" class=\"p95\"/><rect x=\"120\" y=\"{}\" width=\"{}\" height=\"12\" class=\"p50\"/><text x=\"530\" y=\"{}\" class=\"value\">{} / {} ms</text></g>",
                y + 10,
                row.label,
                y,
                p95_width,
                y,
                p50_width,
                y + 10,
                row.p50,
                row.p95,
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

fn render_latency_page(monitor_name: &str, summary: &LatencySummary) -> String {
    let rows = chart_rows(summary);
    let period_links = LATENCY_PERIODS_HOURS
        .into_iter()
        .map(|period| {
            format!(
                "<a href=\"?period_hours={}\">{}</a>",
                period,
                match period {
                    24 => "24 hours",
                    168 => "7 days",
                    720 => "30 days",
                    2160 => "90 days",
                    _ => unreachable!(),
                }
            )
        })
        .collect::<Vec<_>>()
        .join(" · ");
    let state = if summary.sample_count == 0 {
        "<p role=\"status\" class=\"empty\">No latency data for this period.</p>".to_string()
    } else if summary.sample_count == 1 {
        "<p role=\"status\" class=\"insufficient\">Insufficient data: percentiles use one sample; interpret them carefully.</p>".to_string()
    } else {
        String::new()
    };
    let table_rows = rows
        .iter()
        .map(|row| {
            format!(
                "<tr><th scope=\"row\">{}</th><td>{}</td><td>{}</td><td>{}</td></tr>",
                row.label, row.samples, row.p50, row.p95
            )
        })
        .collect::<Vec<_>>()
        .join("");
    let table = if rows.is_empty() {
        "<p>No total or detailed phase samples are available.</p>".to_string()
    } else {
        format!(
            "<table><caption>p50 / p95 latency in milliseconds (nearest rank)</caption><thead><tr><th>Phase</th><th>Samples</th><th>p50 ms</th><th>p95 ms</th></tr></thead><tbody>{}</tbody></table>",
            table_rows
        )
    };
    let height = 40 + rows.len() * 42;
    format!(
        r#"<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Latency · {}</title><style>
body {{ font-family:system-ui,sans-serif; max-width:960px; margin:32px auto; padding:0 16px; color:#17242b; }} a {{ color:#0d6b5c; }} nav {{ margin:16px 0; }}
.chart {{ overflow-x:auto; border:1px solid #ccd5da; padding:12px; }} svg {{ min-width:680px; width:100%; height:auto; }} .label {{ font-size:12px; fill:#17242b; }} .value {{ font-size:12px; fill:#17242b; }}
.p95 {{ fill:#b8d8ce; }} .p50 {{ fill:#0d6b5c; }} table {{ border-collapse:collapse; width:100%; margin-top:20px; }} th,td {{ border:1px solid #ccd5da; padding:8px; text-align:left; }} caption {{ text-align:left; font-weight:700; padding:8px 0; }}
.empty,.insufficient {{ padding:12px; background:#fff3d6; color:#69460d; }} :focus-visible {{ outline:3px solid #9c4a00; outline-offset:3px; }}
</style></head><body><nav><a href="/">← Monitors</a></nav><h1>Latency · {}</h1><p>Period: {} hours · {} total samples</p><nav aria-label="Latency periods">{}</nav>
<noscript><p role="status">Loading is not required: chart data is embedded in this server response.</p></noscript>{}
<div class="chart" role="img" aria-label="p50 and p95 latency bar chart"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 680 {}">{}</svg></div>
<details open><summary>Accessible data table</summary>{}</details><p>Dark bars are p50; light bars are p95. Missing phases are omitted, never drawn as zero. Detailed phases use raw successful checks only; hourly aggregates contribute to total latency but do not contain phase timings.</p>
</body></html>"#,
        escape_html(monitor_name),
        escape_html(monitor_name),
        summary.period_hours,
        summary.sample_count,
        period_links,
        state,
        height,
        render_chart(&rows),
        table,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, mcp::McpConfig, runtime::MonitorRuntime};
    use axum::{
        body::{to_bytes, Body},
        http::{header, Request},
    };
    use illuin_core::{
        CheckDetails, CheckResult, Monitor, MonitorConfig, MonitorType, User, UserRole,
    };
    use illuin_storage::{SqliteStorage, Storage};
    use serde_json::Value;
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn state() -> (AppState, Arc<SqliteStorage>) {
        let storage = Arc::new(SqliteStorage::new_in_memory().await.unwrap());
        storage.migrate().await.unwrap();
        let runtime = Arc::new(MonitorRuntime::new(storage.clone()));
        (
            AppState {
                storage: storage.clone(),
                admin_token: Some("admin-test-token".to_string()),
                mcp: McpConfig::default(),
                auth: crate::auth::AuthConfig::default(),
                runtime,
            },
            storage,
        )
    }

    fn monitor(name: &str) -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: name.to_string(),
            monitor_type: MonitorType::Push,
            config: MonitorConfig::Push { grace_seconds: 30 },
            interval_seconds: 60,
            timeout_seconds: 0,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        }
    }

    async fn record(storage: &SqliteStorage, id: Uuid, details: CheckDetails) {
        storage
            .record_check(&CheckResult {
                monitor_id: id,
                timestamp: jiff::Timestamp::now(),
                success: true,
                latency_ms: 100,
                error: None,
                cause: None,
                details,
            })
            .await
            .unwrap();
    }

    async fn body(response: axum::response::Response) -> String {
        String::from_utf8(
            to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn chart_and_rest_share_periods_phases_and_accessible_states() {
        let (state, storage) = state().await;
        let measured = monitor("Measured <script>");
        let missing = monitor("Missing phases");
        let empty = monitor("Empty");
        for monitor in [&measured, &missing, &empty] {
            storage.create_monitor(monitor).await.unwrap();
        }
        record(
            &storage,
            measured.id,
            CheckDetails {
                dns_ms: Some(10),
                connect_ms: Some(20),
                tls_ms: Some(30),
                ttfb_ms: Some(40),
                ..Default::default()
            },
        )
        .await;
        record(&storage, missing.id, CheckDetails::default()).await;
        let app = build_router(state);

        let response = app
            .clone()
            .oneshot(
                Request::get(format!(
                    "/api/monitors/{}/latency?period_hours=24",
                    measured.id
                ))
                .header(header::AUTHORIZATION, "Bearer admin-test-token")
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json: Value = serde_json::from_str(&body(response).await).unwrap();
        assert_eq!(json["p50_ms"], 100);
        assert_eq!(json["dns"]["p50_ms"], 10);
        assert_eq!(json["connect"]["p50_ms"], 20);
        assert_eq!(json["tls"]["p50_ms"], 30);
        assert_eq!(json["ttfb"]["p50_ms"], 40);

        let response = app
            .clone()
            .oneshot(
                Request::get(format!("/monitors/{}/latency?period_hours=24", measured.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let html = body(response).await;
        assert!(html.contains("<svg"));
        assert!(html.contains("Accessible data table"));
        assert!(html.contains("Insufficient data"));
        assert!(html.contains("DNS"));
        assert!(html.contains("10"));
        assert!(html.contains("Measured &lt;script&gt;"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("https://"));

        let response = app
            .clone()
            .oneshot(
                Request::get(format!("/api/monitors/{}/latency", missing.id))
                    .header(header::AUTHORIZATION, "Bearer admin-test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let json: Value = serde_json::from_str(&body(response).await).unwrap();
        assert!(json.get("dns").is_none());
        assert!(json.get("connect").is_none());
        assert!(json.get("tls").is_none());
        assert!(json.get("ttfb").is_none());

        let response = app
            .clone()
            .oneshot(
                Request::get(format!("/monitors/{}/latency", empty.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(body(response).await.contains("No latency data"));

        let user = User::new("alice".to_string(), "unused".to_string(), UserRole::Admin);
        storage.create_user(&user).await.unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("/monitors/{}/latency", measured.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let response = app
            .oneshot(
                Request::get(format!("/api/monitors/{}/latency", measured.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
