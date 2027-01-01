use super::{parse_stored_timestamp, serde_err, SqliteStorage};
use illuin_core::{CheckDetails, HourlyAggregate, LatencySummary, RetentionReport, UptimeSummary};
use jiff::{RoundMode, Timestamp, TimestampRound, Unit};
use rusqlite::Connection;
use std::collections::HashMap;
use std::time::Duration;
use uuid::Uuid;

#[derive(Default)]
struct AggregateBuilder {
    total_checks: u64,
    successful_checks: u64,
    latency_sample_count: u64,
    latency_sum_ms: u128,
}

pub(super) struct IncidentRow {
    pub(super) monitor_id: String,
    pub(super) started_at: Timestamp,
    pub(super) resolved_at: Option<Timestamp>,
}

impl SqliteStorage {
    pub(super) async fn enforce_retention_at(
        &self,
        retention_days: u32,
        now: Timestamp,
    ) -> anyhow::Result<RetentionReport> {
        if retention_days == 0 {
            anyhow::bail!("retention days must be at least 1");
        }
        let current_hour = floor_hour(now)?;
        let cutoff = now.checked_sub(Duration::from_secs(
            u64::from(retention_days).saturating_mul(86400),
        ))?;
        let result = self
            .conn
            .call(move |conn| {
                let tx = conn.transaction()?;
                let checks = {
                    let mut stmt = tx.prepare(
                        "SELECT id, monitor_id, timestamp, success, latency_ms FROM checks",
                    )?;
                    let rows = stmt.query_map([], |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, i64>(4)?,
                        ))
                    })?;
                    rows.collect::<Result<Vec<_>, _>>()?
                };
                let incidents = fetch_all_incidents(&tx)?;
                let mut groups: HashMap<(String, Timestamp), AggregateBuilder> = HashMap::new();
                for (_, monitor_id, timestamp, success, latency_ms) in checks {
                    let timestamp = timestamp.parse::<Timestamp>().map_err(serde_err)?;
                    if timestamp >= current_hour {
                        continue;
                    }
                    let hour_start = floor_hour(timestamp).map_err(serde_err)?;
                    let aggregate = groups
                        .entry((monitor_id, hour_start))
                        .or_default();
                    aggregate.total_checks = aggregate.total_checks.saturating_add(1);
                    if success != 0 {
                        aggregate.successful_checks =
                            aggregate.successful_checks.saturating_add(1);
                        aggregate.latency_sample_count =
                            aggregate.latency_sample_count.saturating_add(1);
                        aggregate.latency_sum_ms = aggregate
                            .latency_sum_ms
                            .saturating_add(latency_ms.max(0) as u128);
                    }
                }

                let mut aggregated_hours = 0u64;
                for ((monitor_id, hour_start), aggregate) in groups {
                    let monitor_id = Uuid::parse_str(&monitor_id).map_err(serde_err)?;
                    let hour_end = add_hours(hour_start, 1).map_err(serde_err)?;
                    let downtime_seconds =
                        downtime_between(&incidents, &monitor_id.to_string(), hour_start, hour_end, now);
                    let latency_average_ms = (aggregate.latency_sample_count > 0).then(|| {
                        u64::try_from(
                            aggregate.latency_sum_ms / u128::from(aggregate.latency_sample_count),
                        )
                        .unwrap_or(u64::MAX)
                    });
                    aggregated_hours = aggregated_hours.saturating_add(
                        tx.execute(
                            "INSERT INTO hourly_aggregates (monitor_id, hour_start, total_checks, successful_checks, downtime_seconds, latency_sample_count, latency_average_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT(monitor_id, hour_start) DO NOTHING",
                            rusqlite::params![
                                monitor_id.to_string(),
                                hour_start.to_string(),
                                db_u64(aggregate.total_checks),
                                db_u64(aggregate.successful_checks),
                                db_u64(downtime_seconds),
                                db_u64(aggregate.latency_sample_count),
                                latency_average_ms.map(db_u64),
                            ],
                        )? as u64,
                    );
                }
                let purged_checks = purge_checks_before(&tx, cutoff)?;
                tx.commit()?;
                Ok(RetentionReport {
                    aggregated_hours,
                    purged_checks,
                })
            })
            .await?;
        Ok(result)
    }

    pub(super) async fn purge_old_checks_at(
        &self,
        older_than_days: u32,
        now: Timestamp,
    ) -> anyhow::Result<u64> {
        if older_than_days == 0 {
            anyhow::bail!("retention days must be at least 1");
        }
        let cutoff = now.checked_sub(Duration::from_secs(
            u64::from(older_than_days).saturating_mul(86400),
        ))?;
        let result = self
            .conn
            .call(move |conn| {
                let tx = conn.transaction()?;
                let purged = purge_checks_before(&tx, cutoff)?;
                tx.commit()?;
                Ok(purged)
            })
            .await?;
        Ok(result)
    }

    pub(super) async fn list_hourly_aggregates(
        &self,
        monitor_id: Uuid,
    ) -> anyhow::Result<Vec<HourlyAggregate>> {
        let result = self
            .conn
            .call(move |conn| Ok(fetch_hourly_aggregates(conn, monitor_id)?))
            .await?;
        Ok(result)
    }

    pub(super) async fn get_uptime_summary_at(
        &self,
        monitor_id: Uuid,
        period_hours: u32,
        now: Timestamp,
    ) -> anyhow::Result<UptimeSummary> {
        let current_hour = floor_hour(now)?;
        let end = add_hours(current_hour, 1)?;
        let start = subtract_hours(end, period_hours)?;
        let downtime_end = std::cmp::min(end, now);
        let result = self
            .conn
            .call(move |conn| {
                let mut hours: HashMap<Timestamp, (u64, u64)> = HashMap::new();
                {
                    let mut stmt = conn
                        .prepare("SELECT timestamp, success FROM checks WHERE monitor_id = ?1")?;
                    let rows = stmt
                        .query_map(rusqlite::params![monitor_id.to_string()], |row| {
                            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                        })?;
                    for row in rows {
                        let (timestamp, success) = row?;
                        let timestamp = timestamp.parse::<Timestamp>().map_err(serde_err)?;
                        if timestamp < start || timestamp >= end {
                            continue;
                        }
                        let hour_start = floor_hour(timestamp).map_err(serde_err)?;
                        let counts = hours.entry(hour_start).or_default();
                        counts.0 = counts.0.saturating_add(1);
                        if success != 0 {
                            counts.1 = counts.1.saturating_add(1);
                        }
                    }
                }
                for aggregate in fetch_hourly_aggregates(conn, monitor_id)? {
                    if aggregate.hour_start >= start && aggregate.hour_start < current_hour {
                        hours.insert(
                            aggregate.hour_start,
                            (aggregate.total_checks, aggregate.successful_checks),
                        );
                    }
                }
                let (total, successful) = hours.values().fold((0u64, 0u64), |acc, counts| {
                    (
                        acc.0.saturating_add(counts.0),
                        acc.1.saturating_add(counts.1),
                    )
                });
                let incidents = fetch_monitor_incidents(conn, monitor_id)?;
                let incident_count = incidents
                    .iter()
                    .filter(|incident| incident.started_at >= start && incident.started_at < end)
                    .count() as u32;
                let total_downtime_seconds = downtime_between(
                    &incidents,
                    &monitor_id.to_string(),
                    start,
                    downtime_end,
                    now,
                );
                let uptime_percent = if total > 0 {
                    (successful as f64 / total as f64) * 100.0
                } else {
                    100.0
                };
                Ok(UptimeSummary {
                    monitor_id,
                    period_hours,
                    uptime_percent,
                    total_checks: total,
                    successful_checks: successful,
                    incident_count,
                    total_downtime_seconds,
                })
            })
            .await?;
        Ok(result)
    }

    pub(super) async fn get_latency_summary_at(
        &self,
        monitor_id: Uuid,
        period_hours: u32,
        end: Timestamp,
    ) -> anyhow::Result<LatencySummary> {
        if !illuin_core::is_supported_latency_period(period_hours) {
            anyhow::bail!("unsupported latency period: {period_hours} hours");
        }
        let start = subtract_hours(end, period_hours)?;
        let result = self
            .conn
            .call(move |conn| {
                let mut samples: HashMap<Timestamp, Vec<u64>> = HashMap::new();
                let mut phases: [Vec<u64>; 4] = Default::default();
                {
                    let mut stmt = conn.prepare(
                        "SELECT timestamp, latency_ms, details_json FROM checks WHERE monitor_id = ?1 AND success = 1",
                    )?;
                    let rows = stmt.query_map(rusqlite::params![monitor_id.to_string()], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })?;
                    for row in rows {
                        let (timestamp, latency_ms, details_json) = row?;
                        let timestamp = timestamp.parse::<Timestamp>().map_err(serde_err)?;
                        if timestamp < start || timestamp >= end {
                            continue;
                        }
                        let hour_start = floor_hour(timestamp).map_err(serde_err)?;
                        samples
                            .entry(hour_start)
                            .or_default()
                            .push(latency_ms.max(0) as u64);
                        let details: CheckDetails =
                            serde_json::from_str(&details_json).map_err(serde_err)?;
                        for (index, value) in [
                            details.dns_ms,
                            details.connect_ms,
                            details.tls_ms,
                            details.ttfb_ms,
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            if let Some(value) = value {
                                phases[index].push(value);
                            }
                        }
                    }
                }
                for aggregate in fetch_hourly_aggregates(conn, monitor_id)? {
                    let hour_end = add_hours(aggregate.hour_start, 1).map_err(serde_err)?;
                    if aggregate.hour_start >= start && hour_end <= end {
                        samples.insert(
                            aggregate.hour_start,
                            aggregate.latency_average_ms.into_iter().collect(),
                        );
                    }
                }
                let latencies = samples.into_values().flatten().collect();
                Ok(LatencySummary::from_samples(
                    monitor_id,
                    period_hours,
                    latencies,
                    phases,
                ))
            })
            .await?;
        Ok(result)
    }
}

fn floor_hour(timestamp: Timestamp) -> Result<Timestamp, jiff::Error> {
    timestamp.round(
        TimestampRound::new()
            .smallest(Unit::Hour)
            .mode(RoundMode::Floor),
    )
}

fn add_hours(timestamp: Timestamp, hours: u32) -> Result<Timestamp, jiff::Error> {
    timestamp.checked_add(Duration::from_secs(u64::from(hours).saturating_mul(3600)))
}

fn subtract_hours(timestamp: Timestamp, hours: u32) -> Result<Timestamp, jiff::Error> {
    timestamp.checked_sub(Duration::from_secs(u64::from(hours).saturating_mul(3600)))
}

fn db_u64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn row_to_hourly_aggregate(row: &rusqlite::Row) -> rusqlite::Result<HourlyAggregate> {
    let monitor_id: String = row.get(0)?;
    let hour_start: String = row.get(1)?;
    let total_checks: i64 = row.get(2)?;
    let successful_checks: i64 = row.get(3)?;
    let downtime_seconds: i64 = row.get(4)?;
    let latency_sample_count: i64 = row.get(5)?;
    let latency_average_ms: Option<i64> = row.get(6)?;
    Ok(HourlyAggregate {
        monitor_id: Uuid::parse_str(&monitor_id).map_err(serde_err)?,
        hour_start: hour_start.parse().map_err(serde_err)?,
        total_checks: total_checks.max(0) as u64,
        successful_checks: successful_checks.max(0) as u64,
        downtime_seconds: downtime_seconds.max(0) as u64,
        latency_sample_count: latency_sample_count.max(0) as u64,
        latency_average_ms: latency_average_ms.map(|value| value.max(0) as u64),
    })
}

pub(super) fn fetch_hourly_aggregates(
    conn: &Connection,
    monitor_id: Uuid,
) -> rusqlite::Result<Vec<HourlyAggregate>> {
    let mut stmt = conn.prepare(
        "SELECT monitor_id, hour_start, total_checks, successful_checks, downtime_seconds, latency_sample_count, latency_average_ms FROM hourly_aggregates WHERE monitor_id = ?1 ORDER BY hour_start",
    )?;
    let rows = stmt.query_map(
        rusqlite::params![monitor_id.to_string()],
        row_to_hourly_aggregate,
    )?;
    rows.collect()
}

fn incident_from_row(row: &rusqlite::Row) -> rusqlite::Result<IncidentRow> {
    let monitor_id: String = row.get(0)?;
    let started_at: String = row.get(1)?;
    let resolved_at: Option<String> = row.get(2)?;
    Ok(IncidentRow {
        monitor_id,
        started_at: parse_stored_timestamp(&started_at).map_err(serde_err)?,
        resolved_at: resolved_at
            .map(|value| parse_stored_timestamp(&value).map_err(serde_err))
            .transpose()?,
    })
}

fn fetch_all_incidents(conn: &Connection) -> rusqlite::Result<Vec<IncidentRow>> {
    let mut stmt = conn.prepare("SELECT monitor_id, started_at, resolved_at FROM incidents")?;
    let rows = stmt.query_map([], incident_from_row)?;
    rows.collect()
}

pub(super) fn fetch_monitor_incidents(
    conn: &Connection,
    monitor_id: Uuid,
) -> rusqlite::Result<Vec<IncidentRow>> {
    let mut stmt = conn.prepare(
        "SELECT monitor_id, started_at, resolved_at FROM incidents WHERE monitor_id = ?1",
    )?;
    let rows = stmt.query_map(rusqlite::params![monitor_id.to_string()], incident_from_row)?;
    rows.collect()
}

fn downtime_between(
    incidents: &[IncidentRow],
    monitor_id: &str,
    start: Timestamp,
    end: Timestamp,
    now: Timestamp,
) -> u64 {
    incidents
        .iter()
        .filter(|incident| incident.monitor_id == monitor_id)
        .map(|incident| {
            let incident_end = incident.resolved_at.unwrap_or(now);
            let overlap_start = std::cmp::max(start, incident.started_at);
            let overlap_end = std::cmp::min(end, incident_end);
            if overlap_end <= overlap_start {
                0
            } else {
                overlap_end
                    .as_second()
                    .saturating_sub(overlap_start.as_second())
                    .max(0) as u64
            }
        })
        .fold(0u64, u64::saturating_add)
}

fn purge_checks_before(conn: &Connection, cutoff: Timestamp) -> rusqlite::Result<u64> {
    let ids = {
        let mut stmt = conn.prepare("SELECT id, timestamp FROM checks")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut ids = Vec::new();
        for row in rows {
            let (id, timestamp) = row?;
            let timestamp = timestamp.parse::<Timestamp>().map_err(serde_err)?;
            if timestamp < cutoff {
                ids.push(id);
            }
        }
        ids
    };
    let mut purged = 0u64;
    for chunk in ids.chunks(500) {
        if chunk.is_empty() {
            continue;
        }
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!("DELETE FROM checks WHERE id IN ({placeholders})");
        let mut stmt = conn.prepare(&sql)?;
        purged =
            purged.saturating_add(stmt.execute(rusqlite::params_from_iter(chunk.iter()))? as u64);
    }
    Ok(purged)
}
