use super::{
    aggregates::{fetch_hourly_aggregates, fetch_monitor_incidents},
    serde_err, SqliteStorage,
};
use illuin_core::{
    StatusTimeline, StatusTimelineBucketState, STATUS_TIMELINE_BUCKET_COUNT,
    STATUS_TIMELINE_BUCKET_SECONDS, STATUS_TIMELINE_PERIOD_SECONDS,
};
use jiff::Timestamp;
use std::time::Duration;
use uuid::Uuid;

impl SqliteStorage {
    pub(super) async fn get_status_timeline(
        &self,
        monitor_id: Uuid,
        end: Timestamp,
    ) -> anyhow::Result<StatusTimeline> {
        let start = end.checked_sub(Duration::from_secs(STATUS_TIMELINE_PERIOD_SECONDS))?;
        let bounds = (0..STATUS_TIMELINE_BUCKET_COUNT)
            .map(|index| {
                let bucket_start = start.checked_add(Duration::from_secs(
                    index as u64 * STATUS_TIMELINE_BUCKET_SECONDS,
                ))?;
                let bucket_end = start.checked_add(Duration::from_secs(
                    (index as u64 + 1) * STATUS_TIMELINE_BUCKET_SECONDS,
                ))?;
                Ok((bucket_start, bucket_end))
            })
            .collect::<Result<Vec<_>, jiff::Error>>()?;
        let states = self
            .conn
            .call(move |conn| {
                let mut raw_checks = vec![(0u64, 0u64); STATUS_TIMELINE_BUCKET_COUNT];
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
                        let offset = timestamp.as_nanosecond() - start.as_nanosecond();
                        let index = (offset
                            / (i128::from(STATUS_TIMELINE_BUCKET_SECONDS) * 1_000_000_000))
                            as usize;
                        if index < STATUS_TIMELINE_BUCKET_COUNT {
                            raw_checks[index].0 = raw_checks[index].0.saturating_add(1);
                            if success != 0 {
                                raw_checks[index].1 = raw_checks[index].1.saturating_add(1);
                            }
                        }
                    }
                }
                let aggregates = fetch_hourly_aggregates(conn, monitor_id)?;
                let incidents = fetch_monitor_incidents(conn, monitor_id)?;
                let mut states = Vec::with_capacity(STATUS_TIMELINE_BUCKET_COUNT);
                for (index, (bucket_start, bucket_end)) in bounds.into_iter().enumerate() {
                    let (total, successful) = raw_checks[index];
                    let mut has_up_evidence = total > 0;
                    let mut has_down_evidence = successful < total;
                    for aggregate in &aggregates {
                        let hour_end = aggregate
                            .hour_start
                            .checked_add(Duration::from_secs(3600))
                            .map_err(serde_err)?;
                        if aggregate.hour_start < bucket_end
                            && hour_end > bucket_start
                            && (aggregate.total_checks > 0 || aggregate.downtime_seconds > 0)
                        {
                            has_up_evidence = true;
                            if aggregate.successful_checks < aggregate.total_checks
                                || aggregate.downtime_seconds > 0
                            {
                                has_down_evidence = true;
                            }
                        }
                    }
                    for incident in &incidents {
                        let incident_end = incident.resolved_at.unwrap_or(end);
                        if incident.started_at < bucket_end && incident_end > bucket_start {
                            has_down_evidence = true;
                        }
                    }
                    states.push(if has_down_evidence {
                        StatusTimelineBucketState::Down
                    } else if has_up_evidence {
                        StatusTimelineBucketState::Up
                    } else {
                        StatusTimelineBucketState::NoData
                    });
                }
                Ok(states)
            })
            .await?;
        StatusTimeline::from_bucket_states(end, states)
            .ok_or_else(|| anyhow::anyhow!("failed to construct status timeline boundaries"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SqliteStorage, Storage};
    use illuin_core::{
        CheckDetails, CheckResult, Incident, IncidentCause, Monitor, MonitorConfig, MonitorType,
    };

    async fn setup() -> (SqliteStorage, Monitor) {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = Monitor {
            id: Uuid::new_v4(),
            name: "Timeline monitor".to_string(),
            monitor_type: MonitorType::Push,
            config: MonitorConfig::Push { grace_seconds: 30 },
            interval_seconds: 60,
            timeout_seconds: 0,
            retries: 1,
            enabled: true,
            group: None,
            tags: Vec::new(),
        };
        storage.create_monitor(&monitor).await.unwrap();
        (storage, monitor)
    }

    fn check_at(monitor_id: Uuid, timestamp: Timestamp, success: bool) -> CheckResult {
        CheckResult {
            monitor_id,
            timestamp,
            success,
            latency_ms: 10,
            error: None,
            cause: None,
            details: CheckDetails::default(),
        }
    }

    fn at(start: Timestamp, seconds: u64) -> Timestamp {
        start.checked_add(Duration::from_secs(seconds)).unwrap()
    }

    #[tokio::test]
    async fn classifies_checks_incidents_and_no_data() {
        let (storage, monitor) = setup().await;
        let end: Timestamp = "2027-01-02T00:00:00Z".parse().unwrap();
        let start = at(end, 0)
            .checked_sub(Duration::from_secs(STATUS_TIMELINE_PERIOD_SECONDS))
            .unwrap();
        storage
            .record_check(&check_at(monitor.id, at(start, 60), true))
            .await
            .unwrap();
        storage
            .record_check(&check_at(monitor.id, at(start, 17 * 60), false))
            .await
            .unwrap();
        storage
            .create_incident(&Incident {
                id: Uuid::new_v4(),
                monitor_id: monitor.id,
                state: illuin_core::MonitorState::Down,
                cause: IncidentCause::Timeout,
                message: "private incident details".to_string(),
                started_at: at(start, 33 * 60),
                resolved_at: Some(at(start, 35 * 60)),
                acknowledged: false,
                notifications_sent: 0,
            })
            .await
            .unwrap();

        let timeline = storage.get_status_timeline(monitor.id, end).await.unwrap();
        assert_eq!(timeline.buckets.len(), 90);
        assert_eq!(timeline.buckets[0].state, StatusTimelineBucketState::Up);
        assert_eq!(timeline.buckets[1].state, StatusTimelineBucketState::Down);
        assert_eq!(timeline.buckets[2].state, StatusTimelineBucketState::Down);
        assert_eq!(timeline.buckets[3].state, StatusTimelineBucketState::NoData);
        assert_eq!(timeline.up_buckets, 1);
        assert_eq!(timeline.down_buckets, 2);
        assert_eq!(timeline.no_data_buckets, 87);
        assert_eq!(timeline.uptime_percent, Some(33.33));
        assert!(!serde_json::to_string(&timeline)
            .unwrap()
            .contains("private incident details"));
    }

    #[tokio::test]
    async fn applies_hourly_aggregates_to_every_overlapping_bucket() {
        let (storage, monitor) = setup().await;
        let end: Timestamp = "2027-01-02T00:00:00Z".parse().unwrap();
        let start = end
            .checked_sub(Duration::from_secs(STATUS_TIMELINE_PERIOD_SECONDS))
            .unwrap();
        let monitor_id = monitor.id.to_string();
        let first_hour = start.to_string();
        let second_hour = at(start, 3600).to_string();
        storage
            .conn
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO hourly_aggregates (monitor_id, hour_start, total_checks, successful_checks, downtime_seconds, latency_sample_count, latency_average_ms) VALUES (?1, ?2, 4, 4, 0, 4, 10)",
                    rusqlite::params![monitor_id, first_hour],
                )?;
                conn.execute(
                    "INSERT INTO hourly_aggregates (monitor_id, hour_start, total_checks, successful_checks, downtime_seconds, latency_sample_count, latency_average_ms) VALUES (?1, ?2, 4, 2, 60, 4, 10)",
                    rusqlite::params![monitor_id, second_hour],
                )?;
                Ok(())
            })
            .await
            .unwrap();

        let timeline = storage.get_status_timeline(monitor.id, end).await.unwrap();
        assert_eq!(timeline.up_buckets, 3);
        assert_eq!(timeline.down_buckets, 5);
        assert_eq!(timeline.no_data_buckets, 82);
        assert_eq!(timeline.uptime_percent, Some(37.5));
        assert_eq!(timeline.buckets[2].state, StatusTimelineBucketState::Up);
        assert_eq!(timeline.buckets[3].state, StatusTimelineBucketState::Down);
        assert_eq!(timeline.buckets[7].state, StatusTimelineBucketState::Down);
        assert_eq!(timeline.buckets[8].state, StatusTimelineBucketState::NoData);
    }

    #[tokio::test]
    async fn purged_checks_without_other_evidence_become_no_data() {
        let (storage, monitor) = setup().await;
        let end: Timestamp = "2027-01-02T00:00:00Z".parse().unwrap();
        let start = end
            .checked_sub(Duration::from_secs(STATUS_TIMELINE_PERIOD_SECONDS))
            .unwrap();
        storage
            .record_check(&check_at(monitor.id, at(start, 60), true))
            .await
            .unwrap();
        let purged = storage
            .purge_old_checks_at(1, at(end, 2 * 86400))
            .await
            .unwrap();
        assert_eq!(purged, 1);

        let timeline = storage.get_status_timeline(monitor.id, end).await.unwrap();
        assert_eq!(timeline.no_data_buckets, 90);
        assert_eq!(timeline.up_buckets, 0);
        assert_eq!(timeline.down_buckets, 0);
        assert_eq!(timeline.uptime_percent, None);
    }

    #[tokio::test]
    async fn fractional_boundaries_use_exact_utc_instants() {
        let (storage, monitor) = setup().await;
        let end: Timestamp = "2027-01-02T00:00:00.500Z".parse().unwrap();
        let start = end
            .checked_sub(Duration::from_secs(STATUS_TIMELINE_PERIOD_SECONDS))
            .unwrap();
        let before_boundary = at(start, 16 * 60)
            .checked_sub(Duration::from_millis(300))
            .unwrap();
        let after_boundary = at(start, 16 * 60)
            .checked_add(Duration::from_millis(100))
            .unwrap();
        storage
            .record_check(&check_at(monitor.id, before_boundary, true))
            .await
            .unwrap();
        storage
            .record_check(&check_at(monitor.id, after_boundary, false))
            .await
            .unwrap();

        let timeline = storage.get_status_timeline(monitor.id, end).await.unwrap();
        assert_eq!(timeline.buckets[0].state, StatusTimelineBucketState::Up);
        assert_eq!(timeline.buckets[1].state, StatusTimelineBucketState::Down);
        assert_eq!(timeline.buckets[0].end, at(start, 16 * 60));
    }
}
