#[cfg(test)]
mod tests {
    use crate::{SqliteStorage, Storage};
    use illuin_core::{
        Monitor, MonitorConfig, MonitorFilter, MonitorState, MonitorStatusFilter, MonitorType,
    };
    use uuid::Uuid;

    fn monitor(name: &str, group: Option<&str>, tags: &[&str]) -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: name.to_string(),
            monitor_type: MonitorType::Push,
            config: MonitorConfig::Push { grace_seconds: 30 },
            interval_seconds: 60,
            timeout_seconds: 0,
            retries: 1,
            enabled: true,
            group: group.map(str::to_string),
            tags: tags.iter().map(|tag| tag.to_string()).collect(),
        }
    }

    async fn setup() -> (SqliteStorage, Monitor, Monitor, Monitor) {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let production = monitor("API Production", Some("Infra"), &["prod", "eu"]);
        let staging = monitor("api staging", Some("infra"), &["test"]);
        let worker = monitor("Worker 100%", None, &["Prod"]);
        for monitor in [&production, &staging, &worker] {
            storage.create_monitor(monitor).await.unwrap();
        }
        (storage, production, staging, worker)
    }

    #[tokio::test]
    async fn combines_literal_case_insensitive_text_group_and_status() {
        let (storage, production, staging, worker) = setup().await;
        storage
            .set_monitor_state(production.id, MonitorState::Down)
            .await
            .unwrap();
        storage
            .set_monitor_state(staging.id, MonitorState::Degraded)
            .await
            .unwrap();
        let mut paused = worker.clone();
        paused.enabled = false;
        storage.update_monitor(&paused).await.unwrap();
        storage
            .set_monitor_state(worker.id, MonitorState::Down)
            .await
            .unwrap();

        let filter = MonitorFilter {
            q: Some("PROD".to_string()),
            group: Some("Infra".to_string()),
            status: Some(MonitorStatusFilter::Down),
        };
        let result = storage.list_monitors_filtered(&filter).await.unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, production.id);

        let result = storage
            .list_monitors_filtered(&MonitorFilter {
                q: Some("prod".to_string()),
                group: None,
                status: None,
            })
            .await
            .unwrap();
        assert_eq!(result.len(), 2);
        assert!(result.iter().any(|monitor| monitor.id == production.id));
        assert!(result.iter().any(|monitor| monitor.id == worker.id));

        let result = storage
            .list_monitors_filtered(&MonitorFilter {
                q: None,
                group: Some("Infra".to_string()),
                status: None,
            })
            .await
            .unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, production.id);

        let result = storage
            .list_monitors_filtered(&MonitorFilter {
                q: None,
                group: Some(String::new()),
                status: Some(MonitorStatusFilter::Paused),
            })
            .await
            .unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, worker.id);

        let result = storage
            .list_monitors_filtered(&MonitorFilter {
                q: None,
                group: None,
                status: Some(MonitorStatusFilter::Down),
            })
            .await
            .unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, production.id);
    }

    #[tokio::test]
    async fn wildcards_are_literal_and_empty_results_are_supported() {
        let (storage, _, _, worker) = setup().await;
        let result = storage
            .list_monitors_filtered(&MonitorFilter {
                q: Some("%".to_string()),
                group: None,
                status: None,
            })
            .await
            .unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, worker.id);

        let result = storage
            .list_monitors_filtered(&MonitorFilter {
                q: Some("no-such-monitor".to_string()),
                group: None,
                status: None,
            })
            .await
            .unwrap();
        assert!(result.is_empty());

        let result = storage
            .list_monitors_filtered(&MonitorFilter::default())
            .await
            .unwrap();
        assert_eq!(result.len(), 3);
    }
}
