use super::{serde_err, SqliteStorage};
use illuin_core::{MaintenanceRecurrence, MaintenanceState, MaintenanceWindow, MonitorState};
use rusqlite::Row;
use std::str::FromStr;
use uuid::Uuid;

const WINDOW_COLUMNS: &str = "id, name, monitor_id, group_name, start, end, recurrence, timezone";

impl SqliteStorage {
    pub(super) async fn create_maintenance_window(
        &self,
        window: &MaintenanceWindow,
    ) -> anyhow::Result<()> {
        let window = window.clone();
        self.conn
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO maintenance_windows (id, name, monitor_id, group_name, start, end, recurrence, timezone) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    rusqlite::params![
                        window.id.to_string(),
                        window.name,
                        window.monitor_id.map(|id| id.to_string()),
                        window.group,
                        window.start.to_string(),
                        window.end.to_string(),
                        window.recurrence.as_str(),
                        window.timezone,
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub(super) async fn get_maintenance_window(
        &self,
        id: Uuid,
    ) -> anyhow::Result<Option<MaintenanceWindow>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {WINDOW_COLUMNS} FROM maintenance_windows WHERE id = ?1"
                ))?;
                let mut rows = stmt.query(rusqlite::params![id.to_string()])?;
                if let Some(row) = rows.next()? {
                    Ok(Some(row_to_maintenance_window(row)?))
                } else {
                    Ok(None)
                }
            })
            .await?;
        Ok(result)
    }

    pub(super) async fn list_maintenance_windows(&self) -> anyhow::Result<Vec<MaintenanceWindow>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {WINDOW_COLUMNS} FROM maintenance_windows ORDER BY start, name"
                ))?;
                let rows = stmt
                    .query_map([], row_to_maintenance_window)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        Ok(result)
    }

    pub(super) async fn update_maintenance_window(
        &self,
        window: &MaintenanceWindow,
    ) -> anyhow::Result<()> {
        let window = window.clone();
        self.conn
            .call(move |conn| {
                conn.execute(
                    "UPDATE maintenance_windows SET name = ?2, monitor_id = ?3, group_name = ?4, start = ?5, end = ?6, recurrence = ?7, timezone = ?8 WHERE id = ?1",
                    rusqlite::params![
                        window.id.to_string(),
                        window.name,
                        window.monitor_id.map(|id| id.to_string()),
                        window.group,
                        window.start.to_string(),
                        window.end.to_string(),
                        window.recurrence.as_str(),
                        window.timezone,
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub(super) async fn delete_maintenance_window(&self, id: Uuid) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                conn.execute(
                    "DELETE FROM maintenance_windows WHERE id = ?1",
                    rusqlite::params![id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub(super) async fn create_maintenance_state(
        &self,
        state: &MaintenanceState,
    ) -> anyhow::Result<()> {
        let state = state.clone();
        self.conn
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO maintenance_states (monitor_id, window_id, previous_state) VALUES (?1, ?2, ?3) ON CONFLICT(monitor_id) DO NOTHING",
                    rusqlite::params![
                        state.monitor_id.to_string(),
                        state.window_id.to_string(),
                        state.previous_state.to_string(),
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub(super) async fn list_maintenance_states(&self) -> anyhow::Result<Vec<MaintenanceState>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT monitor_id, window_id, previous_state FROM maintenance_states ORDER BY monitor_id",
                )?;
                let rows = stmt
                    .query_map([], row_to_maintenance_state)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        Ok(result)
    }

    pub(super) async fn delete_maintenance_state(&self, monitor_id: Uuid) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                conn.execute(
                    "DELETE FROM maintenance_states WHERE monitor_id = ?1",
                    rusqlite::params![monitor_id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }
}

fn row_to_maintenance_window(row: &Row) -> rusqlite::Result<MaintenanceWindow> {
    let id: String = row.get(0)?;
    let monitor_id: Option<String> = row.get(2)?;
    let start: String = row.get(4)?;
    let end: String = row.get(5)?;
    let recurrence: String = row.get(6)?;
    let recurrence = match recurrence.as_str() {
        "none" => MaintenanceRecurrence::None,
        "daily" => MaintenanceRecurrence::Daily,
        "weekly" => MaintenanceRecurrence::Weekly,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };

    Ok(MaintenanceWindow {
        id: Uuid::from_str(&id).map_err(serde_err)?,
        name: row.get(1)?,
        monitor_id: monitor_id
            .map(|value| Uuid::from_str(&value))
            .transpose()
            .map_err(serde_err)?,
        group: row.get(3)?,
        start: start.parse().map_err(serde_err)?,
        end: end.parse().map_err(serde_err)?,
        recurrence,
        timezone: row.get(7)?,
    })
}

fn row_to_maintenance_state(row: &Row) -> rusqlite::Result<MaintenanceState> {
    let monitor_id: String = row.get(0)?;
    let window_id: String = row.get(1)?;
    let previous_state: String = row.get(2)?;
    let previous_state = match previous_state.as_str() {
        "up" => MonitorState::Up,
        "down" => MonitorState::Down,
        "degraded" => MonitorState::Degraded,
        "maintenance" => MonitorState::Maintenance,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };

    Ok(MaintenanceState {
        monitor_id: Uuid::from_str(&monitor_id).map_err(serde_err)?,
        window_id: Uuid::from_str(&window_id).map_err(serde_err)?,
        previous_state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Storage;
    use illuin_core::{Monitor, MonitorConfig, MonitorType};

    fn monitor() -> Monitor {
        Monitor {
            id: Uuid::new_v4(),
            name: "Website".to_string(),
            monitor_type: MonitorType::Http,
            config: MonitorConfig::Http {
                url: "https://example.com".to_string(),
                expected_status: Some(200),
                keyword: None,
                keyword_inverted: false,
                json_path: None,
                json_expected: None,
                follow_redirects: true,
                basic_auth_user: None,
                basic_auth_password: None,
                headers: Vec::new(),
                version_header: None,
                version_json_path: None,
                expected_version: None,
            },
            interval_seconds: 60,
            timeout_seconds: 30,
            retries: 1,
            enabled: true,
            group: Some("web".to_string()),
            tags: Vec::new(),
        }
    }

    fn window(monitor_id: Uuid) -> MaintenanceWindow {
        MaintenanceWindow {
            id: Uuid::new_v4(),
            name: "Deploy".to_string(),
            monitor_id: Some(monitor_id),
            group: None,
            start: "2026-01-01T00:00:00Z".parse().unwrap(),
            end: "2026-01-01T01:00:00Z".parse().unwrap(),
            recurrence: MaintenanceRecurrence::Daily,
            timezone: "Europe/Paris".to_string(),
        }
    }

    #[tokio::test]
    async fn maintenance_window_crud_round_trip() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = monitor();
        storage.create_monitor(&monitor).await.unwrap();
        let mut window = window(monitor.id);

        storage.create_maintenance_window(&window).await.unwrap();
        assert_eq!(
            storage
                .get_maintenance_window(window.id)
                .await
                .unwrap()
                .unwrap(),
            window
        );

        window.name = "Updated".to_string();
        window.monitor_id = None;
        window.group = Some("web".to_string());
        window.recurrence = MaintenanceRecurrence::Weekly;
        storage.update_maintenance_window(&window).await.unwrap();
        assert_eq!(
            storage.list_maintenance_windows().await.unwrap(),
            vec![window.clone()]
        );

        storage.delete_maintenance_window(window.id).await.unwrap();
        assert!(storage
            .get_maintenance_window(window.id)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn deleting_window_preserves_saved_state_until_monitor_cleanup() {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        let monitor = monitor();
        storage.create_monitor(&monitor).await.unwrap();
        let window = window(monitor.id);
        storage.create_maintenance_window(&window).await.unwrap();
        let state = MaintenanceState {
            monitor_id: monitor.id,
            window_id: window.id,
            previous_state: MonitorState::Degraded,
        };
        storage.create_maintenance_state(&state).await.unwrap();
        storage
            .create_maintenance_state(&MaintenanceState {
                previous_state: MonitorState::Up,
                ..state.clone()
            })
            .await
            .unwrap();

        storage.delete_maintenance_window(window.id).await.unwrap();
        assert_eq!(
            storage.list_maintenance_states().await.unwrap(),
            vec![state]
        );

        storage.delete_maintenance_state(monitor.id).await.unwrap();
        assert!(storage.list_maintenance_states().await.unwrap().is_empty());
    }
}
