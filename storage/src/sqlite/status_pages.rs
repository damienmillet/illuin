use super::{parse_stored_timestamp, serde_err, SqliteStorage};
use illuin_core::{StatusPage, StatusPageMonitor};
use rusqlite::{Connection, Row};
use std::str::FromStr;
use uuid::Uuid;

const PAGE_COLUMNS: &str = "id, name, slug, description, public, created_at";
const ASSOCIATION_COLUMNS: &str = "status_page_id, monitor_id, display_order";

fn row_to_status_page(row: &Row) -> rusqlite::Result<StatusPage> {
    let id: String = row.get(0)?;
    let created_at: String = row.get(5)?;
    let public: i64 = row.get(4)?;
    Ok(StatusPage {
        id: Uuid::from_str(&id).map_err(serde_err)?,
        name: row.get(1)?,
        slug: row.get(2)?,
        description: row.get(3)?,
        public: public != 0,
        created_at: parse_stored_timestamp(&created_at).map_err(serde_err)?,
    })
}

fn row_to_association(row: &Row) -> rusqlite::Result<StatusPageMonitor> {
    let status_page_id: String = row.get(0)?;
    let monitor_id: String = row.get(1)?;
    let display_order: i64 = row.get(2)?;
    Ok(StatusPageMonitor {
        status_page_id: Uuid::from_str(&status_page_id).map_err(serde_err)?,
        monitor_id: Uuid::from_str(&monitor_id).map_err(serde_err)?,
        display_order: u32::try_from(display_order).map_err(serde_err)?,
    })
}

fn insert_page(conn: &Connection, page: &StatusPage) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO status_pages (id, name, slug, description, public, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            page.id.to_string(),
            page.name,
            page.slug,
            page.description,
            page.public,
            page.created_at.to_string(),
        ],
    )?;
    Ok(())
}

fn insert_association(conn: &Connection, association: &StatusPageMonitor) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO status_page_monitors (status_page_id, monitor_id, display_order) VALUES (?1, ?2, ?3)",
        rusqlite::params![
            association.status_page_id.to_string(),
            association.monitor_id.to_string(),
            association.display_order,
        ],
    )?;
    Ok(())
}

impl SqliteStorage {
    pub(super) async fn is_monitor_public(&self, monitor_id: Uuid) -> anyhow::Result<bool> {
        let result = self
            .conn
            .call(move |conn| {
                Ok(conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM status_page_monitors spm JOIN status_pages sp ON sp.id = spm.status_page_id WHERE spm.monitor_id = ?1 AND sp.public = 1)",
                    rusqlite::params![monitor_id.to_string()],
                    |row| row.get(0),
                )?)
            })
            .await?;
        Ok(result)
    }

    pub(super) async fn create_status_page(
        &self,
        page: &StatusPage,
        monitors: &[StatusPageMonitor],
    ) -> anyhow::Result<()> {
        let page = page.clone();
        let monitors = monitors.to_vec();
        self.conn
            .call(move |conn| {
                let tx = conn.transaction()?;
                insert_page(&tx, &page)?;
                for association in &monitors {
                    insert_association(&tx, association)?;
                }
                tx.commit()?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub(super) async fn get_status_page(&self, id: Uuid) -> anyhow::Result<Option<StatusPage>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {PAGE_COLUMNS} FROM status_pages WHERE id = ?1"
                ))?;
                let mut rows = stmt.query(rusqlite::params![id.to_string()])?;
                if let Some(row) = rows.next()? {
                    Ok(Some(row_to_status_page(row)?))
                } else {
                    Ok(None)
                }
            })
            .await?;
        Ok(result)
    }

    pub(super) async fn get_status_page_by_slug(
        &self,
        slug: &str,
    ) -> anyhow::Result<Option<StatusPage>> {
        let slug = slug.to_string();
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {PAGE_COLUMNS} FROM status_pages WHERE slug = ?1"
                ))?;
                let mut rows = stmt.query(rusqlite::params![slug])?;
                if let Some(row) = rows.next()? {
                    Ok(Some(row_to_status_page(row)?))
                } else {
                    Ok(None)
                }
            })
            .await?;
        Ok(result)
    }

    pub(super) async fn list_status_pages(&self) -> anyhow::Result<Vec<StatusPage>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {PAGE_COLUMNS} FROM status_pages ORDER BY name, id"
                ))?;
                let rows = stmt
                    .query_map([], row_to_status_page)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        Ok(result)
    }

    pub(super) async fn update_status_page(
        &self,
        page: &StatusPage,
        monitors: &[StatusPageMonitor],
    ) -> anyhow::Result<()> {
        let page = page.clone();
        let monitors = monitors.to_vec();
        self.conn
            .call(move |conn| {
                let tx = conn.transaction()?;
                tx.execute(
                    "UPDATE status_pages SET name = ?2, slug = ?3, description = ?4, public = ?5 WHERE id = ?1",
                    rusqlite::params![
                        page.id.to_string(),
                        page.name,
                        page.slug,
                        page.description,
                        page.public,
                    ],
                )?;
                tx.execute(
                    "DELETE FROM status_page_monitors WHERE status_page_id = ?1",
                    rusqlite::params![page.id.to_string()],
                )?;
                for association in &monitors {
                    insert_association(&tx, association)?;
                }
                tx.commit()?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub(super) async fn delete_status_page(&self, id: Uuid) -> anyhow::Result<()> {
        self.conn
            .call(move |conn| {
                conn.execute(
                    "DELETE FROM status_pages WHERE id = ?1",
                    rusqlite::params![id.to_string()],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub(super) async fn list_status_page_monitors(
        &self,
        status_page_id: Uuid,
    ) -> anyhow::Result<Vec<StatusPageMonitor>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {ASSOCIATION_COLUMNS} FROM status_page_monitors WHERE status_page_id = ?1 ORDER BY display_order, monitor_id"
                ))?;
                let rows = stmt
                    .query_map(rusqlite::params![status_page_id.to_string()], row_to_association)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use crate::{SqliteStorage, Storage};
    use illuin_core::{Monitor, MonitorConfig, MonitorType, StatusPage, StatusPageMonitor};
    use uuid::Uuid;

    async fn setup() -> SqliteStorage {
        let storage = SqliteStorage::new_in_memory().await.unwrap();
        storage.migrate().await.unwrap();
        storage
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
            group: Some("production".to_string()),
            tags: Vec::new(),
        }
    }

    fn association(page_id: Uuid, monitor_id: Uuid, display_order: u32) -> StatusPageMonitor {
        StatusPageMonitor {
            status_page_id: page_id,
            monitor_id,
            display_order,
        }
    }

    #[tokio::test]
    async fn supports_multiple_pages_publication_and_ordered_associations() {
        let storage = setup().await;
        let first = monitor("first");
        let second = monitor("second");
        let third = monitor("third");
        for monitor in [&first, &second, &third] {
            storage.create_monitor(monitor).await.unwrap();
        }

        let mut public_page =
            StatusPage::new("Public".to_string(), "public".to_string(), None, true);
        let private_page = StatusPage::new(
            "Private".to_string(),
            "private".to_string(),
            Some("Internal".to_string()),
            false,
        );
        storage
            .create_status_page(
                &public_page,
                &[
                    association(public_page.id, second.id, 0),
                    association(public_page.id, first.id, 1),
                ],
            )
            .await
            .unwrap();
        storage
            .create_status_page(&private_page, &[association(private_page.id, third.id, 0)])
            .await
            .unwrap();

        assert_eq!(storage.list_status_pages().await.unwrap().len(), 2);
        assert!(storage.is_monitor_public(first.id).await.unwrap());
        assert!(storage.is_monitor_public(second.id).await.unwrap());
        assert!(!storage.is_monitor_public(third.id).await.unwrap());
        assert!(
            !storage
                .get_status_page_by_slug("private")
                .await
                .unwrap()
                .unwrap()
                .public
        );
        let associations = storage
            .list_status_page_monitors(public_page.id)
            .await
            .unwrap();
        assert_eq!(
            associations
                .iter()
                .map(|association| association.monitor_id)
                .collect::<Vec<_>>(),
            vec![second.id, first.id]
        );

        public_page.public = false;
        public_page.description = Some("Updated".to_string());
        storage
            .update_status_page(
                &public_page,
                &[
                    association(public_page.id, third.id, 0),
                    association(public_page.id, first.id, 1),
                ],
            )
            .await
            .unwrap();
        let updated = storage
            .get_status_page(public_page.id)
            .await
            .unwrap()
            .unwrap();
        assert!(!updated.public);
        assert_eq!(updated.description.as_deref(), Some("Updated"));
        assert_eq!(
            storage
                .list_status_page_monitors(public_page.id)
                .await
                .unwrap()
                .iter()
                .map(|association| association.monitor_id)
                .collect::<Vec<_>>(),
            vec![third.id, first.id]
        );
        assert_eq!(
            storage
                .list_status_page_monitors(private_page.id)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn monitor_and_page_deletion_cascade_to_associations() {
        let storage = setup().await;
        let first = monitor("first");
        let second = monitor("second");
        storage.create_monitor(&first).await.unwrap();
        storage.create_monitor(&second).await.unwrap();
        let page = StatusPage::new("Page".to_string(), "page".to_string(), None, true);
        storage
            .create_status_page(
                &page,
                &[
                    association(page.id, first.id, 0),
                    association(page.id, second.id, 1),
                ],
            )
            .await
            .unwrap();

        storage.delete_monitor(first.id).await.unwrap();
        assert_eq!(
            storage
                .list_status_page_monitors(page.id)
                .await
                .unwrap()
                .len(),
            1
        );
        storage.delete_status_page(page.id).await.unwrap();
        assert!(storage.get_status_page(page.id).await.unwrap().is_none());
        assert!(storage
            .list_status_page_monitors(page.id)
            .await
            .unwrap()
            .is_empty());
        assert!(storage.get_monitor(second.id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn invalid_association_rolls_back_create_and_update() {
        let storage = setup().await;
        let monitor = monitor("monitor");
        storage.create_monitor(&monitor).await.unwrap();
        let page = StatusPage::new("Page".to_string(), "page".to_string(), None, true);
        let missing = Uuid::new_v4();

        assert!(storage
            .create_status_page(
                &page,
                &[
                    association(page.id, monitor.id, 0),
                    association(page.id, missing, 1),
                ],
            )
            .await
            .is_err());
        assert!(storage.get_status_page(page.id).await.unwrap().is_none());

        storage
            .create_status_page(&page, &[association(page.id, monitor.id, 0)])
            .await
            .unwrap();
        let mut changed = page.clone();
        changed.name = "Changed".to_string();
        assert!(storage
            .update_status_page(&changed, &[association(page.id, missing, 0)])
            .await
            .is_err());
        assert_eq!(
            storage
                .get_status_page(page.id)
                .await
                .unwrap()
                .unwrap()
                .name,
            "Page"
        );
        assert_eq!(
            storage.list_status_page_monitors(page.id).await.unwrap()[0].monitor_id,
            monitor.id
        );
    }
}
