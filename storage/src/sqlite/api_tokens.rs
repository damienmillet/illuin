use super::{parse_stored_timestamp, serde_err, SqliteStorage};
use crate::{ApiTokenRecord, ApiTokenScope};
use rusqlite::Row;
use std::str::FromStr;
use uuid::Uuid;

fn row_to_token(row: &Row) -> rusqlite::Result<ApiTokenRecord> {
    let id: String = row.get(0)?;
    let scope: String = row.get(3)?;
    let created_at: String = row.get(4)?;
    let revoked_at: Option<String> = row.get(5)?;
    Ok(ApiTokenRecord {
        id: Uuid::from_str(&id).map_err(serde_err)?,
        name: row.get(1)?,
        token_hash: row.get(2)?,
        scope: match scope.as_str() {
            "read" => ApiTokenScope::Read,
            "write" => ApiTokenScope::Write,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        created_at: parse_stored_timestamp(&created_at).map_err(serde_err)?,
        revoked_at: revoked_at
            .map(|value| parse_stored_timestamp(&value).map_err(serde_err))
            .transpose()?,
    })
}

impl SqliteStorage {
    pub(super) async fn create_api_token(&self, token: &ApiTokenRecord) -> anyhow::Result<()> {
        let token = token.clone();
        self.conn
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO api_tokens (id, name, token_hash, scope, created_at, revoked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        token.id.to_string(),
                        token.name,
                        token.token_hash,
                        token.scope.as_str(),
                        token.created_at.to_string(),
                        token.revoked_at.map(|value| value.to_string()),
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub(super) async fn list_api_tokens(&self) -> anyhow::Result<Vec<ApiTokenRecord>> {
        let result = self
            .conn
            .call(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, name, token_hash, scope, created_at, revoked_at FROM api_tokens ORDER BY created_at, id",
                )?;
                let rows = stmt
                    .query_map([], row_to_token)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        Ok(result)
    }

    pub(super) async fn revoke_api_token(
        &self,
        id: Uuid,
        revoked_at: jiff::Timestamp,
    ) -> anyhow::Result<bool> {
        let result = self
            .conn
            .call(move |conn| {
                let changed = conn.execute(
                    "UPDATE api_tokens SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
                    rusqlite::params![id.to_string(), revoked_at.to_string()],
                )?;
                if changed > 0 {
                    return Ok(true);
                }
                let exists = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM api_tokens WHERE id = ?1)",
                    rusqlite::params![id.to_string()],
                    |row| row.get::<_, bool>(0),
                )?;
                Ok(exists)
            })
            .await?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use crate::{ApiTokenRecord, ApiTokenScope, SqliteStorage, Storage};
    use uuid::Uuid;

    fn token() -> ApiTokenRecord {
        ApiTokenRecord {
            id: Uuid::new_v4(),
            name: "CI".to_string(),
            token_hash: "hash-one".to_string(),
            scope: ApiTokenScope::Read,
            created_at: jiff::Timestamp::now(),
            revoked_at: None,
        }
    }

    #[tokio::test]
    async fn revocation_and_metadata_survive_reopen() {
        let path = std::env::temp_dir().join(format!("illuin-token-{}.db", Uuid::new_v4()));
        let storage = SqliteStorage::new(&path).await.unwrap();
        storage.migrate().await.unwrap();
        let token = token();
        storage.create_api_token(&token).await.unwrap();
        let revoked_at = jiff::Timestamp::now();
        assert!(storage
            .revoke_api_token(token.id, revoked_at)
            .await
            .unwrap());
        assert!(!storage
            .revoke_api_token(Uuid::new_v4(), revoked_at)
            .await
            .unwrap());
        drop(storage);

        let storage = SqliteStorage::new(&path).await.unwrap();
        let tokens = storage.list_api_tokens().await.unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].token_hash, "hash-one");
        assert_eq!(tokens[0].revoked_at, Some(revoked_at));
        drop(storage);
        let _ = std::fs::remove_file(path);
    }
}
