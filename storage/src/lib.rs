//! Storage layer for Illuin.
//!
//! Provides a `Storage` trait with a SQLite backend (WAL mode).
//! The trait abstraction allows a future PostgreSQL backend without rewriting.

pub mod backup;
pub mod migrations;
pub mod sqlite;
pub mod trait_def;

pub use backup::{Backup, BackupSettings, BACKUP_FORMAT_VERSION};
pub use sqlite::SqliteStorage;
pub use trait_def::{
    AcknowledgementOutcome, ApiTokenRecord, ApiTokenScope, NotificationDelivery, NotificationKind,
    PushTokenRecord, Storage,
};
