use clap::{Args, Subcommand};
use illuin_core::Config;
use illuin_storage::{Backup, SqliteStorage, Storage};
use std::path::{Path, PathBuf};

#[derive(Args, Debug)]
pub struct BackupArgs {
    #[command(subcommand)]
    pub command: BackupCommands,
}

#[derive(Subcommand, Debug)]
pub enum BackupCommands {
    /// Export non-secret persistent state to versioned JSON
    Export(ExportArgs),
    /// Restore versioned JSON into an empty SQLite database
    Restore(RestoreArgs),
}

#[derive(Args, Debug)]
pub struct DatabaseArgs {
    /// Path to the configuration file
    #[arg(short, long, default_value = "illuin.toml")]
    pub config: String,

    /// Path to the SQLite database
    #[arg(short, long)]
    pub database: Option<String>,
}

#[derive(Args, Debug)]
pub struct ExportArgs {
    #[command(flatten)]
    pub database: DatabaseArgs,

    /// Destination JSON file
    #[arg(short, long, default_value = "illuin-backup.json")]
    pub output: PathBuf,
}

#[derive(Args, Debug)]
pub struct RestoreArgs {
    #[command(flatten)]
    pub database: DatabaseArgs,

    /// Source JSON file
    #[arg(short, long)]
    pub input: PathBuf,
}

pub async fn run(args: BackupArgs) -> anyhow::Result<()> {
    match args.command {
        BackupCommands::Export(args) => export(args).await,
        BackupCommands::Restore(args) => restore(args).await,
    }
}

async fn export(args: ExportArgs) -> anyhow::Result<()> {
    let (storage, config) = open_database(&args.database, false).await?;
    let mut backup = storage.export_backup().await?;
    if let Some(config) = config {
        backup.settings.include_config_defaults(&config);
    }
    let json = backup.to_json()?;
    std::fs::write(&args.output, json)?;
    println!(
        "Exported {} monitor(s) to {}",
        backup.monitors.len(),
        args.output.display()
    );
    Ok(())
}

async fn restore(args: RestoreArgs) -> anyhow::Result<()> {
    let input = std::fs::read_to_string(&args.input)?;
    let backup = Backup::from_json(&input)?;
    let (storage, _) = open_database(&args.database, true).await?;
    storage.restore_backup(backup).await?;
    println!("Restored backup from {}", args.input.display());
    Ok(())
}

async fn open_database(
    args: &DatabaseArgs,
    migrate: bool,
) -> anyhow::Result<(SqliteStorage, Option<Config>)> {
    let config = super::serve::load_config(Path::new(&args.config))?;
    let path = args
        .database
        .clone()
        .or_else(|| std::env::var("ILLUIN_DATABASE").ok())
        .or_else(|| config.as_ref().map(|config| config.database.path.clone()))
        .unwrap_or_else(|| "illuin.db".to_string());
    if !migrate && path != ":memory:" && !Path::new(&path).exists() {
        anyhow::bail!("Database '{path}' does not exist");
    }
    let storage = SqliteStorage::new(&path).await?;
    if migrate {
        storage.migrate().await?;
    }
    Ok((storage, config))
}
