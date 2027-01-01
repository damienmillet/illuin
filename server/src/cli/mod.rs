pub mod backup;
pub mod check;
pub mod doctor;
pub mod install;
pub mod serve;
pub mod uninstall;
pub mod upgrade;
pub mod user;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "illuin")]
#[command(about = "Self-hosted uptime monitor and status pages", long_about = None)]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Export or restore non-secret persistent state
    Backup(backup::BackupArgs),
    /// Run selected monitors once and exit with a CI-friendly status
    Check(check::CheckArgs),
    /// Diagnose environment and deployment issues without changing state
    Doctor(doctor::DoctorArgs),
    /// Start the Illuin server (default)
    Serve(serve::ServeArgs),
    /// Install Illuin as a systemd service (Linux only)
    Install(install::InstallArgs),
    /// Upgrade Illuin to the latest release
    Upgrade(upgrade::UpgradeArgs),
    /// Uninstall the Illuin systemd service (Linux only)
    Uninstall(uninstall::UninstallArgs),
    /// Manage dashboard users
    User(user::UserArgs),
}
