use clap::Args;
use std::path::Path;
use std::process::Command;

#[derive(Args, Debug)]
pub struct UninstallArgs {
    /// Installation directory where the binary is located
    #[arg(long, default_value = "/usr/local/bin")]
    pub install_dir: String,

    /// Configuration directory
    #[arg(long, default_value = "/etc/illuin")]
    pub config_dir: String,

    /// State directory
    #[arg(long, default_value = "/var/lib/illuin")]
    pub state_dir: String,

    /// Also remove configuration and data directories
    #[arg(long)]
    pub purge: bool,

    /// Don't ask for confirmation
    #[arg(short, long)]
    pub yes: bool,
}

pub fn run(args: UninstallArgs) -> anyhow::Result<()> {
    if !cfg!(target_os = "linux") {
        anyhow::bail!("uninstall is only supported on Linux");
    }

    if !is_root() {
        anyhow::bail!("uninstall must be run as root (try: sudo illuin uninstall)");
    }

    if !args.yes {
        println!("This will remove the Illuin service and binary.");
        if args.purge {
            println!("Configuration and data directories will also be removed.");
        }
        print!("Continue? [y/N] ");
        use std::io::Write;
        std::io::stdout().flush()?;

        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        if !input.trim().eq_ignore_ascii_case("y") {
            println!("Aborted.");
            return Ok(());
        }
    }

    let install_dir = Path::new(&args.install_dir);
    let config_dir = Path::new(&args.config_dir);
    let state_dir = Path::new(&args.state_dir);

    // Stop and disable service
    println!("Stopping and disabling service...");
    let _ = Command::new("systemctl").args(["stop", "illuin"]).status();
    let _ = Command::new("systemctl")
        .args(["disable", "illuin"])
        .status();

    // Remove systemd service
    let service_path = Path::new("/etc/systemd/system/illuin.service");
    if service_path.exists() {
        println!("Removing systemd service...");
        std::fs::remove_file(service_path)?;
        let _ = Command::new("systemctl").arg("daemon-reload").status();
    }

    // Remove binary
    let binary_path = install_dir.join("illuin");
    if binary_path.exists() {
        println!("Removing binary...");
        std::fs::remove_file(&binary_path)?;
    }

    // Remove backup if exists
    let backup_path = install_dir.join("illuin.backup");
    if backup_path.exists() {
        std::fs::remove_file(&backup_path)?;
    }

    // Purge directories if requested
    if args.purge {
        if config_dir.exists() {
            println!("Removing config directory...");
            std::fs::remove_dir_all(config_dir)?;
        }
        if state_dir.exists() {
            println!("Removing state directory...");
            std::fs::remove_dir_all(state_dir)?;
        }

        // Remove user
        println!("Removing system user...");
        let _ = Command::new("userdel").arg("illuin").status();
    }

    println!();
    println!("Illuin has been uninstalled.");

    Ok(())
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}
