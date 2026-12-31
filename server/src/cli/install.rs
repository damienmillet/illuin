use clap::Args;
use std::path::Path;
use std::process::Command;
use uuid::Uuid;

#[derive(Args, Debug)]
pub struct InstallArgs {
    /// Installation directory for the binary
    #[arg(long, default_value = "/usr/local/bin")]
    pub install_dir: String,

    /// Configuration directory
    #[arg(long, default_value = "/etc/illuin")]
    pub config_dir: String,

    /// State directory for data
    #[arg(long, default_value = "/var/lib/illuin")]
    pub state_dir: String,

    /// Skip creating the systemd service
    #[arg(long)]
    pub no_service: bool,

    /// Skip creating the system user
    #[arg(long)]
    pub no_user: bool,

    /// Skip granting CAP_NET_RAW capability
    #[arg(long)]
    pub no_capabilities: bool,
}

const SYSTEMD_SERVICE: &str = r#"[Unit]
Description=Illuin Uptime Monitor
Documentation=https://github.com/damienmillet/illuin
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=illuin
Group=illuin
ExecStart={install_dir}/illuin serve --config {config_dir}/illuin.toml --database {state_dir}/illuin.db
WorkingDirectory={state_dir}
Restart=on-failure
RestartSec=5s

# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictRealtime=true
RestrictSUIDSGID=true
RemoveIPC=true

# Required for ICMP ping
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW

# State directory
StateDirectory=illuin
ReadWritePaths={state_dir}

# Environment
Environment=RUST_LOG=info
Environment=ILLUIN_HOST=127.0.0.1
Environment=ILLUIN_PORT=8080
EnvironmentFile=-{config_dir}/illuin.env

[Install]
WantedBy=multi-user.target
"#;

const DEFAULT_CONFIG: &str = r#"[server]
host = "127.0.0.1"
port = 8080

[database]
path = "{state_dir}/illuin.db"

[[monitors]]
name = "Example"
type = "http"
url = "https://example.com"
interval_seconds = 60
"#;

fn generate_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

pub fn run(args: InstallArgs) -> anyhow::Result<()> {
    if !cfg!(target_os = "linux") {
        anyhow::bail!("install is only supported on Linux");
    }

    if !is_root() {
        anyhow::bail!("install must be run as root (try: sudo illuin install)");
    }

    let install_dir = Path::new(&args.install_dir);
    let config_dir = Path::new(&args.config_dir);
    let state_dir = Path::new(&args.state_dir);

    println!("Installing Illuin...");

    // Create directories
    println!("Creating directories...");
    std::fs::create_dir_all(config_dir)?;
    std::fs::create_dir_all(state_dir)?;

    // Create system user
    if !args.no_user {
        create_user(state_dir)?;
    }

    // Copy binary
    let current_exe = std::env::current_exe()?;
    let target_binary = install_dir.join("illuin");
    println!("Installing binary to {}...", target_binary.display());
    std::fs::copy(&current_exe, &target_binary)?;
    set_permissions(&target_binary, 0o755)?;

    // Set capabilities
    if !args.no_capabilities {
        println!("Granting CAP_NET_RAW for ICMP ping...");
        let status = Command::new("setcap")
            .arg("cap_net_raw+ep")
            .arg(&target_binary)
            .status()?;
        if !status.success() {
            eprintln!("Warning: failed to set capabilities, ICMP ping may not work");
        }
    }

    // Set ownership
    if !args.no_user {
        set_ownership(state_dir, "illuin", "illuin")?;
        set_ownership(config_dir, "illuin", "illuin")?;
    }

    // Create default config
    let config_path = config_dir.join("illuin.toml");
    if !config_path.exists() {
        println!("Creating default config at {}...", config_path.display());
        let config_content = DEFAULT_CONFIG.replace("{state_dir}", &args.state_dir);
        std::fs::write(&config_path, config_content)?;
        if !args.no_user {
            set_ownership(&config_path, "illuin", "illuin")?;
        }
    }

    // Create environment file with generated tokens
    let env_path = config_dir.join("illuin.env");
    if !env_path.exists() {
        let admin_token = generate_token();
        let mcp_token = generate_token();
        let mcp_write_token = generate_token();
        println!("Creating environment file at {}...", env_path.display());
        let env_content = format!(
            "ILLUIN_ADMIN_TOKEN={admin_token}\nILLUIN_MCP_TOKEN={mcp_token}\nILLUIN_MCP_WRITE_TOKEN={mcp_write_token}\n"
        );
        std::fs::write(&env_path, env_content)?;
        set_permissions(&env_path, 0o600)?;
        if !args.no_user {
            set_ownership(&env_path, "illuin", "illuin")?;
        }
        println!("Generated tokens (shown once, store them safely):");
        println!("  ILLUIN_ADMIN_TOKEN={admin_token}");
        println!("  ILLUIN_MCP_TOKEN={mcp_token}");
        println!("  ILLUIN_MCP_WRITE_TOKEN={mcp_write_token}");
    }

    // Install systemd service
    if !args.no_service {
        install_systemd_service(install_dir, config_dir, state_dir)?;
    }

    println!();
    println!("Illuin installed successfully!");
    println!("  Binary: {}", target_binary.display());
    println!("  Config: {}", config_path.display());
    println!("  Env:    {}", env_path.display());
    println!("  Data:   {}/", state_dir.display());
    println!();
    println!("Next steps:");
    println!("  1. Edit {}", config_path.display());
    if !args.no_service {
        println!("  2. sudo systemctl enable --now illuin");
        println!("  3. Open http://127.0.0.1:8080");
    } else {
        println!("  2. Run: {} serve", target_binary.display());
    }

    Ok(())
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

fn create_user(state_dir: &Path) -> anyhow::Result<()> {
    let check = Command::new("id").arg("illuin").output()?;
    if check.status.success() {
        println!("User 'illuin' already exists");
        return Ok(());
    }

    println!("Creating system user 'illuin'...");
    let status = Command::new("useradd")
        .arg("--system")
        .arg("--home-dir")
        .arg(state_dir)
        .arg("--shell")
        .arg("/usr/sbin/nologin")
        .arg("illuin")
        .status()?;

    if !status.success() {
        anyhow::bail!("Failed to create user 'illuin'");
    }

    Ok(())
}

fn set_permissions(path: &Path, mode: u32) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn set_ownership(path: &Path, user: &str, group: &str) -> anyhow::Result<()> {
    let owner = format!("{}:{}", user, group);
    let status = Command::new("chown")
        .arg("-R")
        .arg(&owner)
        .arg(path)
        .status()?;
    if !status.success() {
        eprintln!("Warning: failed to set ownership on {}", path.display());
    }
    Ok(())
}

fn install_systemd_service(
    install_dir: &Path,
    config_dir: &Path,
    state_dir: &Path,
) -> anyhow::Result<()> {
    let service_path = Path::new("/etc/systemd/system/illuin.service");

    if let Some(parent) = service_path.parent() {
        if !parent.exists() {
            println!("Skipping systemd service (systemd not found)");
            return Ok(());
        }
    }

    println!("Installing systemd service...");
    let service_content = SYSTEMD_SERVICE
        .replace("{install_dir}", &install_dir.to_string_lossy())
        .replace("{config_dir}", &config_dir.to_string_lossy())
        .replace("{state_dir}", &state_dir.to_string_lossy());

    std::fs::write(service_path, service_content)?;

    Command::new("systemctl").arg("daemon-reload").status()?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::generate_token;

    #[test]
    fn generated_token_is_64_hex_chars() {
        let token = generate_token();
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn generated_tokens_are_unique() {
        assert_ne!(generate_token(), generate_token());
    }
}
