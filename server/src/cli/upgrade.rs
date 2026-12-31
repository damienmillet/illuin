use clap::Args;
use serde::Deserialize;
use std::path::Path;
use std::process::Command;

#[derive(Args, Debug)]
pub struct UpgradeArgs {
    /// Installation directory where the binary is located
    #[arg(long, default_value = "/usr/local/bin")]
    pub install_dir: String,

    /// Specific version to upgrade to (default: latest)
    #[arg(long)]
    pub version: Option<String>,

    /// Don't restart the service after upgrade
    #[arg(long)]
    pub no_restart: bool,
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    assets: Vec<GitHubAsset>,
}

#[derive(Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

const GITHUB_API_LATEST: &str = "https://api.github.com/repos/damienmillet/illuin/releases/latest";
const GITHUB_API_RELEASE: &str = "https://api.github.com/repos/damienmillet/illuin/releases/tags/";

pub async fn run(args: UpgradeArgs) -> anyhow::Result<()> {
    if !cfg!(target_os = "linux") {
        anyhow::bail!("upgrade is only supported on Linux");
    }

    if !is_root() {
        anyhow::bail!("upgrade must be run as root (try: sudo illuin upgrade)");
    }

    let arch = detect_arch()?;
    let asset_name = format!("illuin-{}-unknown-linux-musl", arch);

    println!("Checking for latest Illuin release...");

    let release = fetch_release(args.version.as_deref()).await?;
    println!("Latest release: {}", release.tag_name);

    let asset = release
        .assets
        .iter()
        .find(|a| a.name == asset_name)
        .ok_or_else(|| anyhow::anyhow!("No asset found for architecture {}", arch))?;

    println!("Downloading {}...", asset.name);

    let temp_dir = tempfile::tempdir()?;
    let temp_binary = temp_dir.path().join("illuin");

    download_file(&asset.browser_download_url, &temp_binary).await?;

    // Verify the downloaded binary
    verify_download(&temp_binary)?;

    let install_dir = Path::new(&args.install_dir);
    let target_binary = install_dir.join("illuin");
    let backup_binary = install_dir.join("illuin.backup");

    // Stop service if running
    let service_was_active = is_service_active();
    if service_was_active && !args.no_restart {
        println!("Stopping illuin service...");
        let _ = Command::new("systemctl").args(["stop", "illuin"]).status();
    }

    // Backup current binary
    if target_binary.exists() {
        println!("Backing up current binary...");
        std::fs::copy(&target_binary, &backup_binary)?;
    }

    // Install new binary
    println!("Installing new binary...");
    std::fs::copy(&temp_binary, &target_binary)?;
    set_permissions(&target_binary, 0o755)?;

    // Re-apply capabilities
    println!("Re-applying capabilities...");
    let _ = Command::new("setcap")
        .arg("cap_net_raw+ep")
        .arg(&target_binary)
        .status();

    // Restart service
    if service_was_active && !args.no_restart {
        println!("Starting illuin service...");
        let status = Command::new("systemctl")
            .args(["start", "illuin"])
            .status()?;
        if !status.success() {
            eprintln!("Warning: failed to start service, restoring backup...");
            if backup_binary.exists() {
                std::fs::copy(&backup_binary, &target_binary)?;
                let _ = Command::new("systemctl").args(["start", "illuin"]).status();
            }
            anyhow::bail!("Failed to start service after upgrade");
        }
    }

    // Clean up backup
    if backup_binary.exists() {
        std::fs::remove_file(&backup_binary)?;
    }

    println!();
    println!("Successfully upgraded to {}!", release.tag_name);

    Ok(())
}

fn verify_download(path: &Path) -> anyhow::Result<()> {
    set_permissions(path, 0o755)?;

    println!("Verifying download...");
    let output = Command::new(path).arg("--version").output()?;
    if !output.status.success() {
        anyhow::bail!("Downloaded binary failed verification");
    }
    println!(
        "Downloaded: {}",
        String::from_utf8_lossy(&output.stdout).trim()
    );

    Ok(())
}

fn detect_arch() -> anyhow::Result<String> {
    let arch = std::env::consts::ARCH;
    match arch {
        "x86_64" => Ok("x86_64".to_string()),
        "aarch64" => Ok("aarch64".to_string()),
        _ => anyhow::bail!("Unsupported architecture: {}", arch),
    }
}

async fn fetch_release(version: Option<&str>) -> anyhow::Result<GitHubRelease> {
    let url = match version {
        Some(v) => format!("{}{}", GITHUB_API_RELEASE, v),
        None => GITHUB_API_LATEST.to_string(),
    };

    let client = reqwest::Client::new();
    let response = client
        .get(&url)
        .header("User-Agent", "illuin-upgrade")
        .header("Accept", "application/vnd.github.v3+json")
        .send()
        .await?;

    if !response.status().is_success() {
        anyhow::bail!("Failed to fetch release info: HTTP {}", response.status());
    }

    let release: GitHubRelease = response.json().await?;
    Ok(release)
}

async fn download_file(url: &str, dest: &Path) -> anyhow::Result<()> {
    let client = reqwest::Client::new();
    let response = client
        .get(url)
        .header("User-Agent", "illuin-upgrade")
        .send()
        .await?;

    if !response.status().is_success() {
        anyhow::bail!("Failed to download: HTTP {}", response.status());
    }

    let bytes = response.bytes().await?;
    std::fs::write(dest, &bytes)?;
    Ok(())
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

fn is_service_active() -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", "illuin"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn set_permissions(path: &Path, mode: u32) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::verify_download;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn verify_download_makes_binary_executable() {
        let temp_dir = tempfile::tempdir().unwrap();
        let binary = temp_dir.path().join("illuin");
        std::fs::write(&binary, "#!/bin/sh\necho 'illuin 0.1.6'\n").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o644)).unwrap();

        verify_download(&binary).unwrap();

        let mode = std::fs::metadata(&binary).unwrap().permissions().mode();
        assert_ne!(mode & 0o111, 0);
    }
}
