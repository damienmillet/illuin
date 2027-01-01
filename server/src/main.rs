mod cli;

use clap::Parser;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = cli::Cli::parse();

    match args.command {
        Some(cli::Commands::Backup(backup_args)) => cli::backup::run(backup_args).await,
        Some(cli::Commands::Check(check_args)) => match cli::check::run(check_args).await {
            Ok(code) => std::process::exit(code),
            Err(error) => {
                eprintln!("{error:#}");
                std::process::exit(2);
            }
        },
        Some(cli::Commands::Doctor(doctor_args)) => match cli::doctor::run(doctor_args).await {
            Ok(code) => std::process::exit(code),
            Err(error) => {
                eprintln!("{error:#}");
                std::process::exit(2);
            }
        },
        Some(cli::Commands::Serve(serve_args)) => cli::serve::run(serve_args).await,
        Some(cli::Commands::Install(install_args)) => cli::install::run(install_args),
        Some(cli::Commands::Upgrade(upgrade_args)) => cli::upgrade::run(upgrade_args).await,
        Some(cli::Commands::Uninstall(uninstall_args)) => cli::uninstall::run(uninstall_args),
        Some(cli::Commands::User(user_args)) => cli::user::run(user_args).await,
        None => cli::serve::run(cli::serve::ServeArgs::default()).await,
    }
}
