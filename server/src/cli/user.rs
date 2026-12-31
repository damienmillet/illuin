use clap::{Args, Subcommand};
use illuin_core::{Config, User, UserRole};
use illuin_storage::{SqliteStorage, Storage};
use std::path::Path;

#[derive(Args, Debug)]
pub struct UserArgs {
    #[command(subcommand)]
    pub command: UserCommands,
}

#[derive(Subcommand, Debug)]
pub enum UserCommands {
    /// Create a dashboard user
    Add(AddUserArgs),
    /// List dashboard users
    List(ListUsersArgs),
    /// Remove a dashboard user
    Remove(RemoveUserArgs),
}

#[derive(Args, Debug)]
pub struct AddUserArgs {
    /// Username for the new user
    pub username: String,

    /// Password for the new user (read from stdin if omitted)
    #[arg(long)]
    pub password: Option<String>,

    /// Path to the configuration file
    #[arg(short, long, default_value = "illuin.toml")]
    pub config: String,

    /// Path to the SQLite database
    #[arg(short, long)]
    pub database: Option<String>,
}

#[derive(Args, Debug)]
pub struct ListUsersArgs {
    /// Path to the configuration file
    #[arg(short, long, default_value = "illuin.toml")]
    pub config: String,

    /// Path to the SQLite database
    #[arg(short, long)]
    pub database: Option<String>,
}

#[derive(Args, Debug)]
pub struct RemoveUserArgs {
    /// Username to remove
    pub username: String,

    /// Path to the configuration file
    #[arg(short, long, default_value = "illuin.toml")]
    pub config: String,

    /// Path to the SQLite database
    #[arg(short, long)]
    pub database: Option<String>,
}

pub async fn run(args: UserArgs) -> anyhow::Result<()> {
    match args.command {
        UserCommands::Add(add) => add_user(add).await,
        UserCommands::List(list) => list_users(list).await,
        UserCommands::Remove(remove) => remove_user(remove).await,
    }
}

async fn add_user(args: AddUserArgs) -> anyhow::Result<()> {
    let username = args.username.trim().to_string();
    if username.is_empty() {
        anyhow::bail!("Username cannot be empty");
    }

    let password = match args.password {
        Some(password) => password,
        None => {
            eprint!("Password for {username}: ");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            line.trim_end().to_string()
        }
    };
    if password.len() < 8 {
        anyhow::bail!("Password must be at least 8 characters");
    }

    let storage = open_storage(&args.config, args.database).await?;
    if storage.get_user_by_username(&username).await?.is_some() {
        anyhow::bail!("User '{username}' already exists");
    }

    let password_hash = illuin_web::auth::hash_password(&password)?;
    let user = User::new(username.clone(), password_hash, UserRole::Admin);
    storage.create_user(&user).await?;

    println!("User '{username}' created (role: admin).");
    println!("The dashboard now requires authentication.");
    Ok(())
}

async fn list_users(args: ListUsersArgs) -> anyhow::Result<()> {
    let storage = open_storage(&args.config, args.database).await?;
    let users = storage.list_users().await?;

    if users.is_empty() {
        println!("No users yet: the dashboard is in setup mode (unprotected).");
        println!("Create one with: illuin user add <username>");
        return Ok(());
    }

    for user in users {
        println!("- {} (role: {})", user.username, user.role);
    }
    Ok(())
}

async fn remove_user(args: RemoveUserArgs) -> anyhow::Result<()> {
    let storage = open_storage(&args.config, args.database).await?;
    let user = storage
        .get_user_by_username(&args.username)
        .await?
        .ok_or_else(|| anyhow::anyhow!("User '{}' not found", args.username))?;

    storage.delete_user(user.id).await?;
    println!("User '{}' removed.", args.username);

    if storage.count_users().await? == 0 {
        println!("Warning: no users remain; the dashboard is back in setup mode (unprotected).");
    }
    Ok(())
}

async fn open_storage(
    config_path: &str,
    database: Option<String>,
) -> anyhow::Result<SqliteStorage> {
    let config = if Path::new(config_path).exists() {
        Some(Config::load(config_path).map_err(|errors| {
            let details = errors
                .iter()
                .map(|error| error.to_string())
                .collect::<Vec<_>>()
                .join("\n");
            anyhow::anyhow!("Invalid configuration:\n{details}")
        })?)
    } else {
        None
    };

    let db_path = database
        .or_else(|| std::env::var("ILLUIN_DATABASE").ok())
        .or_else(|| config.map(|config| config.database.path))
        .unwrap_or_else(|| "illuin.db".to_string());

    let storage = SqliteStorage::new(&db_path).await?;
    storage.migrate().await?;
    Ok(storage)
}
