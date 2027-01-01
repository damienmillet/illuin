use clap::{Args, Subcommand, ValueEnum};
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
    /// Change a dashboard user's role
    SetRole(SetRoleArgs),
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum RoleArg {
    Owner,
    Admin,
    Viewer,
}

impl From<RoleArg> for UserRole {
    fn from(role: RoleArg) -> Self {
        match role {
            RoleArg::Owner => Self::Owner,
            RoleArg::Admin => Self::Admin,
            RoleArg::Viewer => Self::Viewer,
        }
    }
}

#[derive(Args, Debug)]
pub struct AddUserArgs {
    /// Username for the new user
    pub username: String,

    /// Password for the new user (read from stdin if omitted)
    #[arg(long)]
    pub password: Option<String>,

    /// Role for the new user (first user is always owner; default is viewer)
    #[arg(long, value_enum)]
    pub role: Option<RoleArg>,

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

#[derive(Args, Debug)]
pub struct SetRoleArgs {
    /// Username whose role should change
    pub username: String,

    /// New role: owner, admin, or viewer
    #[arg(value_enum)]
    pub role: RoleArg,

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
        UserCommands::SetRole(set_role) => change_role(set_role).await,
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
    let user_count = storage.count_users().await?;
    let role = args.role.map(UserRole::from).unwrap_or_else(|| {
        if user_count == 0 {
            UserRole::Owner
        } else {
            UserRole::Viewer
        }
    });
    let user = User::new(username.clone(), password_hash, role);
    storage.create_user(&user).await?;
    let created = storage
        .get_user_by_username(&username)
        .await?
        .ok_or_else(|| anyhow::anyhow!("User '{username}' could not be loaded after creation"))?;

    println!("User '{username}' created (role: {}).", created.role);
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

async fn change_role(args: SetRoleArgs) -> anyhow::Result<()> {
    let storage = open_storage(&args.config, args.database).await?;
    let user = storage
        .get_user_by_username(&args.username)
        .await?
        .ok_or_else(|| anyhow::anyhow!("User '{}' not found", args.username))?;
    let role = UserRole::from(args.role);
    if !storage.update_user_role(user.id, role).await? {
        anyhow::bail!("User '{}' not found", args.username);
    }
    println!("User '{}' role changed to {role}.", args.username);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn add_args(path: &Path, username: &str, role: Option<RoleArg>) -> AddUserArgs {
        AddUserArgs {
            username: username.to_string(),
            password: Some("password123".to_string()),
            role,
            config: path.join("missing.toml").to_string_lossy().into_owned(),
            database: Some(path.join("users.db").to_string_lossy().into_owned()),
        }
    }

    #[tokio::test]
    async fn first_user_is_owner_later_users_default_to_viewer_and_roles_change() {
        let directory = tempfile::tempdir().unwrap();
        add_user(add_args(directory.path(), "first", None))
            .await
            .unwrap();
        add_user(add_args(directory.path(), "second", None))
            .await
            .unwrap();
        add_user(add_args(directory.path(), "third", Some(RoleArg::Admin)))
            .await
            .unwrap();
        let storage = open_storage(
            &directory.path().join("missing.toml").to_string_lossy(),
            Some(
                directory
                    .path()
                    .join("users.db")
                    .to_string_lossy()
                    .into_owned(),
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            storage
                .get_user_by_username("first")
                .await
                .unwrap()
                .unwrap()
                .role,
            UserRole::Owner
        );
        assert_eq!(
            storage
                .get_user_by_username("second")
                .await
                .unwrap()
                .unwrap()
                .role,
            UserRole::Viewer
        );
        assert_eq!(
            storage
                .get_user_by_username("third")
                .await
                .unwrap()
                .unwrap()
                .role,
            UserRole::Admin
        );

        change_role(SetRoleArgs {
            username: "second".to_string(),
            role: RoleArg::Admin,
            config: directory
                .path()
                .join("missing.toml")
                .to_string_lossy()
                .into_owned(),
            database: Some(
                directory
                    .path()
                    .join("users.db")
                    .to_string_lossy()
                    .into_owned(),
            ),
        })
        .await
        .unwrap();
        assert_eq!(
            storage
                .get_user_by_username("second")
                .await
                .unwrap()
                .unwrap()
                .role,
            UserRole::Admin
        );
        assert!(change_role(SetRoleArgs {
            username: "first".to_string(),
            role: RoleArg::Viewer,
            config: directory
                .path()
                .join("missing.toml")
                .to_string_lossy()
                .into_owned(),
            database: Some(
                directory
                    .path()
                    .join("users.db")
                    .to_string_lossy()
                    .into_owned()
            ),
        })
        .await
        .is_err());
    }
}
