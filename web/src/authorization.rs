//! Shared role and route authorization policy.

use axum::http::Method;
use illuin_core::UserRole;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Owner,
    Admin,
    Viewer,
    LegacyOpen,
}

impl From<UserRole> for Access {
    fn from(role: UserRole) -> Self {
        match role {
            UserRole::Owner => Self::Owner,
            UserRole::Admin => Self::Admin,
            UserRole::Viewer => Self::Viewer,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    Read,
    Write,
    ManageTokens,
    ManageUsers,
}

fn is_read_only(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

pub fn api_permission(method: &Method, path: &str) -> Permission {
    if path == "/api/tokens" || path.starts_with("/api/tokens/") {
        Permission::ManageTokens
    } else if path == "/api/users" || path.starts_with("/api/users/") {
        Permission::ManageUsers
    } else if is_read_only(method) {
        Permission::Read
    } else {
        Permission::Write
    }
}

pub fn dashboard_permission(method: &Method, path: &str) -> Permission {
    if path == "/dashboard/users" || path.starts_with("/dashboard/users/") {
        Permission::ManageUsers
    } else if path == "/monitors/new" || path.ends_with("/edit") || path.ends_with("/delete") {
        Permission::Write
    } else if is_read_only(method) {
        Permission::Read
    } else {
        Permission::Write
    }
}

pub fn allows(access: Access, permission: Permission) -> bool {
    match permission {
        Permission::Read => true,
        Permission::Write => matches!(access, Access::Owner | Access::Admin | Access::LegacyOpen),
        Permission::ManageTokens | Permission::ManageUsers => access == Access::Owner,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matrix_is_deny_by_default_for_management_routes() {
        assert!(allows(Access::Owner, Permission::ManageUsers));
        assert!(!allows(Access::Admin, Permission::ManageUsers));
        assert!(!allows(Access::Viewer, Permission::ManageUsers));
        assert!(!allows(Access::LegacyOpen, Permission::ManageUsers));
        assert!(!allows(Access::Admin, Permission::ManageTokens));
        assert!(!allows(Access::Viewer, Permission::ManageTokens));
        assert!(!allows(Access::LegacyOpen, Permission::ManageTokens));
        assert!(!allows(Access::Viewer, Permission::Write));
        assert!(allows(Access::Viewer, Permission::Read));
    }

    #[test]
    fn management_paths_do_not_depend_on_http_method() {
        assert_eq!(
            api_permission(&Method::GET, "/api/users"),
            Permission::ManageUsers
        );
        assert_eq!(
            api_permission(&Method::POST, "/api/tokens/example"),
            Permission::ManageTokens
        );
        assert_eq!(
            dashboard_permission(&Method::GET, "/dashboard/users/example/role"),
            Permission::ManageUsers
        );
        assert_eq!(
            dashboard_permission(&Method::GET, "/monitors/new"),
            Permission::Write
        );
        assert_eq!(
            api_permission(&Method::POST, "/api/monitors"),
            Permission::Write
        );
    }
}
