//! Authentication abstraction for sessions and wire adapters.
//!
//! The wire layer owns protocol-specific challenge/response framing; this
//! module provides the pluggable policy (`AuthProvider`) plus a static
//! password implementation that also adapts to the PG/MySQL server hooks.

use std::collections::HashMap;

use dendro_ir::wire::{SqlError, WireResult};

/// Credentials presented to an [`AuthProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest<'a> {
    pub user: &'a str,
    pub database: Option<&'a str>,
    /// Protocol-neutral credential (cleartext password where the wire
    /// mechanism allows recovering it; opaque token otherwise).
    pub credential: Option<&'a str>,
    /// Mechanism name (`cleartext`, `mysql_native_password`, ...).
    pub mechanism: &'a str,
}

/// Pluggable authentication policy.
pub trait AuthProvider: Send + Sync {
    fn authenticate(&self, request: &AuthRequest<'_>) -> WireResult<()>;
}

/// Static username/password or shared-password policy.
#[derive(Debug, Clone)]
pub struct StaticPasswordAuth {
    /// user -> password; `None` user key means "any user" with the single
    /// configured password. Empty password is allowed.
    users: HashMap<String, String>,
    any_user: Option<String>,
    trust: bool,
}

impl StaticPasswordAuth {
    /// Trust all connections (no credential required).
    pub fn trust() -> Self {
        Self {
            users: HashMap::new(),
            any_user: None,
            trust: true,
        }
    }

    /// Require a single shared password for any user.
    pub fn shared_password(password: impl Into<String>) -> Self {
        Self {
            users: HashMap::new(),
            any_user: Some(password.into()),
            trust: false,
        }
    }

    /// Require per-user passwords.
    pub fn per_user(users: HashMap<String, String>) -> Self {
        Self {
            users,
            any_user: None,
            trust: false,
        }
    }

    /// Add/override a user password (builder style).
    pub fn with_user(mut self, user: impl Into<String>, password: impl Into<String>) -> Self {
        self.trust = false;
        self.users.insert(user.into(), password.into());
        self
    }

    fn check(&self, user: &str, database: Option<&str>, credential: Option<&str>) -> WireResult<()> {
        if self.trust {
            return Ok(());
        }
        let _ = database;
        let expected = self
            .users
            .get(user)
            .or(self.any_user.as_ref())
            .ok_or_else(|| {
                SqlError::new(
                    "28P01",
                    format!("password authentication failed for user \"{user}\""),
                )
            })?;
        match credential {
            Some(pw) if pw == expected => Ok(()),
            _ => Err(SqlError::new(
                "28P01",
                format!("password authentication failed for user \"{user}\""),
            )),
        }
    }

    /// Password lookup used by the MySQL native-password server hook.
    pub fn password_for(&self, user: &str, _database: Option<&str>) -> Option<String> {
        if self.trust {
            // Trust cannot be represented by CredentialStore::password_for
            // without accepting any token; return an empty password, which
            // MySQL server treats as no-password authentication.
            return Some(String::new());
        }
        self.users
            .get(user)
            .or(self.any_user.as_ref())
            .cloned()
    }
}

impl Default for StaticPasswordAuth {
    fn default() -> Self {
        Self::trust()
    }
}

impl AuthProvider for StaticPasswordAuth {
    fn authenticate(&self, request: &AuthRequest<'_>) -> WireResult<()> {
        self.check(request.user, request.database, request.credential)
    }
}

impl dendro_pgwire::PasswordAuthenticator for StaticPasswordAuth {
    fn verify(&self, user: &str, database: Option<&str>, password: &str) -> bool {
        self.check(user, database, Some(password)).is_ok()
    }
}

impl dendro_mywire::auth::CredentialStore for StaticPasswordAuth {
    fn password_for(&self, user: &str, database: Option<&str>) -> Option<String> {
        StaticPasswordAuth::password_for(self, user, database)
    }

    fn trust_all(&self) -> bool {
        self.trust
    }
}
