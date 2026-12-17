//! Wire dialect identity for dendro-gate.
//!
//! Gate handles only dialects with a wire protocol (client/server): PostgreSQL
//! and MySQL.  SQLite / SLT(Duck) / DuckDB SQL parsing, lowering, IR→SQL
//! reconstruction and e2e gates live in `dendro-parse`; gate does not carry a
//! SQL parser or third-party dialect profile.

/// Wire dialect tag carried by a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqlDialect {
    Pg,
    MySql,
}

impl SqlDialect {
    pub const fn name(self) -> &'static str {
        match self {
            SqlDialect::Pg => "pg",
            SqlDialect::MySql => "mysql",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "pg" | "postgres" | "postgresql" => Some(SqlDialect::Pg),
            "mysql" | "maria" | "mariadb" => Some(SqlDialect::MySql),
            _ => None,
        }
    }
}
