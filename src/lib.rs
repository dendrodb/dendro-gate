//! dendro-gate: wire-protocol core for PostgreSQL (pgwire) and MySQL (mywire).
//!
//! Parsing, lowering, IR, IR→SQL reconstruction and e2e tests live in
//! `dendro-parse` (and the IR crate `dendro-ir`).  This crate owns only the
//! wire-facing contracts shared by `dendro-pgwire` and `dendro-mywire`:
//! `WireSession`/session types, wire value/column/result shapes, SQLSTATE error
//! mapping and the wire dialect tag (`Pg | MySql`).

pub mod dialect;
pub mod error;
pub mod wire;

pub use dialect::SqlDialect;
pub use error::{Result, SqlError};
