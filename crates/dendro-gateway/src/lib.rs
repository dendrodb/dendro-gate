//! Deployable PG/MySQL gateway composition crate.
//!
//! `dendro-sql` stays a wire-only contract crate; SQL text parsing, the
//! normalized statement AST and its `dendro-ir` SSA expression lowering live
//! in `dendro-parse`; this crate adds the server assembly (listeners,
//! TLS/auth wiring, graceful shutdown) and a reference in-memory session
//! engine implementing `WireSession` by interpreting those IR expressions.

pub mod engine;
pub mod server;

pub use engine::{GatewaySession, MemoryDatabase};
pub use server::{
    start, start_with_factory, start_with_shutdown, GatewayConfig, RunningGateway,
    SessionFactory,
};
