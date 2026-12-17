//! Deployable PG/MySQL gateway composition crate.
//!
//! `dendro-sql` stays a wire-only contract crate; SQL text parsing and the
//! normalized statement AST live in `dendro-parse`; this crate adds the
//! server assembly (listeners, TLS/auth wiring, graceful shutdown) and a
//! reference in-memory session engine implementing `WireSession`.

pub mod engine;
pub mod server;

pub use engine::{GatewaySession, MemoryDatabase};
pub use server::{
    start, start_with_factory, start_with_shutdown, GatewayConfig, RunningGateway,
    SessionFactory,
};
