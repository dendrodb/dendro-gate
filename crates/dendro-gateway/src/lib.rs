//! Deployable PG/MySQL gateway composition crate.
//!
//! The wire-only contract lives in `dendro-ir::wire`; SQL text parsing, the
//! normalized statement AST and its `dendro-ir` SSA expression lowering live
//! in `dendro-parse`; the reference in-memory execution runtime lives in
//! `dendro-session`; this crate only assembles listeners, TLS/auth wiring,
//! graceful shutdown and the CLI (injectable `SessionFactory`).

pub mod server;

pub use server::{
    start, start_with_factory, start_with_shutdown, GatewayConfig, RunningGateway,
    SessionFactory,
};
