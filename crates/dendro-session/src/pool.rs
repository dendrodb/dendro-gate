//! Backend connection pool for proxy sessions.
//!
//! One checked-out connection corresponds to one frontend session so
//! transaction state and prepared statements stay bound to that session.
//! Returning a connection calls [`WireSession::reset`]; failed resets discard
//! the connection instead of leaking dirty session state into the pool.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use dendro_ir::wire::{SqlDialect, SqlError, WireResult, WireSession};

use crate::proxy::ProxySession;
use dendro_mywire::client::{MyCancelHandle, MyClient, MyClientConfig};
use dendro_pgwire::client::{PgCancelHandle, PgClient, PgClientConfig};

/// Upstream backend target (protocol-specific client configuration).
#[derive(Clone, Debug)]
pub enum BackendConfig {
    Pg(PgClientConfig),
    MySql(MyClientConfig),
}

impl BackendConfig {
    pub fn dialect(&self) -> SqlDialect {
        match self {
            BackendConfig::Pg(_) => SqlDialect::Pg,
            BackendConfig::MySql(_) => SqlDialect::MySql,
        }
    }

    fn connect(&self) -> WireResult<BackendConnection> {
        match self {
            BackendConfig::Pg(cfg) => {
                let client = PgClient::connect(cfg.clone())?;
                Ok(BackendConnection::Pg { client })
            }
            BackendConfig::MySql(cfg) => {
                let client = MyClient::connect(cfg.clone())?;
                Ok(BackendConnection::MySql { client })
            }
        }
    }
}

/// Protocol-neutral backend cancellation request.
#[derive(Clone, Debug)]
pub enum BackendCancel {
    Pg(PgCancelHandle),
    MySql(MyCancelHandle),
}

impl BackendCancel {
    pub fn cancel(&self) -> WireResult<()> {
        match self {
            BackendCancel::Pg(handle) => handle.cancel(),
            BackendCancel::MySql(handle) => handle.cancel(),
        }
    }
}

pub(crate) enum BackendConnection {
    Pg { client: PgClient },
    MySql { client: MyClient },
}

impl BackendConnection {
    fn session(&self) -> &dyn WireSession {
        match self {
            BackendConnection::Pg { client } => client,
            BackendConnection::MySql { client } => client,
        }
    }

    fn session_mut(&mut self) -> &mut dyn WireSession {
        match self {
            BackendConnection::Pg { client } => client,
            BackendConnection::MySql { client } => client,
        }
    }

    fn cancel_handle(&self) -> BackendCancel {
        match self {
            BackendConnection::Pg { client } => BackendCancel::Pg(client.cancel_handle()),
            BackendConnection::MySql { client } => BackendCancel::MySql(client.cancel_handle()),
        }
    }

    fn reset_connection(&mut self) -> WireResult<()> {
        match self {
            BackendConnection::Pg { client } => client.reset_backend(),
            BackendConnection::MySql { client } => client.reset_connection(),
        }
    }
}

/// Pool sizing / acquisition policy.
#[derive(Clone, Debug)]
pub struct PoolConfig {
    /// Maximum checked-out + idle connections; `0` means unlimited.
    pub max_connections: usize,
    /// Maximum number of idle connections retained for reuse.
    pub idle_capacity: usize,
    /// Maximum wait for a free connection; `None` waits forever.
    pub acquire_timeout: Option<Duration>,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_connections: 16,
            idle_capacity: 16,
            acquire_timeout: Some(Duration::from_secs(30)),
        }
    }
}

/// Point-in-time pool statistics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolStats {
    pub max_connections: usize,
    pub idle: usize,
    pub active: usize,
    pub waiters: usize,
    pub created: u64,
    pub discarded: u64,
    pub timeouts: u64,
}

struct PoolState {
    idle: Vec<BackendConnection>,
    active: usize,
    waiters: usize,
    closed: bool,
}

struct PoolInner {
    backend: BackendConfig,
    config: PoolConfig,
    state: Mutex<PoolState>,
    ready: Condvar,
    created: AtomicU64,
    discarded: AtomicU64,
    timeouts: AtomicU64,
}

/// Backend connection pool.
#[derive(Clone)]
pub struct ConnectionPool {
    inner: Arc<PoolInner>,
}

impl ConnectionPool {
    pub fn new(backend: BackendConfig, config: PoolConfig) -> Self {
        let idle_capacity = if config.idle_capacity == 0 {
            if config.max_connections == 0 {
                16
            } else {
                config.max_connections
            }
        } else {
            config.idle_capacity
        };
        let mut config = config;
        config.idle_capacity = idle_capacity;
        Self {
            inner: Arc::new(PoolInner {
                backend,
                config,
                state: Mutex::new(PoolState {
                    idle: Vec::new(),
                    active: 0,
                    waiters: 0,
                    closed: false,
                }),
                ready: Condvar::new(),
                created: AtomicU64::new(0),
                discarded: AtomicU64::new(0),
                timeouts: AtomicU64::new(0),
            }),
        }
    }

    pub fn backend_dialect(&self) -> SqlDialect {
        self.inner.backend.dialect()
    }

    /// Check out a connection, creating one if capacity allows and waiting
    /// (bounded by `acquire_timeout`) otherwise.
    pub fn checkout(&self) -> WireResult<PooledConnection> {
        let deadline = self.inner.config.acquire_timeout.map(|d| Instant::now() + d);
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if state.closed {
                return Err(SqlError::new("08006", "backend connection pool is closed"));
            }
            if let Some(conn) = state.idle.pop() {
                state.active += 1;
                return Ok(PooledConnection {
                    pool: Arc::clone(&self.inner),
                    conn: Some(conn),
                });
            }
            let max = self.inner.config.max_connections;
            if max == 0 || state.active < max {
                state.active += 1;
                drop(state);
                return match self.inner.backend.connect() {
                    Ok(conn) => {
                        self.inner.created.fetch_add(1, Ordering::Relaxed);
                        Ok(PooledConnection {
                            pool: Arc::clone(&self.inner),
                            conn: Some(conn),
                        })
                    }
                    Err(err) => {
                        let mut state = self
                            .inner
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        state.active = state.active.saturating_sub(1);
                        self.inner.ready.notify_one();
                        Err(SqlError::new(
                            "08006",
                            format!("failed to connect to backend: {}", err.message),
                        ))
                    }
                };
            }
            if let Some(deadline) = deadline {
                let now = Instant::now();
                if now >= deadline {
                    self.inner.timeouts.fetch_add(1, Ordering::Relaxed);
                    return Err(SqlError::new(
                        "53300",
                        "timed out acquiring a backend connection from the pool",
                    ));
                }
                state.waiters += 1;
                let (guard, timeout) = self
                    .inner
                    .ready
                    .wait_timeout(state, deadline.saturating_duration_since(now))
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state = guard;
                state.waiters = state.waiters.saturating_sub(1);
                if timeout.timed_out() {
                    // Loop once more to check for an idle connection that
                    // arrived concurrently with the timeout.
                    if state.idle.is_empty() {
                        self.inner.timeouts.fetch_add(1, Ordering::Relaxed);
                        return Err(SqlError::new(
                            "53300",
                            "timed out acquiring a backend connection from the pool",
                        ));
                    }
                }
            } else {
                state.waiters += 1;
                state = self
                    .inner
                    .ready
                    .wait(state)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.waiters = state.waiters.saturating_sub(1);
            }
        }
    }

    pub fn stats(&self) -> PoolStats {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        PoolStats {
            max_connections: self.inner.config.max_connections,
            idle: state.idle.len(),
            active: state.active,
            waiters: state.waiters,
            created: self.inner.created.load(Ordering::Relaxed),
            discarded: self.inner.discarded.load(Ordering::Relaxed),
            timeouts: self.inner.timeouts.load(Ordering::Relaxed),
        }
    }

    /// Close the pool: drop idle connections and reject future checkouts.
    pub fn close(&self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.closed = true;
        state.idle.clear();
        self.inner.ready.notify_all();
    }

    /// Build a `SessionFactory` creating frontend [`ProxySession`] values.
    pub fn session_factory(
        self: &Arc<Self>,
    ) -> Arc<dyn Fn() -> Box<dyn WireSession> + Send + Sync> {
        let pool = Arc::clone(self);
        Arc::new(move || Box::new(ProxySession::new(Arc::clone(&pool))) as Box<dyn WireSession>)
    }
}

/// A checked-out backend connection; dropped connections are returned to the
/// pool after reset (or discarded if reset fails).
pub struct PooledConnection {
    pool: Arc<PoolInner>,
    conn: Option<BackendConnection>,
}

impl PooledConnection {
    pub fn session(&self) -> &dyn WireSession {
        self.conn
            .as_ref()
            .expect("checked-out connection present")
            .session()
    }

    pub fn session_mut(&mut self) -> &mut dyn WireSession {
        self.conn
            .as_mut()
            .expect("checked-out connection present")
            .session_mut()
    }

    pub fn cancel_handle(&self) -> Option<BackendCancel> {
        self.conn.as_ref().map(|conn| conn.cancel_handle())
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        let Some(mut conn) = self.conn.take() else {
            return;
        };
        let reset_ok = conn.reset_connection().is_ok();
        let mut state = self
            .pool
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active = state.active.saturating_sub(1);
        let keep = reset_ok
            && !state.closed
            && state.idle.len() < self.pool.config.idle_capacity;
        if keep {
            state.idle.push(conn);
        } else {
            self.pool.discarded.fetch_add(1, Ordering::Relaxed);
            drop(state);
            drop(conn);
            state = self
                .pool
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        self.pool.ready.notify_one();
        drop(state);
    }
}
