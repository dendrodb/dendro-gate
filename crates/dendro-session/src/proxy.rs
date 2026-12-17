//! Proxy session: forwards `WireSession` operations to a pooled upstream
//! backend of the same wire dialect.
//!
//! Cross-database SQL rewriting/translation is intentionally out of scope:
//! a dialect mismatch fails explicitly with SQLSTATE `0A000`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dendro_ir::wire::{
    ColType, CursorPage, CursorStart, Output, OutputSink, PrepareMeta, SqlDialect, SqlError,
    SqlValue, WireResult, WireSession,
};

use crate::pool::{ConnectionPool, PooledConnection};

/// One frontend connection proxied to one pooled upstream connection.
pub struct ProxySession {
    pool: Arc<ConnectionPool>,
    conn: Option<PooledConnection>,
    frontend_dialect: Option<SqlDialect>,
    user: String,
    cancel: Arc<AtomicBool>,
    txn_status: u8,
}

impl ProxySession {
    pub fn new(pool: Arc<ConnectionPool>) -> Self {
        Self {
            pool,
            conn: None,
            frontend_dialect: None,
            user: String::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            txn_status: b'I',
        }
    }

    fn ensure_dialect(&self) -> WireResult<()> {
        if let Some(frontend) = self.frontend_dialect {
            let backend = self.pool.backend_dialect();
            if frontend != backend {
                return Err(SqlError::not_supported(format!(
                    "cross-dialect proxy ({} frontend -> {} backend) requires SQL rewriting/translation, which is not supported",
                    frontend.name(),
                    backend.name()
                )));
            }
        }
        Ok(())
    }

    fn ensure_conn(&mut self) -> WireResult<&mut PooledConnection> {
        self.ensure_dialect()?;
        if self.conn.is_none() {
            let mut conn = self.pool.checkout()?;
            conn.session_mut().set_dialect(match self.frontend_dialect {
                Some(d) => d,
                None => self.pool.backend_dialect(),
            });
            if !self.user.is_empty() {
                conn.session_mut().set_user(&self.user);
            }
            self.conn = Some(conn);
        }
        Ok(self.conn.as_mut().expect("connection checked out"))
    }

    fn run_forwarded<T>(
        &mut self,
        f: impl FnOnce(&mut dyn WireSession) -> WireResult<T>,
    ) -> WireResult<T> {
        self.ensure_dialect()?;
        let cancel = Arc::clone(&self.cancel);
        if cancel.load(Ordering::Acquire) {
            return Err(SqlError::new(
                "57014",
                "canceling statement due to user request",
            ));
        }
        let cancel_handle = {
            let conn = self.ensure_conn()?;
            conn.cancel_handle()
        };
        let stop = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let watcher = cancel_handle.map(|handle| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let (lock, cv) = &*stop;
                let mut stopped = lock.lock().unwrap_or_else(|p| p.into_inner());
                while !*stopped {
                    if cancel.load(Ordering::Acquire) {
                        drop(stopped);
                        let _ = handle.cancel();
                        break;
                    }
                    let (guard, _) = cv
                        .wait_timeout(stopped, Duration::from_millis(10))
                        .unwrap_or_else(|p| p.into_inner());
                    stopped = guard;
                }
            })
        });
        let result = {
            let conn = self.conn.as_mut().expect("connection checked out");
            f(conn.session_mut())
        };
        {
            let (lock, cv) = &*stop;
            *lock.lock().unwrap_or_else(|p| p.into_inner()) = true;
            cv.notify_all();
        }
        if let Some(watcher) = watcher {
            let _ = watcher.join();
        }
        if let Some(conn) = &self.conn {
            self.txn_status = conn.session().txn_status();
        }
        result
    }
}

impl WireSession for ProxySession {
    fn exec(&mut self, sql: &str) -> WireResult<Vec<Output>> {
        self.run_forwarded(|session| session.exec(sql))
    }

    fn exec_stream(&mut self, sql: &str, sink: &mut dyn OutputSink) -> WireResult<usize> {
        self.run_forwarded(|session| session.exec_stream(sql, sink))
    }

    fn set_dialect(&mut self, dialect: SqlDialect) {
        self.frontend_dialect = Some(dialect);
    }

    fn set_user(&mut self, user: &str) {
        self.user = user.to_string();
    }

    fn cancel_token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }

    fn prepare(&mut self, name: &str, sql: &str, hint: &[ColType]) -> WireResult<PrepareMeta> {
        self.run_forwarded(|session| session.prepare(name, sql, hint))
    }

    fn exec_prepared(&mut self, name: &str, params: &[SqlValue]) -> WireResult<Output> {
        self.run_forwarded(|session| session.exec_prepared(name, params))
    }

    fn exec_prepared_stream(
        &mut self,
        name: &str,
        params: &[SqlValue],
        sink: &mut dyn OutputSink,
    ) -> WireResult<()> {
        self.run_forwarded(|session| session.exec_prepared_stream(name, params, sink))
    }

    fn open_prepared_cursor(
        &mut self,
        cursor: &str,
        name: &str,
        params: &[SqlValue],
    ) -> WireResult<Option<CursorStart>> {
        let result = self.run_forwarded(|session| {
            session.open_prepared_cursor(cursor, name, params)
        });
        if result.is_err() {
            self.conn = None;
        }
        result
    }

    fn fetch_cursor(
        &mut self,
        cursor: &str,
        max_rows: usize,
        sink: &mut dyn OutputSink,
    ) -> WireResult<CursorPage> {
        let result = self.run_forwarded(|session| session.fetch_cursor(cursor, max_rows, sink));
        if result.is_err() {
            self.conn = None;
        }
        result
    }

    fn close_cursor(&mut self, cursor: &str) -> WireResult<()> {
        let result = self.run_forwarded(|session| session.close_cursor(cursor));
        if result.is_err() {
            self.conn = None;
        }
        result
    }

    fn close_prepared(&mut self, name: &str) {
        if let Some(conn) = self.conn.as_mut() {
            conn.session_mut().close_prepared(name);
        }
    }

    fn reset(&mut self) {
        // Dropping the pooled connection resets it on return (or discards it
        // if a streaming cursor/poisoned state prevents clean reset).
        self.conn = None;
        self.txn_status = b'I';
    }

    fn txn_status(&self) -> u8 {
        self.conn
            .as_ref()
            .map(|conn| conn.session().txn_status())
            .unwrap_or(self.txn_status)
    }
}
