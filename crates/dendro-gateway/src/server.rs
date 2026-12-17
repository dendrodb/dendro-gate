//! Server assembly: bind PG/MySQL listeners, share one in-memory database and
//! connection guard, start protocol accept loops, and expose a stoppable
//! handle for CLI/systemd/Windows service hosts.

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use dendro_sql::wire::{ConnGuard, WireSession};

use dendro_session::MemoryDatabase;

/// Per-connection session factory shared by PG/MySQL listeners.
pub type SessionFactory = Arc<dyn Fn() -> Box<dyn WireSession> + Send + Sync>;

/// Deployment configuration for the PG/MySQL gateway.
#[derive(Clone, Debug)]
pub struct GatewayConfig {
    pub host: String,
    /// `0` disables the PG listener.
    pub pg_port: u16,
    /// `0` disables the MySQL listener.
    pub mysql_port: u16,
    pub pg_password: Option<String>,
    pub mysql_password: Option<String>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Total PG + MySQL connection limit; `0` = unlimited.
    pub max_connections: usize,
    /// Default PG `statement_timeout` (0 = disabled).
    pub statement_timeout: Option<Duration>,
    pub server_version: String,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            pg_port: 5432,
            mysql_port: 13306,
            pg_password: None,
            mysql_password: None,
            tls_cert: None,
            tls_key: None,
            max_connections: 1000,
            statement_timeout: None,
            server_version: "8.0.36-dendro".to_string(),
        }
    }
}

impl GatewayConfig {
    fn validate(&self) -> io::Result<()> {
        if self.pg_port == 0 && self.mysql_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "both --pg-port and --mysql-port are 0; no listener enabled",
            ));
        }
        if self.host.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--host must not be empty",
            ));
        }
        match (&self.tls_cert, &self.tls_key) {
            (Some(_), None) | (None, Some(_)) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--tls-cert and --tls-key must be supplied together",
            )),
            _ => Ok(()),
        }
    }

    fn bind(&self, port: u16) -> io::Result<TcpListener> {
        TcpListener::bind((self.host.as_str(), port))
    }
}

/// A started gateway with bound addresses and stop/join handles.
pub struct RunningGateway {
    pub pg_addr: Option<SocketAddr>,
    pub mysql_addr: Option<SocketAddr>,
    shutdown: Arc<AtomicBool>,
    threads: Vec<JoinHandle<io::Result<()>>>,
}

impl RunningGateway {
    /// Addresses actually bound (useful with port 0 in tests).
    pub fn addresses(&self) -> (Option<SocketAddr>, Option<SocketAddr>) {
        (self.pg_addr, self.mysql_addr)
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        self.shutdown.clone()
    }

    pub fn request_shutdown(&self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Wait for all listener threads to exit after shutdown.
    pub fn wait(self) -> io::Result<()> {
        let mut first_error = None;
        for thread in self.threads {
            match thread.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
                Err(_) => {
                    if first_error.is_none() {
                        first_error = Some(io::Error::new(
                            io::ErrorKind::Other,
                            "gateway listener thread panicked",
                        ));
                    }
                }
            }
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

/// Start the gateway with an explicit shutdown flag and an injected session
/// factory (lets embedders plug another `WireSession` engine without changing
/// the wire/server assembly).
pub fn start_with_factory(
    config: &GatewayConfig,
    factory: SessionFactory,
    shutdown: Arc<AtomicBool>,
) -> io::Result<RunningGateway> {
    config.validate()?;
    let pg_listener = if config.pg_port > 0 {
        Some(config.bind(config.pg_port)?)
    } else {
        None
    };
    let mysql_listener = if config.mysql_port > 0 {
        Some(config.bind(config.mysql_port)?)
    } else {
        None
    };
    let pg_addr = pg_listener
        .as_ref()
        .map(TcpListener::local_addr)
        .transpose()?;
    let mysql_addr = mysql_listener
        .as_ref()
        .map(TcpListener::local_addr)
        .transpose()?;

    let tls_pg = match (&config.tls_cert, &config.tls_key) {
        (Some(cert), Some(key)) => Some(dendro_pgwire::tls::server_config_from_pem_files(
            cert, key,
        )?),
        _ => None,
    };
    let tls_my = match (&config.tls_cert, &config.tls_key) {
        (Some(cert), Some(key)) => Some(dendro_mywire::tls::server_config_from_pem_files(
            cert, key,
        )?),
        _ => None,
    };
    let guard = if config.max_connections > 0 {
        Some(Arc::new(ConnGuard::new(config.max_connections)))
    } else {
        None
    };
    let pg_factory = factory.clone();
    let my_factory = factory;
    let pg_cfg = dendro_pgwire::PgConfig {
        password: non_empty(config.pg_password.as_deref()),
        conn_guard: guard.clone(),
        tls: tls_pg,
        statement_timeout: config.statement_timeout,
    };
    let my_cfg = dendro_mywire::MyConfig {
        password: non_empty(config.mysql_password.as_deref()),
        server_version: config.server_version.clone(),
        conn_guard: guard,
        tls: tls_my,
        ..dendro_mywire::MyConfig::default()
    };

    let mut threads = Vec::new();
    if let Some(listener) = pg_listener {
        let cfg = pg_cfg;
        let shutdown = shutdown.clone();
        threads.push(thread::spawn(move || {
            dendro_pgwire::serve_listener_with_shutdown(listener, cfg, pg_factory, shutdown)
        }));
    }
    if let Some(listener) = mysql_listener {
        let cfg = my_cfg;
        let shutdown = shutdown.clone();
        threads.push(thread::spawn(move || {
            dendro_mywire::serve_listener_with_shutdown(listener, cfg, my_factory, shutdown)
        }));
    }
    Ok(RunningGateway {
        pg_addr,
        mysql_addr,
        shutdown,
        threads,
    })
}

/// Start the gateway wired to the reference in-memory engine and a
/// cross-platform Ctrl-C-compatible shutdown flag.
pub fn start_with_shutdown(
    config: &GatewayConfig,
    shutdown: Arc<AtomicBool>,
) -> io::Result<RunningGateway> {
    let db = MemoryDatabase::new();
    start_with_factory(config, db.factory(), shutdown)
}

pub fn start(config: &GatewayConfig) -> io::Result<RunningGateway> {
    start_with_shutdown(config, Arc::new(AtomicBool::new(false)))
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}
