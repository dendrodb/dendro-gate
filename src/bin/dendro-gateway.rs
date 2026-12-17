//! Cross-platform CLI entrypoint: `dendro-gateway [options]`.
//!
//! Parses arguments/env manually (no extra CLI dependency), installs a
//! platform-neutral Ctrl-C handler via `ctrlc`, binds listeners, prints ready
//! lines only after all sockets/TLS material are valid, then serves PG/MySQL
//! wire clients until shutdown.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dendro_gateway::{start_with_shutdown, GatewayConfig};
use dendro_pgwire::{PgAuthMethod, StaticOAuthValidator};
use dendro_mywire::client::{MyClientConfig, MyClientTls};
use dendro_pgwire::client::{PgClientConfig, PgClientTls};
use dendro_session::PoolConfig;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn usage() -> String {
    format!(
        "dendro-gateway {VERSION} — deployable PostgreSQL/MySQL wire gateway

USAGE:
    dendro-gateway [OPTIONS]

OPTIONS:
    --host <HOST>                    Listen address (default: 127.0.0.1, env DENDRO_GATE_HOST)
    --pg-port <PORT>                 PostgreSQL port, 0 disables (default: 5432, env DENDRO_GATE_PG_PORT)
    --mysql-port <PORT>              MySQL port, 0 disables (default: 13306, env DENDRO_GATE_MYSQL_PORT)
    --pg-password <PW>               PG cleartext password (env DENDRO_GATE_PG_PASSWORD)
    --mysql-password <PW>            MySQL native password (env DENDRO_GATE_MYSQL_PASSWORD)
    --password <PW>                  Set both PG and MySQL passwords
    --tls-cert <FILE>                PEM certificate chain (env DENDRO_GATE_TLS_CERT)
    --tls-key <FILE>                 PEM private key (env DENDRO_GATE_TLS_KEY)
    --tls-client-ca <FILE>           PEM client CA roots; enables PG mTLS (env DENDRO_GATE_TLS_CLIENT_CA)
    --pg-auth <MODE>                 PG auth: trust|password|md5|scram-sha-256|cert|oauth (default: auto)
    --pg-oauth-token <TOKEN>         Static bearer token for --pg-auth oauth (env DENDRO_GATE_PG_OAUTH_TOKEN)
    --pg-cert-user-map <CN=USER>     Cert CN -> DB user mapping (repeatable; env DENDRO_GATE_PG_CERT_USER_MAP)
    --max-connections <N>            Shared PG+MySQL connection limit, 0 = unlimited (default: 1000)
    --statement-timeout-ms <MS>      Default PG statement timeout, 0 = disabled (default: 0)
    --server-version <STRING>        MySQL handshake server version (default: 8.0.36-dendro)
    --pg-backend <HOST:PORT>         Proxy PG listener to upstream PostgreSQL (same dialect, no SQL rewrite)
    --pg-backend-user <USER>         Upstream PG user (default: postgres)
    --pg-backend-password <PW>       Upstream PG password
    --pg-backend-database <DB>       Upstream PG database
    --mysql-backend <HOST:PORT>      Proxy MySQL listener to upstream MySQL (same dialect, no SQL rewrite)
    --mysql-backend-user <USER>      Upstream MySQL user (default: root)
    --mysql-backend-password <PW>    Upstream MySQL password
    --mysql-backend-database <DB>    Upstream MySQL database
    --pg-backend-tls-ca <FILE>       PEM CA root for upstream PostgreSQL TLS (requires TLS)
    --mysql-backend-tls-ca <FILE>    PEM CA root for upstream MySQL TLS (requires TLS)
    --pool-max-connections <N>       Backend pool max connections per listener, 0 = unlimited (default: 16)
    --pool-idle-capacity <N>         Backend pool idle capacity (default: max connections)
    --pool-acquire-timeout-ms <MS>   Backend pool acquire timeout in ms, 0 = wait forever (default: 30000)
    -h, --help                       Show this help
    -V, --version                    Show version
"
    )
}

struct Parsed {
    config: GatewayConfig,
    help: bool,
    version: bool,
}

fn env_string(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn parse_args<I: Iterator<Item = String>>(mut args: I) -> Result<Parsed, String> {
    let mut config = GatewayConfig::default();
    if let Some(host) = env_string("DENDRO_GATE_HOST") {
        config.host = host;
    }
    if let Some(port) = env_string("DENDRO_GATE_PG_PORT") {
        config.pg_port = port
            .parse()
            .map_err(|_| "invalid DENDRO_GATE_PG_PORT".to_string())?;
    }
    if let Some(port) = env_string("DENDRO_GATE_MYSQL_PORT") {
        config.mysql_port = port
            .parse()
            .map_err(|_| "invalid DENDRO_GATE_MYSQL_PORT".to_string())?;
    }
    config.pg_password = env_string("DENDRO_GATE_PG_PASSWORD");
    config.mysql_password = env_string("DENDRO_GATE_MYSQL_PASSWORD");
    config.tls_cert = env_string("DENDRO_GATE_TLS_CERT").map(PathBuf::from);
    config.tls_key = env_string("DENDRO_GATE_TLS_KEY").map(PathBuf::from);
    config.tls_client_ca = env_string("DENDRO_GATE_TLS_CLIENT_CA").map(PathBuf::from);
    if let Some(mode) = env_string("DENDRO_GATE_PG_AUTH") {
        config.pg_auth = Some(parse_pg_auth(&mode)?);
    }
    if let Some(token) = env_string("DENDRO_GATE_PG_OAUTH_TOKEN") {
        config.pg_oauth_validator = Some(Arc::new(StaticOAuthValidator::new(token)));
    }
    if let Some(maps) = env_string("DENDRO_GATE_PG_CERT_USER_MAP") {
        for pair in maps.split(',') {
            if let Some((cn, user)) = pair.split_once('=') {
                config
                    .pg_cert_user_map
                    .insert(cn.trim().to_string(), user.trim().to_string());
            }
        }
    }
    let mut help = false;
    let mut version = false;
    let mut pg_backend: Option<String> = env_string("DENDRO_GATE_PG_BACKEND");
    let mut pg_backend_user: Option<String> = env_string("DENDRO_GATE_PG_BACKEND_USER");
    let mut pg_backend_password: Option<String> = env_string("DENDRO_GATE_PG_BACKEND_PASSWORD");
    let mut pg_backend_database: Option<String> = env_string("DENDRO_GATE_PG_BACKEND_DATABASE");
    let mut mysql_backend: Option<String> = env_string("DENDRO_GATE_MYSQL_BACKEND");
    let mut mysql_backend_user: Option<String> = env_string("DENDRO_GATE_MYSQL_BACKEND_USER");
    let mut mysql_backend_password: Option<String> = env_string("DENDRO_GATE_MYSQL_BACKEND_PASSWORD");
    let mut mysql_backend_database: Option<String> = env_string("DENDRO_GATE_MYSQL_BACKEND_DATABASE");
    let mut pg_backend_tls_ca: Option<String> = env_string("DENDRO_GATE_PG_BACKEND_TLS_CA");
    let mut mysql_backend_tls_ca: Option<String> = env_string("DENDRO_GATE_MYSQL_BACKEND_TLS_CA");
    if let Some(raw) = env_string("DENDRO_GATE_POOL_MAX_CONNECTIONS") {
        config.pool.max_connections = raw
            .parse()
            .map_err(|_| "invalid DENDRO_GATE_POOL_MAX_CONNECTIONS".to_string())?;
    }
    if let Some(raw) = env_string("DENDRO_GATE_POOL_IDLE_CAPACITY") {
        config.pool.idle_capacity = raw
            .parse()
            .map_err(|_| "invalid DENDRO_GATE_POOL_IDLE_CAPACITY".to_string())?;
    }
    if let Some(raw) = env_string("DENDRO_GATE_POOL_ACQUIRE_TIMEOUT_MS") {
        let ms: u64 = raw
            .parse()
            .map_err(|_| "invalid DENDRO_GATE_POOL_ACQUIRE_TIMEOUT_MS".to_string())?;
        config.pool.acquire_timeout = (ms != 0).then(|| Duration::from_millis(ms));
    }
    while let Some(arg) = args.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) => (flag, Some(value.to_string())),
            None => (arg.as_str(), None),
        };
        let mut take_value = |flag: &str| -> Result<String, String> {
            if let Some(value) = inline.clone() {
                Ok(value)
            } else {
                args.next()
                    .ok_or_else(|| format!("missing value for {flag}"))
            }
        };
        match flag {
            "-h" | "--help" => help = true,
            "-V" | "--version" => version = true,
            "--host" => config.host = take_value(flag)?,
            "--pg-port" => {
                config.pg_port = take_value(flag)?
                    .parse()
                    .map_err(|_| "invalid value for --pg-port".to_string())?
            }
            "--mysql-port" => {
                config.mysql_port = take_value(flag)?
                    .parse()
                    .map_err(|_| "invalid value for --mysql-port".to_string())?
            }
            "--pg-password" => config.pg_password = Some(take_value(flag)?),
            "--mysql-password" => config.mysql_password = Some(take_value(flag)?),
            "--password" => {
                let pw = take_value(flag)?;
                config.pg_password = Some(pw.clone());
                config.mysql_password = Some(pw);
            }
            "--tls-cert" => config.tls_cert = Some(PathBuf::from(take_value(flag)?)),
            "--tls-key" => config.tls_key = Some(PathBuf::from(take_value(flag)?)),
            "--tls-client-ca" => config.tls_client_ca = Some(PathBuf::from(take_value(flag)?)),
            "--pg-auth" => config.pg_auth = Some(parse_pg_auth(&take_value(flag)?)?),
            "--pg-oauth-token" => {
                config.pg_oauth_validator = Some(Arc::new(StaticOAuthValidator::new(
                    take_value(flag)?,
                )))
            }
            "--pg-cert-user-map" => {
                let value = take_value(flag)?;
                let (cn, user) = value
                    .split_once('=')
                    .ok_or_else(|| "invalid --pg-cert-user-map (expected CN=USER)".to_string())?;
                config
                    .pg_cert_user_map
                    .insert(cn.trim().to_string(), user.trim().to_string());
            }
            "--max-connections" => {
                config.max_connections = take_value(flag)?
                    .parse()
                    .map_err(|_| "invalid value for --max-connections".to_string())?
            }
            "--statement-timeout-ms" => {
                let ms: u64 = take_value(flag)?
                    .parse()
                    .map_err(|_| "invalid value for --statement-timeout-ms".to_string())?;
                config.statement_timeout = (ms != 0).then(|| Duration::from_millis(ms));
            }
            "--server-version" => config.server_version = take_value(flag)?,
            "--pg-backend" => pg_backend = Some(take_value(flag)?),
            "--pg-backend-user" => pg_backend_user = Some(take_value(flag)?),
            "--pg-backend-password" => pg_backend_password = Some(take_value(flag)?),
            "--pg-backend-database" => pg_backend_database = Some(take_value(flag)?),
            "--mysql-backend" => mysql_backend = Some(take_value(flag)?),
            "--mysql-backend-user" => mysql_backend_user = Some(take_value(flag)?),
            "--mysql-backend-password" => mysql_backend_password = Some(take_value(flag)?),
            "--mysql-backend-database" => mysql_backend_database = Some(take_value(flag)?),
            "--pg-backend-tls-ca" => pg_backend_tls_ca = Some(take_value(flag)?),
            "--mysql-backend-tls-ca" => mysql_backend_tls_ca = Some(take_value(flag)?),
            "--pool-max-connections" => {
                config.pool.max_connections = take_value(flag)?
                    .parse()
                    .map_err(|_| "invalid value for --pool-max-connections".to_string())?
            }
            "--pool-idle-capacity" => {
                config.pool.idle_capacity = take_value(flag)?
                    .parse()
                    .map_err(|_| "invalid value for --pool-idle-capacity".to_string())?
            }
            "--pool-acquire-timeout-ms" => {
                let ms: u64 = take_value(flag)?
                    .parse()
                    .map_err(|_| "invalid value for --pool-acquire-timeout-ms".to_string())?;
                config.pool.acquire_timeout = (ms != 0).then(|| Duration::from_millis(ms));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    if let Some(addr) = pg_backend {
        let mut backend = PgClientConfig::new(addr, pg_backend_user.unwrap_or_else(|| "postgres".into()));
        backend.password = pg_backend_password;
        backend.database = pg_backend_database;
        if let Some(ca) = pg_backend_tls_ca {
            let config = dendro_pgwire::tls::client_config_from_pem_files(&ca)
                .map_err(|e| format!("load --pg-backend-tls-ca: {e}"))?;
            backend.tls = Some(PgClientTls {
                config,
                required: true,
            });
        }
        config.pg_backend = Some(backend);
    }
    if let Some(addr) = mysql_backend {
        let mut backend = MyClientConfig::new(addr, mysql_backend_user.unwrap_or_else(|| "root".into()));
        backend.password = mysql_backend_password;
        backend.database = mysql_backend_database;
        if let Some(ca) = mysql_backend_tls_ca {
            let config = dendro_mywire::tls::client_config_from_pem_files(&ca)
                .map_err(|e| format!("load --mysql-backend-tls-ca: {e}"))?;
            backend.tls = Some(MyClientTls {
                config,
                required: true,
            });
        }
        config.mysql_backend = Some(backend);
    }
    let _ = PoolConfig::default();
    Ok(Parsed {
        config,
        help,
        version,
    })
}

fn parse_pg_auth(raw: &str) -> Result<PgAuthMethod, String> {
    match raw.to_ascii_lowercase().as_str() {
        "trust" => Ok(PgAuthMethod::Trust),
        "password" | "cleartext" => Ok(PgAuthMethod::Cleartext),
        "md5" => Ok(PgAuthMethod::Md5),
        "scram-sha-256" | "scram" => Ok(PgAuthMethod::ScramSha256),
        "cert" => Ok(PgAuthMethod::Cert),
        "oauth" | "oauthbearer" => Ok(PgAuthMethod::OAuth),
        other => Err(format!("unknown --pg-auth mode: {other}")),
    }
}

fn run() -> Result<(), String> {
    let parsed = parse_args(std::env::args().skip(1))?;
    if parsed.help {
        print!("{}", usage());
        return Ok(());
    }
    if parsed.version {
        println!("dendro-gateway {VERSION}");
        return Ok(());
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    let signal_flag = shutdown.clone();
    ctrlc::set_handler(move || {
        signal_flag.store(true, Ordering::Release);
    })
    .map_err(|e| format!("install Ctrl-C handler: {e}"))?;

    let running = start_with_shutdown(&parsed.config, shutdown)
        .map_err(|e| format!("start gateway: {e}"))?;
    let (pg_addr, mysql_addr) = running.addresses();
    let auth = |pw: Option<&String>| {
        if pw.is_some_and(|v| !v.is_empty()) {
            "password"
        } else {
            "trust"
        }
    };
    let tls = parsed.config.tls_cert.is_some();
    if let Some(addr) = pg_addr {
        println!(
            "dendro-gateway: PostgreSQL listening on {addr} (auth={}, tls={}, backend={})",
            auth(parsed.config.pg_password.as_ref()),
            if tls { "on" } else { "off" },
            if parsed.config.pg_backend.is_some() { "proxy" } else { "memory" }
        );
    }
    if let Some(addr) = mysql_addr {
        println!(
            "dendro-gateway: MySQL listening on {addr} (auth={}, tls={}, backend={})",
            auth(parsed.config.mysql_password.as_ref()),
            if tls { "on" } else { "off" },
            if parsed.config.mysql_backend.is_some() { "proxy" } else { "memory" }
        );
    }
    running.wait().map_err(|e| format!("gateway exited with error: {e}"))?;
    eprintln!("dendro-gateway: shutdown complete");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            eprintln!("run with --help for usage");
            ExitCode::FAILURE
        }
    }
}
