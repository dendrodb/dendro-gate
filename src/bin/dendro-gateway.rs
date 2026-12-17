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
    --max-connections <N>            Shared PG+MySQL connection limit, 0 = unlimited (default: 1000)
    --statement-timeout-ms <MS>      Default PG statement timeout, 0 = disabled (default: 0)
    --server-version <STRING>        MySQL handshake server version (default: 8.0.36-dendro)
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
    let mut help = false;
    let mut version = false;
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
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Parsed {
        config,
        help,
        version,
    })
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
            "dendro-gateway: PostgreSQL listening on {addr} (auth={}, tls={})",
            auth(parsed.config.pg_password.as_ref()),
            if tls { "on" } else { "off" }
        );
    }
    if let Some(addr) = mysql_addr {
        println!(
            "dendro-gateway: MySQL listening on {addr} (auth={}, tls={})",
            auth(parsed.config.mysql_password.as_ref()),
            if tls { "on" } else { "off" }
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
