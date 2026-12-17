//! MySQL protocol v10 **client** semantics.
//!
//! Connects to an upstream MySQL/MariaDB server, performs the v10 handshake
//! (empty/trust or `mysql_native_password`, including AuthSwitchRequest), and
//! exposes `WireSession` operations via COM_QUERY / COM_STMT_PREPARE /
//! COM_STMT_EXECUTE / COM_STMT_CLOSE / COM_RESET_CONNECTION.  No SQL parsing
//! or cross-dialect translation is performed here.

use std::collections::HashMap;
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use dendro_ir::wire::{
    days_from_civil, ColType, ColumnMeta, CursorPage, CursorStart, Output, OutputSink,
    PrepareMeta, RecordSet, SqlError, SqlValue, WireResult, WireSession,
};

use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::Oaep;
use sha1::Sha1;

use crate::auth::{self, CACHING_SHA2, NATIVE};
use crate::codec::{
    write_lenenc_str, Reader, WireIo, CLIENT_CONNECT_WITH_DB, CLIENT_LONG_FLAG,
    CLIENT_LONG_PASSWORD, CLIENT_MULTI_RESULTS, CLIENT_MULTI_STATEMENTS, CLIENT_PLUGIN_AUTH,
    CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, CLIENT_SSL, CLIENT_TRANSACTIONS, EOF_HEADER,
    ERR_HEADER, SERVER_MORE_RESULTS_EXISTS, SERVER_STATUS_IN_TRANS, UTF8MB4_GENERAL_CI,
};
use crate::column_def::{
    MYSQL_TYPE_BLOB, MYSQL_TYPE_DATE, MYSQL_TYPE_DATETIME, MYSQL_TYPE_DECIMAL,
    MYSQL_TYPE_DOUBLE, MYSQL_TYPE_FLOAT, MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG, MYSQL_TYPE_LONG_BLOB,
    MYSQL_TYPE_MEDIUM_BLOB, MYSQL_TYPE_NEWDECIMAL, MYSQL_TYPE_NULL, MYSQL_TYPE_SHORT,
    MYSQL_TYPE_STRING, MYSQL_TYPE_TIMESTAMP, MYSQL_TYPE_TINY, MYSQL_TYPE_TINY_BLOB,
    MYSQL_TYPE_VAR_STRING,
};

const COM_QUERY: u8 = 0x03;
const COM_QUIT: u8 = 0x01;
const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;
const COM_STMT_CLOSE: u8 = 0x19;
const COM_RESET_CONNECTION: u8 = 0x1f;

const AUTH_SWITCH_HEADER: u8 = 0xFE;
const AUTH_MORE_DATA: u8 = 0x01;
const NULL_CELL: u8 = 0xFB;

/// TLS mode for an upstream MySQL client connection.
#[derive(Clone)]
pub struct MyClientTls {
    pub config: Arc<rustls::ClientConfig>,
    pub required: bool,
}

impl std::fmt::Debug for MyClientTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MyClientTls")
            .field("required", &self.required)
            .finish()
    }
}

/// Upstream MySQL connection configuration.
#[derive(Clone, Debug)]
pub struct MyClientConfig {
    pub addr: String,
    pub user: String,
    pub password: Option<String>,
    pub database: Option<String>,
    pub tls: Option<MyClientTls>,
    pub connect_timeout: Option<Duration>,
    pub read_timeout: Option<Duration>,
    pub max_allowed_packet: usize,
}

impl MyClientConfig {
    pub fn new(addr: impl Into<String>, user: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            user: user.into(),
            password: None,
            database: None,
            tls: None,
            connect_timeout: Some(Duration::from_secs(10)),
            read_timeout: None,
            max_allowed_packet: crate::codec::DEFAULT_MAX_ALLOWED_PACKET,
        }
    }

    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    pub fn with_database(mut self, database: impl Into<String>) -> Self {
        self.database = Some(database.into());
        self
    }

    pub fn with_tls(mut self, config: Arc<rustls::ClientConfig>, required: bool) -> Self {
        self.tls = Some(MyClientTls { config, required });
        self
    }
}

/// Out-of-band MySQL cancellation handle (`KILL QUERY <connection_id>`).
#[derive(Clone, Debug)]
pub struct MyCancelHandle {
    pub config: MyClientConfig,
    pub connection_id: u32,
}

impl MyCancelHandle {
    pub fn cancel(&self) -> WireResult<()> {
        let mut admin = MyClient::connect(self.config.clone())?;
        admin.simple_query(&format!("KILL QUERY {}", self.connection_id))?;
        admin.close();
        Ok(())
    }
}

/// A connected MySQL backend session implementing [`WireSession`].
pub struct MyClient {
    io: WireIo<TcpStream>,
    config: MyClientConfig,
    connection_id: u32,
    status_flags: u16,
    legacy_bitmap: bool,
    prepared: HashMap<String, PreparedInfo>,
    cursor: Option<MyBackendCursor>,
    poisoned: bool,
}

struct MyBackendCursor {
    id: String,
    columns: Vec<ColumnMeta>,
    pending_row: Option<Vec<SqlValue>>,
    done: bool,
}

struct PreparedInfo {
    id: u32,
}

impl MyClient {
    /// Connect, complete v10 handshake/authentication, and verify OK.
    pub fn connect(config: MyClientConfig) -> WireResult<Self> {
        let stream = connect_tcp(&config.addr, config.connect_timeout)
            .map_err(|e| SqlError::io(format!("connect {}: {e}", config.addr)))?;
        let _ = stream.set_nodelay(true);
        if let Some(timeout) = config.read_timeout {
            let _ = stream.set_read_timeout(Some(timeout));
        }
        let mut io = WireIo::new(stream);

        let greeting_pkt = read_packet(&mut io, config.max_allowed_packet)?
            .ok_or_else(|| SqlError::io("upstream closed before greeting"))?;
        if greeting_pkt.payload.first() == Some(&ERR_HEADER) {
            return Err(parse_err_packet(&greeting_pkt.payload));
        }
        let greeting = parse_greeting(&greeting_pkt.payload)?;

        let mut caps = CLIENT_LONG_PASSWORD
            | CLIENT_LONG_FLAG
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_MULTI_STATEMENTS
            | CLIENT_MULTI_RESULTS
            | CLIENT_PLUGIN_AUTH;
        if config.database.is_some() {
            caps |= CLIENT_CONNECT_WITH_DB;
        }
        // Only use capabilities the server actually advertises.
        caps &= greeting.capabilities;
        if caps & CLIENT_PROTOCOL_41 == 0 || caps & CLIENT_SECURE_CONNECTION == 0 {
            return Err(SqlError::not_supported(
                "upstream MySQL server does not support protocol 4.1",
            ));
        }
        if config.tls.is_some() {
            if greeting.capabilities & CLIENT_SSL != 0 {
                caps |= CLIENT_SSL;
            } else if config.tls.as_ref().is_some_and(|t| t.required) {
                return Err(SqlError::not_supported(
                    "upstream MySQL server does not advertise CLIENT_SSL",
                ));
            }
        }
        if caps & CLIENT_PLUGIN_AUTH == 0 {
            caps &= !CLIENT_PLUGIN_AUTH;
        }

        // WireIo seq is already 1 after reading greeting (seq 0).
        let mut tls_active = false;
        if let Some(tls) = &config.tls {
            if greeting.capabilities & CLIENT_SSL != 0 {
                let mut ssl = Vec::with_capacity(32);
                let ssl_caps = caps | CLIENT_SSL;
                ssl.extend_from_slice(&ssl_caps.to_le_bytes());
                ssl.extend_from_slice(&(config.max_allowed_packet as u32).to_le_bytes());
                ssl.push(UTF8MB4_GENERAL_CI);
                ssl.extend_from_slice(&[0u8; 23]);
                io.write_packet(&ssl)
                    .and_then(|_| io.flush())
                    .map_err(|e| SqlError::io(format!("send SSLRequest: {e}")))?;
                let host = host_only(&config.addr);
                let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
                    .map_err(|e| SqlError::io(format!("invalid TLS server name: {e}")))?;
                io.upgrade_tls_client(tls.config.clone(), server_name)
                    .map_err(|e| SqlError::io(format!("TLS upgrade failed: {e}")))?;
                tls_active = true;
            }
        }

        let password = config.password.as_deref().unwrap_or("");
        let token = if password.is_empty() {
            Vec::new()
        } else {
            auth::scramble_token(password, &greeting.scramble).to_vec()
        };
        let response = encode_handshake_response(
            caps,
            config.max_allowed_packet as u32,
            &config.user,
            &token,
            config.database.as_deref(),
            greeting.capabilities,
            greeting.plugin.as_deref(),
        );
        io.write_packet(&response)
            .and_then(|_| io.flush())
            .map_err(|e| SqlError::io(format!("send handshake response: {e}")))?;

        let pkt = read_packet(&mut io, config.max_allowed_packet)?
            .ok_or_else(|| SqlError::io("upstream closed during authentication"))?;
        let status_flags: u16;
        match pkt.payload.first().copied() {
            Some(0x00) => {
                let (_, status, _) = parse_ok(&pkt.payload)?;
                status_flags = status;
            }
            Some(ERR_HEADER) => return Err(parse_err_packet(&pkt.payload)),
            Some(AUTH_SWITCH_HEADER) => {
                let (plugin, scramble) = parse_auth_switch(&pkt.payload)?;
                match plugin.as_str() {
                    NATIVE => {
                        let token = if password.is_empty() {
                            Vec::new()
                        } else {
                            auth::scramble_token(password, &scramble).to_vec()
                        };
                        io.write_packet(&token)
                            .and_then(|_| io.flush())
                            .map_err(|e| SqlError::io(format!("send auth switch response: {e}")))?;
                        let pkt = read_packet(&mut io, config.max_allowed_packet)?
                            .ok_or_else(|| SqlError::io("upstream closed during auth switch"))?;
                        match pkt.payload.first().copied() {
                            Some(0x00) => {
                                let (_, status, _) = parse_ok(&pkt.payload)?;
                                status_flags = status;
                            }
                            Some(ERR_HEADER) => return Err(parse_err_packet(&pkt.payload)),
                            _ => {
                                return Err(SqlError::not_supported(
                                    "upstream MySQL authentication requires an unsupported plugin exchange",
                                ))
                            }
                        }
                    }
                    CACHING_SHA2 => {
                        let token = if password.is_empty() {
                            Vec::new()
                        } else {
                            auth::scramble_sha256_token(password, &scramble).to_vec()
                        };
                        io.write_packet(&token)
                            .and_then(|_| io.flush())
                            .map_err(|e| {
                                SqlError::io(format!("send caching_sha2 response: {e}"))
                            })?;
                        let pkt = read_packet(&mut io, config.max_allowed_packet)?
                            .ok_or_else(|| SqlError::io("upstream closed during caching_sha2 auth"))?;
                        match pkt.payload.as_slice() {
                            [AUTH_MORE_DATA, 0x03] => {
                                // Fast auth success: an OK packet follows.
                                let ok_pkt = read_packet(&mut io, config.max_allowed_packet)?
                                    .ok_or_else(|| {
                                        SqlError::io("upstream closed after caching_sha2 fast auth")
                                    })?;
                                match ok_pkt.payload.first().copied() {
                                    Some(0x00) => {
                                        let (_, status, _) = parse_ok(&ok_pkt.payload)?;
                                        status_flags = status;
                                    }
                                    Some(ERR_HEADER) => {
                                        return Err(parse_err_packet(&ok_pkt.payload))
                                    }
                                    _ => {
                                        return Err(SqlError::not_supported(
                                            "unexpected caching_sha2 fast-auth response",
                                        ))
                                    }
                                }
                            }
                            [AUTH_MORE_DATA, 0x04] => {
                                // Full authentication: over TLS send cleartext
                                // password; over plaintext request the server's
                                // RSA public key and send the OAEP-encrypted
                                // password (XORed with the scramble).
                                if tls_active {
                                    let mut body = password.as_bytes().to_vec();
                                    body.push(0);
                                    io.write_packet(&body)
                                        .and_then(|_| io.flush())
                                        .map_err(|e| {
                                            SqlError::io(format!(
                                                "send caching_sha2 full auth: {e}"
                                            ))
                                        })?;
                                } else {
                                    // Request public key: AuthMoreData 0x02.
                                    io.write_packet(&[0x02])
                                        .and_then(|_| io.flush())
                                        .map_err(|e| {
                                            SqlError::io(format!(
                                                "request caching_sha2 public key: {e}"
                                            ))
                                        })?;
                                    let key_pkt = read_packet(&mut io, config.max_allowed_packet)?
                                        .ok_or_else(|| {
                                            SqlError::io(
                                                "upstream closed waiting for caching_sha2 public key",
                                            )
                                        })?;
                                    if key_pkt.payload.first() == Some(&ERR_HEADER) {
                                        return Err(parse_err_packet(&key_pkt.payload));
                                    }
                                    if key_pkt.payload.first() != Some(&AUTH_MORE_DATA) {
                                        return Err(proto_err(
                                            "unexpected response to caching_sha2 public key request",
                                        ));
                                    }
                                    let pem = std::str::from_utf8(&key_pkt.payload[1..])
                                        .map_err(|_| proto_err("caching_sha2 public key is not UTF-8"))?;
                                    let encrypted =
                                        encrypt_caching_sha2_password(pem, password, &scramble)?;
                                    io.write_packet(&encrypted)
                                        .and_then(|_| io.flush())
                                        .map_err(|e| {
                                            SqlError::io(format!(
                                                "send caching_sha2 encrypted password: {e}"
                                            ))
                                        })?;
                                }
                                // Server may send AuthMoreData(0x03) before OK.
                                let mut ok_pkt = read_packet(&mut io, config.max_allowed_packet)?
                                    .ok_or_else(|| {
                                        SqlError::io("upstream closed during caching_sha2 full auth")
                                    })?;
                                if ok_pkt.payload.as_slice() == [AUTH_MORE_DATA, 0x03] {
                                    ok_pkt = read_packet(&mut io, config.max_allowed_packet)?
                                        .ok_or_else(|| {
                                            SqlError::io(
                                                "upstream closed after caching_sha2 full auth",
                                            )
                                        })?;
                                }
                                match ok_pkt.payload.first().copied() {
                                    Some(0x00) => {
                                        let (_, status, _) = parse_ok(&ok_pkt.payload)?;
                                        status_flags = status;
                                    }
                                    Some(ERR_HEADER) => {
                                        return Err(parse_err_packet(&ok_pkt.payload))
                                    }
                                    _ => {
                                        return Err(SqlError::not_supported(
                                            "unexpected caching_sha2 full-auth response",
                                        ))
                                    }
                                }
                            }
                            _ if pkt.payload.first() == Some(&0x00) => {
                                let (_, status, _) = parse_ok(&pkt.payload)?;
                                status_flags = status;
                            }
                            _ if pkt.payload.first() == Some(&ERR_HEADER) => {
                                return Err(parse_err_packet(&pkt.payload))
                            }
                            _ => {
                                return Err(SqlError::not_supported(
                                    "unsupported caching_sha2_password server response",
                                ))
                            }
                        }
                    }
                    other => {
                        return Err(SqlError::not_supported(format!(
                            "upstream MySQL requested unsupported auth plugin {other}"
                        )))
                    }
                }
            }
            Some(AUTH_MORE_DATA) => {
                return Err(SqlError::not_supported(
                    "upstream MySQL sent unsolicited auth-more-data before auth switch",
                ))
            }
            _ => {
                return Err(SqlError::new(
                    "08P01",
                    "unexpected handshake response from upstream MySQL",
                ))
            }
        }

        Ok(Self {
            io,
            config,
            connection_id: greeting.connection_id,
            status_flags,
            legacy_bitmap: greeting.version.contains("dendro"),
            prepared: HashMap::new(),
            cursor: None,
            poisoned: false,
        })
    }

    pub fn connection_id(&self) -> u32 {
        self.connection_id
    }

    pub fn cancel_handle(&self) -> MyCancelHandle {
        MyCancelHandle {
            config: self.config.clone(),
            connection_id: self.connection_id,
        }
    }

    pub fn close(&mut self) {
        let _ = self.send_command(COM_QUIT, &[]);
    }

    fn send_command(&mut self, cmd: u8, body: &[u8]) -> WireResult<()> {
        self.io.reset_seq();
        let mut payload = Vec::with_capacity(1 + body.len());
        payload.push(cmd);
        payload.extend_from_slice(body);
        self.io
            .write_packet(&payload)
            .and_then(|_| self.io.flush())
            .map_err(|e| SqlError::io(format!("write to upstream: {e}")))
    }

    fn read_packet(&mut self) -> WireResult<Option<crate::codec::Packet>> {
        read_packet(&mut self.io, self.config.max_allowed_packet)
    }

    /// COM_QUERY: forwards SQL text unchanged and decodes text result sets.
    pub fn simple_query(&mut self, sql: &str) -> WireResult<Vec<Output>> {
        self.ensure_ready()?;
        self.send_command(COM_QUERY, sql.as_bytes())?;
        let first = self
            .read_packet()?
            .ok_or_else(|| SqlError::io("upstream closed during query"))?;
        self.parse_query_response(first.payload)
    }

    fn parse_query_response(&mut self, first: Vec<u8>) -> WireResult<Vec<Output>> {
        let mut outputs = Vec::new();
        let mut current = first;
        loop {
            let status_flags;
            match current.first().copied() {
                Some(ERR_HEADER) => return Err(parse_err_packet(&current)),
                Some(0x00) if current.len() >= 7 => {
                    let (affected, status, tag) = parse_ok(&current)?;
                    status_flags = status;
                    outputs.push(Output::Command { tag, affected });
                }
                Some(0xFB) => {
                    return Err(SqlError::not_supported(
                        "LOAD DATA LOCAL INFILE is not supported by the gateway client",
                    ))
                }
                Some(_) => {
                    let mut r = Reader::new(&current);
                    let col_count = r
                        .lenenc_int()
                        .map_err(|_| proto_err("invalid result set column count"))?
                        as usize;
                    let columns = self.read_column_defs(col_count)?;
                    // EOF after column definitions (we do not request DEPRECATE_EOF).
                    let eof = self
                        .read_packet()?
                        .ok_or_else(|| SqlError::io("upstream closed after column definitions"))?;
                    if eof.payload.first() == Some(&ERR_HEADER) {
                        return Err(parse_err_packet(&eof.payload));
                    }
                    if !is_eof(&eof.payload) && !is_ok(&eof.payload) {
                        return Err(proto_err("expected EOF after column definitions"));
                    }
                    let mut rows = Vec::new();
                    let final_status = loop {
                        let pkt = self
                            .read_packet()?
                            .ok_or_else(|| SqlError::io("upstream closed during rows"))?;
                        if pkt.payload.first() == Some(&ERR_HEADER) {
                            return Err(parse_err_packet(&pkt.payload));
                        }
                        if is_eof(&pkt.payload) {
                            break parse_eof_status(&pkt.payload);
                        }
                        if is_ok(&pkt.payload) && pkt.payload.len() >= 7 {
                            // Some servers switch to OK terminator; tolerate it.
                            let (_, status, _) = parse_ok(&pkt.payload)?;
                            break status;
                        }
                        rows.push(decode_text_row(&columns, &pkt.payload)?);
                    };
                    status_flags = final_status;
                    outputs.push(Output::Rows(RecordSet { columns, rows }));
                }
                None => return Err(SqlError::io("upstream closed with empty packet")),
            }
            if status_flags & SERVER_MORE_RESULTS_EXISTS == 0 {
                self.update_status(status_flags);
                break;
            }
            current = self
                .read_packet()?
                .ok_or_else(|| SqlError::io("upstream closed before next result set"))?
                .payload;
        }
        Ok(outputs)
    }

    fn read_column_defs(&mut self, count: usize) -> WireResult<Vec<ColumnMeta>> {
        let mut cols = Vec::with_capacity(count);
        for _ in 0..count {
            let pkt = self
                .read_packet()?
                .ok_or_else(|| SqlError::io("upstream closed during column definitions"))?;
            if pkt.payload.first() == Some(&ERR_HEADER) {
                return Err(parse_err_packet(&pkt.payload));
            }
            cols.push(parse_column_def(&pkt.payload)?);
        }
        Ok(cols)
    }

    fn update_status(&mut self, status: u16) {
        self.status_flags = status;
    }
    /// Streaming COM_QUERY: row packets are decoded and pushed to `sink` as
    /// they arrive; no full RecordSet is buffered.
    pub fn simple_query_stream(
        &mut self,
        sql: &str,
        sink: &mut dyn OutputSink,
    ) -> WireResult<usize> {
        self.ensure_ready()?;
        self.send_command(COM_QUERY, sql.as_bytes())?;
        let first = self
            .read_packet()?
            .ok_or_else(|| SqlError::io("upstream closed during query"))?;
        let mut outputs = 0usize;
        let mut current = first.payload;
        loop {
            let status_flags;
            match current.first().copied() {
                Some(ERR_HEADER) => return Err(parse_err_packet(&current)),
                Some(0x00) if current.len() >= 7 => {
                    let (affected, status, tag) = parse_ok(&current)?;
                    sink.command(&tag, affected)?;
                    outputs += 1;
                    status_flags = status;
                }
                Some(0xFB) => {
                    return Err(SqlError::not_supported(
                        "LOAD DATA LOCAL INFILE is not supported by the gateway client",
                    ))
                }
                Some(_) => {
                    let mut r = Reader::new(&current);
                    let col_count = r
                        .lenenc_int()
                        .map_err(|_| proto_err("invalid result set column count"))?
                        as usize;
                    let columns = self.read_column_defs(col_count)?;
                    let eof = self
                        .read_packet()?
                        .ok_or_else(|| SqlError::io("upstream closed after column definitions"))?;
                    if eof.payload.first() == Some(&ERR_HEADER) {
                        return Err(parse_err_packet(&eof.payload));
                    }
                    if !is_eof(&eof.payload) && !is_ok(&eof.payload) {
                        return Err(proto_err("expected EOF after column definitions"));
                    }
                    sink.begin_rows(&columns)?;
                    outputs += 1;
                    let final_status = loop {
                        let pkt = self
                            .read_packet()?
                            .ok_or_else(|| SqlError::io("upstream closed during rows"))?;
                        if pkt.payload.first() == Some(&ERR_HEADER) {
                            return Err(parse_err_packet(&pkt.payload));
                        }
                        if is_eof(&pkt.payload) {
                            break parse_eof_status(&pkt.payload);
                        }
                        if is_ok(&pkt.payload) && pkt.payload.len() >= 7 {
                            let (_, status, _) = parse_ok(&pkt.payload)?;
                            break status;
                        }
                        let row = decode_text_row(&columns, &pkt.payload)?;
                        sink.row(&row)?;
                    };
                    sink.end_rows()?;
                    status_flags = final_status;
                }
                None => return Err(SqlError::io("upstream closed with empty packet")),
            }
            if status_flags & SERVER_MORE_RESULTS_EXISTS == 0 {
                self.update_status(status_flags);
                break;
            }
            current = self
                .read_packet()?
                .ok_or_else(|| SqlError::io("upstream closed before next result set"))?
                .payload;
        }
        Ok(outputs)
    }

    /// Streaming COM_STMT_EXECUTE: binary rows pushed incrementally.
    pub fn execute_prepared_stream(
        &mut self,
        name: &str,
        params: &[SqlValue],
        sink: &mut dyn OutputSink,
    ) -> WireResult<()> {
        self.ensure_ready()?;
        let stmt_id = {
            let info = self.prepared.get(name).ok_or_else(|| {
                SqlError::new(
                    "26000",
                    format!("prepared statement \"{name}\" does not exist"),
                )
            })?;
            info.id
        };
        let body = encode_execute_payload(stmt_id, params);
        self.send_command(COM_STMT_EXECUTE, &body)?;
        let first = self
            .read_packet()?
            .ok_or_else(|| SqlError::io("upstream closed during COM_STMT_EXECUTE"))?;
        match first.payload.first().copied() {
            Some(ERR_HEADER) => Err(parse_err_packet(&first.payload)),
            Some(0x00) if first.payload.len() >= 7 => {
                let (affected, status, tag) = parse_ok(&first.payload)?;
                self.update_status(status);
                sink.command(&tag, affected)?;
                Ok(())
            }
            Some(0xFB) => Err(SqlError::not_supported(
                "LOAD DATA LOCAL INFILE is not supported by the gateway client",
            )),
            Some(_) => {
                let mut r = Reader::new(&first.payload);
                let col_count = r
                    .lenenc_int()
                    .map_err(|_| proto_err("invalid binary result set column count"))?
                    as usize;
                let columns = self.read_column_defs(col_count)?;
                let eof = self
                    .read_packet()?
                    .ok_or_else(|| SqlError::io("upstream closed after result metadata"))?;
                if eof.payload.first() == Some(&ERR_HEADER) {
                    return Err(parse_err_packet(&eof.payload));
                }
                if !is_eof(&eof.payload) && !is_ok(&eof.payload) {
                    return Err(proto_err("expected EOF after binary result metadata"));
                }
                sink.begin_rows(&columns)?;
                let status_flags = loop {
                    let pkt = self
                        .read_packet()?
                        .ok_or_else(|| SqlError::io("upstream closed during binary rows"))?;
                    if pkt.payload.first() == Some(&ERR_HEADER) {
                        return Err(parse_err_packet(&pkt.payload));
                    }
                    if is_eof(&pkt.payload) {
                        break parse_eof_status(&pkt.payload);
                    }
                    if is_ok(&pkt.payload) && pkt.payload.len() >= 7 {
                        let (_, status, _) = parse_ok(&pkt.payload)?;
                        break status;
                    }
                    let row = decode_binary_row(&columns, &pkt.payload, self.legacy_bitmap)?;
                    sink.row(&row)?;
                };
                sink.end_rows()?;
                self.update_status(status_flags);
                Ok(())
            }
            None => Err(SqlError::io("upstream closed with empty execute packet")),
        }
    }


    /// COM_STMT_PREPARE.
    pub fn prepare_statement(
        &mut self,
        name: &str,
        sql: &str,
        _hint: &[ColType],
    ) -> WireResult<PrepareMeta> {
        self.ensure_ready()?;
        self.send_command(COM_STMT_PREPARE, sql.as_bytes())?;
        let pkt = self
            .read_packet()?
            .ok_or_else(|| SqlError::io("upstream closed during COM_STMT_PREPARE"))?;
        if pkt.payload.first() == Some(&ERR_HEADER) {
            return Err(parse_err_packet(&pkt.payload));
        }
        let mut r = Reader::new(&pkt.payload);
        if r.u8().ok() != Some(0x00) {
            return Err(proto_err("malformed COM_STMT_PREPARE_OK"));
        }
        let stmt_id = r
            .u32_le()
            .map_err(|_| proto_err("malformed COM_STMT_PREPARE_OK stmt_id"))?;
        let num_columns = r
            .u16_le()
            .map_err(|_| proto_err("malformed COM_STMT_PREPARE_OK column count"))?
            as usize;
        let num_params = r
            .u16_le()
            .map_err(|_| proto_err("malformed COM_STMT_PREPARE_OK param count"))?
            as usize;
        let _ = r.u8();
        let _ = r.u16_le();

        let mut param_types = Vec::with_capacity(num_params);
        if num_params > 0 {
            for _ in 0..num_params {
                let p = self
                    .read_packet()?
                    .ok_or_else(|| SqlError::io("upstream closed during param defs"))?;
                if p.payload.first() == Some(&ERR_HEADER) {
                    return Err(parse_err_packet(&p.payload));
                }
                param_types.push(parse_column_def(&p.payload)?.ty);
            }
            self.consume_eof()?;
        }
        let mut result_columns = Vec::with_capacity(num_columns);
        if num_columns > 0 {
            for _ in 0..num_columns {
                let p = self
                    .read_packet()?
                    .ok_or_else(|| SqlError::io("upstream closed during result defs"))?;
                if p.payload.first() == Some(&ERR_HEADER) {
                    return Err(parse_err_packet(&p.payload));
                }
                result_columns.push(parse_column_def(&p.payload)?);
            }
            self.consume_eof()?;
        }
        let meta = PrepareMeta {
            param_types,
            result_columns: result_columns.clone(),
        };
        self.prepared
            .insert(name.to_string(), PreparedInfo { id: stmt_id });
        Ok(meta)
    }

    fn consume_eof(&mut self) -> WireResult<()> {
        let pkt = self
            .read_packet()?
            .ok_or_else(|| SqlError::io("upstream closed waiting for EOF"))?;
        if pkt.payload.first() == Some(&ERR_HEADER) {
            return Err(parse_err_packet(&pkt.payload));
        }
        if is_eof(&pkt.payload) {
            self.update_status(parse_eof_status(&pkt.payload));
        } else if is_ok(&pkt.payload) {
            let (_, status, _) = parse_ok(&pkt.payload)?;
            self.update_status(status);
        } else {
            return Err(proto_err("expected EOF/OK packet from upstream"));
        }
        Ok(())
    }

    /// COM_STMT_EXECUTE with binary parameters and binary result rows.
    pub fn execute_prepared(&mut self, name: &str, params: &[SqlValue]) -> WireResult<Output> {
        self.ensure_ready()?;
        let stmt_id = {
            let info = self.prepared.get(name).ok_or_else(|| {
                SqlError::new(
                    "26000",
                    format!("prepared statement \"{name}\" does not exist"),
                )
            })?;
            info.id
        };
        let body = encode_execute_payload(stmt_id, params);
        self.send_command(COM_STMT_EXECUTE, &body)?;
        let first = self
            .read_packet()?
            .ok_or_else(|| SqlError::io("upstream closed during COM_STMT_EXECUTE"))?;
        let status_flags;
        match first.payload.first().copied() {
            Some(ERR_HEADER) => return Err(parse_err_packet(&first.payload)),
            Some(0x00) if first.payload.len() >= 7 => {
                let (affected, status, tag) = parse_ok(&first.payload)?;
                self.update_status(status);
                return Ok(Output::Command { tag, affected });
            }
            Some(0xFB) => {
                return Err(SqlError::not_supported(
                    "LOAD DATA LOCAL INFILE is not supported by the gateway client",
                ))
            }
            Some(_) => {
                let mut r = Reader::new(&first.payload);
                let col_count = r
                    .lenenc_int()
                    .map_err(|_| proto_err("invalid binary result set column count"))?
                    as usize;
                let columns = self.read_column_defs(col_count)?;
                let eof = self
                    .read_packet()?
                    .ok_or_else(|| SqlError::io("upstream closed after result metadata"))?;
                if eof.payload.first() == Some(&ERR_HEADER) {
                    return Err(parse_err_packet(&eof.payload));
                }
                if !is_eof(&eof.payload) && !is_ok(&eof.payload) {
                    return Err(proto_err("expected EOF after binary result metadata"));
                }
                let mut rows = Vec::new();
                loop {
                    let pkt = self
                        .read_packet()?
                        .ok_or_else(|| SqlError::io("upstream closed during binary rows"))?;
                    if pkt.payload.first() == Some(&ERR_HEADER) {
                        return Err(parse_err_packet(&pkt.payload));
                    }
                    if is_eof(&pkt.payload) {
                        status_flags = parse_eof_status(&pkt.payload);
                        break;
                    }
                    if is_ok(&pkt.payload) && pkt.payload.len() >= 7 {
                        let (_, status, _) = parse_ok(&pkt.payload)?;
                        status_flags = status;
                        break;
                    }
                    rows.push(decode_binary_row(&columns, &pkt.payload, self.legacy_bitmap)?);
                }
                self.update_status(status_flags);
                return Ok(Output::Rows(RecordSet { columns, rows }));
            }
            None => return Err(SqlError::io("upstream closed with empty execute packet")),
        }
    }

    fn ensure_ready(&self) -> WireResult<()> {
        if self.poisoned {
            return Err(SqlError::io("backend connection is poisoned"));
        }
        if self.cursor.is_some() {
            return Err(SqlError::not_supported(
                "a backend cursor is already active on this connection",
            ));
        }
        Ok(())
    }

    /// Open a pausable cursor over a prepared statement; rows are decoded from
    /// the binary result stream on demand.
    pub fn open_prepared_cursor_impl(
        &mut self,
        cursor: &str,
        name: &str,
        params: &[SqlValue],
    ) -> WireResult<Option<CursorStart>> {
        self.ensure_ready()?;
        let stmt_id = self
            .prepared
            .get(name)
            .map(|info| info.id)
            .ok_or_else(|| {
                SqlError::new(
                    "26000",
                    format!("prepared statement \"{name}\" does not exist"),
                )
            })?;
        let body = encode_execute_payload(stmt_id, params);
        self.send_command(COM_STMT_EXECUTE, &body)?;
        let first = self
            .read_packet()?
            .ok_or_else(|| SqlError::io("upstream closed during COM_STMT_EXECUTE"))?;
        match first.payload.first().copied() {
            Some(ERR_HEADER) => Err(parse_err_packet(&first.payload)),
            Some(0x00) if first.payload.len() >= 7 => {
                let (affected, status, tag) = parse_ok(&first.payload)?;
                self.update_status(status);
                Ok(Some(CursorStart::Command { tag, affected }))
            }
            Some(0xFB) => Err(SqlError::not_supported(
                "LOAD DATA LOCAL INFILE is not supported by the gateway client",
            )),
            Some(_) => {
                let mut r = Reader::new(&first.payload);
                let col_count = r
                    .lenenc_int()
                    .map_err(|_| proto_err("invalid binary result set column count"))?
                    as usize;
                let columns = self.read_column_defs(col_count)?;
                let eof = self
                    .read_packet()?
                    .ok_or_else(|| SqlError::io("upstream closed after result metadata"))?;
                if eof.payload.first() == Some(&ERR_HEADER) {
                    return Err(parse_err_packet(&eof.payload));
                }
                if !is_eof(&eof.payload) && !is_ok(&eof.payload) {
                    return Err(proto_err("expected EOF after binary result metadata"));
                }
                if is_eof(&eof.payload) {
                    self.update_status(parse_eof_status(&eof.payload));
                } else if is_ok(&eof.payload) {
                    let (_, status, _) = parse_ok(&eof.payload)?;
                    self.update_status(status);
                }
                self.cursor = Some(MyBackendCursor {
                    id: cursor.to_string(),
                    columns: columns.clone(),
                    pending_row: None,
                    done: false,
                });
                Ok(Some(CursorStart::Rows { columns }))
            }
            None => Err(SqlError::io("upstream closed with empty execute packet")),
        }
    }

    /// Pull up to `max_rows` binary rows from the active backend cursor.
    pub fn fetch_cursor_impl(
        &mut self,
        cursor: &str,
        max_rows: usize,
        sink: &mut dyn OutputSink,
    ) -> WireResult<CursorPage> {
        if self.poisoned {
            return Err(SqlError::io("backend connection is poisoned"));
        }
        let Some(mut cur) = self.cursor.take() else {
            return Err(SqlError::new("26000", "cursor does not exist"));
        };
        if cur.id != cursor || cur.done {
            self.cursor = Some(cur);
            return Err(SqlError::new("26000", "cursor does not exist"));
        }
        let limit = max_rows;
        let mut emitted = 0usize;
        loop {
            if let Some(row) = cur.pending_row.take() {
                if emitted < limit {
                    if let Err(err) = sink.row(&row) {
                        self.poisoned = true;
                        return Err(err);
                    }
                    emitted += 1;
                } else {
                    cur.pending_row = Some(row);
                    self.cursor = Some(cur);
                    return Ok(CursorPage::Suspended);
                }
            }
            if emitted >= limit {
                let pkt = match self.read_packet() {
                    Ok(Some(pkt)) => pkt,
                    Ok(None) => {
                        self.poisoned = true;
                        return Err(SqlError::io("upstream closed during cursor fetch"));
                    }
                    Err(err) => {
                        self.poisoned = true;
                        return Err(err);
                    }
                };
                if pkt.payload.first() == Some(&ERR_HEADER) {
                    return Err(parse_err_packet(&pkt.payload));
                }
                if is_eof(&pkt.payload) {
                    self.update_status(parse_eof_status(&pkt.payload));
                    return Ok(CursorPage::Completed);
                }
                if is_ok(&pkt.payload) && pkt.payload.len() >= 7 {
                    let (_, status, _) = parse_ok(&pkt.payload)?;
                    self.update_status(status);
                    return Ok(CursorPage::Completed);
                }
                let row = match decode_binary_row(&cur.columns, &pkt.payload, self.legacy_bitmap) {
                    Ok(row) => row,
                    Err(err) => {
                        self.poisoned = true;
                        return Err(err);
                    }
                };
                cur.pending_row = Some(row);
                self.cursor = Some(cur);
                return Ok(CursorPage::Suspended);
            }
            let pkt = match self.read_packet() {
                Ok(Some(pkt)) => pkt,
                Ok(None) => {
                    self.poisoned = true;
                    return Err(SqlError::io("upstream closed during cursor fetch"));
                }
                Err(err) => {
                    self.poisoned = true;
                    return Err(err);
                }
            };
            if pkt.payload.first() == Some(&ERR_HEADER) {
                return Err(parse_err_packet(&pkt.payload));
            }
            if is_eof(&pkt.payload) {
                self.update_status(parse_eof_status(&pkt.payload));
                return Ok(CursorPage::Completed);
            }
            if is_ok(&pkt.payload) && pkt.payload.len() >= 7 {
                let (_, status, _) = parse_ok(&pkt.payload)?;
                self.update_status(status);
                return Ok(CursorPage::Completed);
            }
            let row = match decode_binary_row(&cur.columns, &pkt.payload, self.legacy_bitmap) {
                Ok(row) => row,
                Err(err) => {
                    self.poisoned = true;
                    return Err(err);
                }
            };
            if let Err(err) = sink.row(&row) {
                self.poisoned = true;
                return Err(err);
            }
            emitted += 1;
        }
    }

    /// Close the active cursor, draining remaining packets so the connection
    /// stays protocol-synchronised.
    pub fn close_cursor_impl(&mut self, cursor: &str) -> WireResult<()> {
        if self.poisoned {
            return Err(SqlError::io("backend connection is poisoned"));
        }
        let Some(cur) = self.cursor.take() else {
            return Ok(());
        };
        if cur.id != cursor {
            self.cursor = Some(cur);
            return Ok(());
        }
        if !cur.done {
            loop {
                match self.read_packet() {
                    Ok(Some(pkt)) => {
                        if pkt.payload.first() == Some(&ERR_HEADER) {
                            break;
                        }
                        if is_eof(&pkt.payload) {
                            self.update_status(parse_eof_status(&pkt.payload));
                            break;
                        }
                        if is_ok(&pkt.payload) && pkt.payload.len() >= 7 {
                            let (_, status, _) = parse_ok(&pkt.payload)?;
                            self.update_status(status);
                            break;
                        }
                    }
                    Ok(None) => {
                        self.poisoned = true;
                        return Err(SqlError::io("upstream closed during cursor close"));
                    }
                    Err(err) => {
                        self.poisoned = true;
                        return Err(err);
                    }
                }
            }
        }
        Ok(())
    }

    /// COM_STMT_CLOSE (no response expected).
    pub fn close_statement(&mut self, name: &str) {
        if self.poisoned || self.cursor.is_some() {
            return;
        }
        if let Some(info) = self.prepared.remove(name) {
            let _ = self.send_command(COM_STMT_CLOSE, &info.id.to_le_bytes());
        }
    }

    /// COM_RESET_CONNECTION.
    pub fn reset_connection(&mut self) -> WireResult<()> {
        if self.poisoned || self.cursor.is_some() {
            self.poisoned = true;
            return Err(SqlError::new(
                "08006",
                "backend connection has an active cursor or is poisoned",
            ));
        }
        self.prepared.clear();
        self.send_command(COM_RESET_CONNECTION, &[])?;
        let pkt = self
            .read_packet()?
            .ok_or_else(|| SqlError::io("upstream closed during COM_RESET_CONNECTION"))?;
        if pkt.payload.first() == Some(&ERR_HEADER) {
            return Err(parse_err_packet(&pkt.payload));
        }
        if pkt.payload.first() == Some(&0x00) {
            let (_, status, _) = parse_ok(&pkt.payload)?;
            self.update_status(status);
            Ok(())
        } else {
            Err(proto_err("unexpected COM_RESET_CONNECTION response"))
        }
    }

    fn txn_status_byte(&self) -> u8 {
        if self.status_flags & SERVER_STATUS_IN_TRANS != 0 {
            b'T'
        } else {
            b'I'
        }
    }
}

impl WireSession for MyClient {
    fn exec(&mut self, sql: &str) -> WireResult<Vec<Output>> {
        self.simple_query(sql)
    }

    fn exec_stream(&mut self, sql: &str, sink: &mut dyn OutputSink) -> WireResult<usize> {
        self.simple_query_stream(sql, sink)
    }

    fn prepare(&mut self, name: &str, sql: &str, hint: &[ColType]) -> WireResult<PrepareMeta> {
        self.prepare_statement(name, sql, hint)
    }

    fn exec_prepared(&mut self, name: &str, params: &[SqlValue]) -> WireResult<Output> {
        self.execute_prepared(name, params)
    }

    fn exec_prepared_stream(
        &mut self,
        name: &str,
        params: &[SqlValue],
        sink: &mut dyn OutputSink,
    ) -> WireResult<()> {
        self.execute_prepared_stream(name, params, sink)
    }

    fn open_prepared_cursor(
        &mut self,
        cursor: &str,
        name: &str,
        params: &[SqlValue],
    ) -> WireResult<Option<CursorStart>> {
        self.open_prepared_cursor_impl(cursor, name, params)
    }

    fn fetch_cursor(
        &mut self,
        cursor: &str,
        max_rows: usize,
        sink: &mut dyn OutputSink,
    ) -> WireResult<CursorPage> {
        self.fetch_cursor_impl(cursor, max_rows, sink)
    }

    fn close_cursor(&mut self, cursor: &str) -> WireResult<()> {
        self.close_cursor_impl(cursor)
    }

    fn close_prepared(&mut self, name: &str) {
        self.close_statement(name);
    }

    fn reset(&mut self) {
        let _ = self.reset_connection();
    }

    fn txn_status(&self) -> u8 {
        self.txn_status_byte()
    }
}

// ---------------------------------------------------------------------------
// Wire parsing helpers
// ---------------------------------------------------------------------------

struct Greeting {
    version: String,
    connection_id: u32,
    capabilities: u32,
    scramble: [u8; 20],
    plugin: Option<String>,
}

fn read_packet(io: &mut WireIo<TcpStream>, max: usize) -> WireResult<Option<crate::codec::Packet>> {
    io.read_packet(max).map_err(|e| match e {
        crate::codec::ReadError::Closed => SqlError::io("upstream closed connection"),
        crate::codec::ReadError::TooLarge => {
            SqlError::new("08S01", "upstream packet exceeds max_allowed_packet")
        }
        crate::codec::ReadError::Io(e) => SqlError::io(format!("read from upstream: {e}")),
    })
}

fn parse_greeting(payload: &[u8]) -> WireResult<Greeting> {
    let mut r = Reader::new(payload);
    let protocol = r.u8().map_err(|_| proto_err("malformed MySQL greeting"))?;
    if protocol != 10 {
        return Err(SqlError::not_supported(format!(
            "unsupported MySQL greeting protocol version {protocol}"
        )));
    }
    let version = r.nul_terminated().map_err(|_| proto_err("greeting version"))?;
    let version = String::from_utf8_lossy(version).into_owned();
    let connection_id = r.u32_le().map_err(|_| proto_err("greeting conn id"))?;
    let part1 = r.take(8).map_err(|_| proto_err("greeting part1"))?;
    r.skip(1).map_err(|_| proto_err("greeting filler"))?;
    let caps_lo = r.u16_le().map_err(|_| proto_err("greeting caps low"))?;
    if !r.is_empty() {
        let _charset = r.u8().map_err(|_| proto_err("greeting charset"))?;
        let _status = r.u16_le().map_err(|_| proto_err("greeting status"))?;
        let caps_hi = r.u16_le().map_err(|_| proto_err("greeting caps high"))?;
        let auth_len = r.u8().map_err(|_| proto_err("greeting auth len"))? as usize;
        r.skip(10).map_err(|_| proto_err("greeting reserved"))?;
        let caps = (caps_lo as u32) | ((caps_hi as u32) << 16);
        let part2_len = auth_len.saturating_sub(8).max(13).min(r.rest().len());
        let part2 = r.take(part2_len).map_err(|_| proto_err("greeting part2"))?;
        let mut scramble = [0u8; 20];
        let n1 = part1.len().min(8);
        scramble[..n1].copy_from_slice(&part1[..n1]);
        let n2 = part2.len().min(12);
        scramble[8..8 + n2].copy_from_slice(&part2[..n2]);
        let plugin = if caps & CLIENT_PLUGIN_AUTH != 0 && !r.is_empty() {
            r.nul_terminated()
                .ok()
                .map(|b| String::from_utf8_lossy(b).into_owned())
        } else {
            None
        };
        Ok(Greeting {
            version,
            connection_id,
            capabilities: caps,
            scramble,
            plugin,
        })
    } else {
        Err(SqlError::not_supported(
            "pre-4.1 MySQL server greeting is not supported",
        ))
    }
}

fn encode_handshake_response(
    caps: u32,
    max_packet: u32,
    user: &str,
    token: &[u8],
    database: Option<&str>,
    server_caps: u32,
    _server_plugin: Option<&str>,
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&caps.to_le_bytes());
    b.extend_from_slice(&max_packet.to_le_bytes());
    b.push(UTF8MB4_GENERAL_CI);
    b.extend_from_slice(&[0u8; 23]);
    b.extend_from_slice(user.as_bytes());
    b.push(0);
    if caps & CLIENT_SECURE_CONNECTION != 0 {
        b.push(token.len() as u8);
        b.extend_from_slice(token);
    } else {
        b.extend_from_slice(token);
        b.push(0);
    }
    if caps & CLIENT_CONNECT_WITH_DB != 0 {
        b.extend_from_slice(database.unwrap_or("").as_bytes());
        b.push(0);
    }
    if caps & CLIENT_PLUGIN_AUTH != 0 {
        let _ = server_caps;
        b.extend_from_slice(NATIVE.as_bytes());
        b.push(0);
    }
    b
}

fn parse_auth_switch(payload: &[u8]) -> WireResult<(String, [u8; 20])> {
    let mut r = Reader::new(&payload[1..]);
    let plugin = r
        .nul_terminated()
        .map_err(|_| proto_err("malformed AuthSwitchRequest plugin"))?;
    let data = r.rest();
    let mut scramble = [0u8; 20];
    let n = data.len().min(20);
    scramble[..n].copy_from_slice(&data[..n]);
    Ok((String::from_utf8_lossy(plugin).into_owned(), scramble))
}

fn parse_column_def(payload: &[u8]) -> WireResult<ColumnMeta> {
    let mut r = Reader::new(payload);
    let _catalog = r.lenenc_bytes().map_err(|_| proto_err("column catalog"))?;
    let _schema = r.lenenc_bytes().map_err(|_| proto_err("column schema"))?;
    let _table = r.lenenc_bytes().map_err(|_| proto_err("column table"))?;
    let _org_table = r.lenenc_bytes().map_err(|_| proto_err("column org_table"))?;
    let name = r.lenenc_bytes().map_err(|_| proto_err("column name"))?;
    let _org_name = r.lenenc_bytes().map_err(|_| proto_err("column org_name"))?;
    let _fixed_len = r.lenenc_int().map_err(|_| proto_err("column fixed length"))?;
    let _charset = r.u16_le().map_err(|_| proto_err("column charset"))?;
    let column_length = r.u32_le().map_err(|_| proto_err("column length"))?;
    let type_code = r.u8().map_err(|_| proto_err("column type"))?;
    let _flags = r.u16_le().map_err(|_| proto_err("column flags"))?;
    let _decimals = r.u8().map_err(|_| proto_err("column decimals"))?;
    Ok(ColumnMeta {
        name: String::from_utf8_lossy(name).into_owned(),
        ty: mysql_type_to_col(type_code, column_length),
    })
}

fn mysql_type_to_col(type_code: u8, column_length: u32) -> ColType {
    match type_code {
        MYSQL_TYPE_TINY => {
            if column_length <= 1 {
                ColType::Bool
            } else {
                ColType::Int32
            }
        }
        MYSQL_TYPE_SHORT | MYSQL_TYPE_LONG => ColType::Int32,
        MYSQL_TYPE_LONGLONG => ColType::Int64,
        MYSQL_TYPE_FLOAT | MYSQL_TYPE_DOUBLE => ColType::Float64,
        MYSQL_TYPE_DATE => ColType::Date32,
        MYSQL_TYPE_TIMESTAMP | MYSQL_TYPE_DATETIME => ColType::TimestampMs,
        MYSQL_TYPE_STRING | MYSQL_TYPE_VAR_STRING | MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL => {
            ColType::Utf8
        }
        MYSQL_TYPE_BLOB
        | MYSQL_TYPE_TINY_BLOB
        | MYSQL_TYPE_MEDIUM_BLOB
        | MYSQL_TYPE_LONG_BLOB => ColType::Bytes,
        _ => ColType::Utf8,
    }
}

fn decode_text_row(columns: &[ColumnMeta], payload: &[u8]) -> WireResult<Vec<SqlValue>> {
    let mut r = Reader::new(payload);
    let mut row = Vec::with_capacity(columns.len());
    for col in columns {
        let pos = r.position();
        if pos >= payload.len() {
            return Err(proto_err("truncated text row"));
        }
        if payload[pos] == NULL_CELL {
            let _ = r.u8();
            row.push(SqlValue::Null);
            continue;
        }
        let raw = r.lenenc_bytes().map_err(|_| proto_err("text row cell"))?;
        row.push(parse_mysql_text(col.ty, raw)?);
    }
    Ok(row)
}

fn parse_mysql_text(ty: ColType, raw: &[u8]) -> WireResult<SqlValue> {
    Ok(match ty {
        ColType::Utf8 => SqlValue::Utf8(String::from_utf8_lossy(raw).into_owned()),
        ColType::Bytes => SqlValue::Bytes(raw.to_vec()),
        ColType::Bool => {
            let s = std::str::from_utf8(raw).unwrap_or("");
            SqlValue::Bool(matches!(s, "1" | "true" | "TRUE" | "t" | "T"))
        }
        ColType::Int32 => {
            let s = std::str::from_utf8(raw).unwrap_or("");
            SqlValue::Int32(
                s.parse()
                    .map_err(|_| SqlError::invalid_text(format!("invalid int32: {s}")))?,
            )
        }
        ColType::Int64 => {
            let s = std::str::from_utf8(raw).unwrap_or("");
            SqlValue::Int64(
                s.parse()
                    .map_err(|_| SqlError::invalid_text(format!("invalid int64: {s}")))?,
            )
        }
        ColType::Float64 => {
            let s = std::str::from_utf8(raw).unwrap_or("");
            SqlValue::Float64(
                s.parse()
                    .map_err(|_| SqlError::invalid_text(format!("invalid float: {s}")))?,
            )
        }
        ColType::Date32 => {
            let s = String::from_utf8_lossy(raw);
            SqlValue::Date32(parse_date_text(&s)?)
        }
        ColType::TimestampMs => {
            let s = String::from_utf8_lossy(raw);
            SqlValue::TimestampMs(parse_timestamp_text(&s)?)
        }
    })
}

fn parse_date_text(s: &str) -> WireResult<i32> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 3 {
        return Err(SqlError::invalid_text(format!("invalid date: {s}")));
    }
    let y: i64 = parts[0].parse().map_err(|_| SqlError::invalid_text(format!("invalid date: {s}")))?;
    let m: u32 = parts[1].parse().map_err(|_| SqlError::invalid_text(format!("invalid date: {s}")))?;
    let d: u32 = parts[2].parse().map_err(|_| SqlError::invalid_text(format!("invalid date: {s}")))?;
    i32::try_from(days_from_civil(y, m, d))
        .map_err(|_| SqlError::invalid_text(format!("date out of range: {s}")))
}

fn parse_timestamp_text(s: &str) -> WireResult<i64> {
    let (d, t) = match s.find([' ', 'T']) {
        Some(i) => (&s[..i], &s[i + 1..]),
        None => (s, ""),
    };
    let days = parse_date_text(d)? as i64;
    if t.is_empty() {
        return Ok(days * 86_400_000);
    }
    let (core, frac) = match t.find('.') {
        Some(i) => (&t[..i], &t[i + 1..]),
        None => (t, ""),
    };
    let parts: Vec<&str> = core.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(SqlError::invalid_text(format!("invalid timestamp: {s}")));
    }
    let h: i64 = parts[0].parse().map_err(|_| SqlError::invalid_text(format!("invalid timestamp: {s}")))?;
    let m: i64 = parts[1].parse().map_err(|_| SqlError::invalid_text(format!("invalid timestamp: {s}")))?;
    let sec: i64 = if parts.len() == 3 {
        parts[2].parse().map_err(|_| SqlError::invalid_text(format!("invalid timestamp: {s}")))?
    } else {
        0
    };
    let frac_ms = if frac.is_empty() {
        0
    } else if frac.bytes().all(|b| b.is_ascii_digit()) {
        let mut v = 0i64;
        let digits = frac.as_bytes();
        for b in digits.iter().take(3) {
            v = v * 10 + (b - b'0') as i64;
        }
        for _ in digits.len().min(3)..3 {
            v *= 10;
        }
        v
    } else {
        return Err(SqlError::invalid_text(format!("invalid timestamp: {s}")));
    };
    Ok(days * 86_400_000 + h * 3_600_000 + m * 60_000 + sec * 1000 + frac_ms)
}

fn decode_binary_row(
    columns: &[ColumnMeta],
    payload: &[u8],
    legacy_bitmap: bool,
) -> WireResult<Vec<SqlValue>> {
    if payload.is_empty() {
        return Err(proto_err("empty binary row"));
    }
    if payload[0] != 0x00 {
        return Err(proto_err("binary row missing 0x00 packet header"));
    }
    let n = columns.len();
    let (bitmap_len, offset) = if legacy_bitmap {
        (n.div_ceil(8), 0usize)
    } else {
        ((n + 7 + 2) / 8, 2usize)
    };
    if payload.len() < 1 + bitmap_len {
        return Err(proto_err("truncated binary row bitmap"));
    }
    let bitmap = &payload[1..1 + bitmap_len];
    let mut r = Reader::new(&payload[1 + bitmap_len..]);
    let mut row = Vec::with_capacity(n);
    for (i, col) in columns.iter().enumerate() {
        let bit = i + offset;
        if bitmap[bit / 8] & (1 << (bit % 8)) != 0 {
            row.push(SqlValue::Null);
            continue;
        }
        let ty_code = col_type_to_mysql_wire(col.ty);
        let v = match ty_code {
            MYSQL_TYPE_TINY => {
                let raw = r.u8().map_err(|_| proto_err("binary tiny"))?;
                if col.ty == ColType::Bool {
                    SqlValue::Bool(raw != 0)
                } else {
                    SqlValue::Int32(raw as i8 as i32)
                }
            }
            MYSQL_TYPE_SHORT => {
                let v = r.u16_le().map_err(|_| proto_err("binary short"))?;
                SqlValue::Int32(v as i16 as i32)
            }
            MYSQL_TYPE_LONG => {
                let b = r.take(4).map_err(|_| proto_err("binary long"))?;
                SqlValue::Int32(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            }
            MYSQL_TYPE_LONGLONG => {
                let b = r.take(8).map_err(|_| proto_err("binary longlong"))?;
                SqlValue::Int64(i64::from_le_bytes(b.try_into().unwrap()))
            }
            MYSQL_TYPE_FLOAT => {
                let b = r.take(4).map_err(|_| proto_err("binary float"))?;
                SqlValue::Float64(f32::from_le_bytes(b.try_into().unwrap()) as f64)
            }
            MYSQL_TYPE_DOUBLE => {
                let b = r.take(8).map_err(|_| proto_err("binary double"))?;
                SqlValue::Float64(f64::from_le_bytes(b.try_into().unwrap()))
            }
            MYSQL_TYPE_DATE => read_binary_date(&mut r)?,
            MYSQL_TYPE_DATETIME | MYSQL_TYPE_TIMESTAMP => read_binary_datetime(&mut r)?,
            MYSQL_TYPE_BLOB
            | MYSQL_TYPE_TINY_BLOB
            | MYSQL_TYPE_MEDIUM_BLOB
            | MYSQL_TYPE_LONG_BLOB => {
                let raw = r.lenenc_bytes().map_err(|_| proto_err("binary blob"))?;
                SqlValue::Bytes(raw.to_vec())
            }
            MYSQL_TYPE_STRING | MYSQL_TYPE_VAR_STRING | MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL => {
                let raw = r.lenenc_bytes().map_err(|_| proto_err("binary string"))?;
                SqlValue::Utf8(String::from_utf8_lossy(raw).into_owned())
            }
            _ => {
                let raw = r.lenenc_bytes().map_err(|_| proto_err("binary cell"))?;
                SqlValue::Utf8(String::from_utf8_lossy(raw).into_owned())
            }
        };
        row.push(v);
    }
    Ok(row)
}

fn col_type_to_mysql_wire(ty: ColType) -> u8 {
    match ty {
        ColType::Bool => MYSQL_TYPE_TINY,
        ColType::Int32 => MYSQL_TYPE_LONG,
        ColType::Int64 => MYSQL_TYPE_LONGLONG,
        ColType::Float64 => MYSQL_TYPE_DOUBLE,
        ColType::Utf8 => MYSQL_TYPE_VAR_STRING,
        ColType::Bytes => MYSQL_TYPE_BLOB,
        ColType::Date32 => MYSQL_TYPE_DATE,
        ColType::TimestampMs => MYSQL_TYPE_DATETIME,
    }
}

fn read_binary_date(r: &mut Reader<'_>) -> WireResult<SqlValue> {
    let len = r.u8().map_err(|_| proto_err("binary date len"))?;
    if len == 0 {
        return Ok(SqlValue::Null);
    }
    if len != 4 {
        return Err(proto_err("unsupported binary date length"));
    }
    let y = r.u16_le().map_err(|_| proto_err("binary date year"))? as i64;
    let m = r.u8().map_err(|_| proto_err("binary date month"))? as u32;
    let d = r.u8().map_err(|_| proto_err("binary date day"))? as u32;
    let days = days_from_civil(y, m, d);
    i32::try_from(days)
        .map(SqlValue::Date32)
        .map_err(|_| SqlError::invalid_text("binary date out of range"))
}

fn read_binary_datetime(r: &mut Reader<'_>) -> WireResult<SqlValue> {
    let len = r.u8().map_err(|_| proto_err("binary datetime len"))?;
    if len == 0 {
        return Ok(SqlValue::Null);
    }
    if len != 4 && len != 7 && len != 11 {
        return Err(proto_err("unsupported binary datetime length"));
    }
    let y = r.u16_le().map_err(|_| proto_err("binary datetime year"))? as i64;
    let m = r.u8().map_err(|_| proto_err("binary datetime month"))? as u32;
    let d = r.u8().map_err(|_| proto_err("binary datetime day"))? as u32;
    let hh = if len >= 7 { r.u8().map_err(|_| proto_err("binary datetime hour"))? as i64 } else { 0 };
    let mm = if len >= 7 { r.u8().map_err(|_| proto_err("binary datetime minute"))? as i64 } else { 0 };
    let ss = if len >= 7 { r.u8().map_err(|_| proto_err("binary datetime sec"))? as i64 } else { 0 };
    let micros = if len == 11 {
        let b = r.take(4).map_err(|_| proto_err("binary datetime micros"))?;
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64
    } else {
        0
    };
    let days = days_from_civil(y, m, d);
    Ok(SqlValue::TimestampMs(
        days * 86_400_000 + hh * 3_600_000 + mm * 60_000 + ss * 1000 + micros / 1000,
    ))
}

fn encrypt_caching_sha2_password(
    public_key_pem: &str,
    password: &str,
    scramble: &[u8],
) -> WireResult<Vec<u8>> {
    let public_key = rsa::RsaPublicKey::from_public_key_pem(public_key_pem)
        .or_else(|_| rsa::RsaPublicKey::from_pkcs1_pem(public_key_pem))
        .map_err(|e| {
            SqlError::new(
                "08P01",
                format!("invalid caching_sha2 RSA public key: {e}"),
            )
        })?;
    let mut plain = password.as_bytes().to_vec();
    plain.push(0);
    for (i, b) in plain.iter_mut().enumerate() {
        *b ^= scramble[i % scramble.len()];
    }
    let mut rng = rand_core::OsRng;
    public_key
        .encrypt(&mut rng, Oaep::new::<Sha1>(), &plain)
        .map_err(|e| {
            SqlError::new("08P01", format!("caching_sha2 RSA encrypt failed: {e}"))
        })
}

fn encode_execute_payload(stmt_id: u32, params: &[SqlValue]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&stmt_id.to_le_bytes());
    body.push(0); // flags
    body.extend_from_slice(&1u32.to_le_bytes()); // iteration count
    if !params.is_empty() {
        let bitmap_len = params.len().div_ceil(8);
        let mut bitmap = vec![0u8; bitmap_len];
        let mut types = Vec::with_capacity(params.len() * 2);
        let mut values = Vec::new();
        for (i, value) in params.iter().enumerate() {
            let ty = encode_binary_param(value, &mut values);
            if matches!(value, SqlValue::Null) {
                bitmap[i / 8] |= 1 << (i % 8);
            }
            types.push(ty);
            types.push(0); // unsigned flag
        }
        body.extend_from_slice(&bitmap);
        body.push(1); // new_params_bound_flag
        body.extend_from_slice(&types);
        body.extend_from_slice(&values);
    }
    body
}

fn encode_binary_param(value: &SqlValue, out: &mut Vec<u8>) -> u8 {
    match value {
        SqlValue::Null => MYSQL_TYPE_NULL,
        SqlValue::Bool(b) => {
            out.push(*b as u8);
            MYSQL_TYPE_TINY
        }
        SqlValue::Int32(v) => {
            out.extend_from_slice(&v.to_le_bytes());
            MYSQL_TYPE_LONG
        }
        SqlValue::Int64(v) => {
            out.extend_from_slice(&v.to_le_bytes());
            MYSQL_TYPE_LONGLONG
        }
        SqlValue::Float64(v) => {
            out.extend_from_slice(&v.to_le_bytes());
            MYSQL_TYPE_DOUBLE
        }
        SqlValue::Utf8(s) => {
            write_lenenc_str(out, s.as_bytes());
            MYSQL_TYPE_VAR_STRING
        }
        SqlValue::Bytes(b) => {
            write_lenenc_str(out, b);
            MYSQL_TYPE_BLOB
        }
        SqlValue::Date32(days) => {
            encode_binary_date(out, *days as i64);
            MYSQL_TYPE_DATE
        }
        SqlValue::TimestampMs(ms) => {
            encode_binary_datetime(out, *ms);
            MYSQL_TYPE_DATETIME
        }
    }
}

fn encode_binary_date(out: &mut Vec<u8>, days: i64) {
    let (y, m, d) = civil_from_days(days);
    out.push(4);
    out.extend_from_slice(&(y as u16).to_le_bytes());
    out.push(m as u8);
    out.push(d as u8);
}

fn encode_binary_datetime(out: &mut Vec<u8>, ms: i64) {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    let (y, m, d) = civil_from_days(days);
    let hh = (rem / 3_600_000) as u8;
    let mi = ((rem % 3_600_000) / 60_000) as u8;
    let ss = ((rem % 60_000) / 1000) as u8;
    let micros = ((rem % 1000) * 1000) as u32;
    if micros == 0 {
        out.push(7);
        out.extend_from_slice(&(y as u16).to_le_bytes());
        out.extend_from_slice(&[m as u8, d as u8, hh, mi, ss]);
    } else {
        out.push(11);
        out.extend_from_slice(&(y as u16).to_le_bytes());
        out.extend_from_slice(&[m as u8, d as u8, hh, mi, ss]);
        out.extend_from_slice(&micros.to_le_bytes());
    }
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn is_eof(payload: &[u8]) -> bool {
    payload.first() == Some(&EOF_HEADER) && payload.len() < 9
}

fn is_ok(payload: &[u8]) -> bool {
    payload.first() == Some(&0x00) && payload.len() >= 7
}

fn parse_eof_status(payload: &[u8]) -> u16 {
    if payload.len() >= 5 {
        u16::from_le_bytes([payload[3], payload[4]])
    } else {
        0
    }
}

fn parse_ok(payload: &[u8]) -> WireResult<(u64, u16, String)> {
    if payload.first() != Some(&0x00) {
        return Err(proto_err("not an OK packet"));
    }
    let mut r = Reader::new(&payload[1..]);
    let affected = r.lenenc_int().map_err(|_| proto_err("OK affected rows"))?;
    let _insert_id = r.lenenc_int().map_err(|_| proto_err("OK insert id"))?;
    let status = r.u16_le().map_err(|_| proto_err("OK status"))?;
    let _warnings = r.u16_le().map_err(|_| proto_err("OK warnings"))?;
    let tag = if r.is_empty() {
        String::new()
    } else {
        // info field: usually lenenc-string, tolerate raw text as fallback.
        match r.lenenc_bytes() {
            Ok(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            Err(_) => String::from_utf8_lossy(r.rest()).into_owned(),
        }
    };
    Ok((affected, status, tag))
}

fn parse_err_packet(payload: &[u8]) -> SqlError {
    if payload.len() < 3 {
        return SqlError::new("08P01", "truncated MySQL ERR packet");
    }
    let code = u16::from_le_bytes([payload[1], payload[2]]);
    let (state, message) = if payload.get(3) == Some(&b'#') && payload.len() >= 9 {
        let state = String::from_utf8_lossy(&payload[4..9]).into_owned();
        let message = String::from_utf8_lossy(&payload[9..]).into_owned();
        (state, message)
    } else {
        (
            "HY000".to_string(),
            String::from_utf8_lossy(&payload[3..]).into_owned(),
        )
    };
    let mapped: &'static str = match state.as_str() {
        "42601" => "42601",
        "42P01" | "42S02" => "42P01",
        "42703" | "42S22" => "42703",
        "42P07" | "42S01" => "42P07",
        "23505" => "23505",
        "23502" => "23502",
        "23000" => match code {
            1048 => "23502",
            _ => "23505",
        },
        "22P02" => "22P02",
        "22012" => "22012",
        "0A000" => "0A000",
        "57014" | "70100" => "57014",
        "25P02" => "25P02",
        "26000" => "26000",
        "53300" => "53300",
        "28P01" => "28P01",
        "3D000" => "3D000",
        "40001" => "40001",
        "08P01" | "08S01" => "08P01",
        "08006" => "08006",
        "42000" => "42000",
        "HY000" => "HY000",
        "XX000" => "XX000",
        _ => match code {
            1045 => "28P01",
            1064 => "42601",
            1146 => "42P01",
            1054 => "42703",
            1062 => "23505",
            1048 => "23502",
            1040 => "53300",
            1213 | 1205 => "40001",
            1235 | 1047 => "0A000",
            _ => "XX000",
        },
    };
    SqlError::new(mapped, format!("MySQL error {code}: {message}"))
}

fn proto_err(msg: impl Into<String>) -> SqlError {
    SqlError::new("08P01", msg.into())
}

fn connect_tcp(addr: &str, timeout: Option<Duration>) -> io::Result<TcpStream> {
    let addrs: Vec<_> = addr.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no addresses for {addr}"),
        ));
    }
    match timeout {
        Some(timeout) => {
            let mut last = None;
            for addr in addrs {
                match TcpStream::connect_timeout(&addr, timeout) {
                    Ok(stream) => return Ok(stream),
                    Err(err) => last = Some(err),
                }
            }
            Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::Other, "connect failed")))
        }
        None => TcpStream::connect(&addr),
    }
}

fn host_only(addr: &str) -> &str {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &rest[..end];
        }
    }
    addr.rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_date_roundtrip() {
        let mut out = Vec::new();
        encode_binary_date(&mut out, 0);
        assert_eq!(out, vec![4, 0xB2, 0x07, 1, 1]); // 1970-01-01
    }

    #[test]
    fn text_row_null_detection() {
        let columns = vec![ColumnMeta {
            name: "a".into(),
            ty: ColType::Utf8,
        }];
        let row = decode_text_row(&columns, &[NULL_CELL]).unwrap();
        assert_eq!(row, vec![SqlValue::Null]);
    }

    #[test]
    fn caching_sha2_rsa_full_auth_roundtrip() {
        use rsa::pkcs8::DecodePrivateKey;
        const PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAibS7wOWjMqUdZY/eguD8\nT1ALW0+STiBwRoU1siTEPc5xA5Kexakevdwiip6voRurHqcTfYNNaPdt2iLAMe89\nW835q05YuBXUnavUVbknqDg54KSwnIb1TA5glTaw8KhSNm/RcJhY/nIUSg4na6rV\nqAR8bPRuDOVMddRZnKjPHqRu0WzdvljOrxfe6vBWSnqFBFnHGIVMuPRcl8CrT1o+\nS78eq1ta84oPrt2eB3Fu0UoDoZhgujd1tcp8069cGilOjKEGii6EDNUoXjhH/M1x\nE4AsvkVczD6EX7txvY1oQleRMc+WXUDEChoJICyGzGSCsWLyHLsyJoSyuI7oPqh1\nuQIDAQAB\n-----END PUBLIC KEY-----\n";
        const PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCJtLvA5aMypR1l\nj96C4PxPUAtbT5JOIHBGhTWyJMQ9znEDkp7FqR693CKKnq+hG6sepxN9g01o923a\nIsAx7z1bzfmrTli4FdSdq9RVuSeoODngpLCchvVMDmCVNrDwqFI2b9FwmFj+chRK\nDidrqtWoBHxs9G4M5Ux11FmcqM8epG7RbN2+WM6vF97q8FZKeoUEWccYhUy49FyX\nwKtPWj5Lvx6rW1rzig+u3Z4HcW7RSgOhmGC6N3W1ynzTr1waKU6MoQaKLoQM1She\nOEf8zXETgCy+RVzMPoRfu3G9jWhCV5Exz5ZdQMQKGgkgLIbMZIKxYvIcuzImhLK4\njug+qHW5AgMBAAECggEAQFs/jhCkW0RwfykkOC12rYh+rj97ZFjjsAmMhUOKlUoY\nZi+NVVpLHDc3y2oLMbOxHwO9Z6DIOkC8zcAE67FgDzotr2JPs0S8l62Y8DE2t/cD\nEZpWUej+1fs4JzQmsGox9e//RWxl1xCwq8V+peJytPHXxsHbdtppB/5knQMFvU8z\nVP635ZD5A6mLV3UEdpxTN05TOI6a5yzuUuS1i5EzUk4bKfcRqUHEQPvjscgxgS9+\nuu+NElqKLi9urD4SCNpIcApPqc9zCgcNNWFzgv4tzUI2p13D9ec2Uv2uCwfjbK5f\nMGEoUBkNbKkhj5M0WyW9UMyzwRI24OrESk9+BSmVgwKBgQC/hq3X+Tf134+8zKuo\nG8JY330IBK7pwXv/8ZK4LBdEcFOiPBjiBe9tCy+H6ik2UIA+1jl4EeaGYQFy4Xcv\nVx87zjx+CP6yBqCEAaJjyupGot9I9sQgn/MhNIcPmJwt44zeLadWiOKThKjHWWyV\nU06ajc+DBQ+v1UayVkphb4QYOwKBgQC4D/MmR/o7MbpZd2bP2Bz8labtcy5kBYrp\nuqk63rOCCJNnvTGqxy+hBi44gLzUATdt7HrBEt6+lpr8d5GZ9WYx96T9fEI46PjT\nDA+eCmFvbNRcR3uGDd58ck/teWYJ7wtCYxMVrloF1G+BCK1hVRggT2O8vgc5bJSr\noGijxfa+mwKBgF+TFa1w8DwCE/hjKkX5lEJFRF979s0vgHF4W38MgY/lfda3prMj\nwxbnPhDVCTvRcC3rOUJxrFfikJaDbLZzA2MUx5sdYfv00qUNK7wgxkf5fvMqMTUW\nnH01eTCPN2Cu7Nzya08DgA2dZZwVQ9pAeDkoCyWWoP1dsKnN5dA5lfGBAoGAdOhc\njiIFg/eP3yeBu94OezgqcINKIemLU+1lc6jj52G/DpMSquAdFm+wh97tENM8+6rK\nRTvREsjh5B2l81307SPYPdDg1vjSomn0uXLqdDVxpLMaeAjzGaQZtEH5V7HnOuFm\ny8yUDUPjFtgGF95OlqcWOFmSiRy4SVJ3ZB5nHKUCgYEAuZMHIqGt4WD+NDZ9AbU5\nZX7h1v84ZtSKbtRY6pCEnbuMwA0k7H0gYeZvhW9TqSqxknZtWaBnCYDwNOD1Vv/N\ntUYRU46tQAdRGPb9Gc6h2sjTl8sis9Mls+3+Zad+M7aHSyDHoKiro5nTyv1K25qm\nJxDyQhUbIcbT86LK0U/+OGw=\n-----END PRIVATE KEY-----\n";
        let scramble: [u8; 20] = std::array::from_fn(|i| (i * 3 + 7) as u8);
        let encrypted =
            encrypt_caching_sha2_password(PUBLIC_PEM, "s3cret", &scramble).unwrap();
        let private = rsa::RsaPrivateKey::from_pkcs8_pem(PRIVATE_PEM).unwrap();
        let decrypted = private
            .decrypt(Oaep::new::<Sha1>(), &encrypted)
            .unwrap();
        let mut expected = b"s3cret\0".to_vec();
        for (i, b) in expected.iter_mut().enumerate() {
            *b ^= scramble[i % scramble.len()];
        }
        assert_eq!(decrypted, expected);
    }
}
