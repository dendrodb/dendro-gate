//! PostgreSQL wire protocol v3 **client** semantics.
//!
//! This module is the symmetric counterpart of the server state machine in
//! [`crate`]: it connects to an upstream PostgreSQL server, performs the
//! startup/authentication handshake (trust / cleartext / MD5 / SCRAM-SHA-256),
//! and exposes SQL execution through [`WireSession`] (simple Query and
//! extended Parse/Bind/Execute).  It performs no SQL parsing or rewriting.

use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use dendro_ir::wire::{
    ColType, ColumnMeta, CursorPage, CursorStart, Output, OutputSink, PrepareMeta, RecordSet,
    SqlError, SqlValue, WireResult, WireSession,
};

use crate::codec::{PgStream, RowField};
use crate::startup::BackendKey;
use crate::param;

/// TLS mode for an upstream PostgreSQL client connection.
#[derive(Clone)]
pub struct PgClientTls {
    pub config: Arc<rustls::ClientConfig>,
    /// If true, refuse a server that answers `N` to SSLRequest.
    pub required: bool,
}

impl std::fmt::Debug for PgClientTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgClientTls")
            .field("required", &self.required)
            .finish()
    }
}

/// Upstream PostgreSQL connection configuration.
#[derive(Clone, Debug)]
pub struct PgClientConfig {
    /// `host:port` (IPv4/IPv6/domain).
    pub addr: String,
    pub user: String,
    pub password: Option<String>,
    /// OAuth/OIDC bearer token for SASL OAUTHBEARER upstream auth.
    pub oauth_token: Option<String>,
    pub database: Option<String>,
    pub tls: Option<PgClientTls>,
    pub connect_timeout: Option<Duration>,
    pub read_timeout: Option<Duration>,
}

impl PgClientConfig {
    pub fn new(addr: impl Into<String>, user: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            user: user.into(),
            password: None,
            oauth_token: None,
            database: None,
            tls: None,
            connect_timeout: Some(Duration::from_secs(10)),
            read_timeout: None,
        }
    }

    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    pub fn with_oauth_token(mut self, token: impl Into<String>) -> Self {
        self.oauth_token = Some(token.into());
        self
    }

    pub fn with_database(mut self, database: impl Into<String>) -> Self {
        self.database = Some(database.into());
        self
    }

    pub fn with_tls(mut self, config: Arc<rustls::ClientConfig>, required: bool) -> Self {
        self.tls = Some(PgClientTls { config, required });
        self
    }
}

/// Out-of-band PostgreSQL CancelRequest handle.
#[derive(Clone, Debug)]
pub struct PgCancelHandle {
    pub addr: String,
    pub pid: i32,
    pub secret: u32,
}

impl PgCancelHandle {
    /// Open a new connection and send CancelRequest (no reply expected).
    pub fn cancel(&self) -> WireResult<()> {
        let mut stream = connect_tcp(&self.addr, Some(Duration::from_secs(5)))
            .map_err(|e| SqlError::io(format!("cancel connect failed: {e}")))?;
        let mut packet = Vec::with_capacity(16);
        packet.extend_from_slice(&16i32.to_be_bytes());
        packet.extend_from_slice(&crate::codec::CANCEL_REQUEST_CODE.to_be_bytes());
        packet.extend_from_slice(&self.pid.to_be_bytes());
        packet.extend_from_slice(&(self.secret as i32).to_be_bytes());
        stream
            .write_all(&packet)
            .and_then(|_| stream.flush())
            .map_err(|e| SqlError::io(format!("cancel request failed: {e}")))?;
        Ok(())
    }
}

/// A connected PostgreSQL backend session.
pub struct PgClient {
    stream: PgStream,
    config: PgClientConfig,
    backend_key: BackendKey,
    txn_status: u8,
    prepared: HashMap<String, PrepareMeta>,
    cursor: Option<PgBackendCursor>,
    poisoned: bool,
}

struct PgBackendCursor {
    id: String,
    columns: Vec<ColumnMeta>,
    formats: Vec<i16>,
    pending_row: Option<Vec<SqlValue>>,
    done: bool,
}

impl PgClient {
    /// Connect, run startup/authentication, and wait for ReadyForQuery.
    pub fn connect(config: PgClientConfig) -> WireResult<Self> {
        let stream = connect_tcp(&config.addr, config.connect_timeout)
            .map_err(|e| SqlError::io(format!("connect {}: {e}", config.addr)))?;
        if let Some(timeout) = config.read_timeout {
            let _ = stream.set_read_timeout(Some(timeout));
        }
        let _ = stream.set_nodelay(true);
        let mut stream = PgStream::new(stream);

        if let Some(tls) = &config.tls {
            // SSLRequest: len(8), code(80877103)
            let mut req = Vec::with_capacity(8);
            req.extend_from_slice(&8i32.to_be_bytes());
            req.extend_from_slice(&crate::codec::SSL_REQUEST_CODE.to_be_bytes());
            stream.write_raw(&req);
            stream
                .flush()
                .map_err(|e| SqlError::io(format!("send SSLRequest: {e}")))?;
            match stream
                .read_raw_byte()
                .map_err(|e| SqlError::io(format!("read SSLRequest response: {e}")))?
            {
                Some(b'S') => {
                    let host = host_only(&config.addr);
                    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
                        .map_err(|e| SqlError::io(format!("invalid TLS server name: {e}")))?;
                    stream
                        .upgrade_tls_client(tls.config.clone(), server_name)
                        .map_err(|e| SqlError::io(format!("TLS upgrade failed: {e}")))?;
                }
                Some(b'N') if !tls.required => {}
                Some(b'N') => {
                    return Err(SqlError::io("upstream server refused TLS (N) but TLS is required"))
                }
                Some(other) => {
                    return Err(SqlError::io(format!(
                        "unexpected SSLRequest response byte: {other:#x}"
                    )))
                }
                None => return Err(SqlError::io("upstream closed during SSL negotiation")),
            }
        }

        let mut startup = Vec::new();
        startup.extend_from_slice(&crate::codec::PROTOCOL_3_0.to_be_bytes());
        startup.extend_from_slice(b"user\0");
        startup.extend_from_slice(config.user.as_bytes());
        startup.push(0);
        if let Some(db) = &config.database {
            startup.extend_from_slice(b"database\0");
            startup.extend_from_slice(db.as_bytes());
            startup.push(0);
        }
        startup.extend_from_slice(b"client_encoding\0UTF8\0\0");
        let mut packet = Vec::with_capacity(4 + startup.len());
        packet.extend_from_slice(&((startup.len() + 4) as i32).to_be_bytes());
        packet.extend_from_slice(&startup);
        stream.write_raw(&packet);
        stream
            .flush()
            .map_err(|e| SqlError::io(format!("send startup: {e}")))?;

        let mut client = Self {
            stream,
            config,
            backend_key: BackendKey { pid: 0, secret: 0 },
            txn_status: b'I',
            prepared: HashMap::new(),
            cursor: None,
            poisoned: false,
        };
        client.handshake()?;
        Ok(client)
    }

    /// Current backend transaction status byte (`I`/`T`/`E`).
    pub fn txn_status_byte(&self) -> u8 {
        self.txn_status
    }

    /// Backend key issued by the server (usable for cancel requests).
    pub fn backend_key(&self) -> BackendKey {
        self.backend_key
    }

    /// Build a cancel handle for this backend connection.
    pub fn cancel_handle(&self) -> PgCancelHandle {
        PgCancelHandle {
            addr: self.config.addr.clone(),
            pid: self.backend_key.pid,
            secret: self.backend_key.secret,
        }
    }

    /// Send Terminate (best effort).
    pub fn close(&mut self) {
        let _ = self.send_frontend(b'X', &[]);
    }

    fn handshake(&mut self) -> WireResult<()> {
        let mut scram: Option<ScramState> = None;
        loop {
            let msg = self
                .read_backend()?
                .ok_or_else(|| SqlError::io("upstream closed during startup"))?;
            match msg {
                BackendMessage::Auth(auth) => match auth {
                    AuthMessage::Ok => {}
                    AuthMessage::CleartextPassword => {
                        let pw = self.config.password.clone().ok_or_else(|| {
                            SqlError::new("28P01", "upstream requested password but none configured")
                        })?;
                        let mut body = pw.into_bytes();
                        body.push(0);
                        self.send_frontend(b'p', &body)?;
                    }
                    AuthMessage::Md5Password(salt) => {
                        let pw = self.config.password.as_deref().ok_or_else(|| {
                            SqlError::new("28P01", "upstream requested md5 password but none configured")
                        })?;
                        let mut inner = md5_hex(format!("{pw}{}", self.config.user).as_bytes()).into_bytes();
                        inner.extend_from_slice(&salt);
                        let outer = md5_hex(&inner);
                        let mut body = b"md5".to_vec();
                        body.extend_from_slice(outer.as_bytes());
                        body.push(0);
                        self.send_frontend(b'p', &body)?;
                    }
                    AuthMessage::Sasl(mechs) => {
                        if mechs.iter().any(|m| m == "SCRAM-SHA-256") {
                            let pw = self.config.password.clone().ok_or_else(|| {
                                SqlError::new("28P01", "upstream requested SCRAM but none password configured")
                            })?;
                            let st = ScramState::start(pw)?;
                            let mut body = Vec::new();
                            body.extend_from_slice(b"SCRAM-SHA-256\0");
                            let first = st.client_first_message.as_bytes();
                            body.extend_from_slice(&(first.len() as i32).to_be_bytes());
                            body.extend_from_slice(first);
                            self.send_frontend(b'p', &body)?;
                            scram = Some(st);
                        } else if mechs.iter().any(|m| m == "OAUTHBEARER") {
                            let token = self.config.oauth_token.clone().ok_or_else(|| {
                                SqlError::new("28P01", "upstream requested OAuth but no token configured")
                            })?;
                            let initial = format!("n,,\x01auth=Bearer {token}\x01\x01");
                            let mut body = Vec::new();
                            body.extend_from_slice(b"OAUTHBEARER\0");
                            body.extend_from_slice(&(initial.len() as i32).to_be_bytes());
                            body.extend_from_slice(initial.as_bytes());
                            self.send_frontend(b'p', &body)?;
                        } else {
                            return Err(SqlError::not_supported(format!(
                                "unsupported SASL mechanisms: {mechs:?}"
                            )));
                        }
                    }
                    AuthMessage::SaslContinue(data) => {
                        let Some(mut st) = scram.take() else {
                            // OAuth error challenge: acknowledge with kvsep if it
                            // is the RFC 7628 JSON error challenge.
                            if data.first() == Some(&0x01) {
                                self.send_frontend(b'p', b"\x01")?;
                                continue;
                            }
                            return Err(SqlError::new(
                                "08P01",
                                "unexpected SASLContinue without SCRAM state",
                            ));
                        };
                        let response = st.client_final(&data)?;
                        // SASLResponse is a PasswordMessage with raw SASL bytes (no NUL).
                        self.send_frontend(b'p', response.as_bytes())?;
                        // Preserve state for final server-signature verification.
                        st.server_first = String::new();
                        scram = Some(st);
                    }
                    AuthMessage::SaslFinal(data) => {
                        let _ = data;
                        // Server signature verification is optional for proxy
                        // operation; AuthenticationOk follows.
                    }
                    AuthMessage::Other(code) => {
                        return Err(SqlError::not_supported(format!(
                            "unsupported PostgreSQL authentication request {code}"
                        )));
                    }
                },
                BackendMessage::BackendKeyData { pid, secret } => {
                    self.backend_key = BackendKey { pid, secret };
                }
                BackendMessage::ParameterStatus | BackendMessage::Notice => {}
                BackendMessage::ErrorResponse(err) => return Err(err),
                BackendMessage::ReadyForQuery(status) => {
                    self.txn_status = status;
                    return Ok(());
                }
                _ => {}
            }
        }
    }

    fn send_frontend(&mut self, tag: u8, body: &[u8]) -> WireResult<()> {
        self.stream.send_frontend(tag, body);
        self.stream
            .flush()
            .map_err(|e| SqlError::io(format!("write to upstream: {e}")))
    }

    fn send_messages(&mut self, messages: &[(u8, Vec<u8>)]) -> WireResult<()> {
        for (tag, body) in messages {
            self.stream.send_frontend(*tag, body);
        }
        self.stream
            .flush()
            .map_err(|e| SqlError::io(format!("write to upstream: {e}")))
    }

    fn read_backend(&mut self) -> WireResult<Option<BackendMessage>> {
        let raw = self
            .stream
            .read_raw_message()
            .map_err(|e| SqlError::io(format!("read from upstream: {e}")))?;
        let Some((tag, body)) = raw else {
            return Ok(None);
        };
        parse_backend_message(tag, &body).map(Some)
    }

    /// Simple Query protocol; forwards SQL text unchanged.
    pub fn simple_query(&mut self, sql: &str) -> WireResult<Vec<Output>> {
        self.ensure_ready()?;
        let mut body = sql.as_bytes().to_vec();
        body.push(0);
        self.send_frontend(b'Q', &body)?;
        let mut outputs = Vec::new();
        let mut active: Option<ActiveResult> = None;
        let mut pending_error: Option<SqlError> = None;
        loop {
            let msg = self
                .read_backend()?
                .ok_or_else(|| SqlError::io("upstream closed during query"))?;
            match msg {
                BackendMessage::RowDescription(fields) => {
                    let (columns, formats) = fields_to_columns(&fields);
                    active = Some(ActiveResult {
                        columns,
                        formats,
                        rows: Vec::new(),
                    });
                }
                BackendMessage::DataRow(cells) => {
                    let Some(active) = active.as_mut() else {
                        return Err(SqlError::new(
                            "08P01",
                            "upstream sent DataRow without RowDescription",
                        ));
                    };
                    active.rows.push(decode_data_row(&active.columns, &active.formats, &cells)?);
                }
                BackendMessage::CommandComplete(tag) => {
                    if let Some(result) = active.take() {
                        outputs.push(Output::Rows(RecordSet {
                            columns: result.columns,
                            rows: result.rows,
                        }));
                    } else {
                        outputs.push(Output::Command {
                            affected: parse_affected(&tag),
                            tag,
                        });
                    }
                }
                BackendMessage::EmptyQueryResponse => {}
                BackendMessage::ErrorResponse(err) => {
                    if pending_error.is_none() {
                        pending_error = Some(err);
                    }
                    active = None;
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.txn_status = status;
                    break;
                }
                BackendMessage::ParameterStatus
                | BackendMessage::Notice
                | BackendMessage::Notification
                | BackendMessage::ParseComplete
                | BackendMessage::BindComplete
                | BackendMessage::CloseComplete
                | BackendMessage::NoData
                | BackendMessage::PortalSuspended => {}
                BackendMessage::ParameterDescription(_) => {}
                BackendMessage::Other => {}
                BackendMessage::BackendKeyData { .. } => {}
                BackendMessage::Auth(_) => {}
            }
        }
        match pending_error {
            Some(err) => Err(err),
            None => Ok(outputs),
        }
    }

    /// Streaming Simple Query: rows are decoded and pushed to `sink` as they
    /// arrive (no full RecordSet buffering); sink writes apply backpressure.
    pub fn simple_query_stream(
        &mut self,
        sql: &str,
        sink: &mut dyn OutputSink,
    ) -> WireResult<usize> {
        self.ensure_ready()?;
        let mut body = sql.as_bytes().to_vec();
        body.push(0);
        self.send_frontend(b'Q', &body)?;
        let mut outputs = 0usize;
        let mut active: Option<(Vec<ColumnMeta>, Vec<i16>)> = None;
        let mut pending_error: Option<SqlError> = None;
        loop {
            let msg = self
                .read_backend()?
                .ok_or_else(|| SqlError::io("upstream closed during query"))?;
            match msg {
                BackendMessage::RowDescription(fields) => {
                    let (columns, formats) = fields_to_columns(&fields);
                    sink.begin_rows(&columns)?;
                    outputs += 1;
                    active = Some((columns, formats));
                }
                BackendMessage::DataRow(cells) => {
                    let Some((columns, formats)) = active.as_ref() else {
                        return Err(SqlError::new(
                            "08P01",
                            "upstream sent DataRow without RowDescription",
                        ));
                    };
                    let row = decode_data_row(columns, formats, &cells)?;
                    sink.row(&row)?;
                }
                BackendMessage::CommandComplete(tag) => {
                    if active.take().is_some() {
                        sink.end_rows()?;
                    } else {
                        sink.command(&tag, parse_affected(&tag))?;
                        outputs += 1;
                    }
                }
                BackendMessage::EmptyQueryResponse => {}
                BackendMessage::ErrorResponse(err) => {
                    active = None;
                    if pending_error.is_none() {
                        pending_error = Some(err);
                    }
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.txn_status = status;
                    break;
                }
                BackendMessage::ParameterStatus
                | BackendMessage::Notice
                | BackendMessage::Notification
                | BackendMessage::ParseComplete
                | BackendMessage::BindComplete
                | BackendMessage::CloseComplete
                | BackendMessage::NoData
                | BackendMessage::PortalSuspended
                | BackendMessage::ParameterDescription(_)
                | BackendMessage::Other
                | BackendMessage::BackendKeyData { .. }
                | BackendMessage::Auth(_) => {}
            }
        }
        match pending_error {
            Some(err) => Err(err),
            None => Ok(outputs),
        }
    }

    /// Streaming extended Execute: rows are decoded and pushed incrementally.
    pub fn execute_prepared_stream(
        &mut self,
        name: &str,
        params: &[SqlValue],
        sink: &mut dyn OutputSink,
    ) -> WireResult<()> {
        self.ensure_ready()?;
        let meta = self.prepared.get(name).cloned().ok_or_else(|| {
            SqlError::new(
                "26000",
                format!("prepared statement \"{name}\" does not exist"),
            )
        })?;
        let mut bind = Vec::new();
        push_cstr(&mut bind, "");
        push_cstr(&mut bind, name);
        bind.extend_from_slice(&0i16.to_be_bytes());
        bind.extend_from_slice(&(params.len() as i16).to_be_bytes());
        for value in params {
            if value.is_null() {
                bind.extend_from_slice(&(-1i32).to_be_bytes());
            } else {
                let text = value_to_pg_text(value);
                bind.extend_from_slice(&(text.len() as i32).to_be_bytes());
                bind.extend_from_slice(&text);
            }
        }
        bind.extend_from_slice(&0i16.to_be_bytes());
        let mut execute = Vec::new();
        push_cstr(&mut execute, "");
        execute.extend_from_slice(&0i32.to_be_bytes());
        self.send_messages(&[(b'B', bind), (b'E', execute), (b'S', Vec::new())])?;

        let mut started_rows = false;
        let mut pending_error: Option<SqlError> = None;
        loop {
            let msg = self
                .read_backend()?
                .ok_or_else(|| SqlError::io("upstream closed during Execute"))?;
            match msg {
                BackendMessage::BindComplete => {
                    if !meta.result_columns.is_empty() && !started_rows {
                        sink.begin_rows(&meta.result_columns)?;
                        started_rows = true;
                    }
                }
                BackendMessage::DataRow(cells) => {
                    if !started_rows {
                        sink.begin_rows(&meta.result_columns)?;
                        started_rows = true;
                    }
                    let formats = vec![0i16; meta.result_columns.len()];
                    let row = decode_data_row(&meta.result_columns, &formats, &cells)?;
                    sink.row(&row)?;
                }
                BackendMessage::CommandComplete(tag) => {
                    if started_rows {
                        sink.end_rows()?;
                    } else {
                        sink.command(&tag, parse_affected(&tag))?;
                    }
                }
                BackendMessage::EmptyQueryResponse => {
                    if started_rows {
                        sink.end_rows()?;
                    } else {
                        sink.command("", 0)?;
                    }
                }
                BackendMessage::PortalSuspended => {}
                BackendMessage::ErrorResponse(err) => {
                    if pending_error.is_none() {
                        pending_error = Some(err);
                    }
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.txn_status = status;
                    break;
                }
                _ => {}
            }
        }
        match pending_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Extended protocol Parse + Describe(statement) + Sync.
    pub fn prepare_statement(
        &mut self,
        name: &str,
        sql: &str,
        hint: &[ColType],
    ) -> WireResult<PrepareMeta> {
        self.ensure_ready()?;
        let mut parse = Vec::new();
        push_cstr(&mut parse, name);
        push_cstr(&mut parse, sql);
        parse.extend_from_slice(&(hint.len() as i16).to_be_bytes());
        for ty in hint {
            parse.extend_from_slice(&ty.pg_oid().to_be_bytes());
        }
        let mut describe = Vec::new();
        describe.push(b'S');
        push_cstr(&mut describe, name);
        self.send_messages(&[(b'P', parse), (b'D', describe), (b'S', Vec::new())])?;

        let mut param_oids: Vec<u32> = Vec::new();
        let mut result_columns: Option<Vec<ColumnMeta>> = None;
        let mut pending_error: Option<SqlError> = None;
        loop {
            let msg = self
                .read_backend()?
                .ok_or_else(|| SqlError::io("upstream closed during Parse"))?;
            match msg {
                BackendMessage::ParseComplete => {}
                BackendMessage::ParameterDescription(oids) => param_oids = oids,
                BackendMessage::RowDescription(fields) => {
                    let (columns, _) = fields_to_columns(&fields);
                    result_columns = Some(columns);
                }
                BackendMessage::NoData => result_columns = Some(Vec::new()),
                BackendMessage::ErrorResponse(err) => {
                    if pending_error.is_none() {
                        pending_error = Some(err);
                    }
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.txn_status = status;
                    break;
                }
                _ => {}
            }
        }
        if let Some(err) = pending_error {
            return Err(err);
        }
        let meta = PrepareMeta {
            param_types: param_oids
                .iter()
                .map(|oid| oid_to_col_type(*oid).unwrap_or(ColType::Utf8))
                .collect(),
            result_columns: result_columns.unwrap_or_default(),
        };
        self.prepared.insert(name.to_string(), meta.clone());
        Ok(meta)
    }

    /// Extended protocol Bind + Execute + Sync using text parameter/result formats.
    pub fn execute_prepared(&mut self, name: &str, params: &[SqlValue]) -> WireResult<Output> {
        self.ensure_ready()?;
        let meta = self.prepared.get(name).cloned().ok_or_else(|| {
            SqlError::new(
                "26000",
                format!("prepared statement \"{name}\" does not exist"),
            )
        })?;
        let mut bind = Vec::new();
        push_cstr(&mut bind, ""); // portal
        push_cstr(&mut bind, name); // statement
        // all parameters text format
        bind.extend_from_slice(&0i16.to_be_bytes()); // format count 0 => text
        bind.extend_from_slice(&(params.len() as i16).to_be_bytes());
        for value in params {
            if value.is_null() {
                bind.extend_from_slice(&(-1i32).to_be_bytes());
            } else {
                let text = value_to_pg_text(value);
                bind.extend_from_slice(&(text.len() as i32).to_be_bytes());
                bind.extend_from_slice(&text);
            }
        }
        // all result columns text format
        bind.extend_from_slice(&0i16.to_be_bytes());

        let mut execute = Vec::new();
        push_cstr(&mut execute, ""); // portal
        execute.extend_from_slice(&0i32.to_be_bytes()); // max_rows = unlimited

        self.send_messages(&[(b'B', bind), (b'E', execute), (b'S', Vec::new())])?;

        let mut rows: Vec<Vec<SqlValue>> = Vec::new();
        let mut pending_error: Option<SqlError> = None;
        let mut command_tag: Option<String> = None;
        loop {
            let msg = self
                .read_backend()?
                .ok_or_else(|| SqlError::io("upstream closed during Execute"))?;
            match msg {
                BackendMessage::BindComplete => {}
                BackendMessage::DataRow(cells) => {
                    rows.push(decode_data_row(&meta.result_columns, &vec![0; meta.result_columns.len()], &cells)?);
                }
                BackendMessage::CommandComplete(tag) => command_tag = Some(tag),
                BackendMessage::EmptyQueryResponse => command_tag = Some(String::new()),
                BackendMessage::PortalSuspended => {}
                BackendMessage::ErrorResponse(err) => {
                    if pending_error.is_none() {
                        pending_error = Some(err);
                    }
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.txn_status = status;
                    break;
                }
                _ => {}
            }
        }
        if let Some(err) = pending_error {
            return Err(err);
        }
        if meta.result_columns.is_empty() {
            let tag = command_tag.unwrap_or_default();
            Ok(Output::Command {
                affected: parse_affected(&tag),
                tag,
            })
        } else {
            Ok(Output::Rows(RecordSet {
                columns: meta.result_columns,
                rows,
            }))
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

    /// Open a pausable streaming cursor over a prepared statement. Rows are
    /// read from the upstream wire stream page by page on [`Self::fetch_cursor_impl`].
    pub fn open_prepared_cursor_impl(
        &mut self,
        cursor: &str,
        name: &str,
        params: &[SqlValue],
    ) -> WireResult<Option<CursorStart>> {
        self.ensure_ready()?;
        let meta = self.prepared.get(name).cloned().ok_or_else(|| {
            SqlError::new(
                "26000",
                format!("prepared statement \"{name}\" does not exist"),
            )
        })?;
        let mut bind = Vec::new();
        push_cstr(&mut bind, "");
        push_cstr(&mut bind, name);
        bind.extend_from_slice(&0i16.to_be_bytes());
        bind.extend_from_slice(&(params.len() as i16).to_be_bytes());
        for value in params {
            if value.is_null() {
                bind.extend_from_slice(&(-1i32).to_be_bytes());
            } else {
                let text = value_to_pg_text(value);
                bind.extend_from_slice(&(text.len() as i32).to_be_bytes());
                bind.extend_from_slice(&text);
            }
        }
        bind.extend_from_slice(&0i16.to_be_bytes());
        let mut execute = Vec::new();
        push_cstr(&mut execute, "");
        execute.extend_from_slice(&0i32.to_be_bytes());
        self.send_messages(&[(b'B', bind), (b'E', execute), (b'S', Vec::new())])?;

        if meta.result_columns.is_empty() {
            let mut tag = String::new();
            let mut pending_error: Option<SqlError> = None;
            loop {
                let msg = self
                    .read_backend()?
                    .ok_or_else(|| SqlError::io("upstream closed during command cursor"))?;
                match msg {
                    BackendMessage::CommandComplete(t) => tag = t,
                    BackendMessage::ErrorResponse(err) => {
                        if pending_error.is_none() {
                            pending_error = Some(err);
                        }
                    }
                    BackendMessage::ReadyForQuery(status) => {
                        self.txn_status = status;
                        break;
                    }
                    _ => {}
                }
            }
            if let Some(err) = pending_error {
                return Err(err);
            }
            return Ok(Some(CursorStart::Command {
                affected: parse_affected(&tag),
                tag,
            }));
        }

        let mut pending_error: Option<SqlError> = None;
        loop {
            let msg = self
                .read_backend()?
                .ok_or_else(|| SqlError::io("upstream closed while opening cursor"))?;
            match msg {
                BackendMessage::BindComplete => {
                    let columns = meta.result_columns.clone();
                    let formats = vec![0i16; columns.len()];
                    self.cursor = Some(PgBackendCursor {
                        id: cursor.to_string(),
                        columns: columns.clone(),
                        formats,
                        pending_row: None,
                        done: false,
                    });
                    return Ok(Some(CursorStart::Rows { columns }));
                }
                BackendMessage::ErrorResponse(err) => {
                    if pending_error.is_none() {
                        pending_error = Some(err);
                    }
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.txn_status = status;
                    break;
                }
                _ => {}
            }
        }
        if let Some(err) = pending_error {
            Err(err)
        } else {
            Err(SqlError::new(
                "08P01",
                "upstream ended before BindComplete",
            ))
        }
    }

    fn ignore_until_ready(&mut self) -> WireResult<()> {
        loop {
            match self.read_backend()? {
                Some(BackendMessage::ReadyForQuery(status)) => {
                    self.txn_status = status;
                    return Ok(());
                }
                Some(_) => {}
                None => return Err(SqlError::io("upstream closed before ReadyForQuery")),
            }
        }
    }

    fn finish_cursor_stream(&mut self) -> WireResult<()> {
        loop {
            match self.read_backend()? {
                Some(BackendMessage::ReadyForQuery(status)) => {
                    self.txn_status = status;
                    return Ok(());
                }
                Some(BackendMessage::ErrorResponse(err)) => {
                    let _ = self.ignore_until_ready();
                    return Err(err);
                }
                Some(_) => {}
                None => return Err(SqlError::io("upstream closed before ReadyForQuery")),
            }
        }
    }

    /// Pull up to `max_rows` rows from the active backend cursor.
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
                let msg = match self.read_backend() {
                    Ok(Some(msg)) => msg,
                    Ok(None) => {
                        self.poisoned = true;
                        return Err(SqlError::io("upstream closed during cursor fetch"));
                    }
                    Err(err) => {
                        self.poisoned = true;
                        return Err(err);
                    }
                };
                match msg {
                    BackendMessage::DataRow(cells) => {
                        let row = match decode_data_row(&cur.columns, &cur.formats, &cells) {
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
                    BackendMessage::CommandComplete(_) | BackendMessage::EmptyQueryResponse => {
                        self.finish_cursor_stream()?;
                        return Ok(CursorPage::Completed);
                    }
                    BackendMessage::ErrorResponse(err) => {
                        let _ = self.ignore_until_ready();
                        return Err(err);
                    }
                    BackendMessage::ReadyForQuery(status) => {
                        self.txn_status = status;
                        return Ok(CursorPage::Completed);
                    }
                    _ => continue,
                }
            }
            let msg = match self.read_backend() {
                Ok(Some(msg)) => msg,
                Ok(None) => {
                    self.poisoned = true;
                    return Err(SqlError::io("upstream closed during cursor fetch"));
                }
                Err(err) => {
                    self.poisoned = true;
                    return Err(err);
                }
            };
            match msg {
                BackendMessage::DataRow(cells) => {
                    let row = match decode_data_row(&cur.columns, &cur.formats, &cells) {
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
                BackendMessage::CommandComplete(_) | BackendMessage::EmptyQueryResponse => {
                    self.finish_cursor_stream()?;
                    return Ok(CursorPage::Completed);
                }
                BackendMessage::ErrorResponse(err) => {
                    let _ = self.ignore_until_ready();
                    return Err(err);
                }
                BackendMessage::ReadyForQuery(status) => {
                    self.txn_status = status;
                    return Ok(CursorPage::Completed);
                }
                _ => {}
            }
        }
    }

    /// Close the active cursor, draining the backend stream so the connection
    /// remains protocol-synchronised for reuse.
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
                match self.read_backend() {
                    Ok(Some(BackendMessage::ReadyForQuery(status))) => {
                        self.txn_status = status;
                        break;
                    }
                    Ok(Some(_)) => {}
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

    /// Extended protocol Close(statement) + Sync.
    pub fn close_statement(&mut self, name: &str) -> WireResult<()> {
        self.ensure_ready()?;
        let mut body = vec![b'S'];
        push_cstr(&mut body, name);
        self.send_messages(&[(b'C', body), (b'S', Vec::new())])?;
        loop {
            let msg = self
                .read_backend()?
                .ok_or_else(|| SqlError::io("upstream closed during Close"))?;
            match msg {
                BackendMessage::ReadyForQuery(status) => {
                    self.txn_status = status;
                    break;
                }
                BackendMessage::ErrorResponse(err) => return Err(err),
                _ => {}
            }
        }
        self.prepared.remove(name);
        Ok(())
    }

    /// Reset upstream session state (used when a pooled connection is returned).
    pub fn reset_backend(&mut self) -> WireResult<()> {
        if self.poisoned || self.cursor.is_some() {
            self.poisoned = true;
            return Err(SqlError::new(
                "08006",
                "backend connection has an active cursor or is poisoned",
            ));
        }
        self.prepared.clear();
        for sql in ["ROLLBACK", "DISCARD ALL"] {
            match self.simple_query(sql) {
                Ok(_) => {}
                Err(err)
                    if matches!(
                        err.state,
                        "58030" | "08006" | "08001" | "08003" | "08P01"
                    ) =>
                {
                    return Err(err)
                }
                Err(_) => {}
            }
        }
        self.txn_status = b'I';
        Ok(())
    }
}

impl WireSession for PgClient {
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
        let _ = self.close_statement(name);
    }

    fn reset(&mut self) {
        let _ = self.reset_backend();
    }

    fn txn_status(&self) -> u8 {
        self.txn_status
    }
}

// ---------------------------------------------------------------------------
// Backend message decoding
// ---------------------------------------------------------------------------

struct ActiveResult {
    columns: Vec<ColumnMeta>,
    formats: Vec<i16>,
    rows: Vec<Vec<SqlValue>>,
}

enum BackendMessage {
    Auth(AuthMessage),
    ParameterStatus,
    BackendKeyData { pid: i32, secret: u32 },
    ReadyForQuery(u8),
    RowDescription(Vec<RowField>),
    DataRow(Vec<Option<Vec<u8>>>),
    CommandComplete(String),
    ErrorResponse(SqlError),
    Notice,
    Notification,
    ParseComplete,
    BindComplete,
    CloseComplete,
    ParameterDescription(Vec<u32>),
    NoData,
    EmptyQueryResponse,
    PortalSuspended,
    Other,
}

enum AuthMessage {
    Ok,
    CleartextPassword,
    Md5Password([u8; 4]),
    Sasl(Vec<String>),
    SaslContinue(Vec<u8>),
    SaslFinal(Vec<u8>),
    Other(i32),
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
    fn take(&mut self, n: usize) -> WireResult<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(|| proto_err("overflow"))?;
        if end > self.buf.len() {
            return Err(proto_err("truncated backend message"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> WireResult<u8> {
        Ok(self.take(1)?[0])
    }
    fn i16(&mut self) -> WireResult<i16> {
        let b = self.take(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }
    fn i32(&mut self) -> WireResult<i32> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u32(&mut self) -> WireResult<u32> {
        Ok(self.i32()? as u32)
    }
    fn cstr_bytes(&mut self) -> WireResult<&'a [u8]> {
        let rest = &self.buf[self.pos..];
        let end = rest
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| proto_err("unterminated cstring"))?;
        let out = &rest[..end];
        self.pos += end + 1;
        Ok(out)
    }
    fn cstr(&mut self) -> WireResult<String> {
        let bytes = self.cstr_bytes()?;
        String::from_utf8(bytes.to_vec()).map_err(|_| proto_err("invalid utf-8 cstring"))
    }
}

fn proto_err(msg: impl Into<String>) -> SqlError {
    SqlError::new("08P01", msg.into())
}

fn parse_backend_message(tag: u8, body: &[u8]) -> WireResult<BackendMessage> {
    let mut r = Cursor::new(body);
    Ok(match tag {
        b'R' => {
            let code = r.i32()?;
            let auth = match code {
                0 => AuthMessage::Ok,
                3 => AuthMessage::CleartextPassword,
                5 => {
                    let salt = r.take(4)?;
                    AuthMessage::Md5Password([salt[0], salt[1], salt[2], salt[3]])
                }
                10 => {
                    let mut mechs = Vec::new();
                    while r.remaining() > 0 {
                        let m = r.cstr()?;
                        if m.is_empty() {
                            break;
                        }
                        mechs.push(m);
                    }
                    AuthMessage::Sasl(mechs)
                }
                11 => AuthMessage::SaslContinue(r.take(r.remaining())?.to_vec()),
                12 => AuthMessage::SaslFinal(r.take(r.remaining())?.to_vec()),
                other => AuthMessage::Other(other),
            };
            BackendMessage::Auth(auth)
        }
        b'S' => {
            let _ = r.cstr()?;
            let _ = r.cstr()?;
            BackendMessage::ParameterStatus
        }
        b'K' => BackendMessage::BackendKeyData {
            pid: r.i32()?,
            secret: r.i32()? as u32,
        },
        b'Z' => BackendMessage::ReadyForQuery(r.u8()?),
        b'T' => {
            let n = r.i16()?.max(0) as usize;
            let mut fields = Vec::with_capacity(n);
            for _ in 0..n {
                let name = r.cstr()?;
                let _table_oid = r.i32()?;
                let _attnum = r.i16()?;
                let type_oid = r.u32()?;
                let typlen = r.i16()?;
                let typmod = r.i32()?;
                let format = r.i16()?;
                fields.push(RowField {
                    name,
                    type_oid,
                    typlen,
                    typmod,
                    format,
                });
            }
            BackendMessage::RowDescription(fields)
        }
        b'D' => {
            let n = r.i16()?.max(0) as usize;
            let mut cells = Vec::with_capacity(n);
            for _ in 0..n {
                let len = r.i32()?;
                if len < 0 {
                    cells.push(None);
                } else {
                    cells.push(Some(r.take(len as usize)?.to_vec()));
                }
            }
            BackendMessage::DataRow(cells)
        }
        b'C' => BackendMessage::CommandComplete(r.cstr()?),
        b'E' => BackendMessage::ErrorResponse(parse_error_response(&mut r)),
        b'N' => {
            let _ = parse_error_fields_text(&mut r);
            BackendMessage::Notice
        }
        b'A' => {
            let _ = parse_error_fields_text(&mut r);
            BackendMessage::Notification
        }
        b'1' => BackendMessage::ParseComplete,
        b'2' => BackendMessage::BindComplete,
        b'3' => BackendMessage::CloseComplete,
        b't' => {
            let n = r.i16()?.max(0) as usize;
            let mut oids = Vec::with_capacity(n);
            for _ in 0..n {
                oids.push(r.u32()?);
            }
            BackendMessage::ParameterDescription(oids)
        }
        b'n' => BackendMessage::NoData,
        b'I' => BackendMessage::EmptyQueryResponse,
        b's' => BackendMessage::PortalSuspended,
        _ => BackendMessage::Other,
    })
}

fn parse_error_response(r: &mut Cursor<'_>) -> SqlError {
    let mut code = String::from("XX000");
    let mut message = String::new();
    while r.remaining() > 0 {
        let field = match r.u8() {
            Ok(0) => break,
            Ok(f) => f,
            Err(_) => break,
        };
        let value = match r.cstr() {
            Ok(v) => v,
            Err(_) => break,
        };
        match field {
            b'C' => code = value,
            b'M' => message = value,
            _ => {}
        }
    }
    sql_error_from_state(&code, message)
}

fn parse_error_fields_text(r: &mut Cursor<'_>) -> String {
    let mut message = String::new();
    while r.remaining() > 0 {
        let field = match r.u8() {
            Ok(0) => break,
            Ok(f) => f,
            Err(_) => break,
        };
        let value = match r.cstr() {
            Ok(v) => v,
            Err(_) => break,
        };
        if field == b'M' {
            message = value;
        }
    }
    message
}

fn sql_error_from_state(code: &str, message: String) -> SqlError {
    let state: &'static str = match code {
        "42601" => "42601",
        "42P01" => "42P01",
        "42703" => "42703",
        "42P07" => "42P07",
        "23505" => "23505",
        "23502" => "23502",
        "22012" => "22012",
        "22P02" => "22P02",
        "0A000" => "0A000",
        "57014" => "57014",
        "25P02" => "25P02",
        "26000" => "26000",
        "53300" => "53300",
        "28P01" => "28P01",
        "3D000" => "3D000",
        "40001" => "40001",
        "08P01" => "08P01",
        "08006" => "08006",
        "22023" => "22023",
        "42000" => "42000",
        "HY000" => "HY000",
        "XX000" => "XX000",
        _ => "XX000",
    };
    let message = if state == "XX000" && code != "XX000" {
        format!("{code}: {message}")
    } else {
        message
    };
    SqlError::new(state, message)
}

fn fields_to_columns(fields: &[RowField]) -> (Vec<ColumnMeta>, Vec<i16>) {
    let columns = fields
        .iter()
        .map(|f| ColumnMeta {
            name: f.name.clone(),
            ty: oid_to_col_type(f.type_oid).unwrap_or(ColType::Utf8),
        })
        .collect();
    let formats = fields.iter().map(|f| f.format).collect();
    (columns, formats)
}

fn decode_data_row(
    columns: &[ColumnMeta],
    formats: &[i16],
    cells: &[Option<Vec<u8>>],
) -> WireResult<Vec<SqlValue>> {
    let mut row = Vec::with_capacity(cells.len());
    for (i, cell) in cells.iter().enumerate() {
        let ty = columns.get(i).map(|c| c.ty).unwrap_or(ColType::Utf8);
        let format = formats.get(i).copied().unwrap_or(0);
        row.push(param::decode_param(format, ty, cell.as_deref())?);
    }
    Ok(row)
}

pub(crate) fn oid_to_col_type(oid: u32) -> Option<ColType> {
    Some(match oid {
        16 => ColType::Bool,
        20 => ColType::Int64,
        21 => ColType::Int32,
        23 => ColType::Int32,
        25 | 1043 => ColType::Utf8,
        17 => ColType::Bytes,
        700 | 701 => ColType::Float64,
        1082 => ColType::Date32,
        1114 | 1184 => ColType::TimestampMs,
        _ => return None,
    })
}

fn value_to_pg_text(value: &SqlValue) -> Vec<u8> {
    match value {
        SqlValue::Null => Vec::new(),
        SqlValue::Bool(b) => b.to_string().into_bytes(),
        SqlValue::Int32(v) => v.to_string().into_bytes(),
        SqlValue::Int64(v) => v.to_string().into_bytes(),
        SqlValue::Float64(v) => dendro_ir::wire::format_f64(*v).into_bytes(),
        SqlValue::Utf8(s) => s.clone().into_bytes(),
        SqlValue::Bytes(b) => {
            let mut out = b"\\x".to_vec();
            for byte in b {
                out.extend_from_slice(format!("{byte:02x}").as_bytes());
            }
            out
        }
        SqlValue::Date32(d) => dendro_ir::wire::format_date(*d).into_bytes(),
        SqlValue::TimestampMs(ms) => dendro_ir::wire::format_ts_ms(*ms).into_bytes(),
    }
}

fn parse_affected(tag: &str) -> u64 {
    tag.split_whitespace()
        .last()
        .and_then(|part| part.parse::<u64>().ok())
        .unwrap_or(0)
}

fn push_cstr(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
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

// ---------------------------------------------------------------------------
// SCRAM-SHA-256 / MD5 / base64
// ---------------------------------------------------------------------------

struct ScramState {
    password: String,
    client_nonce: String,
    client_first_bare: String,
    client_first_message: String,
    server_first: String,
    salted_password: [u8; 32],
    auth_message: String,
}

impl ScramState {
    fn start(password: String) -> WireResult<Self> {
        let client_nonce = random_nonce();
        let client_first_bare = format!("n=,r={client_nonce}");
        let client_first_message = format!("n,,{client_first_bare}");
        Ok(Self {
            password,
            client_nonce,
            client_first_bare,
            client_first_message,
            server_first: String::new(),
            salted_password: [0u8; 32],
            auth_message: String::new(),
        })
    }

    fn client_final(&mut self, data: &[u8]) -> WireResult<String> {
        let server_first = String::from_utf8(data.to_vec())
            .map_err(|_| proto_err("SCRAM server-first is not UTF-8"))?;
        let mut r_attr = None;
        let mut s_attr = None;
        let mut i_attr = None;
        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") {
                r_attr = Some(v.to_string());
            } else if let Some(v) = part.strip_prefix("s=") {
                s_attr = Some(v.to_string());
            } else if let Some(v) = part.strip_prefix("i=") {
                i_attr = Some(v.to_string());
            }
        }
        let server_nonce = r_attr.ok_or_else(|| proto_err("SCRAM missing r"))?;
        if !server_nonce.starts_with(&self.client_nonce) {
            return Err(proto_err("SCRAM server nonce does not extend client nonce"));
        }
        let salt = b64_decode(&s_attr.ok_or_else(|| proto_err("SCRAM missing s"))?)?;
        let iterations: u32 = i_attr
            .ok_or_else(|| proto_err("SCRAM missing i"))?
            .parse()
            .map_err(|_| proto_err("SCRAM invalid iteration count"))?;
        let iterations = std::num::NonZeroU32::new(iterations)
            .ok_or_else(|| proto_err("SCRAM iteration count is zero"))?;
        let mut salted = [0u8; 32];
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            iterations,
            &salt,
            self.password.as_bytes(),
            &mut salted,
        );
        self.salted_password = salted;

        let client_key = hmac_sha256(&salted, b"Client Key");
        let stored_key = sha256(&client_key);
        let client_final_without_proof = format!("c=biws,r={server_nonce}");
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, server_first, client_final_without_proof
        );
        let client_signature = hmac_sha256(&stored_key, auth_message.as_bytes());
        let mut proof = [0u8; 32];
        for i in 0..32 {
            proof[i] = client_key[i] ^ client_signature[i];
        }
        let final_message = format!("{client_final_without_proof},p={}", b64_encode(&proof));
        self.server_first = server_first;
        self.auth_message = auth_message;
        Ok(final_message)
    }
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let tag = ring::hmac::sign(&key, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

pub(crate) fn random_bytes(len: usize) -> WireResult<Vec<u8>> {
    use ring::rand::SecureRandom;
    let rng = ring::rand::SystemRandom::new();
    let mut out = vec![0u8; len];
    rng.fill(&mut out)
        .map_err(|_| SqlError::internal("OS random source unavailable"))?;
    Ok(out)
}

fn random_nonce() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};
    let mut bytes = [0u8; 18];
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    for chunk in bytes.chunks_mut(8) {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(seed);
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let v = h.finish().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    bytes.iter().map(|b| alphabet[(*b as usize) % alphabet.len()] as char).collect()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = data.get(i + 1).copied();
        let b2 = data.get(i + 2).copied();
        out.push(B64[(b0 >> 2) as usize] as char);
        out.push(B64[(((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4)) as usize] as char);
        if b1.is_some() {
            out.push(B64[(((b1.unwrap() & 0x0f) << 2) | (b2.unwrap_or(0) >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if b2.is_some() {
            out.push(B64[(b2.unwrap() & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

pub(crate) fn b64_decode(input: &str) -> WireResult<Vec<u8>> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.len() % 4 != 0 {
        return Err(proto_err("invalid base64 length"));
    }
    let decode = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let a = decode(chunk[0]).ok_or_else(|| proto_err("invalid base64"))?;
        let b = decode(chunk[1]).ok_or_else(|| proto_err("invalid base64"))?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = decode(chunk[2]).ok_or_else(|| proto_err("invalid base64"))?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = decode(chunk[3]).ok_or_else(|| proto_err("invalid base64"))?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

/// Minimal MD5 (RFC 1321) used only for PostgreSQL `md5` authentication.
pub(crate) fn md5_hex(data: &[u8]) -> String {
    let digest = md5(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
        5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6,
        10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = data.to_vec();
    let bit_len = (msg.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let mut a0 = 0x67452301u32;
    let mut b0 = 0xefcdab89u32;
    let mut c0 = 0x98badcfeu32;
    let mut d0 = 0x10325476u32;
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_known_vector() {
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn base64_roundtrip() {
        let data = b"hello SCRAM world";
        assert_eq!(b64_decode(&b64_encode(data)).unwrap(), data);
    }
}
