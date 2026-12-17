//! Wire contract tests mapped to `dendro-ir/spec/wire.allium`.

use std::io::{Read, Write};
use std::net::TcpStream;
mod common;
use std::thread;

use dendro_pgwire::codec::PgStream;
use dendro_pgwire::startup::handshake;
use dendro_pgwire::PgConfig;

const SSL_REQUEST: i32 = 80877103;
const CANCEL_REQUEST: i32 = 80877102;
const PROTOCOL_3: i32 = 196608;

fn startup_frame(user: &str, database: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(PROTOCOL_3.to_be_bytes());
    for (key, value) in [("user", user), ("database", database)] {
        payload.extend(key.as_bytes());
        payload.push(0);
        payload.extend(value.as_bytes());
        payload.push(0);
    }
    payload.push(0);
    let mut frame = ((payload.len() + 4) as i32).to_be_bytes().to_vec();
    frame.extend(payload);
    frame
}

#[test]
fn ssl_request_is_answered_before_startup() {
    let (mut client, server) = common::socket_pair().expect("pair");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    let worker = thread::spawn(move || {
        let mut pg = PgStream::new(server);
        handshake(&mut pg, &PgConfig::trust())
    });

    let mut ssl = 8i32.to_be_bytes().to_vec();
    ssl.extend(SSL_REQUEST.to_be_bytes());
    client.write_all(&ssl).expect("ssl request");
    let mut answer = [0u8; 1];
    client.read_exact(&mut answer).expect("ssl answer");
    assert_eq!(&answer, b"N", "v1 wire rejects TLS with 'N'");

    client.write_all(&startup_frame("alice", "app")).expect("startup");
    let mut rest = Vec::new();
    let _ = client.read_to_end(&mut rest);
    let result = worker.join().expect("worker").expect("handshake");
    assert!(result.is_some(), "startup after SSLRequest completes");
}

#[test]
fn cancel_request_closes_without_ready_for_query() {
    let (mut client, server) = common::socket_pair().expect("pair");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    let worker = thread::spawn(move || {
        let mut pg = PgStream::new(server);
        handshake(&mut pg, &PgConfig::trust())
    });

    let mut cancel = 16i32.to_be_bytes().to_vec();
    cancel.extend(CANCEL_REQUEST.to_be_bytes());
    cancel.extend(7i32.to_be_bytes());
    cancel.extend(42i32.to_be_bytes());
    client.write_all(&cancel).expect("cancel");
    let mut rest = Vec::new();
    let _ = client.read_to_end(&mut rest);
    assert!(rest.is_empty(), "CancelRequest must not emit ReadyForQuery");
    let result = worker.join().expect("worker").expect("handshake");
    assert!(result.is_none(), "CancelRequest closes the connection");
}

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use dendro_ir::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};
use dendro_ir::wire::SqlError;

struct Mock {
    prepare_calls: Arc<AtomicUsize>,
    exec_calls: Arc<AtomicUsize>,
    exec_prepared_calls: Arc<AtomicUsize>,
    txn: u8,
}

impl WireSession for Mock {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        self.exec_calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![Output::Command {
            tag: "SELECT 0".into(),
            affected: 0,
        }])
    }
    fn prepare(&mut self, _name: &str, sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        self.prepare_calls.fetch_add(1, Ordering::SeqCst);
        if sql == "bad" {
            return Err(SqlError::new("42601", "syntax error"));
        }
        Ok(PrepareMeta {
            param_types: vec![],
            result_columns: vec![ColumnMeta {
                name: "x".into(),
                ty: ColType::Int32,
            }],
        })
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        self.exec_prepared_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Output::Rows(RecordSet {
            columns: vec![ColumnMeta {
                name: "x".into(),
                ty: ColType::Int32,
            }],
            rows: vec![vec![SqlValue::Int32(1)]],
        }))
    }
    fn close_prepared(&mut self, _name: &str) {}
    fn txn_status(&self) -> u8 {
        self.txn
    }
}

fn fe(tag: u8, payload: Vec<u8>) -> Vec<u8> {
    let mut frame = vec![tag];
    frame.extend(((payload.len() + 4) as i32).to_be_bytes());
    frame.extend(payload);
    frame
}

fn parse_frame(name: &str, sql: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(name.as_bytes());
    p.push(0);
    p.extend(sql.as_bytes());
    p.push(0);
    p.extend(0i16.to_be_bytes());
    fe(b'P', p)
}

fn bind_frame(portal: &str, stmt: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(portal.as_bytes());
    p.push(0);
    p.extend(stmt.as_bytes());
    p.push(0);
    p.extend(0i16.to_be_bytes()); // format count
    p.extend(0i16.to_be_bytes()); // param count
    p.extend(0i16.to_be_bytes()); // result format count
    fe(b'B', p)
}

fn execute_frame(portal: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(portal.as_bytes());
    p.push(0);
    p.extend(0i32.to_be_bytes());
    fe(b'E', p)
}

fn read_frame(client: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut head = [0u8; 5];
    client.read_exact(&mut head).expect("header");
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    let mut payload = vec![0u8; len - 4];
    client.read_exact(&mut payload).expect("payload");
    (head[0], payload)
}

fn read_until(client: &mut TcpStream, tag: u8) -> Vec<u8> {
    loop {
        let (got, payload) = read_frame(client);
        if got == tag {
            return payload;
        }
    }
}

fn read_tags_until_ready(client: &mut TcpStream) -> Vec<u8> {
    let mut tags = Vec::new();
    loop {
        let (got, _payload) = read_frame(client);
        tags.push(got);
        if got == b'Z' {
            return tags;
        }
    }
}

fn sync_frame() -> Vec<u8> {
    fe(b'S', vec![])
}

fn start_session(
    txn: u8,
) -> (
    TcpStream,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    thread::JoinHandle<()>,
) {
    let (mut client, server) = common::socket_pair().expect("pair");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    let prepare_calls = Arc::new(AtomicUsize::new(0));
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let exec_prepared_calls = Arc::new(AtomicUsize::new(0));
    let mock = Mock {
        prepare_calls: prepare_calls.clone(),
        exec_calls: exec_calls.clone(),
        exec_prepared_calls: exec_prepared_calls.clone(),
        txn,
    };
    let worker = thread::spawn(move || {
        let _ = dendro_pgwire::handle_connection(server, Box::new(mock), PgConfig::trust());
    });
    client
        .write_all(&startup_frame("alice", "app"))
        .expect("startup");
    read_until(&mut client, b'Z');
    (client, prepare_calls, exec_calls, exec_prepared_calls, worker)
}

#[test]
fn bind_does_not_execute_until_execute() {
    let (mut client, prepare_calls, _exec_calls, exec_prepared_calls, worker) = start_session(b'I');
    client.write_all(&parse_frame("s", "select 1")).expect("parse");
    client.write_all(&sync_frame()).expect("sync");
    let tags = read_tags_until_ready(&mut client);
    assert!(tags.contains(&b'1'), "ParseComplete before Ready: {tags:?}");
    assert_eq!(prepare_calls.load(Ordering::SeqCst), 1);

    client.write_all(&bind_frame("p", "s")).expect("bind");
    client.write_all(&sync_frame()).expect("sync");
    let tags = read_tags_until_ready(&mut client);
    assert!(tags.contains(&b'2'), "BindComplete before Ready: {tags:?}");
    assert_eq!(
        exec_prepared_calls.load(Ordering::SeqCst),
        0,
        "Bind must not execute"
    );

    client.write_all(&execute_frame("p")).expect("execute");
    client.write_all(&sync_frame()).expect("sync");
    let tags = read_tags_until_ready(&mut client);
    assert!(tags.contains(&b'C'), "CommandComplete: {tags:?}");
    assert_eq!(exec_prepared_calls.load(Ordering::SeqCst), 1);
    let _ = client.write_all(&fe(b'X', vec![]));
    worker.join().expect("worker");
}

#[test]
fn error_skips_until_sync() {
    let (mut client, _prepare_calls, _exec_calls, exec_prepared_calls, worker) = start_session(b'I');
    client.write_all(&parse_frame("s", "bad")).expect("parse");
    // ErrorResponse is buffered until Sync; the following Bind/Execute must be skipped.
    client.write_all(&bind_frame("p", "s")).expect("bind");
    client.write_all(&execute_frame("p")).expect("execute");
    client.write_all(&sync_frame()).expect("sync");
    let tags = read_tags_until_ready(&mut client);
    assert!(tags.contains(&b'E'), "ErrorResponse expected: {tags:?}");
    assert!(
        !tags.contains(&b'2') && !tags.contains(&b'C'),
        "P/B/D/E/C/H before Sync must be ignored: {tags:?}"
    );
    assert_eq!(
        exec_prepared_calls.load(Ordering::SeqCst),
        0,
        "Execute after error must not run before Sync"
    );
    let _ = client.write_all(&fe(b'X', vec![]));
    worker.join().expect("worker");
}

#[test]
fn sync_reports_engine_transaction_status() {
    let (mut client, _prepare_calls, _exec_calls, _exec_prepared_calls, worker) = start_session(b'T');
    client.write_all(&fe(b'S', vec![])).expect("sync");
    let ready = read_until(&mut client, b'Z');
    assert_eq!(ready, b"T", "ReadyForQuery mirrors WireSession::txn_status");
    let _ = client.write_all(&fe(b'X', vec![]));
    worker.join().expect("worker");
}
