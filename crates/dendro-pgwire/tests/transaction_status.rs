//! Wire contract: transaction status propagates from WireSession to ReadyForQuery.

use std::io::{Read, Write};
use std::net::TcpStream;
mod common;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::thread;

use dendro_pgwire::PgConfig;
use dendro_ir::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};

struct Mock {
    txn: Arc<AtomicU8>,
}

impl WireSession for Mock {
    fn exec(&mut self, sql: &str) -> WireResult<Vec<Output>> {
        let s = sql.trim().to_ascii_uppercase();
        if s == "BEGIN" {
            self.txn.store(b'T', Ordering::SeqCst);
            return Ok(vec![Output::Command { tag: "BEGIN".into(), affected: 0 }]);
        }
        if s == "COMMIT" || s == "ROLLBACK" {
            self.txn.store(b'I', Ordering::SeqCst);
            return Ok(vec![Output::Command { tag: s, affected: 0 }]);
        }
        Ok(vec![Output::Rows(RecordSet {
            columns: vec![ColumnMeta { name: "x".into(), ty: ColType::Int32 }],
            rows: vec![vec![SqlValue::Int32(1)]],
        })])
    }
    fn prepare(&mut self, _n: &str, _s: &str, _h: &[ColType]) -> WireResult<PrepareMeta> {
        Err(dendro_ir::wire::SqlError::new("08S01", "not used"))
    }
    fn exec_prepared(&mut self, _n: &str, _p: &[SqlValue]) -> WireResult<Output> {
        Err(dendro_ir::wire::SqlError::new("08S01", "not used"))
    }
    fn close_prepared(&mut self, _n: &str) {}
    fn txn_status(&self) -> u8 {
        self.txn.load(Ordering::SeqCst)
    }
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

fn query_frame(sql: &str) -> Vec<u8> {
    let mut p = sql.as_bytes().to_vec();
    p.push(0);
    let mut f = vec![b'Q'];
    f.extend(((p.len() + 4) as i32).to_be_bytes());
    f.extend(p);
    f
}

#[test]
fn ready_for_query_reflects_begin_commit() {
    let (mut client, server) = common::socket_pair().expect("pair");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    let txn = Arc::new(AtomicU8::new(b'I'));
    let mock = Mock { txn: txn.clone() };
    let worker = thread::spawn(move || {
        let _ = dendro_pgwire::handle_connection(server, Box::new(mock), PgConfig::trust());
    });
    client
        .write_all(&startup())
        .expect("startup");
    assert_eq!(read_until(&mut client, b'Z'), b"I");

    client.write_all(&query_frame("BEGIN")).expect("begin");
    let tags = read_until(&mut client, b'Z');
    assert_eq!(tags, b"T", "BEGIN -> txn status T");

    client.write_all(&query_frame("COMMIT")).expect("commit");
    assert_eq!(read_until(&mut client, b'Z'), b"I", "COMMIT -> idle");
    client.write_all(&[b'X', 0, 0, 0, 4]).expect("terminate");
    worker.join().expect("worker");
}

fn startup() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(196608i32.to_be_bytes());
    for (k, v) in [("user", "alice"), ("database", "app")] {
        p.extend(k.as_bytes());
        p.push(0);
        p.extend(v.as_bytes());
        p.push(0);
    }
    p.push(0);
    let mut f = ((p.len() + 4) as i32).to_be_bytes().to_vec();
    f.extend(p);
    f
}
