//! Wire contract: MySQL OK packet status flags reflect WireSession txn_status.

use std::io::{Read, Write};
use std::net::TcpStream;
mod common;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::thread;

use dendro_mywire::codec::{
    CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, DEFAULT_MAX_ALLOWED_PACKET,
    SERVER_STATUS_AUTOCOMMIT, SERVER_STATUS_IN_TRANS,
};
use dendro_mywire::{handle_connection, MyConfig};
use dendro_ir::wire::{
    ColType, Output, PrepareMeta, SqlValue, WireResult, WireSession,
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
        Ok(vec![])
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

fn read_packet(client: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 4];
    client.read_exact(&mut hdr).expect("header");
    let len = hdr[0] as usize | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut payload = vec![0u8; len];
    client.read_exact(&mut payload).expect("payload");
    (hdr[3], payload)
}

fn write_packet(client: &mut TcpStream, seq: u8, payload: &[u8]) {
    let mut f = Vec::new();
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
    f.push(seq);
    f.extend_from_slice(payload);
    client.write_all(&f).expect("write");
}

fn handshake(client: &mut TcpStream) {
    let (_seq, _greeting) = read_packet(client);
    let caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION;
    let mut p = Vec::new();
    p.extend_from_slice(&caps.to_le_bytes());
    p.extend_from_slice(&(DEFAULT_MAX_ALLOWED_PACKET as u32).to_le_bytes());
    p.push(45);
    p.extend_from_slice(&[0u8; 23]);
    p.extend_from_slice(b"root\0");
    p.push(0); // empty auth
    write_packet(client, 1, &p);
    let (_, ok) = read_packet(client);
    assert_eq!(ok[0], 0x00);
}

fn status_of(ok: &[u8]) -> u16 {
    assert_eq!(ok[0], 0x00);
    assert_eq!(ok[1], 0); // affected lenenc 0
    assert_eq!(ok[2], 0); // last id lenenc 0
    u16::from_le_bytes([ok[3], ok[4]])
}

#[test]
fn ok_status_reflects_begin_commit() {
    let (mut client, server) = common::socket_pair().expect("pair");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    let txn = Arc::new(AtomicU8::new(b'I'));
    let mock = Mock { txn: txn.clone() };
    let worker = thread::spawn(move || {
        let _ = handle_connection(server, Box::new(mock), MyConfig::default());
    });
    handshake(&mut client);

    write_packet(&mut client, 0, &[0x03, b'B', b'E', b'G', b'I', b'N']);
    let (_, ok) = read_packet(&mut client);
    assert_eq!(
        status_of(&ok) & SERVER_STATUS_IN_TRANS,
        SERVER_STATUS_IN_TRANS,
        "BEGIN sets IN_TRANS"
    );

    write_packet(&mut client, 0, &[0x03, b'C', b'O', b'M', b'M', b'I', b'T']);
    let (_, ok) = read_packet(&mut client);
    assert_eq!(
        status_of(&ok) & SERVER_STATUS_IN_TRANS,
        0,
        "COMMIT clears IN_TRANS"
    );
    assert_eq!(status_of(&ok) & SERVER_STATUS_AUTOCOMMIT, SERVER_STATUS_AUTOCOMMIT);
    write_packet(&mut client, 0, &[0x01]);
    worker.join().expect("worker");
}
