//! MySQL wire e2e: handshake/auth + COM_QUERY + command matrix.

use std::io::{Read, Write};
use std::net::TcpStream;
mod common;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use dendro_mywire::auth::scramble_token;
use dendro_mywire::codec::{
    CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, DEFAULT_MAX_ALLOWED_PACKET,
};
use dendro_mywire::{handle_connection, MyConfig};
use dendro_ir::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};
use dendro_ir::wire::SqlError;

static RESETS: AtomicUsize = AtomicUsize::new(0);

struct Mock {
    rows: usize,
    fail: bool,
}

impl WireSession for Mock {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        if self.fail {
            return Err(SqlError::new("42000", "bad query"));
        }
        let rows = (0..self.rows)
            .map(|i| vec![SqlValue::Int32(i as i32 + 1)])
            .collect();
        Ok(vec![Output::Rows(RecordSet {
            columns: vec![ColumnMeta {
                name: "x".into(),
                ty: ColType::Int32,
            }],
            rows,
        })])
    }
    fn prepare(&mut self, _name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        Err(SqlError::new("08S01", "not used"))
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        Err(SqlError::new("08S01", "not used"))
    }
    fn close_prepared(&mut self, _name: &str) {}
    fn reset(&mut self) {
        RESETS.fetch_add(1, Ordering::Relaxed);
    }
    fn txn_status(&self) -> u8 {
        b'I'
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
    let mut frame = Vec::with_capacity(payload.len() + 4);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
    frame.push(seq);
    frame.extend_from_slice(payload);
    client.write_all(&frame).expect("write packet");
}

fn greeting_scramble(greeting: &[u8]) -> [u8; 20] {
    let ver_end = greeting.iter().position(|b| *b == 0).expect("version") ;
    let mut pos = ver_end + 1 + 4; // conn id
    let part1: [u8; 8] = greeting[pos..pos + 8].try_into().expect("part1");
    pos += 8 + 1; // filler
    pos += 2 + 1 + 2 + 2 + 1 + 10; // caps/charset/status/caps/authlen/reserved
    let part2: [u8; 12] = greeting[pos..pos + 12].try_into().expect("part2");
    let mut scramble = [0u8; 20];
    scramble[..8].copy_from_slice(&part1);
    scramble[8..].copy_from_slice(&part2);
    scramble
}

fn handshake_response(token: &[u8]) -> Vec<u8> {
    let caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION;
    let mut p = Vec::new();
    p.extend_from_slice(&caps.to_le_bytes());
    p.extend_from_slice(&(DEFAULT_MAX_ALLOWED_PACKET as u32).to_le_bytes());
    p.push(45); // utf8mb4_general_ci
    p.extend_from_slice(&[0u8; 23]);
    p.extend_from_slice(b"root");
    p.push(0);
    p.push(token.len() as u8);
    p.extend_from_slice(token);
    p
}

fn connect(
    cfg: MyConfig,
    token: Option<&[u8]>,
) -> (TcpStream, thread::JoinHandle<()>, (u8, Vec<u8>)) {
    let (mut client, server) = common::socket_pair().expect("pair");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    let worker = thread::spawn(move || {
        let _ = handle_connection(server, Box::new(Mock { rows: 3, fail: false }), cfg);
    });
    let (seq, _greeting) = read_packet(&mut client);
    assert_eq!(seq, 0);
    let token = token.unwrap_or(&[]);
    write_packet(&mut client, 1, &handshake_response(token));
    let result = read_packet(&mut client);
    (client, worker, result)
}

#[test]
fn handshake_query_ping_and_quit() {
    let (mut client, worker, ok) = connect(MyConfig::default(), None);
    assert_eq!(ok.0, 2, "server OK uses seq 2");
    assert_eq!(ok.1[0], 0x00, "OK packet");

    write_packet(&mut client, 0, &[0x03, b's', b'e', b'l', b'e', b'c', b't', b' ', b'1']);
    let (seq, column_count) = read_packet(&mut client);
    assert_eq!(seq, 1);
    assert_eq!(column_count, vec![1], "one column");
    let _ = read_packet(&mut client); // ColumnDefinition41
    let (_, eof) = read_packet(&mut client);
    assert_eq!(eof[0], 0xFE, "EOF after columns");
    let mut values = Vec::new();
    loop {
        let (_, packet) = read_packet(&mut client);
        if packet[0] == 0xFE {
            break;
        }
        assert_eq!(packet[0], 1, "lenenc row length");
        values.push(String::from_utf8_lossy(&packet[1..]).into_owned());
    }
    assert_eq!(values, vec!["1", "2", "3"]);

    write_packet(&mut client, 0, &[0x0e]); // COM_PING
    let (seq, ping) = read_packet(&mut client);
    assert_eq!(seq, 1);
    assert_eq!(ping[0], 0x00);

    write_packet(&mut client, 0, &[0x01]); // COM_QUIT
    worker.join().expect("worker");
}

#[test]
fn access_denied_and_prepare_error_mapping() {
    let cfg = MyConfig {
        password: Some("secret".into()),
        ..MyConfig::default()
    };
    let (_client, worker, err) = connect(cfg, Some(b"wrong-token"));
    assert_eq!(err.1[0], 0xFF, "ERR packet");
    let code = u16::from_le_bytes([err.1[1], err.1[2]]);
    assert_eq!(code, 1045, "ER_ACCESS_DENIED_ERROR");
    worker.join().expect("worker");

    // Trusted connection: the mock engine rejects PREPARE with 08S01, which
    // must be translated to a MySQL ERR packet (not 1047 "unknown command").
    let (mut client, worker, ok) = connect(MyConfig::default(), None);
    assert_eq!(ok.1[0], 0x00);
    write_packet(&mut client, 0, &[0x16, b's', b'e', b'l', b'e', b'c', b't', b' ', b'1']);
    let (_, err) = read_packet(&mut client);
    assert_eq!(err[0], 0xFF);
    assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1105);
    assert_eq!(&err[4..9], b"HY000");
    write_packet(&mut client, 0, &[0x01]);
    worker.join().expect("worker");
}

#[test]
fn native_password_scramble_is_accepted() {
    let (mut client, server) = common::socket_pair().expect("pair");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    let cfg = MyConfig {
        password: Some("secret".into()),
        ..MyConfig::default()
    };
    let worker = thread::spawn(move || {
        let _ = handle_connection(server, Box::new(Mock { rows: 1, fail: false }), cfg);
    });
    let (_, greeting) = read_packet(&mut client);
    let scramble = greeting_scramble(&greeting);
    let token = scramble_token("secret", &scramble);
    write_packet(&mut client, 1, &handshake_response(&token));
    let (_, ok) = read_packet(&mut client);
    assert_eq!(ok[0], 0x00, "native password accepted");
    write_packet(&mut client, 0, &[0x01]);
    worker.join().expect("worker");
}

#[test]
fn query_error_maps_to_err_packet() {
    let (mut client, server) = common::socket_pair().expect("pair");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    let worker = thread::spawn(move || {
        let _ = handle_connection(
            server,
            Box::new(Mock { rows: 0, fail: true }),
            MyConfig::default(),
        );
    });
    let (_, _) = read_packet(&mut client);
    write_packet(&mut client, 1, &handshake_response(&[]));
    let (_, ok) = read_packet(&mut client);
    assert_eq!(ok[0], 0x00);
    write_packet(&mut client, 0, &[0x03, b's', b'e', b'l', b'e', b'c', b't']);
    let (_, err) = read_packet(&mut client);
    assert_eq!(err[0], 0xFF);
    write_packet(&mut client, 0, &[0x01]);
    worker.join().expect("worker");
}

#[test]
fn reset_connection_acknowledges_and_resets_session() {
    let before = RESETS.load(Ordering::Relaxed);
    let (mut client, worker, ok) = connect(MyConfig::default(), None);
    assert_eq!(ok.1[0], 0x00);

    write_packet(&mut client, 0, &[0x1f]); // COM_RESET_CONNECTION
    let (seq, ack) = read_packet(&mut client);
    assert_eq!(seq, 1);
    assert_eq!(ack[0], 0x00, "OK packet");
    assert_eq!(
        RESETS.load(Ordering::Relaxed),
        before + 1,
        "session reset must be forwarded to the engine"
    );

    write_packet(&mut client, 0, &[0x01]);
    worker.join().expect("worker");
}

#[test]
fn change_user_is_explicitly_unsupported() {
    let (mut client, worker, ok) = connect(MyConfig::default(), None);
    assert_eq!(ok.1[0], 0x00);
    // user  + auth len + db  + charset + plugin （内容不解析）
    let mut body = vec![0x11];
    body.extend(b"bob\0");
    body.push(0);
    body.extend(b"app\0");
    body.extend(45u16.to_le_bytes());
    body.push(0);
    write_packet(&mut client, 0, &body);
    let (_, err) = read_packet(&mut client);
    assert_eq!(err[0], 0xFF);
    assert_eq!(u16::from_le_bytes([err[1], err[2]]), 1235);
    assert_eq!(&err[4..9], b"42000");
    write_packet(&mut client, 0, &[0x01]);
    worker.join().expect("worker");
}
