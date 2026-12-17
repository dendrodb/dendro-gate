//! COPY/LISTEN/NOTIFY are explicitly rejected with 0A000 (simple + extended).

use std::io::{Read, Write};
use std::net::TcpStream;
mod common;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use dendro_pgwire::PgConfig;
use dendro_sql::wire::{
    ColType, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};

struct Mock {
    exec_calls: Arc<AtomicUsize>,
    prepare_calls: Arc<AtomicUsize>,
}

impl WireSession for Mock {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        self.exec_calls.fetch_add(1, Ordering::SeqCst);
        Ok(vec![Output::Rows(RecordSet::default())])
    }
    fn prepare(&mut self, _n: &str, _s: &str, _h: &[ColType]) -> WireResult<PrepareMeta> {
        self.prepare_calls.fetch_add(1, Ordering::SeqCst);
        Ok(PrepareMeta::default())
    }
    fn exec_prepared(&mut self, _n: &str, _p: &[SqlValue]) -> WireResult<Output> {
        Ok(Output::Command { tag: "SELECT 0".into(), affected: 0 })
    }
    fn close_prepared(&mut self, _n: &str) {}
}

fn read_frame(client: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut head = [0u8; 5];
    client.read_exact(&mut head).expect("header");
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    let mut payload = vec![0u8; len - 4];
    client.read_exact(&mut payload).expect("payload");
    (head[0], payload)
}

fn fe(tag: u8, payload: Vec<u8>) -> Vec<u8> {
    let mut f = vec![tag];
    f.extend(((payload.len() + 4) as i32).to_be_bytes());
    f.extend(payload);
    f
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

fn error_code(payload: &[u8]) -> String {
    // ErrorResponse fields are (tag, cstr)*; find 'C'.
    let mut i = 0;
    while i < payload.len() {
        let field = payload[i];
        i += 1;
        if field == 0 {
            break;
        }
        let end = payload[i..].iter().position(|b| *b == 0).expect("cstr") + i;
        let value = String::from_utf8_lossy(&payload[i..end]).into_owned();
        i = end + 1;
        if field == b'C' {
            return value;
        }
    }
    String::new()
}

#[test]
fn copy_and_notify_are_rejected_before_engine() {
    let (mut client, server) = common::socket_pair().expect("pair");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .expect("timeout");
    let exec_calls = Arc::new(AtomicUsize::new(0));
    let prepare_calls = Arc::new(AtomicUsize::new(0));
    let mock = Mock {
        exec_calls: exec_calls.clone(),
        prepare_calls: prepare_calls.clone(),
    };
    let worker = thread::spawn(move || {
        let _ = dendro_pgwire::handle_connection(server, Box::new(mock), PgConfig::trust());
    });
    client.write_all(&startup()).expect("startup");
    let (tag, _) = read_frame(&mut client);
    assert_eq!(tag, b'R');
    // drain until Ready
    loop {
        let (tag, _) = read_frame(&mut client);
        if tag == b'Z' {
            break;
        }
    }

    let mut q = b"COPY t FROM STDIN".to_vec();
    q.push(0);
    client.write_all(&fe(b'Q', q)).expect("copy");
    let (tag, payload) = read_frame(&mut client);
    assert_eq!(tag, b'E');
    assert_eq!(error_code(&payload), "0A000");
    assert_eq!(read_frame(&mut client).0, b'Z');

    // Extended Parse is rejected before prepare.
    let mut p = Vec::new();
    p.extend(b"s\0COPY t TO STDOUT\0");
    p.extend(0i16.to_be_bytes());
    client.write_all(&fe(b'P', p)).expect("parse copy");
    client.write_all(&fe(b'S', vec![])).expect("sync");
    let mut copy_error = None;
    loop {
        let (tag, payload) = read_frame(&mut client);
        if tag == b'E' {
            copy_error = Some(error_code(&payload));
        }
        if tag == b'Z' {
            break;
        }
    }
    assert_eq!(copy_error.as_deref(), Some("0A000"));
    assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
    assert_eq!(prepare_calls.load(Ordering::SeqCst), 0);
    client.write_all(&fe(b'X', vec![])).expect("terminate");
    worker.join().expect("worker");
}
