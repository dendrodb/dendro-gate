//! Wire contract tests mapped to `dendro-ir/spec/wire.allium`.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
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
    let (mut client, server) = UnixStream::pair().expect("pair");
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
    let (mut client, server) = UnixStream::pair().expect("pair");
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
