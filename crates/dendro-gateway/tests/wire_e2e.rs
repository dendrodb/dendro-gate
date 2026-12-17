//! Real listener smoke: gateway binary composition path (TCP loopback, PG and
//! MySQL wire handshakes) over the reference in-memory engine.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use dendro_gateway::{start_with_shutdown, GatewayConfig};
use dendro_mywire::codec::{CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION};

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

fn read_exact(s: &mut TcpStream, buf: &mut [u8]) {
    s.read_exact(buf).expect("read");
}

fn pg_startup(s: &mut TcpStream) {
    let mut body = Vec::new();
    body.extend_from_slice(&196608i32.to_be_bytes());
    body.extend_from_slice(b"user\0alice\0database\0app\0\0");
    let len = (body.len() + 4) as i32;
    s.write_all(&len.to_be_bytes()).expect("write len");
    s.write_all(&body).expect("write startup");
    loop {
        let mut header = [0u8; 5];
        read_exact(s, &mut header);
        let tag = header[0];
        let len = i32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        let mut payload = vec![0u8; len - 4];
        read_exact(s, &mut payload);
        assert_ne!(tag, b'E', "startup error: {:?}", String::from_utf8_lossy(&payload));
        if tag == b'Z' {
            break;
        }
    }
}

fn pg_query(s: &mut TcpStream, sql: &str) -> Vec<(u8, Vec<u8>)> {
    let mut payload = sql.as_bytes().to_vec();
    payload.push(0);
    let len = (payload.len() + 4) as i32;
    s.write_all(&[b'Q']).expect("write Q");
    s.write_all(&len.to_be_bytes()).expect("write len");
    s.write_all(&payload).expect("write sql");
    let mut messages = Vec::new();
    loop {
        let mut header = [0u8; 5];
        read_exact(s, &mut header);
        let tag = header[0];
        let len = i32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        let mut payload = vec![0u8; len - 4];
        read_exact(s, &mut payload);
        messages.push((tag, payload));
        if tag == b'Z' {
            break;
        }
    }
    messages
}

fn my_read_packet(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 4];
    read_exact(s, &mut hdr);
    let len = hdr[0] as usize | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut payload = vec![0u8; len];
    read_exact(s, &mut payload);
    (hdr[3], payload)
}

fn my_write_packet(s: &mut TcpStream, seq: u8, payload: &[u8]) {
    let len = payload.len() as u32;
    s.write_all(&len.to_le_bytes()[..3]).expect("write hdr");
    s.write_all(&[seq]).expect("write seq");
    s.write_all(payload).expect("write payload");
}

fn my_greeting_scramble(greeting: &[u8]) -> [u8; 20] {
    let ver_end = greeting.iter().position(|b| *b == 0).expect("version");
    let mut pos = ver_end + 1 + 4;
    let part1: [u8; 8] = greeting[pos..pos + 8].try_into().expect("part1");
    pos += 8 + 1;
    pos += 2 + 1 + 2 + 2 + 1 + 10;
    let part2: [u8; 12] = greeting[pos..pos + 12].try_into().expect("part2");
    let mut scramble = [0u8; 20];
    scramble[..8].copy_from_slice(&part1);
    scramble[8..].copy_from_slice(&part2);
    scramble
}

fn my_handshake(s: &mut TcpStream) {
    let (seq, greeting) = my_read_packet(s);
    assert_eq!(seq, 0);
    let _ = my_greeting_scramble(&greeting);
    let caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION;
    let mut response = Vec::new();
    response.extend_from_slice(&caps.to_le_bytes());
    response.extend_from_slice(&(16 * 1024 * 1024u32).to_le_bytes());
    response.push(45);
    response.extend_from_slice(&[0u8; 23]);
    response.extend_from_slice(b"root\0");
    response.push(0); // empty native-password token under trust
    my_write_packet(s, 1, &response);
    let (seq, ok) = my_read_packet(s);
    assert_eq!(seq, 2);
    assert_eq!(ok[0], 0x00, "handshake failed: {ok:?}");
}

fn my_query(s: &mut TcpStream, sql: &str) -> Vec<Vec<u8>> {
    let mut payload = vec![0x03];
    payload.extend_from_slice(sql.as_bytes());
    my_write_packet(s, 0, &payload);
    let mut packets = Vec::new();
    let (_, first) = my_read_packet(s);
    packets.push(first);
    // Column count, N column defs, EOF, rows, EOF.
    if packets[0][0] == 0xFF || packets[0][0] == 0x00 {
        return packets;
    }
    let count = packets[0][0] as usize;
    for _ in 0..count {
        packets.push(my_read_packet(s).1);
    }
    packets.push(my_read_packet(s).1); // EOF after columns
    loop {
        let (_, packet) = my_read_packet(s);
        let eof = packet.first() == Some(&0xFE) && packet.len() < 9;
        packets.push(packet);
        if eof {
            break;
        }
    }
    packets
}

#[test]
fn real_listeners_serve_pg_and_mysql_queries() {
    let pg_port = free_port();
    let my_port = free_port();
    let config = GatewayConfig {
        host: "127.0.0.1".to_string(),
        pg_port,
        mysql_port: my_port,
        ..GatewayConfig::default()
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let running = start_with_shutdown(&config, shutdown).expect("start gateway");
    let (pg_addr, my_addr) = running.addresses();
    assert!(pg_addr.is_some() && my_addr.is_some());

    // PostgreSQL simple query through the real CLI assembly.
    let mut pg = TcpStream::connect(pg_addr.unwrap()).expect("pg connect");
    pg.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    pg_startup(&mut pg);
    let msgs = pg_query(&mut pg, "CREATE TABLE t (id INT PRIMARY KEY, v TEXT)");
    assert!(msgs.iter().all(|(tag, _)| *tag != b'E'), "{msgs:?}");
    let msgs = pg_query(&mut pg, "INSERT INTO t VALUES (1, 'one')");
    assert!(msgs.iter().all(|(tag, _)| *tag != b'E'), "{msgs:?}");
    let msgs = pg_query(&mut pg, "SELECT v FROM t WHERE id = 1");
    assert!(msgs.iter().all(|(tag, _)| *tag != b'E'), "{msgs:?}");
    let data_row = msgs
        .iter()
        .find(|(tag, _)| *tag == b'D')
        .expect("data row");
    assert!(data_row.1.windows(3).any(|w| w == b"one"));
    let completion = msgs
        .iter()
        .find(|(tag, _)| *tag == b'C')
        .expect("command complete");
    assert!(completion.1.starts_with(b"SELECT 1"));

    // MySQL v10 handshake + COM_QUERY through the same gateway process.
    let mut my = TcpStream::connect(my_addr.unwrap()).expect("mysql connect");
    my.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    my_handshake(&mut my);
    let _ = my_query(&mut my, "CREATE TABLE m (id INT PRIMARY KEY, v VARCHAR(20))");
    let _ = my_query(&mut my, "INSERT INTO m VALUES (7, 'seven')");
    let packets = my_query(&mut my, "SELECT v FROM m WHERE id = 7");
    let row = packets
        .iter()
        .skip(1)
        .find(|p| p.first() == Some(&5) && p.get(1..6) == Some(b"seven".as_slice()))
        .expect("mysql text row");
    assert_eq!(row.as_slice(), b"\x05seven");
    my_write_packet(&mut my, 0, &[0x01]); // COM_QUIT

    running.request_shutdown();
    running.wait().expect("clean shutdown");
}
