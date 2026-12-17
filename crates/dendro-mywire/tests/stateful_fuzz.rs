//! Stateful fuzz: random well-framed MySQL command packets must never panic.

use std::io::{Read, Write};
use std::net::TcpStream;
mod common;
use std::thread;

use dendro_mywire::codec::{
    CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, DEFAULT_MAX_ALLOWED_PACKET,
};
use dendro_mywire::{handle_connection, MyConfig};
use dendro_sql::wire::{
    ColType, Output, PrepareMeta, SqlValue, WireResult, WireSession,
};

struct Mock;
impl WireSession for Mock {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        Ok(vec![Output::Command { tag: "SELECT 0".into(), affected: 0 }])
    }
    fn prepare(&mut self, _n: &str, _s: &str, _h: &[ColType]) -> WireResult<PrepareMeta> {
        Ok(PrepareMeta::default())
    }
    fn exec_prepared(&mut self, _n: &str, _p: &[SqlValue]) -> WireResult<Output> {
        Ok(Output::Command { tag: "SELECT 0".into(), affected: 0 })
    }
    fn close_prepared(&mut self, _n: &str) {}
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        self.0 >> 33
    }
}

fn read_packet(client: &mut TcpStream) {
    let mut hdr = [0u8; 4];
    client.read_exact(&mut hdr).expect("header");
    let len = hdr[0] as usize | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut payload = vec![0u8; len];
    client.read_exact(&mut payload).expect("payload");
}

fn write_packet(client: &mut TcpStream, seq: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut f = Vec::new();
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes()[..3]);
    f.push(seq);
    f.extend_from_slice(payload);
    client.write_all(&f)
}

#[test]
fn random_command_sequences_do_not_panic() {
    for seed in 0..200 {
        let (mut client, server) = common::socket_pair().expect("pair");
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .expect("timeout");
        let worker = thread::spawn(move || {
            handle_connection(server, Box::new(Mock), MyConfig::default())
        });
        read_packet(&mut client); // greeting
        let caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION;
        let mut hs = Vec::new();
        hs.extend_from_slice(&caps.to_le_bytes());
        hs.extend_from_slice(&(DEFAULT_MAX_ALLOWED_PACKET as u32).to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(b"root\0");
        hs.push(0);
        write_packet(&mut client, 1, &hs).expect("handshake");
        read_packet(&mut client); // OK

        let mut rng = Rng(0x2000 + seed);
        for _ in 0..24 {
            let cmd = rng.next() as u8;
            let len = (rng.next() as usize) % 32;
            let mut payload = vec![cmd];
            payload.extend((0..len).map(|_| rng.next() as u8));
            if write_packet(&mut client, 0, &payload).is_err() {
                break; // server closed on protocol error; panic check is on the server thread
            }
        }
        let _ = client.shutdown(std::net::Shutdown::Write);
        let result = worker.join();
        assert!(result.is_ok(), "server thread panicked for seed {seed}");
    }
}
