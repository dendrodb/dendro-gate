//! Stateful fuzz: random well-framed frontend messages must never panic the server.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::thread;

use dendro_pgwire::PgConfig;
use dendro_sql::wire::{
    ColType, ColumnMeta, Output, PrepareMeta, RecordSet, SqlValue, WireResult, WireSession,
};

struct Mock;
impl WireSession for Mock {
    fn exec(&mut self, _sql: &str) -> WireResult<Vec<Output>> {
        Ok(vec![Output::Command { tag: "SELECT 0".into(), affected: 0 }])
    }
    fn prepare(&mut self, _n: &str, _s: &str, _h: &[ColType]) -> WireResult<PrepareMeta> {
        Ok(PrepareMeta {
            param_types: vec![],
            result_columns: vec![ColumnMeta { name: "x".into(), ty: ColType::Int32 }],
        })
    }
    fn exec_prepared(&mut self, _n: &str, _p: &[SqlValue]) -> WireResult<Output> {
        Ok(Output::Rows(RecordSet {
            columns: vec![ColumnMeta { name: "x".into(), ty: ColType::Int32 }],
            rows: vec![],
        }))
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

fn startup_frame() -> Vec<u8> {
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

fn frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![tag];
    f.extend(((payload.len() + 4) as i32).to_be_bytes());
    f.extend_from_slice(payload);
    f
}

#[test]
fn random_message_sequences_do_not_panic() {
    let tags = [b'P', b'B', b'E', b'S', b'Q', b'D', b'C', b'H', b'X'];
    for seed in 0..200 {
        let (mut client, server) = UnixStream::pair().expect("pair");
        let worker = thread::spawn(move || {
            dendro_pgwire::handle_connection(server, Box::new(Mock), PgConfig::trust())
        });
        client.write_all(&startup_frame()).expect("startup");
        let mut rng = Rng(0x1000 + seed);
        client.write_all(&frame(b'Q', b"select 1\0")).expect("q");
        for _ in 0..24 {
            let tag = tags[(rng.next() as usize) % tags.len()];
            let len = (rng.next() as usize) % 33;
            let payload: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if client.write_all(&frame(tag, &payload)).is_err() {
                break; // server closed on protocol error; panic check is on the server thread
            }
        }
        let _ = client.shutdown(std::net::Shutdown::Write);
        let result = worker.join();
        assert!(result.is_ok(), "server thread panicked for seed {seed}");
    }
}
