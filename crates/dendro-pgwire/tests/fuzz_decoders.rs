//! Fuzz-style robustness: malformed PG frames must return errors, never panic.

use std::io::Cursor;
use std::panic::{catch_unwind, AssertUnwindSafe};

use dendro_pgwire::codec::PgStream;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        self.0 >> 33
    }
    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = (self.next() as usize) % (max + 1);
        (0..len).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn random_startup_and_messages_do_not_panic() {
    let mut rng = Rng(0x5eed);
    for case in 0..3000 {
        let bytes = rng.bytes(96);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let mut stream = PgStream::new(Cursor::new(bytes.clone()));
            let _ = stream.read_startup();
            let mut stream = PgStream::new(Cursor::new(bytes.clone()));
            let _ = stream.read_message();
        }));
        assert!(result.is_ok(), "panic on random case {case}: {bytes:?}");
    }
}

#[test]
fn mutated_valid_frames_do_not_panic() {
    // Valid-ish startup (length 8 + protocol 3.0) and Query frame, then flip bits.
    let mut seed_frames: Vec<Vec<u8>> = vec![
        vec![0, 0, 0, 8, 0, 3, 0, 0],
        vec![b'Q', 0, 0, 0, 6, b'x', 0],
    ];
    let mut rng = Rng(0xdead_beef);
    for _ in 0..2000 {
        let mut frame = seed_frames[rng.next() as usize % seed_frames.len()].clone();
        if !frame.is_empty() {
            let index = rng.next() as usize % frame.len();
            frame[index] ^= (rng.next() as u8) | 1;
        }
        let result = catch_unwind(AssertUnwindSafe(|| {
            let mut stream = PgStream::new(Cursor::new(frame.clone()));
            let _ = stream.read_startup();
            let mut stream = PgStream::new(Cursor::new(frame.clone()));
            let _ = stream.read_message();
        }));
        assert!(result.is_ok(), "panic on mutation: {frame:?}");
    }
    seed_frames.clear();
}
