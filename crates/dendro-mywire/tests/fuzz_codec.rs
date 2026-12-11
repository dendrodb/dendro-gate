//! Fuzz-style robustness: malformed MySQL packets must return errors, never panic.

use std::io::Cursor;
use std::panic::{catch_unwind, AssertUnwindSafe};

use dendro_mywire::codec::{Reader, WireIo};
use dendro_mywire::handshake::parse_handshake_response;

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
fn random_reader_and_handshake_do_not_panic() {
    let mut rng = Rng(0xc0ffee);
    for case in 0..3000 {
        let bytes = rng.bytes(128);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let mut reader = Reader::new(&bytes);
            let _ = reader.lenenc_int();
            let _ = reader.lenenc_bytes();
            let _ = reader.nul_terminated();
            let _ = parse_handshake_response(&bytes);
        }));
        assert!(result.is_ok(), "panic on random case {case}: {bytes:?}");
    }
}

#[test]
fn random_packet_frames_do_not_panic() {
    let mut rng = Rng(0xbadf00d);
    for _ in 0..2000 {
        let bytes = rng.bytes(64);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let mut io = WireIo::new(Cursor::new(bytes.clone()));
            let _ = io.read_packet(1 << 20);
        }));
        assert!(result.is_ok(), "panic on packet: {bytes:?}");
    }
}
