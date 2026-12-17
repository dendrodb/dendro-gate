//! Cross-platform loopback stream pair for protocol tests (TCP works on
//! Unix and Windows; no `std::os::unix` dependency in tests).

use std::io;
use std::net::{TcpListener, TcpStream};

pub fn socket_pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let client = TcpStream::connect(addr)?;
    let (server, _) = listener.accept()?;
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;
    Ok((client, server))
}
