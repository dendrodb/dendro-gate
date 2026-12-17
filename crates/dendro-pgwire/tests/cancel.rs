//! PostgreSQL CancelRequest 端到端契约（TODO SQ5 / S-3）。
//!
//! 覆盖：
//! - 客户端 A 执行长查询，客户端 B 另开连接发 `CancelRequest(pid, secret)` →
//!   A 的语句被打断，回 `ErrorResponse` SQLSTATE **57014**，随后
//!   `ReadyForQuery('I')`；
//! - secret 错误 → 取消被忽略，查询正常完成；
//! - 查询已结束后再取消（空闲取消）→ no-op，令牌不残留到下一条语句；
//! - A 断开后迟到的 CancelRequest → 不 panic、不影响其它连接（注册项已注销）；
//! - 扩展协议 Execute 期间同样可取消，Sync 后恢复。
//!
//! mock `WireSession` 的 `exec`/`exec_prepared` 循环轮询 `cancel_token()`
//! （1ms 步进，10s 兜底），看到置位即返回 57014——这正是
//! [`dendro_ir::wire::WireSession`] 对引擎的取消契约。

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use dendro_pgwire::{serve_listener, PgConfig, SessionFactory};
use dendro_ir::wire::{ColType, Output, PrepareMeta, SqlValue, WireResult, WireSession};
use dendro_ir::wire::SqlError;

const PROTOCOL_3: i32 = 196608;
const CANCEL_REQUEST: i32 = 80877102;
/// mock 单条语句的兜底时长（测试都靠 release/cancel 提前结束）
const SPIN_LIMIT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// 协议帧
// ---------------------------------------------------------------------------

fn fe(tag: u8, payload: Vec<u8>) -> Vec<u8> {
    let mut frame = vec![tag];
    frame.extend(((payload.len() + 4) as i32).to_be_bytes());
    frame.extend(payload);
    frame
}

fn startup_frame(user: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(PROTOCOL_3.to_be_bytes());
    for (key, value) in [("user", user), ("database", "app")] {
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

fn cancel_frame(pid: i32, secret: u32) -> Vec<u8> {
    let mut frame = 16i32.to_be_bytes().to_vec();
    frame.extend(CANCEL_REQUEST.to_be_bytes());
    frame.extend(pid.to_be_bytes());
    frame.extend((secret as i32).to_be_bytes());
    frame
}

fn query_frame(sql: &str) -> Vec<u8> {
    let mut p = sql.as_bytes().to_vec();
    p.push(0);
    fe(b'Q', p)
}

fn parse_frame(name: &str, sql: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(name.as_bytes());
    p.push(0);
    p.extend(sql.as_bytes());
    p.push(0);
    p.extend(0i16.to_be_bytes());
    fe(b'P', p)
}

fn bind_frame(portal: &str, stmt: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(portal.as_bytes());
    p.push(0);
    p.extend(stmt.as_bytes());
    p.push(0);
    p.extend(0i16.to_be_bytes()); // param format count
    p.extend(0i16.to_be_bytes()); // param count
    p.extend(0i16.to_be_bytes()); // result format count
    fe(b'B', p)
}

fn execute_frame(portal: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(portal.as_bytes());
    p.push(0);
    p.extend(0i32.to_be_bytes()); // max_rows = 0（不限）
    fe(b'E', p)
}

fn sync_frame() -> Vec<u8> {
    fe(b'S', vec![])
}

fn terminate_frame() -> Vec<u8> {
    fe(b'X', vec![])
}

fn read_frame(client: &mut impl Read) -> (u8, Vec<u8>) {
    let mut head = [0u8; 5];
    client.read_exact(&mut head).expect("frame header");
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    let mut payload = vec![0u8; len - 4];
    client.read_exact(&mut payload).expect("frame payload");
    (head[0], payload)
}

/// 读到 ReadyForQuery（'Z'）为止，返回全部 (tag, payload)。
fn read_until_ready(client: &mut impl Read) -> Vec<(u8, Vec<u8>)> {
    let mut msgs = Vec::new();
    loop {
        let (tag, payload) = read_frame(client);
        msgs.push((tag, payload));
        if tag == b'Z' {
            return msgs;
        }
    }
}

/// ErrorResponse payload 里的字段（'S' severity / 'C' code / 'M' message）。
fn error_field(payload: &[u8], want: u8) -> String {
    let mut i = 0;
    while i < payload.len() {
        let field = payload[i];
        i += 1;
        if field == 0 {
            break;
        }
        let start = i;
        while i < payload.len() && payload[i] != 0 {
            i += 1;
        }
        if field == want {
            return String::from_utf8_lossy(&payload[start..i]).into_owned();
        }
        i += 1; // 跳过 NUL
    }
    panic!("ErrorResponse field {:?} not found", field_char(want));
}

fn field_char(b: u8) -> char {
    char::from(b)
}

fn msg_tags(msgs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    msgs.iter().map(|(t, _)| *t).collect()
}

// ---------------------------------------------------------------------------
// mock WireSession + server
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Shared {
    /// 进入引擎执行的语句数（test 用它同步「查询已开始」）
    started: Arc<AtomicUsize>,
    /// 让循环中的 mock 正常结束（不取消路径）
    release: Arc<AtomicBool>,
    /// 每条被创建会话的取消令牌（断言 token 生命周期）
    tokens: Arc<Mutex<Vec<Arc<AtomicBool>>>>,
}

struct Mock {
    token: Arc<AtomicBool>,
    shared: Shared,
}

impl Mock {
    fn spin(&self) -> WireResult<()> {
        self.shared.started.fetch_add(1, Ordering::SeqCst);
        let deadline = Instant::now() + SPIN_LIMIT;
        loop {
            if self.token.load(Ordering::SeqCst) {
                // 引擎侧契约：观察到取消令牌 → 立即停下并回 57014
                return Err(SqlError::new(
                    "57014",
                    "canceling statement due to user request",
                ));
            }
            if self.shared.release.load(Ordering::SeqCst) || Instant::now() >= deadline {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl WireSession for Mock {
    fn exec(&mut self, sql: &str) -> WireResult<Vec<Output>> {
        if sql.contains("sleep") {
            self.spin()?;
        }
        Ok(vec![Output::Command {
            tag: "SELECT 0".into(),
            affected: 0,
        }])
    }
    fn prepare(&mut self, _name: &str, _sql: &str, _hint: &[ColType]) -> WireResult<PrepareMeta> {
        Ok(PrepareMeta::default())
    }
    fn exec_prepared(&mut self, _name: &str, _params: &[SqlValue]) -> WireResult<Output> {
        self.spin()?;
        Ok(Output::Command {
            tag: "SELECT 0".into(),
            affected: 0,
        })
    }
    fn close_prepared(&mut self, _name: &str) {}
    fn cancel_token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.token)
    }
}

/// 起一个真实 TCP 服务端（每连接一线程，与生产同路径）。
fn spawn_server(shared: Shared) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let factory: SessionFactory = Arc::new(move || {
        let token = Arc::new(AtomicBool::new(false));
        shared
            .tokens
            .lock()
            .expect("tokens lock")
            .push(Arc::clone(&token));
        Box::new(Mock {
            token,
            shared: shared.clone(),
        })
    });
    thread::spawn(move || {
        let _ = serve_listener(listener, PgConfig::trust(), factory);
    });
    addr
}

/// 连接 + startup，返回 (流, pid, secret)。
fn login(addr: SocketAddr) -> (TcpStream, i32, u32) {
    let mut client = TcpStream::connect(addr).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    client.set_nodelay(true).expect("nodelay");
    client.write_all(&startup_frame("alice")).expect("startup");
    let mut key = None;
    loop {
        let (tag, payload) = read_frame(&mut client);
        if tag == b'K' {
            assert_eq!(payload.len(), 8, "BackendKeyData body");
            let pid = i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let secret = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
            key = Some((pid, secret));
        }
        if tag == b'Z' {
            break;
        }
    }
    let (pid, secret) = key.expect("startup must send BackendKeyData");
    (client, pid, secret)
}

/// 发送 CancelRequest 并等待服务端静默关闭（EOF，且不带任何消息）。
fn send_cancel(addr: SocketAddr, pid: i32, secret: u32) {
    let mut client = TcpStream::connect(addr).expect("connect cancel");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    client
        .write_all(&cancel_frame(pid, secret))
        .expect("cancel request");
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).expect("cancel eof");
    assert!(
        rest.is_empty(),
        "CancelRequest must not emit any message, got {rest:?}"
    );
}

fn wait_started(shared: &Shared, at_least: usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while shared.started.load(Ordering::SeqCst) < at_least {
        assert!(
            Instant::now() < deadline,
            "query never reached the engine (started={})",
            shared.started.load(Ordering::SeqCst)
        );
        thread::sleep(Duration::from_millis(1));
    }
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[test]
fn cancel_request_cancels_running_query_with_57014() {
    let shared = Shared::default();
    let addr = spawn_server(shared.clone());
    let (mut a, pid, secret) = login(addr);

    a.write_all(&query_frame("SELECT sleep(1)")).expect("query");
    wait_started(&shared, 1);

    // 客户端 B：另开连接取消 A
    send_cancel(addr, pid, secret);

    let msgs = read_until_ready(&mut a);
    let tags = msg_tags(&msgs);
    let (_, err) = msgs
        .iter()
        .find(|(t, _)| *t == b'E')
        .expect("canceled query must produce ErrorResponse");
    assert_eq!(error_field(err, b'C'), "57014", "query_canceled");
    assert_eq!(error_field(err, b'S'), "ERROR");
    assert!(
        !tags.contains(&b'C'),
        "canceled statement must not send CommandComplete: {tags:?}"
    );
    assert_eq!(tags.last(), Some(&b'Z'), "ReadyForQuery after error");
    let (_, status) = msgs.last().expect("non-empty");
    assert_eq!(status, b"I", "idle transaction status");

    // 令牌一次性消费：同一连接的下一条语句正常执行
    shared.release.store(false, Ordering::SeqCst);
    a.write_all(&query_frame("SELECT sleep(2)"))
        .expect("query2");
    wait_started(&shared, 2);
    thread::sleep(Duration::from_millis(20));
    shared.release.store(true, Ordering::SeqCst);
    let msgs = read_until_ready(&mut a);
    let tags = msg_tags(&msgs);
    assert!(
        tags.contains(&b'C'),
        "next statement must complete normally: {tags:?}"
    );
    assert!(!tags.contains(&b'E'), "token must not leak: {tags:?}");
}

#[test]
fn wrong_secret_does_not_cancel() {
    let shared = Shared::default();
    let addr = spawn_server(shared.clone());
    let (mut a, pid, secret) = login(addr);

    a.write_all(&query_frame("SELECT sleep(3)")).expect("query");
    wait_started(&shared, 1);
    send_cancel(addr, pid, secret ^ 0xFFFF_FFFF);

    // 取消被忽略：查询照常完成（release 让它退出循环）
    shared.release.store(true, Ordering::SeqCst);
    let msgs = read_until_ready(&mut a);
    let tags = msg_tags(&msgs);
    assert!(
        !tags.contains(&b'E'),
        "wrong secret must not cancel: {tags:?}"
    );
    assert!(tags.contains(&b'C'));
    assert!(
        !shared.tokens.lock().expect("tokens lock")[0].load(Ordering::SeqCst),
        "wrong secret must not set the token"
    );
}

#[test]
fn cancel_after_query_completed_has_no_effect() {
    let shared = Shared::default();
    let addr = spawn_server(shared.clone());
    let (mut a, pid, secret) = login(addr);

    // 第一条查询立即完成
    shared.release.store(true, Ordering::SeqCst);
    a.write_all(&query_frame("SELECT sleep(4)"))
        .expect("query1");
    let msgs = read_until_ready(&mut a);
    assert!(msg_tags(&msgs).contains(&b'C'));
    assert!(
        !shared.tokens.lock().expect("tokens lock")[0].load(Ordering::SeqCst),
        "completed query must consume any token"
    );

    // 连接空闲时的取消：PG 语义为 no-op
    send_cancel(addr, pid, secret);
    assert!(
        !shared.tokens.lock().expect("tokens lock")[0].load(Ordering::SeqCst),
        "idle cancel must not set the token"
    );

    // 下一条语句不能被误伤
    shared.release.store(false, Ordering::SeqCst);
    a.write_all(&query_frame("SELECT sleep(5)"))
        .expect("query2");
    wait_started(&shared, 2);
    thread::sleep(Duration::from_millis(50));
    shared.release.store(true, Ordering::SeqCst);
    let msgs = read_until_ready(&mut a);
    let tags = msg_tags(&msgs);
    assert!(
        tags.contains(&b'C') && !tags.contains(&b'E'),
        "idle cancel must not affect the next statement: {tags:?}"
    );
}

#[test]
fn late_cancel_after_disconnect_is_ignored() {
    let shared = Shared::default();
    let addr = spawn_server(shared.clone());
    let (mut a, pid_a, secret_a) = login(addr);

    // A 正常断开；服务端在连接结束时注销取消注册项
    a.write_all(&terminate_frame()).expect("terminate");
    let mut rest = Vec::new();
    a.read_to_end(&mut rest)
        .expect("server closes after Terminate");

    // 迟到的取消：不 panic、不报错（取消方照旧静默关闭）
    send_cancel(addr, pid_a, secret_a);
    assert!(
        !dendro_pgwire::cancel_by_pid(pid_a, secret_a),
        "registration must be gone after disconnect"
    );

    // 另一条连接不受影响
    let (mut c, _pid_c, _secret_c) = login(addr);
    shared.release.store(false, Ordering::SeqCst);
    c.write_all(&query_frame("SELECT sleep(6)")).expect("query");
    wait_started(&shared, 1);
    thread::sleep(Duration::from_millis(20));
    shared.release.store(true, Ordering::SeqCst);
    let msgs = read_until_ready(&mut c);
    let tags = msg_tags(&msgs);
    assert!(
        tags.contains(&b'C') && !tags.contains(&b'E'),
        "late cancel must not touch other connections: {tags:?}"
    );
}

#[test]
fn cancel_during_execute_returns_57014_and_sync_recovers() {
    let shared = Shared::default();
    let addr = spawn_server(shared.clone());
    let (mut a, pid, secret) = login(addr);

    a.write_all(&parse_frame("s", "SELECT sleep(7)"))
        .expect("parse");
    a.write_all(&bind_frame("p", "s")).expect("bind");
    a.write_all(&execute_frame("p")).expect("execute");
    a.flush().expect("flush");
    wait_started(&shared, 1);

    send_cancel(addr, pid, secret);

    // Execute 在引擎里阻塞；错误在 Sync 时冲刷出来
    a.write_all(&sync_frame()).expect("sync");
    let msgs = read_until_ready(&mut a);
    let tags = msg_tags(&msgs);
    let (_, err) = msgs
        .iter()
        .find(|(t, _)| *t == b'E')
        .expect("canceled Execute must produce ErrorResponse");
    assert_eq!(error_field(err, b'C'), "57014");
    assert!(
        !tags.contains(&b'C'),
        "no CommandComplete for canceled Execute: {tags:?}"
    );
    let (_, status) = msgs.last().expect("non-empty");
    assert_eq!(status, b"I", "Sync must recover with ReadyForQuery('I')");
    assert!(
        !shared.tokens.lock().expect("tokens lock")[0].load(Ordering::SeqCst),
        "Execute cancel token must be consumed"
    );
}
