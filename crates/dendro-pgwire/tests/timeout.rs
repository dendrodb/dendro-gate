//! PostgreSQL `statement_timeout` 端到端契约（TODO SQ5 / ARCH-TODO SA7）。
//!
//! 覆盖：
//! - 配置 `PgConfig::statement_timeout` 到期 → `ErrorResponse` SQLSTATE **57014**
//!   message `canceling statement due to statement timeout`，`ReadyForQuery('I')`，
//!   同连接下一条语句正常执行（令牌/看门狗不残留）；
//! - 未配置（None）或 startup 参数 `statement_timeout=0` → 不触发超时；
//! - startup 参数 `statement_timeout`（毫秒）按连接覆盖配置默认值；
//! - 扩展协议 Execute 超时 → 57014，Sync 恢复 `ReadyForQuery('I')`；
//! - CancelRequest（用户取消）仍报 `canceling statement due to user request`，
//!   不会被改写成 timeout（即使同时配置了 statement_timeout）。
//!
//! mock `WireSession` 的 `exec`/`exec_prepared` 循环轮询 `cancel_token()`
//! （1ms 步进，500ms 兜底）——引擎只能看到「令牌被置位」，不知道原因；
//! message 的区分由 wire 层依据注册表里的取消原因完成。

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
/// mock 单条语句的兜底时长：超时机制失效时测试最多等这么久（<=1s）。
const SPIN_LIMIT: Duration = Duration::from_millis(500);

// ---------------------------------------------------------------------------
// 协议帧
// ---------------------------------------------------------------------------

fn fe(tag: u8, payload: Vec<u8>) -> Vec<u8> {
    let mut frame = vec![tag];
    frame.extend(((payload.len() + 4) as i32).to_be_bytes());
    frame.extend(payload);
    frame
}

fn startup_frame(user: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend(PROTOCOL_3.to_be_bytes());
    for (key, value) in [("user", user), ("database", "app")] {
        payload.extend(key.as_bytes());
        payload.push(0);
        payload.extend(value.as_bytes());
        payload.push(0);
    }
    for (key, value) in extra {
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
    panic!("ErrorResponse field {:?} not found", char::from(want));
}

fn msg_tags(msgs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    msgs.iter().map(|(t, _)| *t).collect()
}

fn only_error(msgs: &[(u8, Vec<u8>)]) -> &[u8] {
    msgs.iter()
        .find(|(t, _)| *t == b'E')
        .map(|(_, payload)| payload.as_slice())
        .expect("expected ErrorResponse")
}

// ---------------------------------------------------------------------------
// mock WireSession + server
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Shared {
    /// 进入引擎执行的语句数（test 用它同步「查询已开始」）
    started: Arc<AtomicUsize>,
    /// 每条被创建会话的取消令牌（断言 token 生命周期）
    tokens: Arc<Mutex<Vec<Arc<AtomicBool>>>>,
}

struct Mock {
    token: Arc<AtomicBool>,
    shared: Shared,
}

impl Mock {
    /// 模拟引擎：轮询取消令牌；只看得到「被取消」，不知道原因。
    fn spin(&self) -> WireResult<()> {
        self.shared.started.fetch_add(1, Ordering::SeqCst);
        let deadline = Instant::now() + SPIN_LIMIT;
        loop {
            if self.token.load(Ordering::SeqCst) {
                // 故意用非 57014 / 非标准 message：wire 层必须统一改写。
                return Err(SqlError::new("XX000", "engine observed cancel token"));
            }
            if Instant::now() >= deadline {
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
fn spawn_server(cfg: PgConfig, shared: Shared) -> SocketAddr {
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
        let _ = serve_listener(listener, cfg, factory);
    });
    addr
}

/// 连接 + startup（可带额外参数），返回 (流, pid, secret)。
fn login(addr: SocketAddr, extra: &[(&str, &str)]) -> (TcpStream, i32, u32) {
    let mut client = TcpStream::connect(addr).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    client.set_nodelay(true).expect("nodelay");
    client
        .write_all(&startup_frame("alice", extra))
        .expect("startup");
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
    assert!(rest.is_empty(), "CancelRequest must not emit messages");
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

fn token_of(shared: &Shared, idx: usize) -> Arc<AtomicBool> {
    Arc::clone(&shared.tokens.lock().expect("tokens lock")[idx])
}

const TIMEOUT_MESSAGE: &str = "canceling statement due to statement timeout";
const USER_MESSAGE: &str = "canceling statement due to user request";

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[test]
fn statement_timeout_cancels_query_then_next_statement_runs() {
    let shared = Shared::default();
    let mut cfg = PgConfig::trust();
    cfg.statement_timeout = Some(Duration::from_millis(30));
    let addr = spawn_server(cfg, shared.clone());
    let (mut a, _pid, _secret) = login(addr, &[]);

    a.write_all(&query_frame("SELECT sleep(1)")).expect("query");
    wait_started(&shared, 1);

    let msgs = read_until_ready(&mut a);
    let tags = msg_tags(&msgs);
    let err = only_error(&msgs);
    assert_eq!(error_field(err, b'C'), "57014", "query_canceled");
    assert_eq!(error_field(err, b'S'), "ERROR");
    assert_eq!(
        error_field(err, b'M'),
        TIMEOUT_MESSAGE,
        "timeout must be distinguished from user cancel"
    );
    assert!(
        !tags.contains(&b'C'),
        "timed out statement must not send CommandComplete: {tags:?}"
    );
    let (_, status) = msgs.last().expect("non-empty");
    assert_eq!(status, b"I", "ReadyForQuery('I') after timeout");
    assert!(
        !token_of(&shared, 0).load(Ordering::SeqCst),
        "timeout token must be consumed after the statement"
    );

    // 下一条语句：超时状态/令牌/看门狗都不允许泄漏。
    a.write_all(&query_frame("SELECT 1")).expect("query2");
    let msgs = read_until_ready(&mut a);
    let tags = msg_tags(&msgs);
    assert!(
        tags.contains(&b'C') && !tags.contains(&b'E'),
        "next statement must run normally: {tags:?}"
    );
}

#[test]
fn no_statement_timeout_query_completes() {
    let shared = Shared::default();
    let addr = spawn_server(PgConfig::trust(), shared.clone());
    let (mut a, _pid, _secret) = login(addr, &[]);

    assert!(
        PgConfig::default().statement_timeout.is_none(),
        "default config must not enable statement_timeout"
    );

    a.write_all(&query_frame("SELECT 1")).expect("query");
    let msgs = read_until_ready(&mut a);
    let tags = msg_tags(&msgs);
    assert!(
        tags.contains(&b'C') && !tags.contains(&b'E'),
        "query without timeout must complete: {tags:?}"
    );
    let (_, status) = msgs.last().expect("non-empty");
    assert_eq!(status, b"I");
}

#[test]
fn startup_parameter_overrides_config_default() {
    let shared = Shared::default();
    let mut cfg = PgConfig::trust();
    // 配置默认 5s（远大于测试时长）：若 startup 覆盖失效，看门狗不会在
    // mock 的 500ms 兜底内触发，测试会看到成功而不是超时。
    cfg.statement_timeout = Some(Duration::from_secs(5));
    let addr = spawn_server(cfg, shared.clone());
    let (mut a, _pid, _secret) = login(addr, &[("statement_timeout", "20")]);

    a.write_all(&query_frame("SELECT sleep(1)")).expect("query");
    wait_started(&shared, 1);

    let msgs = read_until_ready(&mut a);
    let err = only_error(&msgs);
    assert_eq!(error_field(err, b'C'), "57014");
    assert_eq!(error_field(err, b'M'), TIMEOUT_MESSAGE);
    let (_, status) = msgs.last().expect("non-empty");
    assert_eq!(status, b"I");
}

#[test]
fn startup_zero_disables_configured_timeout() {
    let shared = Shared::default();
    let mut cfg = PgConfig::trust();
    cfg.statement_timeout = Some(Duration::from_millis(20));
    let addr = spawn_server(cfg, shared.clone());
    let (mut a, _pid, _secret) = login(addr, &[("statement_timeout", "0")]);

    // 若 0 没有覆盖配置默认值，20ms 就会超时；这里预期 mock 自己 500ms 后
    // 正常返回，明确证明「0 = 禁用」。
    a.write_all(&query_frame("SELECT sleep(1)")).expect("query");
    wait_started(&shared, 1);

    let msgs = read_until_ready(&mut a);
    let tags = msg_tags(&msgs);
    assert!(
        tags.contains(&b'C') && !tags.contains(&b'E'),
        "statement_timeout=0 must disable the timeout: {tags:?}"
    );
    assert!(!token_of(&shared, 0).load(Ordering::SeqCst));
}

#[test]
fn execute_statement_timeout_returns_57014_and_sync_recovers() {
    let shared = Shared::default();
    let mut cfg = PgConfig::trust();
    cfg.statement_timeout = Some(Duration::from_millis(30));
    let addr = spawn_server(cfg, shared.clone());
    let (mut a, _pid, _secret) = login(addr, &[]);

    a.write_all(&parse_frame("s", "SELECT sleep(1)"))
        .expect("parse");
    a.write_all(&bind_frame("p", "s")).expect("bind");
    a.write_all(&execute_frame("p")).expect("execute");
    a.flush().expect("flush");
    wait_started(&shared, 1);

    // Execute 在引擎里阻塞；错误在 Sync 时冲刷出来（PG 扩展协议语义）。
    a.write_all(&sync_frame()).expect("sync");
    let msgs = read_until_ready(&mut a);
    let tags = msg_tags(&msgs);
    let err = only_error(&msgs);
    assert_eq!(error_field(err, b'C'), "57014");
    assert_eq!(error_field(err, b'M'), TIMEOUT_MESSAGE);
    assert!(
        !tags.contains(&b'C'),
        "timed out Execute must not complete: {tags:?}"
    );
    let (_, status) = msgs.last().expect("non-empty");
    assert_eq!(status, b"I", "Sync must recover with ReadyForQuery('I')");
    assert!(
        !token_of(&shared, 0).load(Ordering::SeqCst),
        "Execute timeout token must be consumed"
    );

    // 连接仍可用：错误跳过态在 Sync 后结束。
    a.write_all(&query_frame("SELECT 1")).expect("query");
    let msgs = read_until_ready(&mut a);
    let tags = msg_tags(&msgs);
    assert!(
        tags.contains(&b'C') && !tags.contains(&b'E'),
        "connection must recover after Sync: {tags:?}"
    );
}

#[test]
fn user_cancel_still_reports_user_request() {
    let shared = Shared::default();
    let mut cfg = PgConfig::trust();
    // 同时配置 statement_timeout，确保两条路径都在，message 仍由先到的
    // CancelRequest 决定。
    cfg.statement_timeout = Some(Duration::from_secs(3));
    let addr = spawn_server(cfg, shared.clone());
    let (mut a, pid, secret) = login(addr, &[]);

    a.write_all(&query_frame("SELECT sleep(1)")).expect("query");
    wait_started(&shared, 1);

    send_cancel(addr, pid, secret);

    let msgs = read_until_ready(&mut a);
    let err = only_error(&msgs);
    assert_eq!(error_field(err, b'C'), "57014");
    assert_eq!(
        error_field(err, b'M'),
        USER_MESSAGE,
        "CancelRequest must never be reported as statement timeout"
    );
    let (_, status) = msgs.last().expect("non-empty");
    assert_eq!(status, b"I");
    assert!(
        !token_of(&shared, 0).load(Ordering::SeqCst),
        "user cancel token must be consumed"
    );
}
