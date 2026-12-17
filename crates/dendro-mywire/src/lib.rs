//! dendro-mywire — MySQL 客户端协议 v10 服务端（SPEC 06 §3）。
//!
//! 架构约束（SPEC 10 §7）：`std::net` + `std::thread` 的阻塞线程模型，不用 tokio。
//! 分层（协议层只做「字节 ↔ 内部结果集」，无业务逻辑）：
//! - [`codec`]   —— 帧（3B 长度 + sequence_id）/ lenenc / OK / ERR / EOF 包
//! - [`handshake`] —— v10 greeting、HandshakeResponse41 解析、AuthSwitchRequest
//! - [`auth`]    —— mysql_native_password（SHA1 异或式）校验
//! - [`query`]   —— COM_* 命令分发与 text / binary 结果集编码
//! - [`prepared`] —— 每连接预编译语句表 + binary 参数解码 / 结果行编码
//! - [`column_def`] —— ColumnDefinition41 与 ColType → MySQL 类型码映射
//!
//! 能力协商：不宣告 CLIENT_DEPRECATE_EOF，统一走 EOF 包（SPEC 06 §3 简化）；
//! 客户端按服务端宣告的能力回退，均兼容。
//!
//! 预编译语句基线：PREPARE/EXECUTE/CLOSE/RESET/SEND_LONG_DATA/FETCH + 核心类型
//! binary 参数/结果；长数据参数在 EXECUTE 的 values 区省略字节、随执行清空；
//! `CURSOR_TYPE_READ_ONLY` 建立服务端游标（行缓存进语句，EXECUTE 只回元数据，
//! `COM_STMT_FETCH` 按页续发，末页 EOF 置 LAST_ROW_SENT）。尚未覆盖：
//! CURSOR_TYPE_FOR_UPDATE/SCROLLABLE、unsigned 宽度全语义（u64 超 i64 报
//! 1235）、DECIMAL 参数、TINY/MEDIUM/LONG_BLOB 与 GEOMETRY/JSON 的长数据类型。
//!
//! TLS（可选）：配置 [`MyConfig::tls`] 时 greeting 宣告 CLIENT_SSL，客户端发
//! 32B SSLRequest 后在同一流上原位升级 rustls（无文本应答字节），随后
//! HandshakeResponse41 与命令循环走 TLS；未配置时保持 ERR 1043 行为。

pub mod auth;
pub mod client;
pub mod codec;
pub mod column_def;
pub mod handshake;
pub mod prepared;
pub mod query;
pub mod tls;

// 上层需要在 `MyConfig::tls` 里构造 `rustls::ServerConfig`，重导出避免版本漂移
pub use rustls;

use dendro_ir::wire::{ConnSession, WireSession};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// In-process MySQL connection-id cancel registry (KILL QUERY <id>).
struct CancelEntry {
    token: Arc<AtomicBool>,
    in_flight: bool,
}

struct CancelRegistration {
    conn_id: u32,
}

impl Drop for CancelRegistration {
    fn drop(&mut self) {
        if let Ok(mut map) = cancel_registry().lock() {
            map.remove(&self.conn_id);
        }
    }
}

fn cancel_registry() -> &'static Mutex<HashMap<u32, CancelEntry>> {
    static REGISTRY: OnceLock<Mutex<HashMap<u32, CancelEntry>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_cancel(conn_id: u32, token: Arc<AtomicBool>) -> CancelRegistration {
    cancel_registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(
            conn_id,
            CancelEntry {
                token,
                in_flight: false,
            },
        );
    CancelRegistration { conn_id }
}

fn begin_command(conn_id: u32) {
    if let Some(entry) = cancel_registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get_mut(&conn_id)
    {
        entry.in_flight = true;
        entry.token.store(false, Ordering::SeqCst);
    }
}

fn end_command(conn_id: u32) {
    if let Some(entry) = cancel_registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get_mut(&conn_id)
    {
        entry.in_flight = false;
        entry.token.store(false, Ordering::SeqCst);
    }
}

/// Set the cancel token for `conn_id` only when that connection is executing.
pub fn cancel_by_connection_id(conn_id: u32) -> bool {
    let mut map = cancel_registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    match map.get_mut(&conn_id) {
        Some(entry) if entry.in_flight => {
            entry.token.store(true, Ordering::SeqCst);
            true
        }
        _ => false,
    }
}

/// Recognize `KILL QUERY <id>` / `KILL <id>` COM_QUERY payloads.
fn parse_kill_query(payload: &[u8]) -> Option<u32> {
    if payload.first() != Some(&0x03) {
        return None;
    }
    let sql = std::str::from_utf8(&payload[1..]).ok()?.trim();
    let upper = sql.to_ascii_uppercase();
    let rest = if let Some(rest) = upper.strip_prefix("KILL QUERY") {
        rest.trim()
    } else if let Some(rest) = upper.strip_prefix("KILL") {
        rest.trim()
    } else {
        return None;
    };
    rest.parse::<u32>().ok()
}

/// 服务端配置
#[derive(Clone)]
pub struct MyConfig {
    /// `None`/空串 = 任意口令放行；`Some(pw)` = 校验 mysql_native_password
    pub password: Option<String>,
    /// 可插拔认证存储（优先于 `password`）。
    pub credential_store: Option<Arc<dyn auth::CredentialStore>>,
    /// 握手中的 server version 字符串
    pub server_version: String,
    /// 读侧单逻辑包上限；超限回 ERR 1153 "08S01" 后断开
    pub max_allowed_packet: usize,
    /// 连接数守卫（S-3）：超限回 ERR 1040 "08004" 后断开；None = 不限。
    /// 由服务器装配提供（PG/MySQL 共享同一计数器）
    pub conn_guard: Option<std::sync::Arc<dendro_ir::wire::ConnGuard>>,
    /// Some → greeting 宣告 CLIENT_SSL，SSLRequest 后原位升级 TLS（rustls 服务端）；
    /// None → 不宣告 CLIENT_SSL，SSLRequest 回 ERR 1043（兼容旧行为）
    pub tls: Option<Arc<rustls::ServerConfig>>,
}

impl std::fmt::Debug for MyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MyConfig")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("credential_store", &self.credential_store.is_some())
            .field("server_version", &self.server_version)
            .field("max_allowed_packet", &self.max_allowed_packet)
            .field("conn_guard", &self.conn_guard.is_some())
            .field("tls", &self.tls.is_some())
            .finish()
    }
}

impl Default for MyConfig {
    fn default() -> Self {
        Self {
            password: None,
            credential_store: None,
            server_version: "8.0.36-dendro".to_string(),
            max_allowed_packet: codec::DEFAULT_MAX_ALLOWED_PACKET,
            conn_guard: None,
            tls: None,
        }
    }
}

/// 每连接一个会话的工厂（生产侧适配 dendro-core `Database`；测试注入 mock）
pub type SessionFactory = Arc<dyn Fn() -> Box<dyn WireSession> + Send + Sync>;

/// 核心入口：驱动一条连接的完整生命周期（握手 → 命令循环 → 关闭）。
/// 与具体传输解耦，单测可用跨平台回环 TCP 对注入两端。
/// TLS 是否启用由 `cfg.tls` 决定：SSLRequest 后在同一个流上原位升级，
/// 调用方持有的 `T` 类型与签名不变。
pub fn handle_connection<T: Read + Write>(
    stream: T,
    mut sess: Box<dyn WireSession>,
    cfg: MyConfig,
) -> io::Result<()> {
    // 访问路径方言声明（唯一赋值点）：MySQL 线 = MySql 档案
    //（此前缺失——默认 Pg 档案解析 MySQL 文本协议语句，反引号
    // 标识符等形态会解析失败）
    sess.set_dialect(dendro_ir::wire::SqlDialect::MySql);
    let mut io = codec::WireIo::new(stream);
    // SPEC 06 §3：greeting(seq 0) → HandshakeResponse41 → 校验 → OK / ERR(断开)
    let Some(conn_id) = handshake::handshake_with_id(&mut io, &cfg)? else {
        return Ok(());
    };
    let _cancel_reg = register_cancel(conn_id, sess.cancel_token());
    // 每连接一张预编译语句表（stmt_id 1 起；连接结束随 session 一起丢弃）
    let mut stmts = prepared::PreparedTable::new();
    loop {
        match io.read_packet(cfg.max_allowed_packet) {
            Ok(Some(pkt)) => {
                if let Some(target_id) = parse_kill_query(&pkt.payload) {
                    let ok = cancel_by_connection_id(target_id);
                    let resp = if ok {
                        codec::ok_packet(0, 0, codec::SERVER_STATUS_AUTOCOMMIT, None)
                    } else {
                        codec::err_packet(
                            1094,
                            "HY000",
                            &format!("Unknown thread id: {target_id}"),
                        )
                    };
                    io.write_packet(&resp)?;
                    io.flush()?;
                    continue;
                }
                let cont = {
                    begin_command(conn_id);
                    let result =
                        query::dispatch(&mut io, sess.as_mut(), &pkt.payload, &cfg, &mut stmts);
                    end_command(conn_id);
                    result?
                };
                io.flush()?;
                if !cont {
                    return Ok(()); // COM_QUIT / 协议错误
                }
            }
            Ok(None) => return Ok(()), // 对端关闭
            Err(codec::ReadError::TooLarge) => {
                // max_allowed_packet 保护：ERR 1153 后断开
                io.write_packet(&codec::err_packet(
                    1153,
                    "08S01",
                    "Got a packet bigger than 'max_allowed_packet' bytes",
                ))?;
                io.flush()?;
                return Ok(());
            }
            Err(codec::ReadError::Closed) => return Ok(()),
            Err(codec::ReadError::Io(e)) => return Err(e),
        }
    }
}

/// 同 [`serve_with`] 的工厂入口（生产侧适配 dendro-core `Database`，测试注入 mock；
/// 本 crate 不依赖 dendro-core）。`serve` 的 `Database` 便利入口已移除。
pub fn serve_with(addr: &str, cfg: MyConfig, factory: SessionFactory) -> io::Result<()> {
    MyServer::bind(addr, cfg, factory)?.run()
}

/// 在给定 listener 上服务（装配前置 bind 用：端口冲突在打印 ready 前暴露）
pub fn serve_listener(
    listener: std::net::TcpListener,
    cfg: MyConfig,
    factory: SessionFactory,
) -> io::Result<()> {
    MyServer::bind_on(listener, cfg, factory)?.run()
}

/// Cross-platform stoppable accept loop (see `dendro_pgwire` for rationale).
pub fn serve_listener_with_shutdown(
    listener: std::net::TcpListener,
    cfg: MyConfig,
    factory: SessionFactory,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    MyServer::bind_on(listener, cfg, factory)?.run_with_shutdown(shutdown)
}

/// 可探测绑定地址的阻塞式服务（`:0` 端口 + 后台线程场景）。
pub struct MyServer {
    listener: TcpListener,
    cfg: MyConfig,
    factory: SessionFactory,
}

impl MyServer {
    pub fn bind(addr: &str, cfg: MyConfig, factory: SessionFactory) -> io::Result<Self> {
        let listener = std::net::TcpListener::bind(addr)?;
        Self::bind_on(listener, cfg, factory)
    }

    /// 在给定 listener 上构造（装配前置 bind 用）
    pub fn bind_on(
        listener: std::net::TcpListener,
        cfg: MyConfig,
        factory: SessionFactory,
    ) -> io::Result<Self> {
        Ok(Self {
            listener,
            cfg,
            factory,
        })
    }

    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }

    /// accept 循环：监听器关闭（incoming 结束）或不可恢复错误时返回。
    pub fn run(self) -> io::Result<()> {
        self.run_with_shutdown(Arc::new(AtomicBool::new(false)))
    }

    /// Polling accept loop that returns once `shutdown` is set (cross-platform).
    pub fn run_with_shutdown(self, shutdown: Arc<AtomicBool>) -> io::Result<()> {
        self.listener.set_nonblocking(true)?;
        while !shutdown.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if let Err(e) = stream.set_nonblocking(false) {
                        tracing::warn!(error = %e, "dendro-mywire: failed to configure connection");
                        continue;
                    }
                    let cfg = self.cfg.clone();
                    let factory = self.factory.clone();
                    // 资源上界（S-3）：超限回 ERR 1040 "08004" 后立即断开
                    if let Some(g) = &self.cfg.conn_guard {
                        let mut stream = stream;
                        if let Err(e) = g.enter() {
                            use std::io::Write;
                            let pkt = codec::err_packet(1040, "08004", &e.message);
                            let _ = stream.write_all(&pkt);
                            continue;
                        }
                        let guard = g.clone();
                        std::thread::spawn(move || {
                            // ConnSession：Drop 保证 panic 时计数回收（R7-1）
                            let _cs = ConnSession::enter(&guard);
                            let sess = factory();
                            let r = handle_connection(stream, sess, cfg);
                            drop(_cs);
                            if let Err(e) = r {
                                tracing::debug!(error = %e, "dendro-mywire: connection ended with io error");
                            }
                        });
                        continue;
                    }
                    std::thread::spawn(move || {
                        let sess = factory();
                        if let Err(e) = handle_connection(stream, sess, cfg) {
                            tracing::debug!(error = %e, "dendro-mywire: connection ended with io error");
                        }
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    tracing::warn!(error = %e, "dendro-mywire: accept failed");
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        Ok(())
    }
}
