//! dendro-pgwire — PostgreSQL wire 协议 v3 服务端（SPEC 06 §2）。
//!
//! 传输层按 SPEC 10 §7 的推荐方案：`std::net` + `std::thread`，不走 tokio。
//! 协议状态机的核心入口是 [`handle_connection`]，对任意 `Read + Write`
//! 双向流工作——单测可直接用 `UnixStream::pair` / TcpStream 驱动。
//!
//! ```text
//! serve_with(addr, cfg, factory)  阻塞监听，每连接 std::thread::spawn
//!   └─ handle_connection(stream, Box<dyn WireSession>, PgConfig)
//!        ├─ startup.rs    startup + SSLRequest/TLS + 认证 + ParameterStatus/BackendKeyData/RFQ
//!        ├─ simple_query.rs   'Q'
//!        └─ extended.rs       P/B/D/E/C/H/S（出错跳过直到 Sync）
//! ```
//!
//! 协议层只做「字节 ↔ 内部 AST/结果集」，无业务逻辑（SPEC 06 §0）。

#![deny(unsafe_code)]

pub mod codec;
pub mod error;
pub mod extended;
pub mod param;
mod parse;
pub mod simple_query;
pub mod startup;
pub mod tls;

// 上层需要在 `PgConfig::tls` 里构造 `rustls::ServerConfig`，重导出避免版本漂移
pub use rustls;

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use dendro_sql::wire::{ConnSession, WireSession};

/// 每连接一个会话的工厂（生产由 dendro-core `Database` 适配；测试注入 mock）。
pub type SessionFactory = Arc<dyn Fn() -> Box<dyn WireSession> + Send + Sync>;

use crate::codec::{FeMessage, PgStream};

/// 连接级配置（SPEC 10 §8：认证 trust / cleartext）
#[derive(Debug, Clone)]
pub struct PgConfig {
    /// Some → AuthenticationCleartextPassword 流程；None → trust
    pub password: Option<String>,
    /// 连接数守卫（S-3）：超限回 FATAL 53300 后断开；None = 不限。
    /// 由服务器装配提供（PG/MySQL 共享同一计数器）
    pub conn_guard: Option<std::sync::Arc<dendro_sql::wire::ConnGuard>>,
    /// Some → SSLRequest 回 'S' 并升级 TLS（rustls 服务端）；
    /// None → 保持 v1 行为：回 'N'，继续明文 startup。
    pub tls: Option<Arc<rustls::ServerConfig>>,
}

impl PgConfig {
    /// trust 认证 + 无连接守卫 + 无 TLS
    pub fn trust() -> Self {
        Self {
            password: None,
            conn_guard: None,
            tls: None,
        }
    }
}

impl Default for PgConfig {
    fn default() -> Self {
        Self::trust()
    }
}

/// CancelRequest 注册表（S-3 语句取消）：pid → 取消令牌
fn cancel_registry() -> std::sync::MutexGuard<
    'static,
    std::collections::HashMap<i32, std::sync::Arc<std::sync::atomic::AtomicBool>>,
> {
    static REGISTRY: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<i32, std::sync::Arc<std::sync::atomic::AtomicBool>>,
        >,
    > = std::sync::OnceLock::new();
    REGISTRY
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap()
}

pub fn register_cancel(pid: i32, token: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    cancel_registry().insert(pid, token);
}

pub fn cancel_by_pid(pid: i32) -> bool {
    if let Some(t) = cancel_registry().get(&pid) {
        t.store(true, Ordering::SeqCst);
        true
    } else {
        false
    }
}

fn unregister_cancel(pid: i32) {
    cancel_registry().remove(&pid);
}

static NEXT_BACKEND_PID: AtomicI32 = AtomicI32::new(1);
static SECRET_COUNTER: AtomicU64 = AtomicU64::new(0);

/// BackendKeyData pid：进程内自增
pub(crate) fn next_backend_pid() -> i32 {
    NEXT_BACKEND_PID.fetch_add(1, Ordering::Relaxed)
}

/// BackendKeyData secret：无 rand 依赖，用时间 + 计数器的 splitmix64 终结器
pub(crate) fn next_backend_secret() -> u32 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let mut x = nanos.wrapping_add(
        SECRET_COUNTER
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15),
    );
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (x ^ (x >> 31)) as u32
}

/// 阻塞监听 `addr`，每连接派生一个线程执行 [`handle_connection`]。
///
/// 会话由调用方的 [`SessionFactory`] 生成（生产侧适配 dendro-core `Database`，
/// 测试注入 mock；本 crate 不依赖 dendro-core）。
pub fn serve_with(addr: SocketAddr, cfg: PgConfig, factory: SessionFactory) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    serve_listener(listener, cfg, factory)
}

/// 在给定 listener 上服务（装配前置 bind 用：任一端口冲突在打印 ready 前暴露）
pub fn serve_listener(
    listener: TcpListener,
    cfg: PgConfig,
    factory: SessionFactory,
) -> io::Result<()> {
    let addr = listener.local_addr()?;
    tracing::info!(%addr, auth = %if cfg.password.is_some() { "cleartext" } else { "trust" }, "dendro-pgwire: listening");
    while let Some(conn) = listener.incoming().next() {
        match conn {
            Ok(stream) => {
                let factory = Arc::clone(&factory);
                let cfg = cfg.clone();
                // 资源上界（S-3）：超限回 FATAL 53300 后立即断开（不占线程、
                // 不进会话）。PG 协议允许在任意时刻发 ErrorResponse 后断连。
                if let Some(g) = &cfg.conn_guard {
                    if let Err(e) = g.enter() {
                        use std::io::Write;
                        let mut stream = stream;
                        let _ = stream.set_nodelay(true);
                        let msg = crate::error::fatal_response("53300", e.message.clone());
                        let mut buf = bytes::BytesMut::new();
                        crate::codec::write_be_message(&mut buf, &msg);
                        let _ = stream.write_all(&buf);
                        continue;
                    }
                }
                let guard = cfg.conn_guard.clone();
                thread::spawn(move || {
                    let _ = stream.set_nodelay(true);
                    // ConnSession：Drop 保证 panic 时计数必然回收（R7-1）
                    let _cs = guard.as_ref().map(ConnSession::enter);
                    let sess: Box<dyn WireSession> = factory();
                    let r = handle_connection(stream, sess, cfg);
                    drop(_cs);
                    if let Err(e) = r {
                        tracing::debug!(error = %e, "dendro-pgwire: connection ended");
                    }
                });
            }
            Err(e) => tracing::warn!(error = %e, "dendro-pgwire: accept failed"),
        }
    }
    Ok(())
}

/// 协议状态机入口：startup/认证 → 消息循环（'Q'/扩展协议/X）。
///
/// 返回 `Ok(())` 表示客户端正常结束（EOF 或 Terminate）；协议违规/
/// IO 错误以 `Err` 返回（致命 ErrorResponse 已发出后才返回 Err 的场景
/// 除外——协议错误在发送 FATAL 后断连）。
///
/// `stream` 可以是 `TcpStream` / `UnixStream` 等任意 `Read + Write + Send`
/// 阻塞流；TLS 是否启用由 `cfg.tls` 决定（SSLRequest 协商后原位升级）。
pub fn handle_connection<T: Read + Write + Send + 'static>(
    stream: T,
    mut sess: Box<dyn WireSession>,
    cfg: PgConfig,
) -> io::Result<()> {
    let mut pg = PgStream::new(stream);

    // 传输声明方言（唯一赋值点）：PG 二进制协议线 = Pg 档案
    sess.set_dialect(dendro_sql::SqlDialect::Pg);

    // startup + 认证（SPEC 06 §2.1）；None = 连接应关闭（已发错误或对端断开）
    let Some((params, backend_pid)) = startup::handshake(&mut pg, &cfg)? else {
        return Ok(());
    };
    // S-4：startup user → 会话权限主体（缺省 "dendro" = 超户，行为不变）
    sess.set_user(&params.user);
    // 注册取消令牌（S-3）：pid → Session 的 cancel_token
    let token = sess.cancel_token();
    crate::register_cancel(backend_pid, token);

    let mut ext = extended::ExtendedState::default();
    // 定点豁免 while-let 建议：此循环内含 `?` 错误传播与多出口 break，
    // 不可写为 while-let（clippy 误报场景）
    #[allow(clippy::while_let_loop)]
    loop {
        let Some(msg) = pg.read_message()? else {
            unregister_cancel(backend_pid);
            break; // 客户端干净断开
        };
        match msg {
            FeMessage::Query(sql) => {
                simple_query::handle_query(&mut pg, sess.as_mut(), &sql)?;
                // 简单查询完成 = 扩展协议错误跳过态结束
                ext.in_error = false;
            }
            FeMessage::Terminate => {
                unregister_cancel(backend_pid);
                break;
            }
            msg => match extended::handle_message(&mut pg, sess.as_mut(), &mut ext, msg)? {
                extended::Flow::Continue => {}
                extended::Flow::Close => break,
            },
        }
    }
    // 尽力冲刷残留输出（如 Terminate 之前未 Sync 的缓冲）
    let _ = pg.flush();
    Ok(())
}
