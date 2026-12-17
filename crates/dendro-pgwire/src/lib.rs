//! dendro-pgwire — PostgreSQL wire 协议 v3 服务端（SPEC 06 §2）。
//!
//! 传输层按 SPEC 10 §7 的推荐方案：`std::net` + `std::thread`，不走 tokio。
//! 协议状态机的核心入口是 [`handle_connection`]，对任意 `Read + Write`
//! 双向流工作——单测用跨平台回环 TCP 驱动（Unix/Windows 均可）。
//!
//! ```text
//! serve_with(addr, cfg, factory)  阻塞监听，每连接 std::thread::spawn
//!   └─ handle_connection(stream, Box<dyn WireSession>, PgConfig)
//!        ├─ startup.rs    startup + SSLRequest/TLS + 认证 + ParameterStatus/BackendKeyData/RFQ
//!        ├─ cancel.rs     CancelRequest 注册表 + 语句级取消（57014）
//!        ├─ simple_query.rs   'Q'
//!        └─ extended.rs       P/B/D/E/C/H/S（出错跳过直到 Sync）
//! ```
//!
//! 取消（S-3）是带外协议：客户端另开连接发 `CancelRequest{pid, secret}`，
//! startup 校验 secret 后置位目标会话的取消令牌；wire 层在 `exec` /
//! `exec_prepared` 前后管理令牌（只对执行中的语句生效、一次性消费），
//! 连接结束（含错误/panic）时由 RAII 注销。细节见 [`cancel`]。
//!
//! `statement_timeout`（SQ5）：配置 [`PgConfig::statement_timeout`] 或 startup
//! 参数 `statement_timeout`（毫秒，按连接覆盖配置）后，wire 层在每条语句
//! 开始时挂超时看门狗。到期走与 CancelRequest 相同的令牌路径，引擎照常
//! 轮询 `cancel_token()` 停下；wire 层映射为 57014，message 区分为
//! `canceling statement due to statement timeout`（用户取消仍是
//! `... due to user request`）。
//!
//! 协议层只做「字节 ↔ 内部 AST/结果集」，无业务逻辑（SPEC 06 §0）。

#![deny(unsafe_code)]

pub mod cancel;
mod cert;
pub mod client;
pub mod codec;
pub mod error;
pub mod extended;
pub mod param;
mod parse;
pub mod simple_query;
pub mod startup;
pub mod tls;

// 取消注册表入口（旧版 `register_cancel(pid, token)` 的位置；现在需带 secret，
// 且返回 RAII 注册守卫——必须持有到连接结束）
pub use cancel::{cancel_by_pid, CancelRegistration};

// 上层需要在 `PgConfig::tls` 里构造 `rustls::ServerConfig`，重导出避免版本漂移
pub use rustls;

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dendro_ir::wire::{ConnSession, WireSession};

/// 每连接一个会话的工厂（生产由 dendro-core `Database` 适配；测试注入 mock）。
pub type SessionFactory = Arc<dyn Fn() -> Box<dyn WireSession> + Send + Sync>;

/// 服务端 cleartext 认证抽象：实现方按 user/database 校验明文口令。
/// `PgConfig::password` 是单口令便捷配置；提供 `authenticator` 时优先使用它。
pub trait PasswordAuthenticator: Send + Sync {
    fn verify(&self, user: &str, database: Option<&str>, password: &str) -> bool;
}

/// 服务端口令存储抽象（MD5 / SCRAM-SHA-256 认证需要取得用户口令明文或等价
/// 密钥材料；实现方可接入外部凭据系统）。
pub trait PasswordStore: Send + Sync {
    fn password_for(&self, user: &str, database: Option<&str>) -> Option<String>;
}

/// 单口令静态 store（忽略用户名/库名）。
#[derive(Clone, Debug)]
pub struct StaticPasswordStore {
    password: String,
}

impl StaticPasswordStore {
    pub fn new(password: impl Into<String>) -> Self {
        Self {
            password: password.into(),
        }
    }
}

impl PasswordStore for StaticPasswordStore {
    fn password_for(&self, _user: &str, _database: Option<&str>) -> Option<String> {
        Some(self.password.clone())
    }
}

/// OAuth/OIDC bearer token 校验抽象（对齐 PG SASL OAUTHBEARER）。
pub trait OAuthValidator: Send + Sync {
    /// 校验 `token` 是否允许用户 `user`（连接请求用户）访问 `database`。
    fn validate(
        &self,
        token: &str,
        user: &str,
        database: Option<&str>,
    ) -> dendro_ir::wire::WireResult<()>;
}

/// 静态 bearer token 校验器（集成测试/演示；生产实现应校验 JWT/JWKS 等）。
#[derive(Clone, Debug)]
pub struct StaticOAuthValidator {
    token: String,
    user: Option<String>,
}

impl StaticOAuthValidator {
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            user: None,
        }
    }

    pub fn with_user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self
    }
}

impl OAuthValidator for StaticOAuthValidator {
    fn validate(
        &self,
        token: &str,
        user: &str,
        _database: Option<&str>,
    ) -> dendro_ir::wire::WireResult<()> {
        if token == self.token
            && self
                .user
                .as_deref()
                .map(|allowed| allowed.eq_ignore_ascii_case(user))
                .unwrap_or(true)
        {
            Ok(())
        } else {
            Err(dendro_ir::wire::SqlError::new(
                "28P01",
                format!("OAuth bearer authentication failed for user \"{user}\""),
            ))
        }
    }
}

/// PostgreSQL 风格服务端认证方式（对齐 PG `pg_hba.conf` 常见方法）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PgAuthMethod {
    Trust,
    Cleartext,
    Md5,
    ScramSha256,
    /// mTLS 客户端证书认证（`cert`）：证书 CN（或 `cert_user_map` 映射）须匹配启动用户。
    Cert,
    /// SASL `OAUTHBEARER`（OAuth/OIDC）：由 `oauth_validator` 校验 token。
    OAuth,
}

use crate::codec::{FeMessage, PgStream};

/// 连接级配置（SPEC 10 §8：认证 trust / cleartext）
#[derive(Clone)]
pub struct PgConfig {
    /// Some → AuthenticationCleartextPassword 流程；None → trust
    pub password: Option<String>,
    /// 可插拔认证器（优先于 `password`）。
    pub authenticator: Option<Arc<dyn PasswordAuthenticator>>,
    /// 显式认证方式；None 时按 password/authenticator 推导（有则 Cleartext，否则 Trust）。
    pub auth_method: Option<PgAuthMethod>,
    /// MD5 / SCRAM-SHA-256 使用的口令存储（缺省时回退 `password`）。
    pub password_store: Option<Arc<dyn PasswordStore>>,
    /// OAuth/OIDC（SASL OAUTHBEARER）校验器。
    pub oauth_validator: Option<Arc<dyn OAuthValidator>>,
    /// `Cert` 方式下证书 CN → 数据库用户名映射（缺省要求 CN == 启动用户）。
    pub cert_user_map: std::collections::HashMap<String, String>,
    /// 连接数守卫（S-3）：超限回 FATAL 53300 后断开；None = 不限。
    /// 由服务器装配提供（PG/MySQL 共享同一计数器）
    pub conn_guard: Option<std::sync::Arc<dendro_ir::wire::ConnGuard>>,
    /// Some → SSLRequest 回 'S' 并升级 TLS（rustls 服务端）；
    /// None → 保持 v1 行为：回 'N'，继续明文 startup。
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// 语句超时（SQ5）：Some(d) 时每条 `exec`/`exec_prepared` 执行超过 d
    /// 触发取消（57014 `canceling statement due to statement timeout`）；
    /// None 或 `Duration::ZERO` 禁用。startup 参数 `statement_timeout`
    /// （PostgreSQL 口径：毫秒；`0` 禁用）按连接覆盖此默认值。
    ///
    /// 注意：这依赖引擎轮询 `WireSession::cancel_token()` 才可能提前停下；
    /// 引擎不轮询时语句仍会跑完，但 wire 层照样丢弃结果并报 57014。
    /// 简单查询的一次 `exec` 可能包含多条语句（切分由引擎负责），wire 层
    /// 只能按整次调用计时；PostgreSQL 的逐语句计时需引擎侧 deadline 支持。
    pub statement_timeout: Option<std::time::Duration>,
}

impl std::fmt::Debug for PgConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgConfig")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("authenticator", &self.authenticator.is_some())
            .field("auth_method", &self.auth_method)
            .field("password_store", &self.password_store.is_some())
            .field("oauth_validator", &self.oauth_validator.is_some())
            .field("cert_user_map_len", &self.cert_user_map.len())
            .field("conn_guard", &self.conn_guard.is_some())
            .field("tls", &self.tls.is_some())
            .field("statement_timeout", &self.statement_timeout)
            .finish()
    }
}

impl PgConfig {
    /// trust 认证 + 无连接守卫 + 无 TLS + 无语句超时
    pub fn trust() -> Self {
        Self {
            password: None,
            authenticator: None,
            auth_method: None,
            password_store: None,
            oauth_validator: None,
            cert_user_map: std::collections::HashMap::new(),
            conn_guard: None,
            tls: None,
            statement_timeout: None,
        }
    }
}

impl Default for PgConfig {
    fn default() -> Self {
        Self::trust()
    }
}

static NEXT_BACKEND_PID: AtomicI32 = AtomicI32::new(1);
static SECRET_COUNTER: AtomicU64 = AtomicU64::new(0);

/// BackendKeyData pid：进程内自增
pub(crate) fn next_backend_pid() -> i32 {
    NEXT_BACKEND_PID.fetch_add(1, Ordering::Relaxed)
}

/// BackendKeyData secret：OS 随机种子的 `RandomState` 混合 时间 + 计数器。
///
/// CancelRequest 的 secret 是取消方唯一的凭据（取消连接不做认证），因此
/// 不能用可预测的时间戳直接当 secret：`RandomState::new()` 的键来自
/// 进程启动时的 OS 随机源，这里再混入纳秒时间与自增序号，保证同进程内
/// 每个连接互不相同且外部难以预测（32 位，与 PG 一致）。
pub(crate) fn next_backend_secret() -> u32 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let seq = SECRET_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(nanos);
    h.write_u64(seq);
    h.write_i32(std::process::id() as i32);
    h.finish() as u32
}

/// 阻塞监听 `addr`，每连接派生一个线程执行 [`handle_connection`]。
///
/// 会话由调用方的 [`SessionFactory`] 生成（生产侧适配 dendro-core `Database`，
/// 测试注入 mock；本 crate 不依赖 dendro-core）。
pub fn serve_with(addr: SocketAddr, cfg: PgConfig, factory: SessionFactory) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    serve_listener(listener, cfg, factory)
}

/// 在给定 listener 上服务（装配前置 bind 用：任一端口冲突在打印 ready 前暴露）。
pub fn serve_listener(
    listener: TcpListener,
    cfg: PgConfig,
    factory: SessionFactory,
) -> io::Result<()> {
    serve_listener_with_shutdown(listener, cfg, factory, Arc::new(AtomicBool::new(false)))
}

/// Cross-platform stoppable accept loop: `shutdown` is polled while idle and
/// the listener is non-blocking, so a gateway binary can stop cleanly on both
/// Unix and Windows without platform-specific socket APIs.
pub fn serve_listener_with_shutdown(
    listener: TcpListener,
    cfg: PgConfig,
    factory: SessionFactory,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    tracing::info!(%addr, auth = %if cfg.password.is_some() || cfg.authenticator.is_some() { "cleartext" } else { "trust" }, "dendro-pgwire: listening");
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(e) = stream.set_nonblocking(false) {
                    tracing::warn!(error = %e, "dendro-pgwire: failed to configure connection");
                    continue;
                }
                spawn_connection(stream, cfg.clone(), Arc::clone(&factory));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                tracing::warn!(error = %e, "dendro-pgwire: accept failed");
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
    Ok(())
}

fn spawn_connection(stream: std::net::TcpStream, cfg: PgConfig, factory: SessionFactory) {
    let _ = stream.set_nodelay(true);
    let guard = cfg.conn_guard.clone();
    // 资源上界（S-3）：超限回 FATAL 53300 后立即断开（不占线程、不进会话）。
    if let Some(g) = &guard {
        if let Err(e) = g.enter() {
            let mut stream = stream;
            let msg = crate::error::fatal_response("53300", e.message.clone());
            let mut buf = bytes::BytesMut::new();
            crate::codec::write_be_message(&mut buf, &msg);
            let _ = stream.write_all(&buf);
            return;
        }
    }
    thread::spawn(move || {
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

/// 协议状态机入口：startup/认证 → 消息循环（'Q'/扩展协议/X）。
///
/// 返回 `Ok(())` 表示客户端正常结束（EOF 或 Terminate）；协议违规/
/// IO 错误以 `Err` 返回（致命 ErrorResponse 已发出后才返回 Err 的场景
/// 除外——协议错误在发送 FATAL 后断连）。
///
/// `stream` 可以是 `TcpStream` / 任意 `Read + Write + Send` 阻塞流
/// 阻塞流；TLS 是否启用由 `cfg.tls` 决定（SSLRequest 协商后原位升级）。
pub fn handle_connection<T: Read + Write + Send + 'static>(
    stream: T,
    mut sess: Box<dyn WireSession>,
    cfg: PgConfig,
) -> io::Result<()> {
    let mut pg = PgStream::new(stream);

    // 传输声明方言（唯一赋值点）：PG 二进制协议线 = Pg 档案
    sess.set_dialect(dendro_ir::wire::SqlDialect::Pg);

    // startup + 认证（SPEC 06 §2.1）；None = 连接应关闭（已发错误或对端断开）
    let Some((params, key)) = startup::handshake(&mut pg, &cfg)? else {
        return Ok(());
    };
    // S-4：startup user → 会话权限主体（缺省 "dendro" = 超户，行为不变）
    sess.set_user(&params.user);
    // SQ5：statement_timeout 已在 handshake 里解析（startup 参数覆盖配置默认值，
    // 0 = 禁用），这里只取每连接生效值。
    let statement_timeout = params.statement_timeout;
    // 注册取消入口（S-3）：pid → {secret, 令牌}。此后读到的 'Q'/'E' 都在
    // 注册可见之后执行；取消方必须新建连接，因此不存在「先到取消、后注册」
    // 的可用窗口。`cancel_reg` 是 RAII：正常退出、`?` 错误、panic 展开都会注销。
    let cancel_reg = cancel::CancelRegistration::register(key.pid, key.secret, sess.cancel_token());

    let mut ext = extended::ExtendedState::default();
    // 定点豁免 while-let 建议：此循环内含 `?` 错误传播与多出口 break，
    // 不可写为 while-let（clippy 误报场景）
    #[allow(clippy::while_let_loop)]
    loop {
        let Some(msg) = pg.read_message()? else {
            break; // 客户端干净断开
        };
        match msg {
            FeMessage::Query(sql) => {
                simple_query::handle_query(
                    &mut pg,
                    sess.as_mut(),
                    &cancel_reg,
                    statement_timeout,
                    &sql,
                )?;
                // 简单查询完成 = 扩展协议错误跳过态结束
                ext.in_error = false;
            }
            FeMessage::Terminate => {
                break;
            }
            msg => {
                match extended::handle_message(
                    &mut pg,
                    sess.as_mut(),
                    &cancel_reg,
                    statement_timeout,
                    &mut ext,
                    msg,
                )? {
                    extended::Flow::Continue => {}
                    extended::Flow::Close => break,
                }
            }
        }
    }
    // 尽力冲刷残留输出（如 Terminate 之前未 Sync 的缓冲）
    let _ = pg.flush();
    Ok(())
}
