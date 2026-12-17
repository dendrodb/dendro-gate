//! CancelRequest 注册表、语句取消与 statement_timeout（S-3 / SQ5）。
//!
//! PG 的取消是**带外**的：客户端另开一条连接，发送 `CancelRequest(pid, secret)`，
//! 服务端不在这条连接上回任何消息，直接关闭。真正被中断的是 pid 对应的
//! 那条会话。
//!
//! 本模块的契约：
//!
//! - 注册项 = `pid → { secret, cancel_token, in_flight, generation, reason }`。
//!   `secret` 是 BackendKeyData 里下发的同一个值；**secret 不匹配的取消请求
//!   被静默忽略**。
//! - 只有 `in_flight`（引擎正在执行 `exec`/`exec_prepared`）时才置位 token。
//!   空闲时收到的取消按 PG 语义是 no-op——否则同一个令牌会误伤下一条语句。
//! - `statement_timeout`（可选，每连接）由 [`run`] 在语句开始时挂一个看门狗
//!   线程：到期后走与 CancelRequest **完全相同的路径**（校验 secret / in_flight
//!   / generation 后置位 token），但把原因记为 [`CancelKind::StatementTimeout`]，
//!   因此 wire 层能区分 57014 的 message（user request vs statement timeout）。
//! - token 由 wire 层在每次执行结束后**消费**（swap 回 false）；引擎自身
//!   也应轮询它并提前返回（见 [`run`] 的契约说明）。
//! - 连接结束（EOF/Terminate/错误返回/**panic 展开**）时
//!   [`CancelRegistration`] 的 `Drop` 注销注册项，令牌随之不可再被置位，
//!   不存在 pid 泄漏或跨连接复用。
//!
//! `in_flight` 与 token 只在同一把注册表互斥锁下变更（`begin` / `end` /
//! [`cancel_by_pid`] / 看门狗），因此「取消恰好晚到」不会把 token 留给下一条
//! 语句：要么取消先拿到锁（token 置位，由本次 `end` 消费并报告 57014），要么
//! `end` 先拿到锁（`in_flight=false`，随后的取消被忽略）。
//!
//! 每次 `begin` 递增 `generation`，看门狗带着自己的 generation 回来。这样
//! 上一条语句尚未退出的看门狗线程即使晚到，也不会取消下一条语句——它看到
//! generation 不匹配即放弃（`Drop` 的 disarm 只是让线程尽快退出，正确性由
//! generation + `in_flight` 共同保证）。
//!
//! 引擎契约：`WireSession::cancel_token()` 对同一条连接必须返回**同一个**
//! `Arc<AtomicBool>`（trait 默认实现每次返回新 dummy，只适合纯 mock——那样
//! 取消无法提前中断执行，只能由 wire 层在语句结束后改写为 57014）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use dendro_ir::wire::WireResult;
use dendro_ir::wire::SqlError;

use crate::error::codes;

/// 语句被终止的原因（同映射 57014，只有 message 不同）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelKind {
    /// CancelRequest（psql Ctrl-C / JDBC `Statement.cancel()`）。
    UserRequest,
    /// 语句执行超过 `statement_timeout`，由本模块的看门狗置位。
    StatementTimeout,
}

impl CancelKind {
    /// 57014 的 message（与 PostgreSQL 同名错误一致）。
    pub fn message(self) -> &'static str {
        match self {
            CancelKind::UserRequest => "canceling statement due to user request",
            CancelKind::StatementTimeout => "canceling statement due to statement timeout",
        }
    }
}

struct Entry {
    /// BackendKeyData 下发的 32 位 secret（按位存，与 i32 的线上表示互转）
    secret: u32,
    /// 会话提供的取消令牌（`WireSession::cancel_token`）
    token: Arc<AtomicBool>,
    /// 是否有语句正在引擎里执行；仅此期间允许置位 token
    in_flight: bool,
    /// 语句代数：每次 begin 自增；看门狗必须带上当时的代数才会生效
    generation: u64,
    /// 已接受取消的原因（先到者胜）；`None` = 本语句尚未被取消
    reason: Option<CancelKind>,
}

fn registry() -> MutexGuard<'static, HashMap<i32, Entry>> {
    static REGISTRY: OnceLock<Mutex<HashMap<i32, Entry>>> = OnceLock::new();
    // 注册表内不会 panic；若外部持有锁时 panic（不应发生），沿用内部数据继续工作，
    // 避免「一次 panic 让所有后续连接失去取消能力」。
    REGISTRY
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

/// 一条连接的取消注册（RAII）：`Drop` 时从全局注册表移除。
///
/// 由 `handle_connection` 在 startup 之后创建并持有到循环结束；任何提前
/// `return`、`?` 错误退出或 panic 展开都会触发 `Drop`。
pub struct CancelRegistration {
    pid: i32,
    secret: u32,
    token: Arc<AtomicBool>,
}

impl CancelRegistration {
    /// 注册 `pid` 的取消入口（并立即对客户端可见）。
    ///
    /// `token` 必须是**每连接独立**的令牌（会话工厂不得在连接间复用同一个
    /// `AtomicBool`），否则一条连接的取消会污染另一条。
    pub fn register(pid: i32, secret: u32, token: Arc<AtomicBool>) -> Self {
        registry().insert(
            pid,
            Entry {
                secret,
                token: Arc::clone(&token),
                in_flight: false,
                generation: 0,
                reason: None,
            },
        );
        Self { pid, secret, token }
    }

    /// 进入执行：允许取消请求/看门狗置位 token，并返回本次语句的代数。
    ///
    /// 顺带清掉可能残留的 token/reason——任何上一语句的取消都不允许泄漏到
    /// 这一条（正常路径下 `end` 已消费，这里只是防御 panic 等异常路径）。
    fn begin(&self) -> u64 {
        let mut reg = registry();
        if let Some(e) = reg.get_mut(&self.pid) {
            if e.secret == self.secret {
                e.generation = e.generation.wrapping_add(1);
                e.in_flight = true;
                e.reason = None;
                e.token.store(false, Ordering::SeqCst);
                return e.generation;
            }
        }
        0
    }

    /// 离开执行：清 `in_flight` 并消费 token；返回本次已接受的取消原因。
    ///
    /// 与 [`cancel_by_pid`] / 看门狗共用注册表锁，保证不会把本次的取消留给
    /// 下一语句。
    fn end(&self, generation: u64) -> Option<CancelKind> {
        let mut reg = registry();
        match reg.get_mut(&self.pid) {
            Some(e) if e.secret == self.secret && e.generation == generation => {
                e.in_flight = false;
                let signaled = e.token.swap(false, Ordering::SeqCst);
                let reason = e.reason.take();
                if signaled {
                    // 引擎自己置位 token（mock/外部）时没有 reason，按用户取消处理。
                    Some(reason.unwrap_or(CancelKind::UserRequest))
                } else {
                    None
                }
            }
            // 注册项已被移除（连接正在结束）或代数已被更新：仍消费本地令牌，
            // 避免悬留；但不对本次语句报告取消。
            _ => {
                self.token.swap(false, Ordering::SeqCst);
                None
            }
        }
    }
}

impl Drop for CancelRegistration {
    fn drop(&mut self) {
        let mut reg = registry();
        // 只在 secret 仍属于本连接时移除（pid 单调递增，正常不会重号；
        // 这里防御极端情况下 pid 回绕后覆盖了新连接）。
        if reg
            .get(&self.pid)
            .map(|e| e.secret == self.secret)
            .unwrap_or(false)
        {
            reg.remove(&self.pid);
        }
    }
}

/// 在注册表锁内尝试接受一次取消：pid 存在、secret 匹配、语句执行中
/// （提供 generation 时还要求代数一致）才置位 token 并记录原因。
fn accept_cancel(pid: i32, secret: u32, kind: CancelKind, generation: Option<u64>) -> bool {
    let mut reg = registry();
    let Some(e) = reg.get_mut(&pid) else {
        return false;
    };
    if e.secret != secret || !e.in_flight {
        return false;
    }
    if let Some(g) = generation {
        if e.generation != g {
            return false;
        }
    }
    e.token.store(true, Ordering::SeqCst);
    // 先到者胜：超时与用户取消同时到达时保留第一个原因。
    if e.reason.is_none() {
        e.reason = Some(kind);
    }
    true
}

/// 处理 CancelRequest：`pid` 存在、`secret` 匹配且该连接正在执行语句时
/// 置位取消令牌并返回 true；其余情况一律返回 false（静默忽略）。
///
/// 调用方（startup）无论返回值都直接关闭取消方连接——不向取消方回报结果。
pub fn cancel_by_pid(pid: i32, secret: u32) -> bool {
    accept_cancel(pid, secret, CancelKind::UserRequest, None)
}

/// 看门狗到期时的取消：与 [`cancel_by_pid`] 同样的校验，外加语句代数，
/// 保证上一条语句的迟到看门狗不会误伤下一条。
fn timeout_by_pid(pid: i32, secret: u32, generation: u64) -> bool {
    accept_cancel(pid, secret, CancelKind::StatementTimeout, Some(generation))
}

/// 语句超时看门狗（RAII）：`Drop` 立即撤销尚未触发的超时。
///
/// 线程按 5ms 分片睡眠，语句提前完成时 `Drop` 后最多 5ms 退出，无需 join；
/// 即便线程已经越过 disarm 检查，`generation` + `in_flight` 也保证它不会
/// 影响后续语句。
struct Watchdog {
    armed: Arc<AtomicBool>,
}

impl Watchdog {
    fn arm(timeout: Duration, pid: i32, secret: u32, generation: u64) -> Self {
        let armed = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&armed);
        std::thread::spawn(move || {
            // 极端大的 timeout 无法与 Instant 相加：视为永不触发。
            let Some(deadline) = Instant::now().checked_add(timeout) else {
                return;
            };
            loop {
                if !flag.load(Ordering::SeqCst) {
                    return; // disarm：语句已结束
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                std::thread::sleep((deadline - now).min(Duration::from_millis(5)));
            }
            // swap 让「Drop 恰好发生」时只有一方获胜。
            if flag.swap(false, Ordering::SeqCst) {
                timeout_by_pid(pid, secret, generation);
            }
        });
        Self { armed }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.armed.store(false, Ordering::SeqCst);
    }
}

/// 执行期的 in-flight 守卫：正常路径由 [`finish`](Self::finish) 结算；
/// 若 `f()` panic，`Drop` 也会清 `in_flight` 并消费 token，不把状态留给
/// 后续语句（连接本身随后由 `CancelRegistration::drop` 注销）。
struct InFlight<'a> {
    reg: &'a CancelRegistration,
    generation: u64,
    finished: bool,
    reason: Option<CancelKind>,
}

impl<'a> InFlight<'a> {
    fn new(reg: &'a CancelRegistration, generation: u64) -> Self {
        Self {
            reg,
            generation,
            finished: false,
            reason: None,
        }
    }

    fn finish(mut self) -> Option<CancelKind> {
        self.reason = self.reg.end(self.generation);
        self.finished = true;
        self.reason
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.reg.end(self.generation);
        }
    }
}

/// 在取消/超时语义下执行一次引擎调用（`exec` / `exec_prepared`）。
///
/// 契约（引擎侧也应照此实现，见 TODO SQ5）：
/// 1. 引擎在长循环/循环体里轮询 `cancel_token()`，置位后尽快停下；
/// 2. 停下后返回错误。返回 `57014` 最准确；返回其它错误也可以——只要
///    token 已被置位，wire 层统一改写成 `57014`（query_canceled），
///    因为取消请求是在这条语句执行期间被接受的；
/// 3. 引擎即使没轮询、正常返回结果，wire 层也会丢弃结果并报 `57014`
///    （取消已被接受，不能把结果当作成功）。
///
/// `timeout` 为 `None` 或零时禁用；否则语句开始即挂看门狗，到期后按与
/// CancelRequest 相同的路径置位 token。执行结束后 token 一定被消费、
/// 看门狗被撤销，下一条语句不受影响；57014 的 message 按原因区分
/// （user request / statement timeout）。
pub(crate) fn run<T>(
    reg: &CancelRegistration,
    timeout: Option<Duration>,
    f: impl FnOnce() -> WireResult<T>,
) -> WireResult<T> {
    let generation = reg.begin();
    let flight = InFlight::new(reg, generation);
    let watchdog = timeout
        .filter(|t| !t.is_zero())
        .map(|t| Watchdog::arm(t, reg.pid, reg.secret, generation));

    let out = f();

    // 先撤销看门狗，再结算原因：语句自然完成后的超时不应改写本次结果；
    // 已触发的看门狗则已把 reason 记入注册表，结算时仍会报告。
    drop(watchdog);
    match flight.finish() {
        Some(kind) => Err(SqlError::new(codes::QUERY_CANCELED, kind.message())),
        None => out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicI32;

    fn test_pid() -> i32 {
        static NEXT: AtomicI32 = AtomicI32::new(1_000_000);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    #[test]
    fn drop_unregisters() {
        let pid = test_pid();
        {
            let _reg = CancelRegistration::register(pid, 7, Arc::new(AtomicBool::new(false)));
            assert!(registry().contains_key(&pid));
        }
        assert!(
            !registry().contains_key(&pid),
            "CancelRegistration::drop must unregister"
        );
    }

    #[test]
    fn wrong_secret_and_idle_are_ignored() {
        let pid = test_pid();
        let token = Arc::new(AtomicBool::new(false));
        let _reg = CancelRegistration::register(pid, 0x1234_5678, Arc::clone(&token));

        // 空闲：正确 secret 也不置位
        assert!(!cancel_by_pid(pid, 0x1234_5678));
        // 未注册的 pid
        assert!(!cancel_by_pid(pid + 10_000, 0x1234_5678));
        assert!(!token.load(Ordering::SeqCst));
    }

    #[test]
    fn in_flight_cancel_sets_token_and_run_maps_to_57014() {
        let pid = test_pid();
        let secret = 0xDEAD_BEEF;
        let token = Arc::new(AtomicBool::new(false));
        let reg = CancelRegistration::register(pid, secret, Arc::clone(&token));

        let r: WireResult<()> = run(&reg, None, || {
            // 执行中：正确 secret 生效，错误 secret 不生效
            assert!(cancel_by_pid(pid, secret));
            assert!(!cancel_by_pid(pid, secret ^ 1));
            Ok(())
        });
        let e = r.expect_err("accepted cancel must surface as error");
        assert_eq!(e.state, "57014");
        assert_eq!(e.message, "canceling statement due to user request");
        assert!(
            !token.load(Ordering::SeqCst),
            "token must be consumed after the statement"
        );

        // 下一条语句不受影响
        let r = run(&reg, None, || Ok(()));
        assert!(r.is_ok());
    }

    #[test]
    fn cancel_while_idle_does_not_leak_into_next_statement() {
        let pid = test_pid();
        let secret = 0x0BAD_F00D;
        let token = Arc::new(AtomicBool::new(false));
        let reg = CancelRegistration::register(pid, secret, Arc::clone(&token));

        assert!(!cancel_by_pid(pid, secret));
        let r = run(&reg, None, || Ok(1));
        assert_eq!(r.unwrap(), 1);
    }

    #[test]
    fn timeout_watchdog_sets_token_and_reports_statement_timeout() {
        let pid = test_pid();
        let token = Arc::new(AtomicBool::new(false));
        let reg = CancelRegistration::register(pid, 0x51E1_0E57, Arc::clone(&token));

        let r: WireResult<()> = run(&reg, Some(Duration::from_millis(10)), || {
            let deadline = Instant::now() + Duration::from_secs(1);
            while !token.load(Ordering::SeqCst) {
                assert!(Instant::now() < deadline, "watchdog did not fire within 1s");
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(())
        });
        let e = r.expect_err("timed out statement must surface as error");
        assert_eq!(e.state, "57014");
        assert_eq!(e.message, "canceling statement due to statement timeout");
        assert!(
            !token.load(Ordering::SeqCst),
            "token must be consumed after the timeout"
        );

        // 下一条语句（同样带 timeout）正常执行
        let r = run(&reg, Some(Duration::from_millis(500)), || Ok(7));
        assert_eq!(r.unwrap(), 7);
    }

    #[test]
    fn zero_and_none_timeout_disable_the_watchdog() {
        let pid = test_pid();
        let token = Arc::new(AtomicBool::new(false));
        let reg = CancelRegistration::register(pid, 0x00D0_0000, Arc::clone(&token));

        for timeout in [None, Some(Duration::ZERO)] {
            let r: WireResult<()> = run(&reg, timeout, || {
                std::thread::sleep(Duration::from_millis(20));
                Ok(())
            });
            assert!(r.is_ok(), "timeout {timeout:?} must be disabled");
            assert!(!token.load(Ordering::SeqCst));
        }
    }

    #[test]
    fn completed_statement_disarms_watchdog_without_leaking() {
        let pid = test_pid();
        let token = Arc::new(AtomicBool::new(false));
        let reg = CancelRegistration::register(pid, 0x00FA_57E0, Arc::clone(&token));

        let r = run(&reg, Some(Duration::from_millis(20)), || Ok(1));
        assert_eq!(r.unwrap(), 1);
        // 给已经越过 disarm 检查的看门狗线程一点时间（若 generation 失效，
        // 它会把 token 置位）。
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            !token.load(Ordering::SeqCst),
            "completed statement must disarm its watchdog"
        );
        let r = run(&reg, Some(Duration::from_millis(20)), || Ok(2));
        assert_eq!(
            r.unwrap(),
            2,
            "stale watchdog must not cancel next statement"
        );
    }
}
