//! CancelRequest 注册表与语句级取消（S-3）。
//!
//! PG 的取消是**带外**的：客户端另开一条连接，发送 `CancelRequest(pid, secret)`，
//! 服务端不在这条连接上回任何消息，直接关闭。真正被中断的是 pid 对应的
//! 那条会话。
//!
//! 本模块的契约：
//!
//! - 注册项 = `pid → { secret, cancel_token, in_flight }`。`secret` 是
//!   BackendKeyData 里下发的同一个值；**secret 不匹配的取消请求被静默忽略**。
//! - 只有 `in_flight`（引擎正在执行 `exec`/`exec_prepared`）时才置位 token。
//!   空闲时收到的取消按 PG 语义是 no-op——否则同一个令牌会误伤下一条语句。
//! - token 由 wire 层在每次执行结束后**消费**（swap 回 false）；引擎自身
//!   也应轮询它并提前返回（见 [`run`] 的契约说明）。
//! - 连接结束（EOF/Terminate/错误返回/**panic 展开**）时
//!   [`CancelRegistration`] 的 `Drop` 注销注册项，令牌随之不可再被置位，
//!   不存在 pid 泄漏或跨连接复用。
//!
//! `in_flight` 与 token 只在同一把注册表互斥锁下变更（`begin` / `end` /
//! [`cancel_by_pid`]），因此「取消恰好晚到」不会把 token 留给下一条语句：
//! 要么取消先拿到锁（token 置位，由本次 `end` 消费并报告 57014），要么
//! `end` 先拿到锁（`in_flight=false`，随后的取消被忽略）。
//!
//! 引擎契约：`WireSession::cancel_token()` 对同一条连接必须返回**同一个**
//! `Arc<AtomicBool>`（trait 默认实现每次返回新 dummy，只适合纯 mock——那样
//! 取消无法提前中断执行，只能由 wire 层在语句结束后改写为 57014）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use dendro_sql::wire::WireResult;
use dendro_sql::SqlError;

use crate::error::codes;

struct Entry {
    /// BackendKeyData 下发的 32 位 secret（按位存，与 i32 的线上表示互转）
    secret: u32,
    /// 会话提供的取消令牌（`WireSession::cancel_token`）
    token: Arc<AtomicBool>,
    /// 是否有语句正在引擎里执行；仅此期间允许置位 token
    in_flight: bool,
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
            },
        );
        Self { pid, secret, token }
    }

    /// 进入执行：允许取消请求置位 token。
    fn begin(&self) {
        let mut reg = registry();
        if let Some(e) = reg.get_mut(&self.pid) {
            if e.secret == self.secret {
                e.in_flight = true;
            }
        }
    }

    /// 离开执行：清 `in_flight` 并消费 token；返回本次是否收到了取消。
    ///
    /// 与 [`cancel_by_pid`] 共用注册表锁，保证不会把本次的取消留给下一语句。
    fn end(&self) -> bool {
        let mut reg = registry();
        match reg.get_mut(&self.pid) {
            Some(e) if e.secret == self.secret => {
                e.in_flight = false;
                e.token.swap(false, Ordering::SeqCst)
            }
            // 注册项已被移除（连接正在结束）：仍消费本地令牌，避免悬留。
            _ => self.token.swap(false, Ordering::SeqCst),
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

/// 处理 CancelRequest：`pid` 存在、`secret` 匹配且该连接正在执行语句时
/// 置位取消令牌并返回 true；其余情况一律返回 false（静默忽略）。
///
/// 调用方（startup）无论返回值都直接关闭取消方连接——不向取消方回报结果。
pub fn cancel_by_pid(pid: i32, secret: u32) -> bool {
    let mut reg = registry();
    let Some(e) = reg.get_mut(&pid) else {
        return false;
    };
    if e.secret != secret || !e.in_flight {
        return false;
    }
    e.token.store(true, Ordering::SeqCst);
    true
}

/// 在取消语义下执行一次引擎调用（`exec` / `exec_prepared`）。
///
/// 契约（引擎侧也应照此实现，见 TODO SQ5）：
/// 1. 引擎在长循环/循环体里轮询 `cancel_token()`，置位后尽快停下；
/// 2. 停下后返回错误。返回 `57014` 最准确；返回其它错误也可以——只要
///    token 已被置位，wire 层统一改写成 `57014`（query_canceled），
///    因为取消请求是在这条语句执行期间被接受的；
/// 3. 引擎即使没轮询、正常返回结果，wire 层也会丢弃结果并报 `57014`
///    （取消已被接受，不能把结果当作成功）。
///
/// 执行结束后 token 一定被消费（swap 回 false），下一条语句不受影响。
pub(crate) fn run<T>(reg: &CancelRegistration, f: impl FnOnce() -> WireResult<T>) -> WireResult<T> {
    reg.begin();
    let out = f();
    // 注意顺序：先 end（清 in_flight + 消费 token）。若引擎 panic，本函数
    // 不会走到这里，但 `CancelRegistration::drop` 会随连接展开注销整项。
    if reg.end() {
        return Err(SqlError::new(
            codes::QUERY_CANCELED,
            "canceling statement due to user request",
        ));
    }
    out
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

        let r: WireResult<()> = run(&reg, || {
            // 执行中：正确 secret 生效，错误 secret 不生效
            assert!(cancel_by_pid(pid, secret));
            assert!(!cancel_by_pid(pid, secret ^ 1));
            Ok(())
        });
        let e = r.expect_err("accepted cancel must surface as error");
        assert_eq!(e.state, "57014");
        assert!(
            !token.load(Ordering::SeqCst),
            "token must be consumed after the statement"
        );

        // 下一条语句不受影响
        let r = run(&reg, || Ok(()));
        assert!(r.is_ok());
    }

    #[test]
    fn cancel_while_idle_does_not_leak_into_next_statement() {
        let pid = test_pid();
        let secret = 0x0BAD_F00D;
        let token = Arc::new(AtomicBool::new(false));
        let reg = CancelRegistration::register(pid, secret, Arc::clone(&token));

        assert!(!cancel_by_pid(pid, secret));
        let r = run(&reg, || Ok(1));
        assert_eq!(r.unwrap(), 1);
    }
}
