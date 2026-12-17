//! startup / 认证阶段（SPEC 06 §2.1）：
//!
//! ```text
//! SSLRequest? → 'S' + TLS 升级（配置了 tls） / 'N'（未配置，明文继续）
//! GSSENCRequest? → 'N'（拒绝）
//! CancelRequest{pid, secret} → 校验 secret 后置位目标会话令牌，直接关闭
//! StartupMessage(protocol 3.x) → AuthenticationOk（trust）
//!     或 AuthenticationCleartextPassword → 密码比对 → OK / FATAL 28P01
//! → ParameterStatus×N → BackendKeyData{pid, secret} → ReadyForQuery('I')
//! ```
//!
//! startup 参数 `statement_timeout`（毫秒，PostgreSQL 口径）在认证前解析：
//! 合法值按连接覆盖 [`PgConfig::statement_timeout`]，`0` 表示禁用；非法值
//! 回 FATAL 22023（invalid_parameter_value）。未提供时使用配置默认值。
//!
//! 协议版本非 3.x → FATAL 28000（SPEC 06 §2.1 生命周期要求）。

use std::collections::HashMap;
use std::io;
use std::time::Duration;

use crate::codec::{BeMessage, FeMessage, PgStream, StartupPacket};
use crate::error::{self, codes};
use crate::PgConfig;

/// startup 参数（协议层保留给上层/日志用）
#[derive(Debug, Clone)]
pub struct StartupParams {
    pub protocol: i32,
    /// user 必有：startup 参数缺省时为 "dendro"
    pub user: String,
    pub params: HashMap<String, String>,
    /// 本连接生效的语句超时（`None` = 禁用）。
    ///
    /// 来源优先级：startup 参数 `statement_timeout`（毫秒，`0`/非法值处理见
    /// [`parse_statement_timeout`]）> [`PgConfig::statement_timeout`]。
    pub statement_timeout: Option<Duration>,
}

/// 会话参数宣告（任务规格固定集合；SPEC 06 §2.1）
const PARAM_STATUS: &[(&str, &str)] = &[
    ("server_version", "17.2 (dendro 0.1)"),
    ("server_encoding", "UTF8"),
    ("client_encoding", "UTF8"),
    ("DateStyle", "ISO, MDY"),
    ("integer_datetimes", "on"),
    ("standard_conforming_strings", "on"),
    ("TimeZone", "UTC"),
    ("is_superuser", "on"),
];

/// BackendKeyData 下发的连接凭据：pid 标识会话，secret 是 CancelRequest 的凭据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendKey {
    pub pid: i32,
    pub secret: u32,
}

/// 解析 startup 参数 `statement_timeout`（PostgreSQL 口径：毫秒整数）。
///
/// - `"0"` → `Ok(None)`（禁用，覆盖配置里的非零默认值）；
/// - 正整数 → `Ok(Some(ms))`；
/// - 负数/非数字/超过 PostgreSQL 的 `INT_MAX` 毫秒上限 → `Err(())`。
pub fn parse_statement_timeout(raw: &str) -> Result<Option<Duration>, ()> {
    let ms: u64 = raw.trim().parse().map_err(|_| ())?;
    // PostgreSQL 的 statement_timeout 是 int（毫秒），超过即非法值。
    if ms > i32::MAX as u64 {
        return Err(());
    }
    Ok((ms != 0).then(|| Duration::from_millis(ms)))
}

/// 计算本连接生效的 statement_timeout（startup 参数覆盖配置默认值）。
///
/// 调用方需先校验参数合法性；`params` 中提供了 `statement_timeout` 时
/// 即使解析结果为 `None`（=0/禁用）也不再回落到配置默认值。
fn effective_statement_timeout(
    cfg: &PgConfig,
    params: &HashMap<String, String>,
) -> Result<Option<Duration>, ()> {
    match params.get("statement_timeout") {
        Some(raw) => parse_statement_timeout(raw),
        None => Ok(cfg.statement_timeout.filter(|timeout| !timeout.is_zero())),
    }
}

/// 处理 startup + 认证，直到发出第一条 ReadyForQuery。
///
/// 返回 `Ok(None)` 表示连接应关闭（CancelRequest / 认证失败 / 协议版本
/// 不支持 / 对端断开），错误响应已发出。
pub fn handshake(
    pg: &mut PgStream,
    cfg: &PgConfig,
) -> io::Result<Option<(StartupParams, BackendKey)>> {
    // SSL/GSS 协商可能重复出现（客户端在收到 'N' 后发真正的 startup）
    loop {
        let Some(pkt) = pg.read_startup()? else {
            return Ok(None);
        };
        match pkt {
            StartupPacket::SslRequest => {
                if let Some(tls) = &cfg.tls {
                    // 先回原始 'S'（无长度前缀），再在同一个流上原地升级 TLS；
                    // 后续 StartupMessage 从 TLS 通道读取。
                    pg.write_raw(b"S");
                    pg.flush()?;
                    pg.upgrade_tls(std::sync::Arc::clone(tls))?;
                } else {
                    // SPEC 06 §2.1：未配置 TLS 时保持 v1 行为，拒绝并等待明文 startup
                    pg.write_raw(b"N");
                    pg.flush()?;
                }
            }
            StartupPacket::GssEncRequest => {
                // GSSAPI 加密未实现（TLS 不替代 GSSENC）
                pg.write_raw(b"N");
                pg.flush()?;
            }
            StartupPacket::CancelRequest { pid, secret } => {
                // S-3 语句取消：pid + secret 都匹配、且该连接正在执行语句时
                // 才置位取消令牌。secret 不匹配 / pid 不存在 / 连接空闲时
                // 静默忽略；取消方连接无论如何都直接关闭，不回任何消息
                // （PG 语义：取消是带外 best-effort，不向取消方回报结果）。
                crate::cancel_by_pid(pid, secret as u32);
                return Ok(None);
            }
            StartupPacket::Startup { protocol, params } => {
                if (protocol >> 16) != 3 {
                    pg.send(&error::fatal_response(
                        codes::INVALID_AUTHORIZATION,
                        format!("unsupported frontend protocol {protocol}: server supports 3.x"),
                    ));
                    pg.flush()?;
                    return Ok(None);
                }
                let user = params
                    .get("user")
                    .cloned()
                    .unwrap_or_else(|| "dendro".to_string());

                // SQ5：startup 参数 statement_timeout（毫秒）覆盖配置默认值。
                // 在认证之前校验，避免半认证状态；非法值按 PostgreSQL 回 FATAL。
                let statement_timeout = match effective_statement_timeout(cfg, &params) {
                    Ok(timeout) => timeout,
                    Err(()) => {
                        let raw = params
                            .get("statement_timeout")
                            .map(String::as_str)
                            .unwrap_or_default();
                        pg.send(&error::fatal_response(
                            codes::INVALID_PARAMETER_VALUE,
                            format!("invalid value for parameter \"statement_timeout\": \"{raw}\""),
                        ));
                        pg.flush()?;
                        return Ok(None);
                    }
                };

                // 认证：None=trust；Some=cleartext（SPEC 10 §8）
                let need_password = cfg.authenticator.is_some() || cfg.password.is_some();
                if need_password {
                    pg.send(&BeMessage::AuthenticationCleartextPassword);
                    pg.flush()?;
                    match pg.read_message()? {
                        Some(FeMessage::PasswordMessage(pw)) => {
                            let database = params.get("database").map(String::as_str);
                            let ok = if let Some(auth) = &cfg.authenticator {
                                auth.verify(&user, database, &pw)
                            } else {
                                cfg.password.as_deref() == Some(pw.as_str())
                            };
                            if !ok {
                                pg.send(&error::fatal_response(
                                    codes::INVALID_PASSWORD,
                                    format!("password authentication failed for user \"{user}\""),
                                ));
                                pg.flush()?;
                                return Ok(None);
                            }
                        }
                        _ => {
                            pg.send(&error::fatal_response(
                                codes::PROTOCOL_VIOLATION,
                                "expected PasswordMessage ('p')",
                            ));
                            pg.flush()?;
                            return Ok(None);
                        }
                    }
                }

                pg.send(&BeMessage::AuthenticationOk);
                for (name, value) in PARAM_STATUS {
                    pg.send(&BeMessage::ParameterStatus { name, value });
                }
                let pid = crate::next_backend_pid();
                let secret = crate::next_backend_secret();
                pg.send(&BeMessage::BackendKeyData { pid, secret });
                pg.send(&BeMessage::ReadyForQuery(b'I'));
                pg.flush()?;
                return Ok(Some((
                    StartupParams {
                        protocol,
                        user,
                        params,
                        statement_timeout,
                    },
                    BackendKey { pid, secret },
                )));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_timeout_parses_milliseconds() {
        assert_eq!(
            parse_statement_timeout("20"),
            Ok(Some(Duration::from_millis(20)))
        );
        assert_eq!(
            parse_statement_timeout(" 1500 "),
            Ok(Some(Duration::from_millis(1500)))
        );
        // 0 = 禁用（覆盖配置默认值，而不是「未设置」）
        assert_eq!(parse_statement_timeout("0"), Ok(None));
    }

    #[test]
    fn statement_timeout_rejects_invalid_values() {
        for raw in ["", "-1", "1ms", "abc", "1.5", "99999999999999999999"] {
            assert!(
                parse_statement_timeout(raw).is_err(),
                "{raw:?} must be rejected"
            );
        }
        // 超过 PostgreSQL 的 INT_MAX 毫秒上限
        assert!(parse_statement_timeout("2147483648").is_err());
    }

    #[test]
    fn config_default_is_filtered_when_zero() {
        let mut cfg = PgConfig::trust();
        cfg.statement_timeout = Some(Duration::ZERO);
        assert_eq!(effective_statement_timeout(&cfg, &HashMap::new()), Ok(None));

        cfg.statement_timeout = Some(Duration::from_millis(250));
        assert_eq!(
            effective_statement_timeout(&cfg, &HashMap::new()),
            Ok(Some(Duration::from_millis(250)))
        );

        // startup 参数优先，包括 0（禁用）
        let mut params = HashMap::new();
        params.insert("statement_timeout".to_string(), "20".to_string());
        assert_eq!(
            effective_statement_timeout(&cfg, &params),
            Ok(Some(Duration::from_millis(20)))
        );
        params.insert("statement_timeout".to_string(), "0".to_string());
        assert_eq!(effective_statement_timeout(&cfg, &params), Ok(None));
    }
}
