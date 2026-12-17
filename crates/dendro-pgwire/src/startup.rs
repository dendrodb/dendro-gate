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

use crate::codec::{BeMessage, PgStream, StartupPacket};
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
// 保持 `Result<_, ()>`：调用方只关心「合法/非法」，返回值无需携带细节。
#[allow(clippy::result_unit_err)]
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

                // 认证（对齐 PG：trust / password / md5 / scram-sha-256 /
                // cert mTLS / SASL OAUTHBEARER）
                let database = params.get("database").map(String::as_str);
                if !authenticate(pg, cfg, &user, database)? {
                    return Ok(None);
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

/// Perform the configured PostgreSQL authentication exchange.
/// Returns `Ok(true)` on success; `Ok(false)` means a FATAL response was sent
/// and the connection must be closed.
fn authenticate(
    pg: &mut PgStream,
    cfg: &PgConfig,
    user: &str,
    database: Option<&str>,
) -> io::Result<bool> {
    let method = cfg.auth_method.unwrap_or_else(|| {
        if cfg.authenticator.is_some() || cfg.password.is_some() {
            crate::PgAuthMethod::Cleartext
        } else if cfg.password_store.is_some() {
            crate::PgAuthMethod::ScramSha256
        } else if cfg.oauth_validator.is_some() {
            crate::PgAuthMethod::OAuth
        } else {
            crate::PgAuthMethod::Trust
        }
    });
    match method {
        crate::PgAuthMethod::Trust => Ok(true),
        crate::PgAuthMethod::Cleartext => {
            pg.send(&BeMessage::AuthenticationCleartextPassword);
            pg.flush()?;
            let payload = match read_p_auth(pg)? {
                Some(payload) => payload,
                None => return Ok(false),
            };
            let password = match trim_nul_utf8(&payload) {
                Some(pw) => pw,
                None => {
                    return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "invalid PasswordMessage");
                }
            };
            let ok = if let Some(auth) = &cfg.authenticator {
                auth.verify(user, database, password)
            } else {
                cfg.password.as_deref() == Some(password)
            };
            if ok {
                Ok(true)
            } else {
                fatal_auth(
                    pg,
                    codes::INVALID_PASSWORD,
                    &format!("password authentication failed for user \"{user}\""),
                )
            }
        }
        crate::PgAuthMethod::Md5 => auth_md5(pg, cfg, user, database),
        crate::PgAuthMethod::ScramSha256 => auth_scram(pg, cfg, user, database),
        crate::PgAuthMethod::Cert => auth_cert(pg, cfg, user),
        crate::PgAuthMethod::OAuth => auth_oauth(pg, cfg, user, database),
    }
}

fn fatal_auth(pg: &mut PgStream, code: &'static str, message: &str) -> io::Result<bool> {
    pg.send(&error::fatal_response(code, message));
    pg.flush()?;
    Ok(false)
}

fn trim_nul_utf8(bytes: &[u8]) -> Option<&str> {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).ok()
}

/// Read a frontend PasswordMessage ('p') payload; sends protocol fatal and
/// returns None on protocol violation/EOF.
fn read_p_auth(pg: &mut PgStream) -> io::Result<Option<Vec<u8>>> {
    match pg.read_raw_message()? {
        Some((b'p', body)) => Ok(Some(body)),
        Some(_) => {
            pg.send(&error::fatal_response(
                codes::PROTOCOL_VIOLATION,
                "expected PasswordMessage ('p')",
            ));
            pg.flush()?;
            Ok(None)
        }
        None => Ok(None),
    }
}

fn lookup_password(cfg: &PgConfig, user: &str, database: Option<&str>) -> Option<String> {
    if let Some(store) = &cfg.password_store {
        store.password_for(user, database)
    } else {
        cfg.password.clone()
    }
}

fn auth_md5(
    pg: &mut PgStream,
    cfg: &PgConfig,
    user: &str,
    database: Option<&str>,
) -> io::Result<bool> {
    let Some(password) = lookup_password(cfg, user, database) else {
        return fatal_auth(
            pg,
            codes::INVALID_PASSWORD,
            &format!("password authentication failed for user \"{user}\""),
        );
    };
    let salt_vec = crate::client::random_bytes(4)
        .map_err(|e| io::Error::other(e.message))?;
    let salt = [salt_vec[0], salt_vec[1], salt_vec[2], salt_vec[3]];
    pg.send(&BeMessage::AuthenticationMd5Password(salt));
    pg.flush()?;
    let Some(payload) = read_p_auth(pg)? else {
        return Ok(false);
    };
    let Some(token) = trim_nul_utf8(&payload) else {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "invalid PasswordMessage");
    };
    let mut inner = crate::client::md5_hex(format!("{password}{user}").as_bytes()).into_bytes();
    inner.extend_from_slice(&salt);
    let expected = format!("md5{}", crate::client::md5_hex(&inner));
    if token == expected {
        Ok(true)
    } else {
        fatal_auth(
            pg,
            codes::INVALID_PASSWORD,
            &format!("password authentication failed for user \"{user}\""),
        )
    }
}

fn parse_scram_attrs(input: &str) -> HashMap<&str, &str> {
    input
        .split(',')
        .filter_map(|part| part.split_once('='))
        .collect()
}

fn auth_scram(
    pg: &mut PgStream,
    cfg: &PgConfig,
    user: &str,
    database: Option<&str>,
) -> io::Result<bool> {
        let Some(password) = lookup_password(cfg, user, database) else {
        return fatal_auth(
            pg,
            codes::INVALID_PASSWORD,
            &format!("password authentication failed for user \"{user}\""),
        );
    };
    pg.send(&BeMessage::AuthenticationSasl(vec!["SCRAM-SHA-256".into()]));
    pg.flush()?;
    let Some(initial_payload) = read_p_auth(pg)? else {
        return Ok(false);
    };
    let Some((mechanism, initial_data)) = parse_sasl_initial(&initial_payload) else {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "malformed SASLInitialResponse");
    };
    if mechanism != "SCRAM-SHA-256" {
        return fatal_auth(
            pg,
            codes::PROTOCOL_VIOLATION,
            "client selected an invalid SASL authentication mechanism",
        );
    }
    let Ok(client_first) = std::str::from_utf8(&initial_data) else {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "malformed SCRAM client-first-message");
    };
    let mut parts = client_first.splitn(3, ',');
    let gs2_flag = parts.next().unwrap_or("");
    let _authzid = parts.next().unwrap_or("");
    let client_first_bare = parts.next().unwrap_or("");
    if !(gs2_flag == "n" || gs2_flag == "y") || client_first_bare.is_empty() {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "malformed SCRAM client-first-message");
    }
    let attrs = parse_scram_attrs(client_first_bare);
    let client_nonce = attrs.get("r").copied().unwrap_or("").to_string();
    if client_nonce.is_empty() {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "SCRAM client-first-message missing nonce");
    }
    let server_nonce_bytes = crate::client::random_bytes(18)
        .map_err(|e| io::Error::other(e.message))?;
    let server_nonce = crate::client::b64_encode(&server_nonce_bytes);
    let combined_nonce = format!("{client_nonce}{server_nonce}");
    let salt = crate::client::random_bytes(16)
        .map_err(|e| io::Error::other(e.message))?;
    let iterations: u32 = 4096;
    let server_first = format!(
        "r={combined_nonce},s={},i={iterations}",
        crate::client::b64_encode(&salt)
    );
    pg.send(&BeMessage::AuthenticationSaslContinue(
        server_first.as_bytes().to_vec(),
    ));
    pg.flush()?;
    let Some(final_payload) = read_p_auth(pg)? else {
        return Ok(false);
    };
    let Ok(client_final) = std::str::from_utf8(&final_payload) else {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "malformed SCRAM client-final-message");
    };
    let Some(proof_pos) = client_final.rfind(",p=") else {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "SCRAM client-final-message missing proof");
    };
    let client_final_without_proof = &client_final[..proof_pos];
    let final_attrs = parse_scram_attrs(client_final);
    if final_attrs.get("r").copied() != Some(combined_nonce.as_str()) {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "SCRAM nonce mismatch");
    }
    let Some(proof_b64) = final_attrs.get("p") else {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "SCRAM proof missing");
    };
    let Ok(proof) = crate::client::b64_decode(proof_b64) else {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "SCRAM proof is not valid base64");
    };
    if proof.len() != 32 {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "SCRAM proof has invalid length");
    }
    let iterations_nz = std::num::NonZeroU32::new(iterations).unwrap();
    let mut salted = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        iterations_nz,
        &salt,
        password.as_bytes(),
        &mut salted,
    );
    let client_key = crate::client::hmac_sha256(&salted, b"Client Key");
    let stored_key = crate::client::sha256(&client_key);
    let auth_message = format!(
        "{client_first_bare},{server_first},{client_final_without_proof}"
    );
    let client_signature =
        crate::client::hmac_sha256(&stored_key, auth_message.as_bytes());
    let mut recovered = [0u8; 32];
    for i in 0..32 {
        recovered[i] = proof[i] ^ client_signature[i];
    }
    if crate::client::sha256(&recovered) != stored_key {
        return fatal_auth(
            pg,
            codes::INVALID_PASSWORD,
            &format!("password authentication failed for user \"{user}\""),
        );
    }
    let server_key = crate::client::hmac_sha256(&salted, b"Server Key");
    let server_signature =
        crate::client::hmac_sha256(&server_key, auth_message.as_bytes());
    let final_msg = format!("v={}", crate::client::b64_encode(&server_signature));
    pg.send(&BeMessage::AuthenticationSaslFinal(final_msg.into_bytes()));
    pg.flush()?;
    Ok(true)
}

fn parse_sasl_initial(payload: &[u8]) -> Option<(String, Vec<u8>)> {
    let nul = payload.iter().position(|b| *b == 0)?;
    let mechanism = std::str::from_utf8(&payload[..nul]).ok()?.to_string();
    let rest = &payload[nul + 1..];
    if rest.len() < 4 {
        return Some((mechanism, Vec::new()));
    }
    let len = i32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
    if len < 0 {
        return Some((mechanism, Vec::new()));
    }
    let data = rest.get(4..4 + len as usize)?.to_vec();
    Some((mechanism, data))
}

fn auth_cert(pg: &mut PgStream, cfg: &PgConfig, user: &str) -> io::Result<bool> {
    let Some(der) = pg.peer_certificate_der() else {
        return fatal_auth(
            pg,
            codes::INVALID_AUTHORIZATION,
            &format!("client certificate authentication failed for user \"{user}\""),
        );
    };
    let Some(cn) = crate::cert::common_name(&der) else {
        return fatal_auth(
            pg,
            codes::INVALID_AUTHORIZATION,
            &format!("client certificate has no common name for user \"{user}\""),
        );
    };
    let mapped = cfg.cert_user_map.get(&cn).cloned().unwrap_or(cn);
    if mapped.eq_ignore_ascii_case(user) {
        Ok(true)
    } else {
        fatal_auth(
            pg,
            codes::INVALID_AUTHORIZATION,
            &format!(
                "certificate authentication failed for user \"{user}\": certificate common name mismatch"
            ),
        )
    }
}

fn auth_oauth(
    pg: &mut PgStream,
    cfg: &PgConfig,
    user: &str,
    database: Option<&str>,
) -> io::Result<bool> {
    let Some(validator) = &cfg.oauth_validator else {
        return fatal_auth(
            pg,
            codes::INVALID_PASSWORD,
            &format!("OAuth bearer authentication failed for user \"{user}\""),
        );
    };
    pg.send(&BeMessage::AuthenticationSasl(vec!["OAUTHBEARER".into()]));
    pg.flush()?;
    let Some(initial_payload) = read_p_auth(pg)? else {
        return Ok(false);
    };
    let Some((mechanism, mut data)) = parse_sasl_initial(&initial_payload) else {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "malformed SASLInitialResponse");
    };
    if mechanism != "OAUTHBEARER" {
        return fatal_auth(
            pg,
            codes::PROTOCOL_VIOLATION,
            "client selected an invalid SASL authentication mechanism",
        );
    }
    if data.is_empty() {
        pg.send(&BeMessage::AuthenticationSaslContinue(Vec::new()));
        pg.flush()?;
        let Some(next) = read_p_auth(pg)? else {
            return Ok(false);
        };
        data = next;
    }
    // RFC 7628: gs2-header "," kvsep "auth=Bearer <token>" kvsep kvsep
    let mut pos = 0usize;
    match data.first().copied() {
        Some(b'n') | Some(b'y') => pos += 1,
        Some(b'p') => {
            return fatal_auth(
                pg,
                codes::FEATURE_NOT_SUPPORTED,
                "OAUTHBEARER channel binding is not supported",
            )
        }
        _ => return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "malformed OAUTHBEARER message"),
    }
    if data.get(pos) != Some(&b',') {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "malformed OAUTHBEARER message");
    }
    pos += 1;
    if data.get(pos) != Some(&b',') {
        return fatal_auth(
            pg,
            codes::FEATURE_NOT_SUPPORTED,
            "OAUTHBEARER authorization identity is not supported",
        );
    }
    pos += 1;
    if data.get(pos) != Some(&0x01) {
        return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "malformed OAUTHBEARER message");
    }
    pos += 1;
    let rest = &data[pos..];
    let mut token: Option<String> = None;
    for pair in rest.split(|b| *b == 0x01) {
        if pair.is_empty() {
            continue;
        }
        if let Some(val) = pair.strip_prefix(b"auth=") {
            let Ok(s) = std::str::from_utf8(val) else {
                return fatal_auth(pg, codes::PROTOCOL_VIOLATION, "malformed OAUTHBEARER auth value");
            };
            if s.len() >= 7 && s[..7].eq_ignore_ascii_case("bearer ") {
                token = Some(s[7..].to_string());
            }
        }
    }
    let Some(token) = token else {
        return fatal_auth(
            pg,
            codes::PROTOCOL_VIOLATION,
            "OAUTHBEARER message does not contain a bearer token",
        );
    };
    match validator.validate(&token, user, database) {
        Ok(()) => Ok(true),
        Err(e) => fatal_auth(pg, codes::INVALID_PASSWORD, &e.message),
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
