//! TLS 服务端配置构建（rustls + ring）。
//!
//! 只负责「PEM 证书/私钥 → `rustls::ServerConfig`」，不绑定任何文件布局或
//! 证书轮换策略；上层装配决定从哪里加载、何时重建 `PgConfig`。
//!
//! 当前范围：单向 TLS（服务端证书）。客户端证书（mTLS）、SNI 多证书选择与
//! 热轮换未实现（见 ARCH-TODO SA3）。

use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

// ring 后端在 rustls 0.23 中已标记 deprecated（仅因不支持后量子算法）；
// 本项目刻意避免引入 aws-lc-rs 所要求的 C/汇编构建链，故显式保留 ring。
#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// 从 PEM 字节构建 TLS 服务端配置（证书链 + 私钥）。
///
/// 证书链按文件顺序下发（叶子在前）；私钥支持 PKCS#8 / PKCS#1 / SEC1。
/// 配置里未启用客户端证书验证。
pub fn server_config_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> io::Result<Arc<ServerConfig>> {
    let certs = rustls_pemfile::certs(&mut &cert_pem[..])
        .collect::<Result<Vec<CertificateDer<'static>>, io::Error>>()?;
    if certs.is_empty() {
        return Err(invalid("TLS cert PEM contains no certificates"));
    }
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut &key_pem[..])?
        .ok_or_else(|| invalid("TLS key PEM contains no private key"))?;
    let config = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| invalid(format!("invalid TLS protocol versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| invalid(format!("invalid TLS certificate/key pair: {e}")))?;
    Ok(Arc::new(config))
}

/// 从 PEM 文件路径构建 TLS 服务端配置（[`server_config_from_pem`] 的文件版）。
pub fn server_config_from_pem_files(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
) -> io::Result<Arc<ServerConfig>> {
    let cert_path = cert_path.as_ref();
    let key_path = key_path.as_ref();
    let cert_pem = fs::read(cert_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("read TLS cert {}: {e}", cert_path.display()),
        )
    })?;
    let key_pem = fs::read(key_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("read TLS key {}: {e}", key_path.display()),
        )
    })?;
    server_config_from_pem(&cert_pem, &key_pem)
}

/// 从 PEM 根证书构建 TLS 客户端配置（用于连接启用 TLS 的上游数据库）。
pub fn client_config_from_pem(ca_pem: &[u8]) -> io::Result<Arc<rustls::ClientConfig>> {
    let certs = rustls_pemfile::certs(&mut &ca_pem[..])
        .collect::<Result<Vec<CertificateDer<'static>>, io::Error>>()?;
    if certs.is_empty() {
        return Err(invalid("TLS CA PEM contains no certificates"));
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| invalid(format!("invalid TLS CA certificate: {e}")))?;
    }
    let config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| invalid(format!("invalid TLS protocol versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// 从 PEM 文件路径构建 TLS 客户端配置。
pub fn client_config_from_pem_files(ca_path: impl AsRef<Path>) -> io::Result<Arc<rustls::ClientConfig>> {
    let ca_path = ca_path.as_ref();
    let ca_pem = fs::read(ca_path).map_err(|e| {
        io::Error::new(e.kind(), format!("read TLS CA {}: {e}", ca_path.display()))
    })?;
    client_config_from_pem(&ca_pem)
}

/// 从 PEM 字节构建要求客户端证书的 mTLS 服务端配置（PG `cert` 认证用）。
/// `client_ca_pem` 为受信任客户端 CA 根证书。
pub fn server_config_from_pem_mtls(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> io::Result<Arc<ServerConfig>> {
    let certs = rustls_pemfile::certs(&mut &cert_pem[..])
        .collect::<Result<Vec<CertificateDer<'static>>, io::Error>>()?;
    if certs.is_empty() {
        return Err(invalid("TLS cert PEM contains no certificates"));
    }
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut &key_pem[..])?
        .ok_or_else(|| invalid("TLS key PEM contains no private key"))?;
    let client_certs = rustls_pemfile::certs(&mut &client_ca_pem[..])
        .collect::<Result<Vec<CertificateDer<'static>>, io::Error>>()?;
    if client_certs.is_empty() {
        return Err(invalid("TLS client CA PEM contains no certificates"));
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in client_certs {
        roots
            .add(cert)
            .map_err(|e| invalid(format!("invalid client CA certificate: {e}")))?;
    }
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crypto_provider())
            .build()
            .map_err(|e| invalid(format!("invalid client cert verifier config: {e}")))?;
    let config = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| invalid(format!("invalid TLS protocol versions: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| invalid(format!("invalid TLS certificate/key pair: {e}")))?;
    Ok(Arc::new(config))
}

/// 从 PEM 文件路径构建 mTLS 服务端配置。
pub fn server_config_from_pem_mtls_files(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
    client_ca_path: impl AsRef<Path>,
) -> io::Result<Arc<ServerConfig>> {
    let cert_pem = fs::read(cert_path.as_ref()).map_err(|e| invalid(format!("read TLS cert: {e}")))?;
    let key_pem = fs::read(key_path.as_ref()).map_err(|e| invalid(format!("read TLS key: {e}")))?;
    let client_ca_pem =
        fs::read(client_ca_path.as_ref()).map_err(|e| invalid(format!("read TLS client CA: {e}")))?;
    server_config_from_pem_mtls(&cert_pem, &key_pem, &client_ca_pem)
}

/// 从 PEM 字节构建 TLS 客户端配置并启用 mTLS 客户端证书。
pub fn client_config_from_pem_with_client_cert(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> io::Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut &ca_pem[..]) {
        roots
            .add(cert?)
            .map_err(|e| invalid(format!("invalid TLS CA certificate: {e}")))?;
    }
    if roots.is_empty() {
        return Err(invalid("TLS CA PEM contains no certificates"));
    }
    let certs = rustls_pemfile::certs(&mut &cert_pem[..])
        .collect::<Result<Vec<CertificateDer<'static>>, io::Error>>()?;
    if certs.is_empty() {
        return Err(invalid("TLS client cert PEM contains no certificates"));
    }
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut &key_pem[..])?
        .ok_or_else(|| invalid("TLS client key PEM contains no private key"))?;
    let config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| invalid(format!("invalid TLS protocol versions: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| invalid(format!("invalid client cert/key: {e}")))?;
    Ok(Arc::new(config))
}
