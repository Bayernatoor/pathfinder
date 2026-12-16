//! Minimal pure-Rust RFC 1928 / RFC 1929 SOCKS5 `CONNECT` dialer for Tor and
//! private proxy tunnels. Always sends hostnames with `ATYP = 0x03` so DNS
//! resolution occurs remotely on the proxy side, never locally.

use std::net::IpAddr;
use std::time::Duration;

use pathfinder_core::BlockchainError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::transport::Socks5Config;

/// Dial `(target_host, target_port)` through a SOCKS5 proxy within `timeout`.
pub(crate) async fn connect_socks5(
    proxy: &Socks5Config,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, BlockchainError> {
    let redacted = proxy.redacted_addr();
    let fut = connect_socks5_inner(proxy, target_host, target_port, &redacted);
    tokio::time::timeout(timeout, fut).await.map_err(|_| {
        BlockchainError::Transport(format!("SOCKS5 connection via {redacted} timed out"))
    })?
}

async fn connect_socks5_inner(
    proxy: &Socks5Config,
    target_host: &str,
    target_port: u16,
    redacted_proxy: &str,
) -> Result<TcpStream, BlockchainError> {
    let (proxy_host, proxy_port, username, password) = proxy.parse_endpoint()?;
    let clean_proxy_host = proxy_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&proxy_host);

    let mut stream = TcpStream::connect((clean_proxy_host, proxy_port))
        .await
        .map_err(|e| {
            BlockchainError::Transport(format!(
                "failed to connect to SOCKS5 proxy {redacted_proxy}: {e}"
            ))
        })?;

    let use_auth = username.is_some() || password.is_some();

    // 1. Method negotiation (RFC 1928 Section 3).
    // When credentials are configured (for example, Tor `IsolateSOCKSAuth` stream isolation),
    // offer ONLY method 0x02 so the proxy cannot silently downgrade to unauthenticated 0x00.
    let greeting: &[u8] = if use_auth {
        &[0x05, 0x01, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream
        .write_all(greeting)
        .await
        .map_err(|e| BlockchainError::Transport(format!("SOCKS5 greeting write failed: {e}")))?;

    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .await
        .map_err(|e| BlockchainError::Transport(format!("SOCKS5 greeting read failed: {e}")))?;

    if method_resp[0] != 0x05 {
        return Err(BlockchainError::Transport(format!(
            "invalid SOCKS5 version byte: 0x{:02x}",
            method_resp[0]
        )));
    }

    match method_resp[1] {
        0x00 if !use_auth => {}
        0x02 if use_auth => {
            // 2. Username/password subnegotiation (RFC 1929).
            let user = username.as_deref().unwrap_or("").as_bytes();
            let pass = password.as_deref().unwrap_or("").as_bytes();
            let user_len = u8::try_from(user.len()).map_err(|_| {
                BlockchainError::AuthFailed("SOCKS5 username exceeds 255 bytes".to_string())
            })?;
            let pass_len = u8::try_from(pass.len()).map_err(|_| {
                BlockchainError::AuthFailed("SOCKS5 password exceeds 255 bytes".to_string())
            })?;
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01);
            auth_req.push(user_len);
            auth_req.extend_from_slice(user);
            auth_req.push(pass_len);
            auth_req.extend_from_slice(pass);
            stream.write_all(&auth_req).await.map_err(|e| {
                BlockchainError::Transport(format!("SOCKS5 auth write failed: {e}"))
            })?;

            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .await
                .map_err(|e| BlockchainError::Transport(format!("SOCKS5 auth read failed: {e}")))?;
            if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
                return Err(BlockchainError::AuthFailed(
                    "SOCKS5 username/password authentication rejected".to_string(),
                ));
            }
        }
        0xff => {
            return Err(BlockchainError::AuthFailed(
                "SOCKS5 proxy rejected all offered auth methods".to_string(),
            ));
        }
        other => {
            return Err(BlockchainError::Transport(format!(
                "unsupported SOCKS5 auth method: 0x{other:02x}"
            )));
        }
    }

    // 3. CONNECT request (RFC 1928 Section 4).
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0

    let clean_host = target_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(target_host);

    match clean_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let host_bytes = clean_host.as_bytes();
            let host_len = u8::try_from(host_bytes.len()).map_err(|_| {
                BlockchainError::Transport("SOCKS5 target hostname exceeds 255 bytes".to_string())
            })?;
            req.push(0x03);
            req.push(host_len);
            req.extend_from_slice(host_bytes);
        }
    }
    req.extend_from_slice(&target_port.to_be_bytes());

    stream
        .write_all(&req)
        .await
        .map_err(|e| BlockchainError::Transport(format!("SOCKS5 CONNECT write failed: {e}")))?;

    // 4. Parse CONNECT reply header + variable-length BND.ADDR + BND.PORT.
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| BlockchainError::Transport(format!("SOCKS5 reply read failed: {e}")))?;

    if head[0] != 0x05 {
        return Err(BlockchainError::Transport(format!(
            "invalid SOCKS5 reply version: 0x{:02x}",
            head[0]
        )));
    }
    if head[1] != 0x00 {
        let reason = match head[1] {
            0x01 => "general SOCKS server failure",
            0x02 => "connection not allowed by ruleset",
            0x03 => "network unreachable",
            0x04 => "host unreachable",
            0x05 => "connection refused",
            0x06 => "TTL expired",
            0x07 => "command not supported",
            0x08 => "address type not supported",
            _ => "unknown SOCKS5 error",
        };
        return Err(BlockchainError::Transport(format!(
            "SOCKS5 CONNECT rejected (0x{:02x}): {reason}",
            head[1]
        )));
    }

    let addr_len = match head[3] {
        0x01 => 4usize,
        0x04 => 16usize,
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await.map_err(|e| {
                BlockchainError::Transport(format!("SOCKS5 domain length read failed: {e}"))
            })?;
            usize::from(len_buf[0])
        }
        other => {
            return Err(BlockchainError::Transport(format!(
                "invalid SOCKS5 reply ATYP: 0x{other:02x}"
            )));
        }
    };

    let mut discard = vec![0u8; addr_len + 2];
    stream
        .read_exact(&mut discard)
        .await
        .map_err(|e| BlockchainError::Transport(format!("SOCKS5 bound addr read failed: {e}")))?;

    Ok(stream)
}
