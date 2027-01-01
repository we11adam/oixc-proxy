use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::gateway::{
    CLASH_PROVIDER_PATH, GatewayManager, HEALTH_PATH, PROVIDER_PATH, STATUS_PATH,
};

const MAX_CONNECTIONS: usize = 64;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn serve(listener: TcpListener, manager: Arc<GatewayManager>) -> Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let connection = crate::accept::accept(&listener, "nodelist HTTP")
            .await
            .context("accept nodelist HTTP connection")?;
        let permit = slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow::anyhow!("nodelist HTTP connection limiter is closed"))?;
        let manager = manager.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = serve_connection(connection, manager).await;
        });
    }
}

async fn serve_connection(connection: TcpStream, manager: Arc<GatewayManager>) -> Result<()> {
    let peer = connection.peer_addr()?.ip();
    serve_http(connection, manager, peer).await
}

fn basic_digest(request: &[u8]) -> Option<[u8; 32]> {
    use base64::Engine;
    use sha2::Digest;
    let mut headers = request
        .split(|b| *b == b'\n')
        .skip(1)
        .take_while(|line| *line != b"\r")
        .filter_map(|line| std::str::from_utf8(line).ok()?.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"));
    let (_, value) = headers.next()?;
    let (scheme, payload) = value.trim().split_once(' ')?;
    if headers.next().is_some() || !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(payload.trim())
        .ok()?;
    Some(sha2::Sha256::digest(decoded).into())
}

async fn unauthorized(connection: &mut (impl AsyncWrite + Unpin), head: bool) -> Result<()> {
    write_response(
        connection,
        401,
        "Unauthorized",
        &[
            (
                "WWW-Authenticate",
                r#"Basic realm="oixc-proxy", charset="UTF-8""#,
            ),
            ("Cache-Control", "no-store"),
        ],
        b"authentication required\n",
        head,
    )
    .await
}

async fn serve_http(
    mut connection: impl AsyncRead + AsyncWrite + Unpin,
    manager: Arc<GatewayManager>,
    peer: IpAddr,
) -> Result<()> {
    let request = timeout(Duration::from_secs(5), read_headers(&mut connection))
        .await
        .map_err(|_| anyhow::anyhow!("nodelist HTTP header timed out"))??;
    let first_line = request
        .split(|byte| *byte == b'\n')
        .next()
        .ok_or_else(|| anyhow::anyhow!("invalid HTTP request"))?;
    let first_line = String::from_utf8_lossy(first_line);
    let mut fields = first_line.trim_end_matches('\r').split_whitespace();
    let method = fields.next().unwrap_or("");
    let target = fields.next().unwrap_or("");
    let (path, query) = split_target(target);
    if fields.next().is_none() {
        return write_response(
            &mut connection,
            400,
            "Bad Request",
            &[],
            b"bad request\n",
            method == "HEAD",
        )
        .await;
    }

    let auth = basic_digest(&request);
    if path != HEALTH_PATH && !manager.authorized(peer, auth.as_ref()).await {
        return unauthorized(&mut connection, method == "HEAD").await;
    }
    match path {
        STATUS_PATH => {
            if method != "GET" && method != "HEAD" {
                return write_response(
                    &mut connection,
                    405,
                    "Method Not Allowed",
                    &[("Allow", "GET, HEAD")],
                    b"method not allowed\n",
                    method == "HEAD",
                )
                .await;
            }
            let body = serde_json::to_vec(&manager.status().await)?;
            if !manager.authorized(peer, auth.as_ref()).await {
                return unauthorized(&mut connection, method == "HEAD").await;
            }
            write_response(
                &mut connection,
                200,
                "OK",
                &[
                    ("Content-Type", "application/json"),
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                &body,
                method == "HEAD",
            )
            .await
        }
        HEALTH_PATH => {
            if method != "GET" && method != "HEAD" {
                write_response(
                    &mut connection,
                    405,
                    "Method Not Allowed",
                    &[("Allow", "GET, HEAD")],
                    b"method not allowed\n",
                    method == "HEAD",
                )
                .await
            } else {
                write_response(&mut connection, 204, "No Content", &[], &[], true).await
            }
        }
        PROVIDER_PATH | CLASH_PROVIDER_PATH => {
            if method != "GET" && method != "HEAD" {
                return write_response(
                    &mut connection,
                    405,
                    "Method Not Allowed",
                    &[("Allow", "GET, HEAD")],
                    b"method not allowed\n",
                    method == "HEAD",
                )
                .await;
            }
            let include_all = query_flag(query, "all");
            let socks = !query_flag(query, "http");
            let raw = path == PROVIDER_PATH && query_flag(query, "raw");
            if query_flag(query, "refresh") {
                // Refuse forbidden raw requests before any remote API work.
                if raw && matches!(manager.raw_provider_allowed(peer).await, Ok(false)) {
                    return write_response(
                        &mut connection,
                        403,
                        "Forbidden",
                        &[("Cache-Control", "no-store")],
                        b"raw provider requires a loopback peer\n",
                        method == "HEAD",
                    )
                    .await;
                }
                if manager.refresh_provider().await.is_err() {
                    return write_response(
                        &mut connection,
                        503,
                        "Service Unavailable",
                        &[("Cache-Control", "no-store")],
                        b"remote refresh failed or unavailable; previous catalog retained\n",
                        method == "HEAD",
                    )
                    .await;
                }
            }
            let (provider, content_type) = if path == CLASH_PROVIDER_PATH {
                (
                    manager.clash_provider(include_all, socks).await,
                    "text/yaml; charset=utf-8",
                )
            } else if raw {
                let provider = match manager.raw_provider(include_all, peer).await {
                    Ok(Some(document)) => Ok(document),
                    Ok(None) => {
                        return write_response(
                            &mut connection,
                            403,
                            "Forbidden",
                            &[("Cache-Control", "no-store")],
                            b"raw provider requires a loopback peer\n",
                            method == "HEAD",
                        )
                        .await;
                    }
                    Err(error) => Err(error),
                };
                (provider, "text/plain; charset=utf-8")
            } else {
                (
                    manager.provider(include_all, socks).await,
                    "text/plain; charset=utf-8",
                )
            };
            match provider {
                Ok(provider) => {
                    let subscription = if path == CLASH_PROVIDER_PATH {
                        manager.subscription_header().await
                    } else {
                        None
                    };
                    if !manager.authorized(peer, auth.as_ref()).await {
                        return unauthorized(&mut connection, method == "HEAD").await;
                    }
                    let mut headers = vec![
                        ("Content-Type", content_type),
                        ("Cache-Control", "no-store"),
                        ("X-Content-Type-Options", "nosniff"),
                    ];
                    if let Some(value) = subscription.as_deref() {
                        headers.push(("Subscription-Userinfo", value));
                    }
                    write_response(
                        &mut connection,
                        200,
                        "OK",
                        &headers,
                        &provider,
                        method == "HEAD",
                    )
                    .await
                }
                Err(_) => {
                    write_response(
                        &mut connection,
                        503,
                        "Service Unavailable",
                        if raw {
                            &[("Cache-Control", "no-store")]
                        } else {
                            &[]
                        },
                        b"gateway unavailable\n",
                        method == "HEAD",
                    )
                    .await
                }
            }
        }
        _ => {
            write_response(
                &mut connection,
                404,
                "Not Found",
                &[("Content-Type", "text/plain; charset=utf-8")],
                b"404 page not found\n",
                method == "HEAD",
            )
            .await
        }
    }
}

fn split_target(target: &str) -> (&str, &str) {
    target.split_once('?').unwrap_or((target, ""))
}

fn query_flag(query: &str, name: &str) -> bool {
    query
        .split('&')
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            (key == name).then_some(value)
        })
        .next_back()
        == Some("1")
}

async fn read_headers(connection: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let mut request = Vec::with_capacity(1024);
    let mut buffer = [0u8; 1024];
    loop {
        let read = connection.read(&mut buffer).await?;
        if read == 0 {
            bail!("unexpected EOF in HTTP request");
        }
        request.extend_from_slice(&buffer[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(request);
        }
        if request.len() > 8 << 10 {
            bail!("HTTP request headers are too large");
        }
    }
}

async fn write_response(
    connection: &mut (impl AsyncWrite + Unpin),
    status: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    head: bool,
) -> Result<()> {
    let mut response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        response.push_str(name);
        response.push_str(": ");
        response.push_str(value);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    timeout(WRITE_TIMEOUT, async {
        connection.write_all(response.as_bytes()).await?;
        if !head {
            connection.write_all(body).await?;
        }
        connection.shutdown().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("nodelist HTTP response timed out"))??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lan_auth_precedes_refresh_and_keeps_loopback_access() {
        let mut gateway = GatewayManager::raw_provider_for_test(true);
        let cfg = crate::config::proxy_config_from_bytes(
            b"token=test\nlan-auth-username=user\nlan-auth-password=pass\n",
        )
        .unwrap();
        gateway.set_test_auth(cfg.runtime.lan_auth);
        let manager = Arc::new(gateway);
        for path in [
            STATUS_PATH,
            PROVIDER_PATH,
            CLASH_PROVIDER_PATH,
            "/surge-proxies.conf?raw=1&refresh=1",
        ] {
            let response = request_from_peer(manager.clone(), "GET", path, "192.0.2.1").await;
            assert!(response.starts_with("HTTP/1.1 401"));
            assert!(response.contains("WWW-Authenticate: Basic"));
        }
        assert!(
            request_for_test(manager.clone(), "GET", STATUS_PATH)
                .await
                .starts_with("HTTP/1.1 200")
        );
        let digest = basic_digest(b"GET / HTTP/1.1\r\nauthorization: Basic dXNlcjpwYXNz\r\n\r\n");
        assert!(
            manager
                .authorized("192.0.2.1".parse().unwrap(), digest.as_ref())
                .await
        );
        assert!(basic_digest(b"GET / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n").is_none());
        assert!(
            crate::config::proxy_config_from_bytes(b"token=test\nlan-auth-username=user\n")
                .is_err()
        );
    }

    async fn request_for_test(manager: Arc<GatewayManager>, method: &str, path: &str) -> String {
        request_from_peer(manager, method, path, "127.0.0.1").await
    }

    async fn request_from_peer(
        manager: Arc<GatewayManager>,
        method: &str,
        path: &str,
        peer: &str,
    ) -> String {
        let (mut client, server) = tokio::io::duplex(65536);
        let task = tokio::spawn(serve_http(server, manager, peer.parse().unwrap()));
        client
            .write_all(format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).await.unwrap();
        task.await.unwrap().unwrap();
        String::from_utf8(bytes).unwrap()
    }

    #[tokio::test]
    async fn refresh_waits_for_service_and_preserves_provider_flags() {
        for (path, expected) in [
            ("/surge-proxies.conf?refresh=1", "Mock Fusion 01 = socks5,"),
            (
                "/surge-proxies.conf?refresh=1&all=1&http=1",
                "Mock Extra 02 = http,",
            ),
            (
                "/surge-proxies.conf?refresh=1&all=1&raw=1",
                "Mock Extra 02 = snell,",
            ),
            ("/clash-proxies.yaml?refresh=1&all=1", "type: socks5"),
            ("/clash-proxies.yaml?refresh=1&http=1", "type: http"),
        ] {
            let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
            let manager =
                Arc::new(GatewayManager::provider_for_test().with_provider_refresh(sender));
            let request = tokio::spawn(request_for_test(manager, "GET", path));
            let pending = receiver.recv().await.unwrap();
            assert!(matches!(
                pending.command,
                crate::control::Command::RefreshProvider
            ));
            assert!(
                !request.is_finished(),
                "must not return the cached provider yet"
            );
            pending
                .reply
                .send(crate::control::Response::success(
                    "cache persisted",
                    serde_json::Value::Null,
                ))
                .unwrap();
            let response = request.await.unwrap();
            assert!(response.starts_with("HTTP/1.1 200"));
            assert!(response.contains(expected));
        }
    }

    #[tokio::test]
    async fn failed_refresh_never_returns_stale_nodes_but_ordinary_requests_still_work() {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        let manager = Arc::new(GatewayManager::provider_for_test().with_provider_refresh(sender));
        for method in ["GET", "HEAD"] {
            for path in [
                "/surge-proxies.conf?refresh=1&all=1",
                "/surge-proxies.conf?refresh=1&all=1&raw=1",
                "/clash-proxies.yaml?refresh=1&all=1",
            ] {
                let task = tokio::spawn(request_for_test(manager.clone(), method, path));
                receiver
                    .recv()
                    .await
                    .unwrap()
                    .reply
                    .send(crate::control::Response::failure(
                        "private API error",
                        crate::diagnostics::ErrorKind::Forbidden,
                    ))
                    .unwrap();
                let response = task.await.unwrap();
                assert!(response.starts_with("HTTP/1.1 503"));
                assert!(response.contains("Cache-Control: no-store"));
                for private in [
                    "Mock Fusion",
                    "Mock Extra",
                    "mock-secret",
                    "private API error",
                ] {
                    assert!(!response.contains(private));
                }
                if method == "HEAD" {
                    assert!(response.ends_with("\r\n\r\n"));
                }
            }
        }
        let cached = request_for_test(manager, "GET", "/surge-proxies.conf?all=1").await;
        assert!(cached.starts_with("HTTP/1.1 200"));
        assert!(cached.contains("Mock Extra 02 = socks5,"));
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn refresh_is_bounded_and_checks_raw_access_before_remote_work() {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        let manager = Arc::new(GatewayManager::provider_for_test().with_provider_refresh(sender));
        let forbidden = request_from_peer(
            manager.clone(),
            "GET",
            "/surge-proxies.conf?refresh=1&raw=1",
            "192.0.2.1",
        )
        .await;
        assert!(forbidden.starts_with("HTTP/1.1 403"));
        assert!(receiver.try_recv().is_err());
        for (method, path) in [
            ("POST", "/surge-proxies.conf?refresh=1"),
            ("GET", "/healthz?refresh=1"),
            ("GET", "/surge-proxies.conf?refresh=true"),
            ("GET", "/surge-proxies.conf?refresh=1&refresh=0"),
        ] {
            request_for_test(manager.clone(), method, path).await;
            assert!(receiver.try_recv().is_err());
        }
        let first = tokio::spawn(request_for_test(
            manager.clone(),
            "HEAD",
            "/surge-proxies.conf?refresh=1",
        ));
        let pending = receiver.recv().await.unwrap();
        let busy = request_for_test(manager.clone(), "GET", "/surge-proxies.conf?refresh=1").await;
        assert!(busy.starts_with("HTTP/1.1 503"));
        assert!(receiver.try_recv().is_err());
        assert!(
            request_for_test(manager.clone(), "GET", "/surge-proxies.conf")
                .await
                .starts_with("HTTP/1.1 200")
        );
        pending
            .reply
            .send(crate::control::Response::success(
                "ok",
                serde_json::Value::Null,
            ))
            .unwrap();
        let head = first.await.unwrap();
        assert!(head.starts_with("HTTP/1.1 200"));
        assert!(head.ends_with("\r\n\r\n"));
        drop(receiver);
        assert!(
            request_for_test(manager, "GET", "/surge-proxies.conf?refresh=1")
                .await
                .starts_with("HTTP/1.1 503")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_refresh_times_out_without_returning_cached_nodes() {
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let manager = Arc::new(GatewayManager::provider_for_test().with_provider_refresh(sender));
        let response = request_for_test(manager, "GET", "/surge-proxies.conf?refresh=1").await;
        assert!(response.starts_with("HTTP/1.1 503"));
        assert!(!response.contains("Mock Fusion"));
    }

    #[tokio::test]
    async fn raw_export_guard_uses_peer_not_forwarded_headers_and_allows_explicit_opt_in() {
        let manager = Arc::new(GatewayManager::provider_for_test());
        for peer in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            let response =
                request_from_peer(manager.clone(), "GET", "/surge-proxies.conf?raw=1", peer).await;
            assert!(response.starts_with("HTTP/1.1 200"));
            assert!(response.contains("Cache-Control: no-store"));
            assert!(response.contains(" = snell, node.example.test, 443, psk=mock-secret,"));
        }
        for peer in ["192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"] {
            for method in ["GET", "HEAD"] {
                let response =
                    request_from_peer(manager.clone(), method, "/surge-proxies.conf?raw=1", peer)
                        .await;
                assert!(response.starts_with("HTTP/1.1 403"));
                assert!(response.contains("Cache-Control: no-store"));
                assert!(!response.contains("mock-secret"));
                assert!(!response.contains("node.example.test"));
                if method == "HEAD" {
                    assert!(response.ends_with("\r\n\r\n"));
                }
            }
            let permitted = Arc::new(GatewayManager::raw_provider_for_test(true));
            assert!(
                request_from_peer(permitted, "GET", "/surge-proxies.conf?raw=1", peer)
                    .await
                    .starts_with("HTTP/1.1 200")
            );
        }
        let (mut client, server) = tokio::io::duplex(65536);
        let task = tokio::spawn(serve_http(server, manager, "192.0.2.1".parse().unwrap()));
        client.write_all(b"GET /surge-proxies.conf?raw=1 HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 127.0.0.1\r\nForwarded: for=127.0.0.1\r\n\r\n").await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        task.await.unwrap().unwrap();
        assert!(response.starts_with("HTTP/1.1 403"));
    }

    #[tokio::test]
    async fn raw_combines_all_ignores_proxy_protocol_flags_and_head_omits_secrets() {
        let manager = Arc::new(GatewayManager::provider_for_test());
        let filtered = request_for_test(manager.clone(), "GET", "/surge-proxies.conf?raw=1").await;
        for flags in ["socks=1", "http=1", "http=1&socks=1"] {
            assert_eq!(
                filtered,
                request_for_test(
                    manager.clone(),
                    "GET",
                    &format!("/surge-proxies.conf?raw=1&{flags}")
                )
                .await
            );
        }
        let all = request_for_test(manager.clone(), "GET", "/surge-proxies.conf?raw=1&all=1").await;
        assert!(filtered.contains("Mock Fusion 01 = snell,"));
        assert!(!filtered.contains("Mock Extra 02"));
        assert!(all.contains("Mock Extra 02 = snell,"));
        assert_eq!(
            all,
            request_for_test(
                manager.clone(),
                "GET",
                "/surge-proxies.conf?all=1&raw=1&http=1&socks=1"
            )
            .await
        );
        let head =
            request_for_test(manager.clone(), "HEAD", "/surge-proxies.conf?raw=1&all=1").await;
        assert_eq!(
            head,
            format!("{}\r\n\r\n", all.split_once("\r\n\r\n").unwrap().0)
        );
        assert!(
            request_for_test(manager.clone(), "POST", "/surge-proxies.conf?raw=1")
                .await
                .starts_with("HTTP/1.1 405")
        );
        manager.close().await;
        let unavailable = request_for_test(manager, "GET", "/surge-proxies.conf?raw=1").await;
        assert!(unavailable.starts_with("HTTP/1.1 503"));
        assert!(unavailable.contains("Cache-Control: no-store"));
    }

    #[tokio::test]
    async fn raw_mixed_anytls_profiles_obey_filter_head_access_and_refresh_contracts() {
        let mut anytls = crate::raw_provider::test_proxy("Mock AnyTLS Fusion");
        anytls.proxy_type = "anytls".into();
        anytls.version = 0;
        anytls.identity = false;
        anytls.obfs = crate::nodes::ObfsOptions {
            sni: "origin.example.test".into(),
            ..Default::default()
        };
        let mut cdn = anytls.clone();
        cdn.name = "Mock CDN Extra".into();
        cdn.server = "cdn.example.test".into();
        cdn.anytls = Some(crate::nodes::AnyTlsOptions {
            websocket_path: Some("/carrier?route=1".into()),
            uses_cdn: true,
            udp: true,
        });
        let proxies = [
            crate::raw_provider::test_proxy("Mock Snell Fusion"),
            anytls,
            cdn,
        ];
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        let manager = Arc::new(
            GatewayManager::raw_proxies_for_test(&proxies, 2, false).with_provider_refresh(sender),
        );
        let filtered = request_for_test(manager.clone(), "GET", "/surge-proxies.conf?raw=1").await;
        assert!(filtered.contains("Mock Snell Fusion = snell,"));
        assert!(filtered.contains("Mock AnyTLS Fusion = anytls,"));
        assert!(!filtered.contains("Mock CDN Extra"));
        let all = request_for_test(manager.clone(), "GET", "/surge-proxies.conf?raw=1&all=1").await;
        assert!(all.contains("Mock CDN Extra = anytls, cdn.example.test, 443, password=mock-secret, sni=origin.example.test, obfs=wss-tls, obfs-host=cdn.example.test, obfs-uri=/carrier?route=1,"));
        assert!(all.contains("Cache-Control: no-store"));
        let head =
            request_for_test(manager.clone(), "HEAD", "/surge-proxies.conf?raw=1&all=1").await;
        assert_eq!(
            head,
            format!("{}\r\n\r\n", all.split_once("\r\n\r\n").unwrap().0)
        );
        assert!(!head.contains("mock-secret"));
        let denied = request_from_peer(
            manager.clone(),
            "GET",
            "/surge-proxies.conf?raw=1&all=1",
            "192.0.2.1",
        )
        .await;
        assert!(denied.starts_with("HTTP/1.1 403"));
        assert!(!denied.contains("mock-secret"));
        assert!(!denied.contains("/carrier"));
        let normal = request_for_test(manager.clone(), "GET", "/surge-proxies.conf?all=1").await;
        assert!(normal.contains("Mock CDN Extra = socks5,"));
        assert!(!normal.contains("password=mock-secret"));
        assert!(!normal.contains("obfs=wss-tls"));
        let pending = tokio::spawn(request_for_test(
            manager.clone(),
            "GET",
            "/surge-proxies.conf?raw=1&all=1&refresh=1",
        ));
        let refresh = receiver.recv().await.unwrap();
        assert!(!pending.is_finished());
        refresh
            .reply
            .send(crate::control::Response::success(
                "refreshed",
                serde_json::Value::Null,
            ))
            .unwrap();
        assert_eq!(pending.await.unwrap(), all);
        assert_eq!(manager.status().await["raw_skipped_nodes"]["all"], 0);
    }

    #[tokio::test]
    async fn non_raw_provider_bytes_and_query_flag_semantics_are_preserved() {
        let manager = Arc::new(GatewayManager::provider_for_test());
        let selector = crate::surge::node_selector("Mock Fusion 01").unwrap();
        assert_eq!(
            manager.provider(false, false).await.unwrap().as_ref(),
            format!("Mock Fusion 01 = http, 127.0.0.1, 6172, {selector}, mock-secret\n").as_bytes()
        );
        for (path, clash) in [
            ("/surge-proxies.conf", false),
            ("/clash-proxies.yaml", true),
        ] {
            for all in [false, true] {
                for socks in [false, true] {
                    let query = format!("all={}&http={}", u8::from(all), u8::from(!socks));
                    let target = format!("{path}?{query}");
                    let response =
                        request_from_peer(manager.clone(), "GET", &target, "192.0.2.1").await;
                    let expected = if clash {
                        manager.clash_provider(all, socks).await.unwrap()
                    } else {
                        manager.provider(all, socks).await.unwrap()
                    };
                    assert_eq!(
                        response.split_once("\r\n\r\n").unwrap().1.as_bytes(),
                        expected.as_ref()
                    );
                    for flag in ["raw=0", "raw=true", "raw=1&raw=0"] {
                        assert_eq!(
                            response,
                            request_from_peer(
                                manager.clone(),
                                "GET",
                                &format!("{target}&{flag}"),
                                "192.0.2.1"
                            )
                            .await
                        );
                    }
                    if clash {
                        assert_eq!(
                            response,
                            request_from_peer(
                                manager.clone(),
                                "GET",
                                &format!("{target}&raw=1"),
                                "192.0.2.1"
                            )
                            .await
                        );
                    }
                }
            }
        }
        assert!(
            request_from_peer(
                manager,
                "GET",
                "/surge-proxies.conf?raw=0&raw=1",
                "192.0.2.1"
            )
            .await
            .starts_with("HTTP/1.1 403")
        );
    }

    #[tokio::test]
    async fn providers_default_to_socks_and_require_http_equals_one_for_http() {
        let manager = Arc::new(GatewayManager::provider_for_test());
        for (path, clash) in [
            ("/surge-proxies.conf", false),
            ("/clash-proxies.yaml", true),
        ] {
            for all in [false, true] {
                for (query, socks) in [
                    ("", true),
                    ("http=0", true),
                    ("http=true", true),
                    ("http=01", true),
                    ("http", true),
                    ("HTTP=1", true),
                    ("socks=0", true),
                    ("socks=1", true),
                    ("http=1", false),
                    ("socks=1&http=1", false),
                    ("http=1&socks=1", false),
                    ("http=0&http=1", false),
                    ("http=1&http=0", true),
                ] {
                    let target = if all {
                        format!("{path}?all=1&{query}")
                    } else {
                        format!("{path}?{query}")
                    };
                    let get = request_for_test(manager.clone(), "GET", &target).await;
                    let (headers, body) = get.split_once("\r\n\r\n").unwrap();
                    assert!(headers.starts_with("HTTP/1.1 200"));
                    assert!(headers.contains("Cache-Control: no-store"));
                    let expected = if clash {
                        manager.clash_provider(all, socks).await.unwrap()
                    } else {
                        manager.provider(all, socks).await.unwrap()
                    };
                    assert_eq!(body.as_bytes(), expected.as_ref(), "{target}");
                    if clash {
                        let document: serde_yaml::Value = serde_yaml::from_str(body).unwrap();
                        assert_eq!(
                            document["proxies"][0]["type"].as_str(),
                            Some(if socks { "socks5" } else { "http" })
                        );
                        assert_eq!(
                            document["proxies"][0]["udp"].as_bool(),
                            socks.then_some(true)
                        );
                        assert_eq!(
                            document["proxies"].as_sequence().unwrap().len(),
                            if all { 2 } else { 1 }
                        );
                    } else {
                        assert!(body.contains(if socks { " = socks5, " } else { " = http, " }));
                        assert_eq!(body.contains(", udp-relay=true"), socks);
                        assert_eq!(body.lines().count(), if all { 2 } else { 1 });
                    }
                    let head = request_for_test(manager.clone(), "HEAD", &target).await;
                    assert_eq!(head, format!("{headers}\r\n\r\n"));
                }
            }
            // An unadorned subscription URL also defaults to SOCKS5.
            assert_eq!(
                request_for_test(manager.clone(), "GET", path).await,
                request_for_test(manager.clone(), "GET", &format!("{path}?http=0")).await
            );
        }
    }

    #[tokio::test]
    async fn clash_get_and_head_publish_only_fresh_valid_userinfo() {
        let manager = Arc::new(GatewayManager::provider_for_test());
        let info =
            crate::subscription::UserInfo::parse("upload=1;download=2;total=100;expire=1700000000")
                .unwrap();
        manager
            .update_subscription(Some(info.clone()), Some(crate::diagnostics::unix_now()))
            .await;
        for method in ["GET", "HEAD"] {
            for path in [
                "/clash-proxies.yaml?all=1",
                "/clash-proxies.yaml?all=1&http=1",
            ] {
                let response = request_for_test(manager.clone(), method, path).await;
                let (headers, body) = response.split_once("\r\n\r\n").unwrap();
                assert!(headers.contains(
                    "Subscription-Userinfo: upload=1; download=2; total=100; expire=1700000000"
                ));
                assert!(headers.contains("200 OK"));
                if method == "HEAD" {
                    assert!(body.is_empty());
                } else {
                    assert!(!body.is_empty());
                }
            }
        }
        assert!(
            !request_for_test(manager.clone(), "GET", "/surge-proxies.conf")
                .await
                .contains("Subscription-Userinfo")
        );
        manager
            .update_subscription(
                Some(info),
                Some(crate::diagnostics::unix_now() - crate::subscription::MAX_USERINFO_AGE - 1),
            )
            .await;
        assert!(
            !request_for_test(manager.clone(), "GET", "/clash-proxies.yaml")
                .await
                .contains("Subscription-Userinfo")
        );
        manager.update_subscription(None, None).await;
        assert!(
            !request_for_test(manager.clone(), "HEAD", "/clash-proxies.yaml")
                .await
                .contains("Subscription-Userinfo")
        );
        manager.close().await;
        assert!(manager.subscription_header().await.is_none());
    }

    #[tokio::test]
    async fn status_reports_failures_and_head_omits_body() {
        let manager = Arc::new(GatewayManager::empty_for_test());
        manager.initialize_status(true, Some(crate::diagnostics::unix_now() - 90));
        manager.refresh_started();
        let error = anyhow::Error::new(crate::diagnostics::ApiFailure {
            kind: crate::diagnostics::ErrorKind::Authentication,
            status: Some(401),
            retry_after_seconds: None,
        });
        manager.refresh_finished(Some(&error));
        for method in ["GET", "HEAD", "POST"] {
            let response = request_for_test(manager.clone(), method, "/status").await;
            let (headers, body) = response.split_once("\r\n\r\n").unwrap();
            if method == "POST" {
                assert!(headers.contains("405"));
                continue;
            }
            assert!(headers.contains("200 OK"));
            assert!(headers.contains("no-store"));
            if method == "HEAD" {
                assert!(body.is_empty());
            } else {
                let value: serde_json::Value = serde_json::from_str(body).unwrap();
                assert_eq!(value["ready"], false);
                assert_eq!(value["catalog"]["last_error"], "authentication");
                assert_eq!(value["catalog"]["refresh_failures"], 1);
                assert!(value["catalog"]["cache_age_seconds"].as_u64().unwrap() >= 90);
            }
        }
        manager.refresh_finished(None);
        assert!(manager.status().await["catalog"]["last_error"].is_null());
    }

    #[test]
    fn splits_path_from_query() {
        assert_eq!(
            split_target("/surge-proxies.conf"),
            ("/surge-proxies.conf", "")
        );
        assert_eq!(
            split_target("/surge-proxies.conf?all=1"),
            ("/surge-proxies.conf", "all=1")
        );
        assert_eq!(
            split_target("/clash-proxies.yaml?all=1&x=2"),
            ("/clash-proxies.yaml", "all=1&x=2")
        );
    }

    #[test]
    fn query_flag_accepts_only_name_equals_one() {
        assert!(!query_flag("", "all"));
        assert!(query_flag("all=1", "all"));
        assert!(query_flag("foo=bar&all=1", "all"));
        assert!(query_flag("all=1&foo=bar", "all"));
        assert!(query_flag("all=0&all=1", "all"));
        assert!(!query_flag("all=1&all=0", "all"));
        assert!(!query_flag("all=0", "all"));
        assert!(!query_flag("all=true", "all"));
        assert!(!query_flag("all=", "all"));
        assert!(!query_flag("all", "all"));
        assert!(!query_flag("ALL=1", "all"));
        assert!(!query_flag("ball=1", "all"));
        assert!(!query_flag("all=11", "all"));
        assert!(query_flag("all=1&http=1", "http"));
        assert!(!query_flag("all=1", "http"));
        assert!(!query_flag("http=true", "http"));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_response_write_times_out() {
        let (_client, mut server) = tokio::io::duplex(64);
        let body = vec![b'x'; 4096];
        let error = write_response(&mut server, 200, "OK", &[], &body, false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
    }
}
