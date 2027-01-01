use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Result, bail};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::sync::{RwLock, Semaphore, mpsc, oneshot};

use crate::config::RuntimeConfig;
use crate::nodes::Proxy;
use crate::raw_provider::{RawNodes, RawProvider};
use crate::surge::{ProviderProtocol, node_selector, render_provider};
use crate::transport::TransportContext;
use crate::upstream::Client;

pub const PROVIDER_PATH: &str = "/surge-proxies.conf";
pub const CLASH_PROVIDER_PATH: &str = "/clash-proxies.yaml";
pub const HEALTH_PATH: &str = "/healthz";
pub const STATUS_PATH: &str = "/status";
const ROUTING_SECRET_CONTEXT: &[u8] = b"oixc-proxy/provider-routing/v1";

#[derive(Clone)]
pub struct Route {
    pub client: Client,
    pub udp: bool,
}

struct NodeRuntime {
    proxy: Proxy,
    route: Route,
    diagnostics: Arc<crate::diagnostics::NodeDiagnostics>,
}

#[derive(Clone)]
struct ProviderDocs {
    surge_http: Arc<[u8]>,
    surge_socks: Arc<[u8]>,
    clash_http: Arc<[u8]>,
    clash_socks: Arc<[u8]>,
}

pub struct Router {
    routes: HashMap<String, Route>,
    runtimes: HashMap<String, Arc<NodeRuntime>>,
    filtered: ProviderDocs,
    all: ProviderDocs,
    routing_secret: String,
    published_count: usize,
    raw_filtered: RawNodes,
    raw_all: RawNodes,
    lan_auth: Option<[u8; 32]>,
    allow_remote_raw_provider: bool,
    revoked: bool,
}

pub struct GatewayManager {
    router: RwLock<Option<Arc<Router>>>,
    catalog_status: Mutex<crate::diagnostics::CatalogStatus>,
    transport: Option<Arc<TransportContext>>,
    subscription: RwLock<Option<(crate::subscription::UserInfo, Option<u64>)>>,
    raw: RawProvider,
    provider_refresh: Option<mpsc::Sender<crate::control::Request>>,
    provider_refresh_gate: tokio::sync::Mutex<()>,
}

#[derive(Clone)]
pub struct GatewayContext {
    outbound_ip: IpAddr,
    udp_relay_advertised: bool,
    routing_secret: String,
    dial_limit: Arc<Semaphore>,
    transport: Arc<TransportContext>,
}

impl GatewayContext {
    pub fn reconfigured(&self, old: &RuntimeConfig, new: &RuntimeConfig) -> Result<Self> {
        Ok(Self::new(
            self.outbound_ip,
            self.udp_relay_advertised,
            derive_routing_secret(&new.account_key())?,
            if old.dial_concurrency == new.dial_concurrency {
                self.dial_limit.clone()
            } else {
                Arc::new(Semaphore::new(new.dial_concurrency))
            },
            self.transport.clone(),
        ))
    }

    pub fn new(
        outbound_ip: IpAddr,
        udp_relay_advertised: bool,
        routing_secret: String,
        dial_limit: Arc<Semaphore>,
        transport: Arc<TransportContext>,
    ) -> Self {
        Self {
            outbound_ip,
            udp_relay_advertised,
            routing_secret,
            dial_limit,
            transport,
        }
    }
}

impl Router {
    fn node_statuses(&self) -> Vec<serde_json::Value> {
        let mut nodes: Vec<_> = self.runtimes.iter().collect();
        nodes.sort_by_key(|(name, _)| *name);
        nodes.into_iter().map(|(name, node)| serde_json::json!({"name":name,"transport":node.diagnostics.snapshot()})).collect()
    }

    pub fn build(
        proxies: &[Proxy],
        published: &[Proxy],
        runtime: &RuntimeConfig,
        context: &GatewayContext,
        previous: Option<&Router>,
    ) -> Result<Self> {
        let listen_address = context.outbound_ip.to_string();
        let filtered = render_provider_docs(
            published,
            &listen_address,
            runtime.serve_port,
            &context.routing_secret,
            context.udp_relay_advertised,
        )?;
        let all = if same_proxy_list(proxies, published) {
            filtered.clone()
        } else {
            render_provider_docs(
                proxies,
                &listen_address,
                runtime.serve_port,
                &context.routing_secret,
                context.udp_relay_advertised,
            )?
        };
        let mut routes = HashMap::with_capacity(proxies.len());
        let mut runtimes = HashMap::with_capacity(proxies.len());
        for proxy in proxies {
            let node_runtime = if let Some(existing) = previous
                .and_then(|catalog| catalog.runtimes.get(&proxy.name))
                .filter(|existing| existing.proxy.same_connection_settings(proxy))
            {
                existing.clone()
            } else {
                let (client, diagnostics) = Client::build(
                    proxy,
                    runtime,
                    context.transport.clone(),
                    context.dial_limit.clone(),
                )?;
                Arc::new(NodeRuntime {
                    proxy: proxy.clone(),
                    diagnostics,
                    route: Route {
                        client,
                        udp: proxy.udp || proxy.anytls.as_ref().is_some_and(|o| o.udp),
                    },
                })
            };
            let selector = node_selector(&proxy.name)?;
            if routes
                .insert(selector, node_runtime.route.clone())
                .is_some()
            {
                bail!("gateway selector collision");
            }
            runtimes.insert(proxy.name.clone(), node_runtime);
        }
        Ok(Self {
            routes,
            runtimes,
            filtered,
            all,
            routing_secret: context.routing_secret.clone(),
            published_count: published.len(),
            raw_filtered: RawNodes::new(published),
            raw_all: RawNodes::new(proxies),
            lan_auth: runtime.lan_auth,
            allow_remote_raw_provider: runtime.allow_remote_raw_provider,
            revoked: false,
        })
    }

    pub fn provider(&self, include_all: bool, socks: bool) -> Arc<[u8]> {
        self.docs(include_all).surge(socks)
    }

    pub fn clash_provider(&self, include_all: bool, socks: bool) -> Arc<[u8]> {
        self.docs(include_all).clash(socks)
    }

    fn docs(&self, include_all: bool) -> &ProviderDocs {
        if include_all {
            &self.all
        } else {
            &self.filtered
        }
    }

    fn authenticate(&self, selector: &str, secret: &str) -> Result<Route> {
        if !constant_time_equal(secret.as_bytes(), self.routing_secret.as_bytes()) {
            bail!("gateway authentication failed");
        }
        self.routes
            .get(selector)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("gateway authentication failed"))
    }

    async fn retire_exclusive_runtimes(&self, replacement: Option<&Router>) {
        for (name, runtime) in &self.runtimes {
            let shared = replacement
                .and_then(|catalog| catalog.runtimes.get(name))
                .is_some_and(|other| Arc::ptr_eq(runtime, other));
            if !shared {
                runtime.route.client.close().await;
            }
        }
    }
}

impl GatewayManager {
    #[cfg(test)]
    pub(crate) fn empty_for_test() -> Self {
        Self {
            router: RwLock::new(None),
            catalog_status: Mutex::new(crate::diagnostics::CatalogStatus::default()),
            transport: None,
            subscription: RwLock::new(None),
            raw: RawProvider::default(),
            provider_refresh: None,
            provider_refresh_gate: tokio::sync::Mutex::new(()),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_test_auth(&mut self, auth: Option<[u8; 32]>) {
        Arc::get_mut(self.router.get_mut().as_mut().unwrap())
            .unwrap()
            .lan_auth = auth;
    }

    #[cfg(test)]
    pub(crate) fn provider_for_test() -> Self {
        Self::raw_provider_for_test(false)
    }

    #[cfg(test)]
    pub(crate) fn raw_provider_for_test(allow_remote: bool) -> Self {
        let proxies = [
            crate::raw_provider::test_proxy("Mock Fusion 01"),
            crate::raw_provider::test_proxy("Mock Extra 02"),
        ];
        Self::raw_proxies_for_test(&proxies, 1, allow_remote)
    }

    #[cfg(test)]
    pub(crate) fn raw_proxies_for_test(
        proxies: &[Proxy],
        published: usize,
        allow_remote: bool,
    ) -> Self {
        Self::new(Router {
            routes: HashMap::new(),
            runtimes: HashMap::new(),
            filtered: render_provider_docs(
                &proxies[..published],
                "127.0.0.1",
                6172,
                "mock-secret",
                true,
            )
            .unwrap(),
            all: render_provider_docs(proxies, "127.0.0.1", 6172, "mock-secret", true).unwrap(),
            routing_secret: "test".to_owned(),
            published_count: 0,
            raw_filtered: RawNodes::new(&proxies[..published]),
            raw_all: RawNodes::new(proxies),
            lan_auth: None,
            allow_remote_raw_provider: allow_remote,
            revoked: false,
        })
    }

    pub fn with_transport(mut self, transport: Arc<TransportContext>) -> Self {
        self.transport = Some(transport);
        self
    }

    pub(crate) fn with_provider_refresh(
        mut self,
        sender: mpsc::Sender<crate::control::Request>,
    ) -> Self {
        self.provider_refresh = Some(sender);
        self
    }

    /// Wait for a real remote refresh and persisted cache, never serve stale
    /// data as a successful refresh. At most one HTTP refresh can be pending.
    pub(crate) async fn refresh_provider(&self) -> Result<()> {
        let _guard = self
            .provider_refresh_gate
            .try_lock()
            .map_err(|_| anyhow::anyhow!("provider refresh is busy"))?;
        let sender = self
            .provider_refresh
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("provider refresh unavailable"))?;
        let (reply, receive) = oneshot::channel();
        sender
            .try_send(crate::control::Request {
                command: crate::control::Command::RefreshProvider,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("provider refresh unavailable"))?;
        let response = tokio::time::timeout(Duration::from_secs(180), receive)
            .await
            .map_err(|_| anyhow::anyhow!("provider refresh timed out"))?
            .map_err(|_| anyhow::anyhow!("provider refresh unavailable"))?;
        if !response.ok {
            bail!("provider refresh failed");
        }
        Ok(())
    }

    pub(crate) async fn authorized(&self, peer: IpAddr, supplied: Option<&[u8; 32]>) -> bool {
        use subtle::ConstantTimeEq;
        if raw_peer_allowed(peer, false) {
            return true;
        }
        let router = self.router.read().await;
        router.as_ref().is_some_and(|router| {
            router.lan_auth.as_ref().is_none_or(|expected| {
                supplied.is_some_and(|digest| bool::from(expected.ct_eq(digest)))
            })
        })
    }

    pub(crate) async fn raw_provider_allowed(&self, peer: IpAddr) -> Result<bool> {
        let router = self.current().await?;
        Ok(raw_peer_allowed(peer, router.allow_remote_raw_provider))
    }

    pub fn initialize_status(&self, from_cache: bool, last_success_at: Option<u64>) {
        let mut status = self
            .catalog_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        status.started_from_cache = from_cache;
        status.last_success_at = last_success_at;
    }

    pub fn refresh_started(&self) {
        let mut status = self
            .catalog_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        status.checking = true;
        status.last_attempt_at = Some(crate::diagnostics::unix_now());
    }

    pub fn set_retry(&self, remaining: Option<std::time::Duration>) {
        self.catalog_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retry_at = remaining.and_then(|delay| tokio::time::Instant::now().checked_add(delay));
    }

    pub fn refresh_finished(&self, error: Option<&anyhow::Error>) {
        let mut status = self
            .catalog_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        status.checking = false;
        status.last_error = error.map(crate::diagnostics::classify);
        if error.is_some() {
            status.refresh_failures += 1;
        } else {
            status.last_success_at = Some(crate::diagnostics::unix_now());
        }
    }

    pub async fn status(&self) -> serde_json::Value {
        let mut catalog = self
            .catalog_status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        catalog.cache_age_seconds = catalog
            .last_success_at
            .map(|time| crate::diagnostics::unix_now().saturating_sub(time));
        let (ready, total, published, nodes, raw_skipped) = {
            let router = self.router.read().await;
            router
                .as_ref()
                .map(|r| (!r.revoked, r.runtimes.len(), r.published_count, r.node_statuses(),
                    serde_json::json!({"filtered": r.raw_filtered.skipped, "all": r.raw_all.skipped})))
                .unwrap_or((false, 0, 0, Vec::new(), serde_json::Value::Null))
        };
        let transport = match &self.transport {
            Some(transport) => transport.status().await,
            None => serde_json::Value::Null,
        };
        catalog.retry_after_seconds = catalog
            .retry_at
            .and_then(|deadline| deadline.checked_duration_since(tokio::time::Instant::now()))
            .map(|d| d.as_secs() + 1);
        let phase = if catalog.checking {
            "checking"
        } else if transport["network"]["has_egress"] == false {
            "no_egress"
        } else if catalog.retry_after_seconds.is_some() {
            "cooldown"
        } else {
            "idle"
        };
        let mut catalog = serde_json::json!(catalog);
        catalog["refresh_state"] = serde_json::json!(phase);
        serde_json::json!({"version": crate::VERSION, "ready": ready, "total_nodes": total, "published_nodes": published, "catalog": catalog, "transport": transport, "nodes":nodes, "raw_skipped_nodes": raw_skipped})
    }

    pub fn new(router: Router) -> Self {
        Self {
            router: RwLock::new(Some(Arc::new(router))),
            catalog_status: Mutex::new(crate::diagnostics::CatalogStatus::default()),
            transport: None,
            subscription: RwLock::new(None),
            raw: RawProvider::default(),
            provider_refresh: None,
            provider_refresh_gate: tokio::sync::Mutex::new(()),
        }
    }

    pub async fn authenticate(&self, selector: &str, secret: &str) -> Result<Route> {
        let router = self.router.read().await;
        router
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("gateway is closed"))?
            .authenticate(selector, secret)
    }

    pub async fn provider(&self, include_all: bool, socks: bool) -> Result<Arc<[u8]>> {
        self.router
            .read()
            .await
            .as_ref()
            .filter(|router| !router.revoked)
            .map(|router| router.provider(include_all, socks))
            .ok_or_else(|| anyhow::anyhow!("gateway unavailable"))
    }

    /// None means this peer is forbidden. Check the same catalog snapshot that
    /// will be exported, including after a transactional config reload.
    pub(crate) async fn raw_provider(
        &self,
        include_all: bool,
        peer: IpAddr,
    ) -> Result<Option<Arc<[u8]>>> {
        let router = self.current().await?;
        if !raw_peer_allowed(peer, router.allow_remote_raw_provider) {
            return Ok(None);
        }
        if router.revoked {
            bail!("node catalog has been revoked");
        }
        let transport = self.transport.clone();
        let nodes = if include_all {
            &router.raw_all
        } else {
            &router.raw_filtered
        };
        let generation = match &transport {
            Some(context) => context.network_generation().await,
            None => 0,
        };
        let document = self
            .raw
            .for_network(generation)
            .render(nodes, move |host| {
                let transport = transport.clone();
                async move {
                    match transport {
                        Some(transport) => transport.resolve_host(&host).await,
                        None => bail!("raw resolver unavailable"),
                    }
                }
            })
            .await;
        Ok(Some(document.into()))
    }

    pub async fn clash_provider(&self, include_all: bool, socks: bool) -> Result<Arc<[u8]>> {
        self.router
            .read()
            .await
            .as_ref()
            .filter(|router| !router.revoked)
            .map(|router| router.clash_provider(include_all, socks))
            .ok_or_else(|| anyhow::anyhow!("gateway unavailable"))
    }

    pub async fn update_subscription(
        &self,
        info: Option<crate::subscription::UserInfo>,
        fetched_at: Option<u64>,
    ) {
        *self.subscription.write().await = info.map(|info| (info, fetched_at));
    }

    pub async fn subscription_header(&self) -> Option<String> {
        self.subscription
            .read()
            .await
            .as_ref()
            .and_then(|(info, at)| info.header(*at, crate::diagnostics::unix_now()))
    }

    pub async fn current(&self) -> Result<Arc<Router>> {
        self.router
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow::anyhow!("gateway is closed"))
    }

    pub(crate) async fn revoke(&self) -> Result<()> {
        let previous = self.current().await?;
        let docs = ProviderDocs {
            surge_http: Arc::from([]),
            surge_socks: Arc::from([]),
            clash_http: Arc::from([]),
            clash_socks: Arc::from([]),
        };
        self.replace(Router {
            routes: HashMap::new(),
            runtimes: HashMap::new(),
            filtered: docs.clone(),
            all: docs,
            routing_secret: previous.routing_secret.clone(),
            published_count: 0,
            raw_filtered: RawNodes::new(&[]),
            raw_all: RawNodes::new(&[]),
            lan_auth: previous.lan_auth,
            allow_remote_raw_provider: previous.allow_remote_raw_provider,
            revoked: true,
        })
        .await?;
        self.update_subscription(None, None).await;
        Ok(())
    }

    pub async fn replace(&self, replacement: Router) -> Result<()> {
        let replacement = Arc::new(replacement);
        let previous = {
            let mut current = self.router.write().await;
            current
                .replace(replacement.clone())
                .ok_or_else(|| anyhow::anyhow!("gateway is closed"))?
        };
        previous
            .retire_exclusive_runtimes(Some(replacement.as_ref()))
            .await;
        Ok(())
    }

    pub async fn close(&self) {
        *self.subscription.write().await = None;
        let previous = self.router.write().await.take();
        if let Some(previous) = previous {
            previous.retire_exclusive_runtimes(None).await;
        }
    }

    pub async fn prune_idle(&self, network_generation: u64) {
        let Some(router) = self.router.read().await.clone() else {
            return;
        };
        for runtime in router.runtimes.values() {
            runtime.route.client.prune_idle(network_generation).await;
        }
    }
}

fn raw_peer_allowed(peer: IpAddr, allow_remote: bool) -> bool {
    allow_remote
        || match peer {
            IpAddr::V4(ip) => ip.is_loopback(),
            IpAddr::V6(ip) => {
                ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_loopback())
            }
        }
}

pub fn derive_routing_secret(key_material: &str) -> Result<String> {
    if key_material.trim().is_empty() {
        bail!("gateway routing key material is required");
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(key_material.as_bytes())
        .expect("HMAC accepts every key length");
    mac.update(ROUTING_SECRET_CONTEXT);
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

impl ProviderDocs {
    fn surge(&self, socks: bool) -> Arc<[u8]> {
        if socks {
            self.surge_socks.clone()
        } else {
            self.surge_http.clone()
        }
    }

    fn clash(&self, socks: bool) -> Arc<[u8]> {
        if socks {
            self.clash_socks.clone()
        } else {
            self.clash_http.clone()
        }
    }
}

fn render_provider_docs(
    proxies: &[Proxy],
    listen_address: &str,
    port: u16,
    routing_secret: &str,
    udp_relay_advertised: bool,
) -> Result<ProviderDocs> {
    Ok(ProviderDocs {
        surge_http: render_provider(
            proxies,
            listen_address,
            port,
            routing_secret,
            ProviderProtocol::Http,
            false,
        )?
        .into(),
        surge_socks: render_provider(
            proxies,
            listen_address,
            port,
            routing_secret,
            ProviderProtocol::Socks5,
            udp_relay_advertised,
        )?
        .into(),
        clash_http: crate::clash::render_provider(
            proxies,
            listen_address,
            port,
            routing_secret,
            ProviderProtocol::Http,
            false,
        )?
        .into(),
        clash_socks: crate::clash::render_provider(
            proxies,
            listen_address,
            port,
            routing_secret,
            ProviderProtocol::Socks5,
            udp_relay_advertised,
        )?
        .into(),
    })
}

fn same_proxy_list(left: &[Proxy], right: &[Proxy]) -> bool {
    std::ptr::eq(left, right) || left == right
}

fn constant_time_equal(first: &[u8], second: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    first.ct_eq(second).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn metadata_only_refresh_reuses_node_runtime_but_connection_changes_do_not() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("test.conf");
        std::fs::write(&path, "token=test\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let runtime = crate::config::load_proxy_config(&path).unwrap().runtime;
        let context = GatewayContext::new(
            "127.0.0.1".parse().unwrap(),
            true,
            "mock-secret".into(),
            Arc::new(Semaphore::new(1)),
            Arc::new(TransportContext::built_in().unwrap()),
        );
        let mut proxies = vec![crate::raw_provider::test_proxy("Mock Fusion 01")];
        let original = Router::build(&proxies, &proxies, &runtime, &context, None).unwrap();
        proxies[0].oixcloud = Some(crate::nodes::OixcloudMetadata {
            traffic_rate: Some(2.into()),
            warp: Some(true),
        });
        let updated =
            Router::build(&proxies, &proxies, &runtime, &context, Some(&original)).unwrap();
        assert!(Arc::ptr_eq(
            &original.runtimes["Mock Fusion 01"],
            &updated.runtimes["Mock Fusion 01"]
        ));
        assert_eq!(original.provider(true, true), updated.provider(true, true));
        proxies[0].psk = "rotated-mock-secret".into();
        let rotated =
            Router::build(&proxies, &proxies, &runtime, &context, Some(&updated)).unwrap();
        assert!(!Arc::ptr_eq(
            &updated.runtimes["Mock Fusion 01"],
            &rotated.runtimes["Mock Fusion 01"]
        ));
    }

    #[tokio::test]
    async fn raw_export_permissions_follow_the_replaced_catalog() {
        let manager = GatewayManager::provider_for_test();
        let remote = "192.0.2.1".parse().unwrap();
        assert!(manager.raw_provider(false, remote).await.unwrap().is_none());
        for allow_remote in [true, false] {
            let replacement = GatewayManager::raw_provider_for_test(allow_remote)
                .router
                .into_inner()
                .unwrap();
            let mut replacement = Arc::try_unwrap(replacement).ok().unwrap();
            replacement.raw_filtered.skipped = 1;
            replacement.raw_all.skipped = 2;
            manager.replace(replacement).await.unwrap();
            assert_eq!(
                manager.raw_provider(false, remote).await.unwrap().is_some(),
                allow_remote
            );
        }
        assert_eq!(
            manager.status().await["raw_skipped_nodes"],
            serde_json::json!({"filtered":1,"all":2})
        );
        let status = manager.status().await;
        assert!(!status.to_string().contains("mock-secret"));
        assert!(!status.to_string().contains("node.example.test"));
        assert_eq!(
            crate::diagnostics::bundle_status(&status)["raw_skipped_nodes"],
            status["raw_skipped_nodes"]
        );
    }

    #[test]
    fn routing_secret_is_stable_and_url_safe() {
        let secret = derive_routing_secret("token").unwrap();
        assert!(!secret.is_empty());
        assert!(
            secret
                .bytes()
                .all(|value| value.is_ascii_alphanumeric() || b"-_".contains(&value))
        );
    }
}
