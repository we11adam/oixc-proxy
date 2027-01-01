use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use url::Url;

pub const DEFAULT_API_BASE_URL: &str = "https://oix-api.dler.io";
pub const DEFAULT_APP_SECRET: &str = "4a7f27227e2779e5d3e9cd968ba06ceb";
const DEFAULT_LISTEN: &str = "127.0.0.1:6172";
const DEFAULT_NODELIST_LISTEN: &str = "127.0.0.1:6173";
const MAX_PROXY_CONFIG_BYTES: usize = 64 << 10;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Account {
    #[default]
    Personal,
    TeamToken,
    Seat(u32),
}

impl Account {
    pub fn seat(value: &str) -> Result<Self> {
        let id = value
            .parse::<u32>()
            .ok()
            .filter(|id| (1..=i32::MAX as u32).contains(id))
            .context("team-member-id must be in 1..=2147483647")?;
        Ok(Self::Seat(id))
    }
}

#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub account: Account,
    pub access_token: String,
    pub lan_auth: Option<[u8; 32]>,
    pub app_secret: String,
    pub api_base_url: Url,
    pub api_fallback_urls: Vec<Url>,
    pub node_filter: crate::nodes::NodeFilter,
    pub listen_address: IpAddr,
    pub serve_port: u16,
    pub map_base_port: u16,
    pub request_timeout: Duration,
    pub tcp_idle_timeout: Duration,
    pub udp_idle_timeout: Duration,
    pub allow_remote_access: bool,
    pub allow_remote_raw_provider: bool,
    pub socks_username: String,
    pub socks_password: String,
    pub max_client_connections: usize,
    pub dial_concurrency: usize,
    pub per_node_dial_concurrency: usize,
    pub reuse_max_idle: usize,
    pub reuse_max_uses: usize,
    pub reuse_idle_timeout: Duration,
    pub perf_trace_sample_every: usize,
}

impl RuntimeConfig {
    pub fn account_key(&self) -> std::borrow::Cow<'_, str> {
        match self.account {
            Account::Personal => std::borrow::Cow::Borrowed(&self.access_token),
            Account::TeamToken => format!("team-token\0{}", self.access_token).into(),
            Account::Seat(id) => format!("team-seat:{id}\0{}", self.access_token).into(),
        }
    }

    pub fn same_client_settings(&self, other: &Self) -> bool {
        self.account == other.account
            && self.access_token == other.access_token
            && self.request_timeout == other.request_timeout
            && self.dial_concurrency == other.dial_concurrency
            && self.per_node_dial_concurrency == other.per_node_dial_concurrency
            && self.reuse_max_idle == other.reuse_max_idle
            && self.reuse_max_uses == other.reuse_max_uses
            && self.reuse_idle_timeout == other.reuse_idle_timeout
    }
}

#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub runtime: RuntimeConfig,
    pub listen: SocketAddr,
    pub nodelist_listen: SocketAddr,
    pub outbound_ip: IpAddr,
    pub udp_port_range: Option<UdpPortRange>,
    pub udp_advertise_address: Option<IpAddr>,
    pub node_refresh_interval: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpPortRange {
    pub start: u16,
    pub end: u16,
}

impl UdpPortRange {
    pub fn port_count(self) -> usize {
        usize::from(self.end - self.start) + 1
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct FileConfig {
    access_token: String,
    access_token_file: String,
    app_secret: String,
    #[serde(rename = "apiBaseURL", alias = "apiBaseUrl")]
    api_base_url: String,
    #[serde(rename = "apiFallbackURLs", alias = "apiFallbackUrls")]
    api_fallback_urls: Vec<String>,
    node_filter_lines: String,
    node_filter_regions: String,
    node_filter_include: String,
    node_filter_exclude: String,
    listen_address: String,
    serve_port: u16,
    map_base_port: u16,
    request_timeout: String,
    tcp_idle_timeout: String,
    udp_idle_timeout: String,
    allow_remote_access: bool,
    allow_remote_raw_provider: bool,
    socks_username: String,
    socks_password_file: String,
    max_client_connections: usize,
    dial_concurrency: usize,
    per_node_dial_concurrency: usize,
    reuse_max_idle: usize,
    reuse_max_uses: usize,
    reuse_idle_timeout: String,
    perf_trace_sample_every: usize,
    allow_insecure_file_permissions: bool,
}

pub fn default_proxy_config_path() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("ProgramData")
            .filter(|value| !value.is_empty())
            .map(|base| PathBuf::from(base).join("oixc-proxy/oixc-proxy.conf"))
            .context("locate ProgramData directory")
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .context("locate home directory")?;
        Ok(home.join(".config/oixc-proxy/oixc-proxy.conf"))
    }
}

pub fn load_proxy_config(path: &Path) -> Result<ProxyConfig> {
    proxy_config_from_bytes(&read_proxy_config(path)?)
}

pub(crate) fn read_proxy_config(path: &Path) -> Result<Vec<u8>> {
    require_private_file(path, false).context("validate proxy config permissions")?;
    read_limited(path, MAX_PROXY_CONFIG_BYTES, "proxy config")
}

pub(crate) fn proxy_config_from_bytes(content: &[u8]) -> Result<ProxyConfig> {
    let values = parse_proxy_config(content)?;
    let (token, account) = match (
        values.get("token"),
        values.get("team-token"),
        values.get("team-member-id"),
    ) {
        (Some(token), None, None) => (token.clone(), Account::Personal),
        (Some(token), None, Some(id)) => (token.clone(), Account::seat(id)?),
        (None, Some(token), None) => (token.clone(), Account::TeamToken),
        (None, None, _) => bail!("proxy config requires token or team-token"),
        _ => bail!("team-token cannot be combined with token or team-member-id"),
    };

    let listen = parse_listen("listen", listen_value(&values)?, DEFAULT_LISTEN)?;
    let nodelist_listen = parse_listen(
        "nodelist-listen",
        values.get("nodelist-listen").map(String::as_str),
        DEFAULT_NODELIST_LISTEN,
    )?;
    if listens_conflict(listen, nodelist_listen) {
        bail!("listen and nodelist-listen conflict");
    }
    let outbound_ip =
        parse_outbound_ip(values.get("outbound-ip").map(String::as_str), listen.ip())?;
    let udp_port_range = values
        .get("udp-port-range")
        .map(|value| parse_udp_port_range(value))
        .transpose()?;
    let udp_advertise_address = values
        .get("udp-advertise-address")
        .map(|value| parse_udp_advertise_address(value, outbound_ip))
        .transpose()?;
    if udp_port_range.is_some() != udp_advertise_address.is_some() {
        bail!("udp-port-range and udp-advertise-address must be configured together");
    }
    let node_refresh_interval = match values.get("node-refresh-interval") {
        Some(value) => {
            let duration =
                parse_go_duration(value).with_context(|| "parse node-refresh-interval")?;
            if !(Duration::from_secs(60)..=Duration::from_secs(24 * 3600)).contains(&duration) {
                bail!("node-refresh-interval must be between 1m0s and 24h0m0s");
            }
            duration
        }
        None => Duration::from_secs(3600),
    };

    let mut runtime = runtime_from_raw(
        Path::new(""),
        FileConfig {
            access_token: token,
            allow_remote_raw_provider: match values.get("allow-remote-raw-provider") {
                None => false,
                Some(value) if value == "true" => true,
                Some(value) if value == "false" => false,
                Some(_) => bail!("allow-remote-raw-provider must be true or false"),
            },
            api_base_url: config_string(&values, "api-base-url"),
            node_filter_lines: config_string(&values, "node-filter-lines"),
            node_filter_regions: config_string(&values, "node-filter-regions"),
            node_filter_include: config_string(&values, "node-filter-include"),
            node_filter_exclude: config_string(&values, "node-filter-exclude"),
            api_fallback_urls: values
                .get("api-fallback-urls")
                .map(|v| v.split(',').map(|v| v.trim().to_owned()).collect())
                .unwrap_or_default(),
            listen_address: "127.0.0.1".to_owned(),
            serve_port: listen.port(),
            request_timeout: config_string(&values, "request-timeout"),
            tcp_idle_timeout: config_string(&values, "tcp-idle-timeout"),
            udp_idle_timeout: config_string(&values, "udp-idle-timeout"),
            max_client_connections: config_usize(&values, "max-client-connections", 1, 4096)?,
            dial_concurrency: config_usize(&values, "dial-concurrency", 1, 1024)?,
            per_node_dial_concurrency: config_usize(&values, "per-node-dial-concurrency", 1, 128)?,
            reuse_max_idle: config_usize(&values, "reuse-max-idle", 1, 128)?,
            reuse_max_uses: config_usize(&values, "reuse-max-uses", 1, 1024)?,
            reuse_idle_timeout: config_string(&values, "reuse-idle-timeout"),
            perf_trace_sample_every: config_usize(
                &values,
                "perf-trace-sample-every",
                0,
                1_000_000,
            )?,
            ..FileConfig::default()
        },
    )?;
    runtime.account = account;
    runtime.lan_auth = match (
        values.get("lan-auth-username"),
        values.get("lan-auth-password"),
    ) {
        (None, None) => None,
        (Some(user), Some(password))
            if !user.is_empty()
                && !password.is_empty()
                && !user.contains(':')
                && !user.chars().chain(password.chars()).any(char::is_control) =>
        {
            use sha2::Digest;
            Some(sha2::Sha256::digest(format!("{user}:{password}")).into())
        }
        _ => bail!("lan-auth-username and lan-auth-password must be valid and set together"),
    };
    runtime.listen_address = listen.ip();
    runtime.serve_port = listen.port();
    runtime.allow_remote_access = !listen.ip().is_loopback();

    Ok(ProxyConfig {
        runtime,
        listen,
        nodelist_listen,
        outbound_ip,
        udp_port_range,
        udp_advertise_address,
        node_refresh_interval,
    })
}

pub fn load_json_config(path: &Path) -> Result<RuntimeConfig> {
    require_private_file(path, true).context("validate config file")?;
    let content = read_limited(path, 1 << 20, "config")?;
    let mut deserializer = serde_json::Deserializer::from_slice(&content);
    let raw = FileConfig::deserialize(&mut deserializer).context("decode config")?;
    deserializer.end().context("decode trailing config data")?;
    if !raw.allow_insecure_file_permissions {
        require_private_file(path, false).context("validate config permissions")?;
    }
    runtime_from_raw(path.parent().unwrap_or_else(|| Path::new("")), raw)
}

pub fn load_token_file(path: &Path) -> Result<RuntimeConfig> {
    runtime_from_raw(
        Path::new(""),
        FileConfig {
            access_token_file: path.to_string_lossy().into_owned(),
            ..FileConfig::default()
        },
    )
}

fn runtime_from_raw(config_dir: &Path, raw: FileConfig) -> Result<RuntimeConfig> {
    let inline_token = raw.access_token.trim();
    let token_path = raw.access_token_file.trim();
    if inline_token.is_empty() == token_path.is_empty() {
        bail!("configure exactly one of accessToken or accessTokenFile");
    }
    let access_token = if !inline_token.is_empty() {
        inline_token.to_owned()
    } else {
        let path = resolve_path(config_dir, token_path);
        require_private_file(&path, raw.allow_insecure_file_permissions)
            .context("validate token file permissions")?;
        let token = fs::read_to_string(&path).context("read access token file")?;
        let token = token.trim().to_owned();
        if token.is_empty() {
            bail!("access token file is empty");
        }
        token
    };

    let app_secret = if raw.app_secret.trim().is_empty() {
        DEFAULT_APP_SECRET.to_owned()
    } else {
        raw.app_secret.trim().to_owned()
    };
    let api_base_url = Url::parse(if raw.api_base_url.is_empty() {
        DEFAULT_API_BASE_URL
    } else {
        &raw.api_base_url
    })
    .context("parse apiBaseURL")?;
    validate_api_url(&api_base_url)?;
    if raw.api_fallback_urls.len() > 3 {
        bail!("configure at most three API fallback URLs");
    }
    let mut api_fallback_urls = Vec::new();
    for value in &raw.api_fallback_urls {
        let url = Url::parse(value).context("parse API fallback URL")?;
        validate_api_url(&url)?;
        if url == api_base_url || api_fallback_urls.contains(&url) {
            bail!("API URLs must be distinct");
        }
        api_fallback_urls.push(url);
    }

    let request_timeout = parse_bounded_duration(
        "requestTimeout",
        &raw.request_timeout,
        Duration::from_secs(15),
        Duration::from_nanos(1),
        Duration::from_secs(120),
    )?;
    let tcp_idle_timeout = parse_bounded_duration(
        "tcpIdleTimeout",
        &raw.tcp_idle_timeout,
        Duration::from_secs(3600),
        Duration::from_secs(60),
        Duration::from_secs(24 * 3600),
    )?;
    let udp_idle_timeout = parse_bounded_duration(
        "udpIdleTimeout",
        &raw.udp_idle_timeout,
        Duration::from_secs(300),
        Duration::from_secs(1),
        Duration::from_secs(24 * 3600),
    )?;
    let reuse_idle_timeout = parse_bounded_duration(
        "reuseIdleTimeout",
        &raw.reuse_idle_timeout,
        Duration::from_secs(90),
        Duration::from_secs(1),
        Duration::from_secs(600),
    )?;

    let listen_address: IpAddr = if raw.listen_address.is_empty() {
        "127.0.0.1"
    } else {
        &raw.listen_address
    }
    .parse()
    .map_err(|_| anyhow::anyhow!("listenAddress must be a specific numeric IP"))?;
    if listen_address.is_unspecified() {
        bail!("listenAddress must be a specific numeric IP");
    }

    let (socks_username, socks_password) = resolve_socks_credentials(config_dir, &raw)?;
    if !listen_address.is_loopback() {
        if !raw.allow_remote_access {
            bail!("non-loopback listenAddress requires allowRemoteAccess");
        }
        if socks_username.is_empty() || socks_password.is_empty() {
            bail!("non-loopback listenAddress requires SOCKS5 authentication");
        }
    }

    Ok(RuntimeConfig {
        account: Account::Personal,
        access_token,
        app_secret,
        api_base_url,
        api_fallback_urls,
        node_filter: crate::nodes::NodeFilter::new(
            &raw.node_filter_lines,
            &raw.node_filter_regions,
            &raw.node_filter_include,
            &raw.node_filter_exclude,
        )?,
        listen_address,
        serve_port: nonzero_or(raw.serve_port, 6172),
        map_base_port: nonzero_or(raw.map_base_port, 7200),
        request_timeout,
        tcp_idle_timeout,
        udp_idle_timeout,
        allow_remote_access: raw.allow_remote_access,
        lan_auth: None,
        allow_remote_raw_provider: raw.allow_remote_raw_provider,
        socks_username,
        socks_password,
        max_client_connections: bounded_or_default(
            "maxClientConnections",
            raw.max_client_connections,
            256,
            1,
            4096,
        )?,
        dial_concurrency: bounded_or_default("dialConcurrency", raw.dial_concurrency, 32, 1, 1024)?,
        per_node_dial_concurrency: bounded_or_default(
            "perNodeDialConcurrency",
            raw.per_node_dial_concurrency,
            8,
            1,
            128,
        )?,
        reuse_max_idle: bounded_or_default("reuseMaxIdle", raw.reuse_max_idle, 8, 1, 128)?,
        reuse_max_uses: bounded_or_default("reuseMaxUses", raw.reuse_max_uses, 32, 1, 1024)?,
        reuse_idle_timeout,
        perf_trace_sample_every: bounded_value(
            "perfTraceSampleEvery",
            raw.perf_trace_sample_every,
            0,
            1_000_000,
        )?,
    })
}

fn parse_proxy_config(content: &[u8]) -> Result<HashMap<String, String>> {
    let text = std::str::from_utf8(content).context("read proxy config")?;
    let allowed = [
        "token",
        "team-token",
        "team-member-id",
        "api-base-url",
        "api-fallback-urls",
        "node-filter-lines",
        "node-filter-regions",
        "node-filter-include",
        "node-filter-exclude",
        "listen",
        "socks5-listen",
        "nodelist-listen",
        "lan-auth-username",
        "lan-auth-password",
        "allow-remote-raw-provider",
        "outbound-ip",
        "udp-port-range",
        "udp-advertise-address",
        "node-refresh-interval",
        "request-timeout",
        "tcp-idle-timeout",
        "udp-idle-timeout",
        "max-client-connections",
        "dial-concurrency",
        "per-node-dial-concurrency",
        "reuse-max-idle",
        "reuse-max-uses",
        "reuse-idle-timeout",
        "perf-trace-sample-every",
    ];
    let mut values = HashMap::with_capacity(16);
    for (index, original) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = original.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            bail!("proxy config line {line_number} must use key=value");
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() || value.is_empty() {
            bail!("proxy config line {line_number} must use key=value");
        }
        if !allowed.contains(&key) {
            bail!("proxy config line {line_number} has unknown key {key:?}");
        }
        if values.insert(key.to_owned(), value.to_owned()).is_some() {
            bail!("proxy config line {line_number} duplicates key {key:?}");
        }
    }
    Ok(values)
}

fn config_string(values: &HashMap<String, String>, name: &str) -> String {
    values.get(name).cloned().unwrap_or_default()
}

pub(crate) fn validate_api_url(url: &Url) -> Result<()> {
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("API URL must be an absolute HTTPS URL without credentials, query, or fragment");
    }
    Ok(())
}

fn config_usize(
    values: &HashMap<String, String>,
    name: &str,
    minimum: usize,
    maximum: usize,
) -> Result<usize> {
    let Some(value) = values.get(name) else {
        return Ok(0);
    };
    let parsed = value
        .parse::<usize>()
        .with_context(|| format!("parse {name}"))?;
    if parsed < minimum || parsed > maximum {
        bail!("{name} must be between {minimum} and {maximum}");
    }
    Ok(parsed)
}

fn listen_value(values: &HashMap<String, String>) -> Result<Option<&str>> {
    match (values.get("listen"), values.get("socks5-listen")) {
        (Some(_), Some(_)) => {
            bail!("proxy config cannot set both listen and socks5-listen")
        }
        (Some(value), None) | (None, Some(value)) => Ok(Some(value.as_str())),
        (None, None) => Ok(None),
    }
}

fn parse_listen(name: &str, value: Option<&str>, default: &str) -> Result<SocketAddr> {
    let value = value.unwrap_or(default);
    let address: SocketAddr = value.parse().map_err(|_| {
        anyhow::anyhow!("{name} must be a numeric IP:port with a port between 1 and 65535")
    })?;
    if address.port() == 0 {
        bail!("{name} must be a numeric IP:port with a port between 1 and 65535");
    }
    if address.ip().is_multicast() {
        bail!("{name} must not use a multicast IP");
    }
    Ok(address)
}

fn listens_conflict(first: SocketAddr, second: SocketAddr) -> bool {
    first.port() == second.port()
        && (first.ip() == second.ip()
            || first.ip().is_unspecified()
            || second.ip().is_unspecified())
}

fn parse_outbound_ip(value: Option<&str>, socks5_ip: IpAddr) -> Result<IpAddr> {
    let Some(value) = value else {
        if socks5_ip.is_unspecified() {
            bail!("outbound-ip is required when listen uses an unspecified IP");
        }
        return Ok(socks5_ip);
    };
    let outbound: IpAddr = value
        .parse()
        .map_err(|_| anyhow::anyhow!("outbound-ip must be a specific, non-multicast numeric IP"))?;
    if outbound.is_unspecified() || outbound.is_multicast() {
        bail!("outbound-ip must be a specific, non-multicast numeric IP");
    }
    if outbound.is_ipv4() != socks5_ip.is_ipv4() {
        bail!("outbound-ip and listen must use the same IP family");
    }
    Ok(outbound)
}

fn parse_udp_port_range(value: &str) -> Result<UdpPortRange> {
    let Some((start, end)) = value.split_once('-') else {
        bail!("udp-port-range must use START-END");
    };
    if start.is_empty() || end.is_empty() || end.contains('-') {
        bail!("udp-port-range must use START-END");
    }
    let start = start
        .parse::<u16>()
        .map_err(|_| anyhow::anyhow!("udp-port-range start must be between 1 and 65535"))?;
    let end = end
        .parse::<u16>()
        .map_err(|_| anyhow::anyhow!("udp-port-range end must be between 1 and 65535"))?;
    if start == 0 || end == 0 || start > end {
        bail!("udp-port-range must be an ordered non-zero START-END range");
    }
    let range = UdpPortRange { start, end };
    if range.port_count() > 4096 {
        bail!("udp-port-range cannot contain more than 4096 ports");
    }
    Ok(range)
}

fn parse_udp_advertise_address(value: &str, bind_ip: IpAddr) -> Result<IpAddr> {
    let address: IpAddr = value.parse().map_err(|_| {
        anyhow::anyhow!("udp-advertise-address must be a specific, non-multicast numeric IP")
    })?;
    if address.is_unspecified() || address.is_multicast() {
        bail!("udp-advertise-address must be a specific, non-multicast numeric IP");
    }
    if address.is_ipv4() != bind_ip.is_ipv4() {
        bail!("udp-advertise-address and outbound-ip must use the same IP family");
    }
    Ok(address)
}

fn resolve_socks_credentials(config_dir: &Path, raw: &FileConfig) -> Result<(String, String)> {
    let username = raw.socks_username.trim();
    let password_path = raw.socks_password_file.trim();
    if username.is_empty() && password_path.is_empty() {
        return Ok((String::new(), String::new()));
    }
    if username.is_empty() || password_path.is_empty() {
        bail!("configure both socksUsername and socksPasswordFile");
    }
    if username.len() > 255 {
        bail!("socksUsername is longer than 255 bytes");
    }
    let path = resolve_path(config_dir, password_path);
    require_private_file(&path, raw.allow_insecure_file_permissions)
        .context("validate SOCKS5 password file")?;
    let password = fs::read_to_string(path).context("read SOCKS5 password file")?;
    let password = password.trim().to_owned();
    if password.is_empty() || password.len() > 255 {
        bail!("SOCKS5 password must contain 1 to 255 bytes");
    }
    Ok((username.to_owned(), password))
}

pub fn parse_go_duration(value: &str) -> Result<Duration> {
    if value.is_empty() {
        bail!("invalid duration");
    }
    let bytes = value.as_bytes();
    let mut index = 0;
    let mut total_nanos = 0f64;
    while index < bytes.len() {
        let number_start = index;
        let mut dot_seen = false;
        while index < bytes.len()
            && (bytes[index].is_ascii_digit() || (!dot_seen && bytes[index] == b'.'))
        {
            dot_seen |= bytes[index] == b'.';
            index += 1;
        }
        if index == number_start {
            bail!("invalid duration");
        }
        let number: f64 = value[number_start..index]
            .parse()
            .context("invalid duration")?;
        let unit_start = index;
        while index < bytes.len() && !bytes[index].is_ascii_digit() && bytes[index] != b'.' {
            index += 1;
        }
        let unit = &value[unit_start..index];
        let multiplier = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60_000_000_000.0,
            "h" => 3_600_000_000_000.0,
            _ => bail!("invalid duration"),
        };
        total_nanos += number * multiplier;
    }
    if !total_nanos.is_finite() || total_nanos < 0.0 || total_nanos > u64::MAX as f64 {
        bail!("invalid duration");
    }
    Ok(Duration::from_nanos(total_nanos.round() as u64))
}

fn parse_bounded_duration(
    name: &str,
    value: &str,
    default: Duration,
    minimum: Duration,
    maximum: Duration,
) -> Result<Duration> {
    if value.is_empty() {
        return Ok(default);
    }
    let parsed = parse_go_duration(value).with_context(|| format!("parse {name}"))?;
    if parsed < minimum || parsed > maximum {
        bail!("{name} is outside the supported range");
    }
    Ok(parsed)
}

fn bounded_or_default(
    name: &str,
    value: usize,
    default: usize,
    minimum: usize,
    maximum: usize,
) -> Result<usize> {
    let value = if value == 0 { default } else { value };
    if value < minimum || value > maximum {
        bail!("{name} must be between {minimum} and {maximum}");
    }
    Ok(value)
}

fn bounded_value(name: &str, value: usize, minimum: usize, maximum: usize) -> Result<usize> {
    if value < minimum || value > maximum {
        bail!("{name} must be between {minimum} and {maximum}");
    }
    Ok(value)
}

fn nonzero_or(value: u16, default: u16) -> u16 {
    if value == 0 { default } else { value }
}

fn resolve_path(base: &Path, value: &str) -> PathBuf {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

fn read_limited(path: &Path, maximum: usize, name: &str) -> Result<Vec<u8>> {
    let mut file = fs::File::open(path).with_context(|| format!("open {name}"))?;
    let mut content = Vec::new();
    file.by_ref()
        .take((maximum + 1) as u64)
        .read_to_end(&mut content)
        .with_context(|| format!("read {name}"))?;
    if content.len() > maximum {
        bail!("{name} is too large");
    }
    Ok(content)
}

pub(crate) fn require_private_file(path: &Path, allow_insecure: bool) -> Result<()> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        bail!("path is not a regular file");
    }
    #[cfg(windows)]
    if !allow_insecure {
        crate::windows::files::validate_private(&fs::File::open(path)?)?;
    }
    #[cfg(unix)]
    if !allow_insecure {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "{:?} has permissions {:04o}; expected 0600 or stricter",
                path,
                mode
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_raw_provider_defaults_off_and_requires_an_explicit_boolean() {
        assert!(
            !proxy_config_from_bytes(b"token=mock-secret\n")
                .unwrap()
                .runtime
                .allow_remote_raw_provider
        );
        for (value, expected) in [("true", true), ("false", false)] {
            let config = format!("token=mock-secret\nallow-remote-raw-provider={value}\n");
            assert_eq!(
                proxy_config_from_bytes(config.as_bytes())
                    .unwrap()
                    .runtime
                    .allow_remote_raw_provider,
                expected
            );
        }
        for value in ["1", "yes", "TRUE"] {
            let config = format!("token=mock-secret\nallow-remote-raw-provider={value}\n");
            assert!(proxy_config_from_bytes(config.as_bytes()).is_err());
        }
        assert!(
            runtime_from_raw(
                Path::new(""),
                FileConfig {
                    access_token: "mock-secret".into(),
                    allow_remote_raw_provider: true,
                    ..FileConfig::default()
                }
            )
            .unwrap()
            .allow_remote_raw_provider
        );
    }

    #[test]
    fn api_fallbacks_require_distinct_trusted_https_urls() {
        let runtime = |urls: Vec<&str>| {
            runtime_from_raw(
                Path::new(""),
                FileConfig {
                    access_token: "token".to_owned(),
                    api_fallback_urls: urls.into_iter().map(str::to_owned).collect(),
                    ..FileConfig::default()
                },
            )
        };
        assert!(runtime(vec![]).unwrap().api_fallback_urls.is_empty());
        assert_eq!(
            runtime(vec!["https://backup.example"])
                .unwrap()
                .api_fallback_urls
                .len(),
            1
        );
        for url in [
            "http://backup.example",
            "https://user:pass@backup.example",
            "https://backup.example?token=secret",
            "https://backup.example#fragment",
            DEFAULT_API_BASE_URL,
        ] {
            assert!(runtime(vec![url]).is_err());
        }
        assert!(runtime(vec!["https://backup.example", "https://backup.example"]).is_err());
        assert!(parse_proxy_config(b"token=test\napi-base-url=https://primary.example\napi-fallback-urls=https://backup.example\n").is_ok());
    }

    #[test]
    fn listen_accepts_legacy_socks5_listen_alias() {
        let mut values = HashMap::new();
        values.insert("socks5-listen".to_owned(), "127.0.0.1:6178".to_owned());
        assert_eq!(listen_value(&values).unwrap(), Some("127.0.0.1:6178"));

        values.insert("listen".to_owned(), "127.0.0.1:6172".to_owned());
        assert!(
            listen_value(&values)
                .unwrap_err()
                .to_string()
                .contains("both")
        );
    }

    #[test]
    fn go_duration_grammar_is_supported() {
        assert_eq!(
            parse_go_duration("1h30m5.5s").unwrap(),
            Duration::from_millis(5_405_500)
        );
        assert_eq!(
            parse_go_duration("250ms").unwrap(),
            Duration::from_millis(250)
        );
    }

    #[test]
    fn runtime_performance_settings_are_validated() {
        let runtime = runtime_from_raw(
            Path::new(""),
            FileConfig {
                access_token: "token".to_owned(),
                dial_concurrency: 64,
                per_node_dial_concurrency: 4,
                reuse_max_idle: 16,
                reuse_max_uses: 128,
                reuse_idle_timeout: "2m".to_owned(),
                perf_trace_sample_every: 1000,
                ..FileConfig::default()
            },
        )
        .unwrap();
        assert_eq!(runtime.dial_concurrency, 64);
        assert_eq!(runtime.per_node_dial_concurrency, 4);
        assert_eq!(runtime.reuse_max_idle, 16);
        assert_eq!(runtime.reuse_max_uses, 128);
        assert_eq!(runtime.reuse_idle_timeout, Duration::from_secs(120));
        assert_eq!(runtime.perf_trace_sample_every, 1000);
    }

    #[test]
    fn tcp_idle_timeout_defaults_to_an_hour_and_is_bounded() {
        let runtime = |tcp_idle_timeout: &str| {
            runtime_from_raw(
                Path::new(""),
                FileConfig {
                    access_token: "token".to_owned(),
                    tcp_idle_timeout: tcp_idle_timeout.to_owned(),
                    ..FileConfig::default()
                },
            )
        };
        assert_eq!(
            runtime("").unwrap().tcp_idle_timeout,
            Duration::from_secs(3600)
        );
        assert!(runtime("30s").is_err());
        assert!(runtime("25h").is_err());
    }

    #[test]
    fn proxy_config_maps_performance_settings() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oixc-proxy.conf");
        fs::write(
            &path,
            concat!(
                "token=token\n",
                "request-timeout=20s\n",
                "tcp-idle-timeout=30m\n",
                "max-client-connections=512\n",
                "dial-concurrency=64\n",
                "per-node-dial-concurrency=4\n",
                "reuse-max-idle=16\n",
                "reuse-max-uses=128\n",
                "reuse-idle-timeout=2m\n",
                "perf-trace-sample-every=1000\n",
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let config = load_proxy_config(&path).unwrap();
        assert_eq!(config.runtime.request_timeout, Duration::from_secs(20));
        assert_eq!(config.runtime.tcp_idle_timeout, Duration::from_secs(1800));
        assert_eq!(config.runtime.max_client_connections, 512);
        assert_eq!(config.runtime.dial_concurrency, 64);
        assert_eq!(config.runtime.per_node_dial_concurrency, 4);
        assert_eq!(config.runtime.reuse_max_idle, 16);
        assert_eq!(config.runtime.reuse_max_uses, 128);
        assert_eq!(config.runtime.reuse_idle_timeout, Duration::from_secs(120));
        assert_eq!(config.runtime.perf_trace_sample_every, 1000);
    }

    #[test]
    fn proxy_config_maps_udp_relay_settings() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oixc-proxy.conf");
        fs::write(
            &path,
            concat!(
                "token=token\n",
                "listen=0.0.0.0:6172\n",
                "outbound-ip=192.0.2.10\n",
                "udp-port-range=10000-10099\n",
                "udp-advertise-address=198.51.100.10\n",
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let config = load_proxy_config(&path).unwrap();
        assert_eq!(
            config.udp_port_range,
            Some(UdpPortRange {
                start: 10000,
                end: 10099,
            })
        );
        assert_eq!(
            config.udp_advertise_address,
            Some("198.51.100.10".parse().unwrap())
        );
    }

    #[test]
    fn udp_relay_range_and_advertise_address_are_paired() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("oixc-proxy.conf");
        fs::write(
            &path,
            concat!(
                "token=token\n",
                "listen=0.0.0.0:6172\n",
                "outbound-ip=192.0.2.10\n",
                "udp-port-range=10000-10099\n",
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        assert!(
            load_proxy_config(&path)
                .unwrap_err()
                .to_string()
                .contains("must be configured together")
        );
    }

    #[test]
    fn udp_port_range_is_bounded_and_ordered() {
        assert_eq!(
            parse_udp_port_range("10000-10099").unwrap().port_count(),
            100
        );
        assert!(parse_udp_port_range("10099-10000").is_err());
        assert!(parse_udp_port_range("0-100").is_err());
        assert!(parse_udp_port_range("1-5000").is_err());
        assert!(parse_udp_port_range("10000").is_err());
    }
}
