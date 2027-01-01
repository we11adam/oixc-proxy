# oixc-proxy

**中文** | [English](README.en.md)

`oixc-proxy` 是一个面向 oixCloud 的纯净室 Rust 客户端和本地命名节点代理。它会获取、认证并解密托管节点目录，然后通过一个混合 HTTP/SOCKS5 监听器和一个独立的 HTTP 节点列表监听器，默认仅发布名称中包含 `Fusion` 或独立 `CIA` 标记的节点，也支持自定义筛选。

本仓库是 Go 版 `oixc` 的 Rust 重写。二进制名称、命令、配置、HTTP 端点、Surge provider 格式、SOCKS5 路由凭据、控制面认证以及 Snell/ECH 线路行为均有意保持兼容。

自 0.10.0 起支持 AnyTLS（TCP / UoT v2 UDP）及 CDN 双层 TLS：外层 TLS → WebSocket → 内层 TLS → AnyTLS。复用现有 HTTP/SOCKS5 网关、私有 DNS、出口选择和流量统计；节点结构、证书要求、会话复用及验证边界见 [AnyTLS 说明](docs/anytls.md)。`raw=1` 按节点实际协议混合导出 Snell 与 AnyTLS；CDN 扩展格式见 [Spike 字段约定](docs/anytls-raw-provider-contract.md)。

## 安装发布版

GitHub Releases 提供 x86-64 和 aarch64 的原生 macOS 二进制、静态 musl Linux 二进制，以及 Windows x64 的 `.exe` 压缩包。macOS/Linux 使用已登录的 GitHub CLI 下载并检查安装脚本，然后运行：

```sh
gh release download --repo we11adam/oixc-proxy --pattern install.sh --clobber
sh install.sh
```

如果仓库公开，也可以从 `https://github.com/we11adam/oixc-proxy/releases/latest/download/install.sh` 下载安装脚本。私有仓库资产需要使用 `gh`，并通过其现有登录状态或只读的 `GH_TOKEN`/`GITHUB_TOKEN` 完成认证。

安装脚本会检测主机目标平台，用 Release 中的 `SHA256SUMS` 验证压缩包，检查二进制版本，并以原子方式安装到 `/usr/local/bin/oixc-proxy`。可通过以下命令安装指定版本或安装到用户可写目录：

```sh
sh install.sh --version v0.11.0
sh install.sh --install-dir "$HOME/.local/bin"
```

默认安装二进制。macOS 和 Linux 的现有服务可用 `sh install.sh --version v0.11.0 --restart` 一次完成更新、优雅重启和健康检查，失败时自动回滚。使用自定义端口或系统级服务时，参见[部署指南](DEPLOY.md#一条命令升级现有服务)。

Windows 从 v0.7.0 起提供 [`install.ps1`](install.ps1) 和 x64 发布包，支持校验发布资产及安装原生 Windows 服务；见[Windows 部署说明](#在-windows-上安装服务)。旧版 Release 没有 Windows 产物。

## 让 Agent 使用部署 Skill

仓库内置了面向 Agent 的 [`oixc-proxy-deploy` Skill](.agents/skills/oixc-proxy-deploy/SKILL.md)。在 Codex 等支持仓库级 Skill 的 Agent 中打开本仓库后，它可以自动发现该 Skill；也可以在提示词中用 `$oixc-proxy-deploy` 显式调用。

示例提示词：

```text
使用 $oixc-proxy-deploy 将最新 Release 安装到本机，并验证版本和健康状态。

使用 $oixc-proxy-deploy 将 root@router.lan 更新到 v0.11.0，保留现有配置和服务方式，
并验证新 PID、监听端口、/healthz 与 provider 端点；失败时回滚。

使用 $oixc-proxy-deploy 发布 Cargo.toml 中的当前版本，
跟踪 GitHub Release workflow，下载并验证所有发布资产。
```

提示词应明确给出获准操作的目标主机、要部署的版本，以及是否允许创建或修改配置和服务。不要把 token 直接写进提示词；私有 Release 应使用 Agent 所在环境中已有的 `gh` 登录状态或安全注入的只读 token。该 Skill 只操作本 Rust 仓库，并会在更新时保留现有配置和服务管理方式。平台细节见[部署指南](DEPLOY.md)。

## 构建

需要 Rust 1.99.1 或更高版本；仓库通过 `rust-toolchain.toml` 固定使用 1.99.1，与 CI/release 保持一致。

```sh
cargo test
cargo build --release
```

优化后的二进制位于 `target/release/oixc-proxy`。Release 构建启用 `opt-level=3`、fat LTO、单个 codegen unit、符号剥离和 panic abort。在 aarch64 macOS 和 Linux 上，仓库构建配置会启用 RustCrypto ARMv8 AES 与 PMULL 后端；这些后端仍会在运行时检测 CPU 支持情况，并在扩展不可用时安全回退。

## 发布版本

修改 `Cargo.toml` 中的包版本，提交发布变更，然后推送对应的 `vVERSION` tag。例如，包版本 `0.1.0` 必须使用 tag `v0.1.0`。Release workflow 会拒绝版本不匹配的 tag，构建全部五个受支持目标，生成 `SHA256SUMS`，并创建或更新 GitHub Release。发布前还运行 Windows 原生服务测试。

## 配置并运行

创建受保护的服务配置：

```sh
install -d -m 0700 ~/.config/oixc-proxy
cp oixc-proxy.conf.example ~/.config/oixc-proxy/oixc-proxy.conf
chmod 0600 ~/.config/oixc-proxy/oixc-proxy.conf
```

替换示例 token，然后以前台模式启动服务：

```sh
target/release/oixc-proxy serve
```

默认端点如下：

| 端点 | 地址 | 用途 |
| --- | --- | --- |
| 混合代理 | `127.0.0.1:6172` | 在同一端口提供 HTTP 和 SOCKS5；通过 provider 凭据路由到指定命名节点 |
| 节点列表 | `http://127.0.0.1:6173/surge-proxies.conf` | 默认 SOCKS5；`?all=1` 发布全部节点，`?http=1` 声明为 HTTP |
| 原始节点列表 | `http://127.0.0.1:6173/surge-proxies.conf?raw=1` | 含敏感节点参数的 Snell / AnyTLS 列表，默认仅允许回环对端；可叠加 `all=1`，忽略 `http` / `socks` |
| Clash | `http://127.0.0.1:6173/clash-proxies.yaml` | 默认 SOCKS5；`?all=1` 发布全部节点，`?http=1` 声明为 HTTP |
| 健康检查 | `http://127.0.0.1:6173/healthz` | HTTP 服务存活探针，不代表上游可达 |
| 诊断状态 | `http://127.0.0.1:6173/status` | 目录刷新、缓存年龄、物理出口、证书库及 ECH 建连统计 |

Surge 代理组示例：

```ini
[Proxy Group]
OIXC = select, policy-path=http://127.0.0.1:6173/surge-proxies.conf, update-interval=3600
```

默认 provider 的每个条目都指向共享的混合监听器。条目默认声明为 SOCKS5（UDP ASSOCIATE 仅在 SOCKS 路径可用）；需要 HTTP 代理时必须加 `http=1`，例如 `/surge-proxies.conf?all=1&http=1`。旧的 `socks` 参数不再参与协议选择；仅 `http=1` 选择 HTTP，其他值仍返回 SOCKS5，因此 `http=1&socks=1` 也返回 HTTP。此前依赖默认 HTTP 声明的订阅应显式加上 `http=1`。回环监听会直接声明节点的 UDP 能力；远程监听只有同时配置固定 UDP 端口范围和客户端可达的宣告地址后才会声明 UDP，避免生成实际不可用的配置。用户名是节点准确名称的可逆 URL-safe 编码，密码是稳定的 HMAC 派生路由密钥。HTTP 客户端通过 `Proxy-Authorization: Basic` 发送这些凭据。访问 token 始终不由节点列表 HTTP 端点返回；节点地址、PSK 和 ECH 配置仅在显式请求下述 `raw=1` 时返回，普通 Surge/Clash 列表不返回这些参数。

默认只发布名称中包含 `Fusion` 或独立 `CIA` token 的节点，匹配不区分大小写。将该缩写视为独立 token，可避免错误纳入 `Special` 等普通名称。过滤后目录为空时会拒绝加载，以免控制面命名变化意外暴露普通节点。`GET /surge-proxies.conf?all=1` 和 `/clash-proxies.yaml?all=1` 会发布完整目录；这些额外节点仍通过同一个混合监听器路由。需要客户端使用 HTTP 时，再附加 `http=1`。

### 强制刷新节点列表

在 Surge 或 Clash provider URL 上添加 `refresh=1`（GET / HEAD 均支持），会绕过启动缓存，重新从远程取得当前 token 可见的完整目录。校验并写入配置旁的 `nodes-cache.yaml` 后才返回结果，同时更新运行中的目录；即使节点未变化，也会更新缓存的获取时间和订阅信息。

```text
http://127.0.0.1:6173/surge-proxies.conf?all=1&refresh=1
http://127.0.0.1:6173/surge-proxies.conf?all=1&raw=1&refresh=1
http://127.0.0.1:6173/clash-proxies.yaml?all=1&refresh=1
```

`refresh=1` 控制重新拉取，`all=1` 控制响应跳过本地筛选；不带 `all=1` 仍返回筛选后的列表，但缓存保存完整有效目录。“全量”不绕过面板权限或协议校验，也不会把不支持的节点强行导出。未带 `refresh=1` 的请求仍直接读取当前目录，不触发远程拉取。

远程请求、校验或缓存写入失败时，本次请求 **fail-closed，返回 HTTP 503，不返回旧节点**；此前的内存目录和磁盘缓存保留，普通请求仍可使用。并发刷新繁忙、队列不可用或等待超过 180 秒也返回 503，响应均不缓存。每次只接受一个 HTTP 强制刷新，请勿让所有客户端频繁轮询此参数；`raw=1` 的访问限制仍先于刷新执行。raw 地址解析失败后的最后成功地址/域名回退不受此参数影响。

### 网络恢复、缓存失效与重试

API 和普通节点域名共用解析恢复：先给系统解析最多 1 秒；失败、无可用地址或仅返回 `198.18.0.0/15` Fake-IP 时，通过物理出口先查询 `223.5.5.5:53`，250 毫秒内未完成时并行查询 `119.29.29.29:53`。UDP 失败或响应截断时尝试同一服务器的 TCP。恢复任务总预算最多 9 秒，每个调用者仍受自己的请求期限约束；单个调用者取消不会取消其他调用者共享的恢复任务。成功结果按网络快照缓存 60 秒，缓存和并发恢复各最多 1024 项，不跨网络代次复用。私有签名 DNS 保持原有服务器、签名及缓存策略，并增加有界 TCP 恢复和共享请求取消隔离；TLS 名称与证书校验不变。

后台刷新收到明确的 401，或经过签名验证和解密的目录显式返回 `proxies: []` 时，撤销当前目录、停止为旧节点建立新连接并写入账户绑定的缓存失效标记。此时普通/raw provider 返回 503，`/status` 的 `ready` 为 false；后续成功刷新可恢复服务。403、网络失败、解析失败、签名错误、全部节点不受支持或本地筛选为空不作为撤销依据。已有连接继续按原有生命周期结束。

`refresh=1` 的失败行为仍保持上述约定：返回 503，保留此前目录和磁盘缓存，包括本次遇到 401 或空目录的情况；后续后台刷新可根据明确结果撤销目录。临时网络错误、超时、5xx 和限流按 5、10、20 秒递增退避，最长 300 秒；服务端 `Retry-After`（秒数或 HTTP 日期）要求更长等待时优先遵守。手动、定时及 provider 刷新共享等待期限，等待期间强制刷新直接返回 503，不发送新请求。网络代次变化可提前解除本地退避，但不会跳过服务端要求的等待。`serve-map` 同样遵守退避，并禁用明确失效或已移除节点的旧端口路由；同名节点恢复时复用原端口。

双栈查询收到首批可用地址后最多再等 50 毫秒，后台继续补齐另一地址族。首批地址全部失败或连接超过 1 秒时，拨号方检查迟到的结果，必要时重新解析一次，只尝试新增地址。Snell、AnyTLS 和 CDN 外层 TLS 握手若遇到对端重置或提前关闭，可在原拨号时限内等待 300 毫秒后重试一次，发生在代理鉴权和业务发送前。

macOS 和 Linux 检测到至少 1 秒休眠后会重新检查出口，即使回到同一 Wi-Fi，也会更新网络代次、清理旧空闲连接并重新调度刷新。服务端冷却计入休眠时间。查看 `/status` 或 `diagnose` 中的 `transport.network.last_wake_at`、`catalog.refresh_state` 和 `catalog.retry_after_seconds`，可区分等待网络、检查面板和退避。

### 节点字段兼容

节点订阅及缓存中的未知字段会被忽略，不会仅因新增字段跳过节点；这适用于文档、节点、`obfs-opts` 和缓存封装，不放宽本地配置或管理命令的拼写检查。已知连接参数仍严格校验，缺少必填参数、不支持的协议版本、错误 ALPN、旧身份或关闭证书验证仍会被拒绝。

可选 `oixcloud` 元数据中的 `traffic-rate`（非负有限数字，可为小数）和 `warp`（布尔值）会保存在账户绑定缓存中；缺失时不猜测默认值，未知扩展字段不参与连接。元数据变化不重建连接池，也不改写 provider 名称或 Snell 参数、不启动 WARP、不改变本地真实字节流量统计。

### 导出原始 Snell / AnyTLS 节点

**`raw=1` 会返回真实节点地址、PSK / password、ECH 配置或 CDN path，相当于导出上游访问凭据。** 默认只接受 TCP 对端为回环地址的请求，其他对端返回 HTTP 403；不信任 `Forwarded` / `X-Forwarded-For`。不要通过反向代理将本地 raw 端点转发给不受信任的客户端。确需远程读取时，显式设置 `allow-remote-raw-provider=true`，并自行限制防火墙/可信访问范围；支持下述可选 LAN 鉴权，HTTP 明文传输。成功和拒绝响应均带 `Cache-Control: no-store`。

```sh
curl --noproxy '*' 'http://127.0.0.1:6173/surge-proxies.conf?raw=1&all=1'
```

不带 `all=1` 时沿用当前节点筛选；`http` 和 `socks` 在 raw 模式下均被忽略，Clash 路由不支持 raw。按源节点实际协议输出，不转换协议：Snell 行保持原有 v4 / ECH-TLS 参数；AnyTLS 行输出 password、sni、reuse=true 和 UDP 能力，CDN 节点追加 `obfs=wss-tls`、`obfs-host`、`obfs-uri`。AnyTLS 的 sni 和 CDN 外层域名均保留原始名称，不随解析后的拨号 IP 改写。完整语义及示例见 [Spike 扩展约定](docs/anytls-raw-provider-contract.md)；接收端需要实现该扩展，不能认为任意 Surge 格式客户端均已支持。

策略名沿用普通 provider 的清洗及重名后缀；不支持的协议/身份版本、残缺 CDN 参数及无法安全表示的参数会跳过，`/status` 的 `raw_skipped_nodes.filtered` / `.all` 提供计数。当前不对含逗号、空白、引号、反斜线或注释符号的敏感参数尝试转义；跳过整行，避免注入。

节点地址复用现有解析路径：托管域名使用签名私有 DNS，其他域名使用系统解析；优先 IPv4，其次 IPv6（不加方括号）。跨请求最多并发 8 个解析，单次最多 2 秒；失败或超时依次回退到该主机最后一次成功地址、原始主机名，不使整份订阅失败或丢弃节点。兜底地址仅在同一网络代次内有效，在内存中保留 5 分钟。

## 服务配置

`serve`、`login`、`information` 等命令在 macOS/Linux 默认读取 `~/.config/oixc-proxy/oixc-proxy.conf`，Windows 默认读取 `%ProgramData%\oixc-proxy\oixc-proxy.conf`。使用 `--config PATH` 可指定其他文件。Windows 用 NTFS ACL 保护私密文件，而不是 Unix `0600`。

### 以 oixCloud Helper 身份登录

控制面请求与官方 v0.0.39 一致，发送 `User-Agent: oixCloud Helper` 和 `X-oixCloud-Client: oixcloud-helper`。请求头不会自动迁移旧 token 的客户端归属。导入原有 token 时，使用：

```sh
oixc-proxy login --output "$HOME/.config/oixc-proxy/oixc-proxy.helper.conf"
```

`login` 读取当前配置中的 token，向主 API 发送一次无正文的 `POST /api/v1/token/rebind`，取得 Helper 专属 token，并保留其他设置写入新的 `0600` 配置文件；目标文件必须不存在。它不自动重试、不使用备用 API，也不输出 token。这个命令会改变服务端令牌归属；请求失败时服务端可能已完成签发，不能把超时理解为没有生效。

成功后，将新配置中的 token 更新到原配置，再执行 `oixc-proxy reload-config`（以服务用户运行）。运行中的服务不会被登录命令自动修改；新 token 会触发重新获取并验证节点目录，旧 token 缓存不会混用。此命令对齐本项目已有的 token 导入方式，暂不提供邮箱/密码登录。启动服务和只读命令都不会自动重绑定 token。实现依据见[官方登录身份分析](docs/2026-10-06_reverse-oixcloud-helper-login-report.md)。

### 团队账号（实验性）

运行 `oixc-proxy teams [--config PATH]` 查看席位 ID、名称、状态、共享池和成员用量。面板缺失的用量显示为 `null`。

- 个人账号保留 `token`，增加 `team-member-id=123`。也可在 `serve` 或 `serve-map` 使用 `--team-member-id 123`，命令行选择在热重载后继续生效。
- 独立团队凭据使用 `team-token`，与 `token`、`team-member-id` 互斥，跳过 `login`。
- 各席位和独立团队 Token 分别使用 `nodes-cache.team-<ID>.yaml` 和 `nodes-cache.team-token.yaml`。切换时先验证新目录，失败保留当前服务。席位响应缺少或错配身份时拒绝加载。

已验证席位查询。团队拉取仍使用当前客户端的请求签名，要求新版设备登记和设备证明的面板会拒绝请求。尚未验证真实团队节点下发。

### 局域网鉴权

同时设置 `lan-auth-username` 和 `lan-auth-password`，执行 `oixc-proxy reload-config` 生效。远程读取 Surge、Clash、raw 和 `/status` 需要 HTTP Basic 凭据。回环及健康检查免认证。远程 raw 还需开启 `allow-remote-raw-provider`。Basic 凭据仅经过 Base64 编码，请限制在可信网络内。

### 配置格式

配置采用严格的 `key=value` 格式。允许空行和 `#` 注释；未知键、重复键、空值、引号和 section 均会被拒绝。配置必须是 Unix 权限为 `0600` 或更严格的普通文件。

| 配置项 | 必填 | 默认值 | 含义 |
| --- | --- | --- | --- |
| `token` 或 `team-token` | 是 | — | 个人或独立团队凭据，二选一 |
| `team-member-id` | 否 | — | 个人账号的席位 ID，1～2147483647 |
| `lan-auth-username`、`lan-auth-password` | 否 | — | 远程 HTTP Basic 凭据，成对配置 |
| `api-base-url` | 否 | `https://oix-api.dler.io` | 控制面主 API 地址 |
| `api-fallback-urls` | 否 | 未设置 | 逗号分隔的可信备用 HTTPS API 地址，最多三个 |
| `listen` | 否 | `127.0.0.1:6172` | 混合 HTTP/SOCKS5 数字 IP 与端口 |
| `nodelist-listen` | 否 | `127.0.0.1:6173` | HTTP 数字 IP 与端口 |
| `allow-remote-raw-provider` | 否 | `false` | 允许非回环对端读取含上游凭据的 `raw=1` 列表；只接受 `true` / `false`，支持热重载 |
| `outbound-ip` | 条件必填 | SOCKS5 绑定 IP | 写入 provider、用于 UDP 绑定，并在非回环时固定控制面与节点连接的物理出口源 IP |
| `udp-port-range` | 条件必填 | 未设置（系统动态分配） | SOCKS5 UDP relay 固定端口范围，格式 `START-END`，最多 4096 个端口 |
| `udp-advertise-address` | 条件必填 | 未设置（沿用绑定 IP） | 在 SOCKS5 UDP ASSOCIATE 响应中返回的客户端可达地址 |
| `node-refresh-interval` | 否 | `1h` | 节点目录刷新周期，范围 `1m` 至 `24h` |
| `node-filter-lines` | 否 | 未设置 | 线路标记，如 `Fusion|CIA|IXP`，匹配独立 ASCII 标记 |
| `node-filter-regions` | 否 | 未设置 | 地区名称包含项，如 `香港|日本|Hong Kong` |
| `node-filter-include` | 否 | 未设置 | 节点名称包含项，如 `01|02` |
| `node-filter-exclude` | 否 | 未设置 | 节点名称排除项，如 `维护|测试` |
| `request-timeout` | 否 | `15s` | 控制面和节点操作超时，最大 `2m` |
| `tcp-idle-timeout` | 否 | `1h` | TCP 隧道两个方向都没有数据时的关闭时间，范围 `1m` 至 `24h` |
| `udp-idle-timeout` | 否 | `5m` | 单个 SOCKS5 UDP 会话的空闲存活时间 |
| `max-client-connections` | 否 | `256` | 进程级混合代理连接上限，范围 `1` 至 `4096` |
| `dial-concurrency` | 否 | `32` | 进程级新建 ECH-TLS 连接并发上限，范围 `1` 至 `1024` |
| `per-node-dial-concurrency` | 否 | `8` | 单节点新建 ECH-TLS 连接并发上限，范围 `1` 至 `128` |
| `reuse-max-idle` | 否 | `8` | 每个节点最多保留的空闲可复用传输连接数 |
| `reuse-max-uses` | 否 | `32` | 单个物理传输连接允许承载的逻辑会话数 |
| `reuse-idle-timeout` | 否 | `90s` | 可复用传输连接的最大空闲时间 |
| `perf-trace-sample-every` | 否 | `0` | 每 N 个请求输出一次详细追踪；`0` 表示禁用 |

两个监听器都可以使用 `0.0.0.0` 或 `[::]`。当 `listen` 使用通配地址时，必须配置同地址族的明确 `outbound-ip`。受信任局域网主机示例：

```ini
token=REPLACE_WITH_OIXC_ACCESS_TOKEN
listen=0.0.0.0:6172
nodelist-listen=0.0.0.0:6173
outbound-ip=10.0.0.16
udp-port-range=10000-10099
udp-advertise-address=10.0.0.16
node-refresh-interval=1h
```

`udp-port-range` 和 `udp-advertise-address` 都没有静态默认值，并且必须同时配置或同时省略；只配置其中一个会导致启动失败。两项都省略时，每个 UDP association 使用系统动态分配的端口，响应中沿用实际绑定 IP。这适合默认回环监听；远程监听在这种模式下不会在 provider 中宣告 UDP 能力。显式配置后，程序会在固定范围内轮转分配端口、跳过已占用端口，并在会话结束后由操作系统释放以供复用。Docker/NAT 部署必须按相同端口号映射 UDP 范围，防火墙也必须允许客户端访问。

默认回环配置会自动选择启用中的非虚拟物理接口作为控制面、私有 DNS 和 ECH-TLS 节点连接的出口；macOS 上会绑定接口，避免流量重新进入 Surge Enhanced Mode 的虚拟隧道。配置非回环 `outbound-ip` 时，该地址会成为强制出口源地址；如果地址不再属于活动网卡，连接会明确失败，而不会静默改走其他出口。程序每 2 秒按需检查网络路径，接口或地址变化后会丢弃旧 DNS 缓存、上次成功地址偏好和空闲 Snell 复用连接，新连接随即使用新网络。

启动时，如果配置文件旁存在 `nodes-cache.yaml`，程序会先加载它，使 SOCKS5 和节点列表监听器可以在控制面获取完成前开始监听。缓存权限为 `0600`，保存最近一次验证通过的目录，并通过不可逆账户指纹与当前 token 绑定；token 变化时旧缓存会被拒绝。后续刷新失败时继续使用当前账户的原目录；如果首次启动没有可用缓存，则仍要求首次获取成功。配置未变化的节点会保留其 Snell 客户端和空闲连接池；发生变化、新增或删除的节点配置会原子轮换。

## 命令

### 查询本地流量

`serve` 和 `serve-map` 自动记录本机经 Snell 转发的 TCP/UDP 应用层上传、下载字节数。这是本地统计，不是 oixCloud 的账户计费流量：不包含 Snell/TLS 握手、加密和填充开销，也不统计 provider/API 请求。下载在读取上游数据时计入，即使随后未成功交付本地客户端；上传只计成功完成的写入，失败或取消的部分写入可能少计。

```sh
# 同一个统计文件的全部历史（包括重启前的数据）
oixc-proxy traffic --all
# 查询本地时区的时段，也可以仅传 --from 或 --to
oixc-proxy traffic --from 2026-10-06T00:00 --to 2026-10-07T00:00
# 显式指定 UTC 偏移，或用 TZ 选择查询时区
oixc-proxy traffic --from 2026-10-06T00:00+08:00 --to 2026-10-07T00:00+08:00
TZ=Asia/Shanghai oixc-proxy traffic --from 2026-10-06T00:00 --to 2026-10-07T00:00
# 自定义配置的默认统计文件，或直接指定文件并输出 JSON
oixc-proxy traffic --config /path/to/oixc-proxy.conf --json
oixc-proxy traffic --file /path/to/traffic.jsonl --all --json
```

默认在服务配置文件旁写入 `traffic.jsonl`；`serve-map` 则在 token 文件旁。独立线程通常在每个 UTC 整分钟采样并追加一行 JSON，随后同步到磁盘，不在转发路径做文件 I/O。收到 SIGTERM、SIGINT（Ctrl-C）或正常返回时，退出前补写并同步最后一条不足一分钟的记录；SIGKILL（`kill -9`）无法触发补写。文件和写入锁权限为 `0600`，不保存账户、节点、访问目标或凭据；查询需以服务用户运行（root 服务使用 `sudo`）。

时间参数接受 Unix 秒或 `YYYY-MM-DDTHH:MM[:SS]`（日期与时间之间也可用空格，但需给整个参数加引号）。无时区后缀时按运行查询命令的本机时区解释，遵循系统时区或 `TZ` 环境变量；`TZ` 的命名时区需要系统安装对应时区数据。`Z` 表示 UTC，`+08:00`、`-04:00` 等后缀使用明确偏移，与系统时区无关。夏令时跳过的本地时间或重复小时内的歧义时间会报错，需用 `Z` 或显式偏移消除歧义；未知偏移 `-00:00` 不接受。人类可读输出显示查询边界及首末样本的本地时间和当时的 UTC 偏移；JSON 和磁盘格式继续使用 Unix 秒，不随时区变化。

区间仍为 `[from, to)`，按**采样时间**归入整条记录，不按包时间分摊，通常只有一分钟精度。查询只读取已落盘记录，不调用 API，也不包含当前尚未采样的流量；启用前的历史无法追溯。“全部历史”指文件内保留的累计值，重启、刷新及 token 变化均不清零，不代表整个账户的生命周期。

强制杀进程、断电等异常退出会丢失未落盘的部分；正常情况下最多约一分钟。磁盘写入失败时保留内存增量，下次成功再写，查询以 `extended_windows` 提示超长采样窗口；若持续失败后退出，可能丢失更长时间。查询忽略未完成的末行，服务启动会修复能识别格式的未完成末行；若首条记录已残缺到无法识别，则拒绝启动，避免误截断其他文件。已完成但损坏的记录会报错，不静默跳过。文件一直追加，不自动轮转或删除，持续运行约占用 100 MB/年；删除文件会失去其历史，备份时应同时保留它。

多个实例必须使用不同的统计文件，同一个文件只允许一个写入进程：

```sh
oixc-proxy serve --config /path/to/oixc-proxy.conf --traffic-file /path/to/traffic.jsonl
oixc-proxy serve-map --token-file /path/to/token.txt --traffic-file /path/to/map-traffic.jsonl
```

自定义路径的父目录必须已存在且可写；已有文件必须是服务用户的私有常规统计文件，不接受符号链接或宽松权限。使用 `--traffic-file` 后，查询请对应指定 `--file`；路径是启动选项，不能热重载。

### 管理与诊断

立即刷新运行实例中的节点目录，无需重启：

```sh
oixc-proxy refresh-nodes
oixc-proxy refresh-nodes --config /path/to/oixc-proxy.conf
```

修改配置后，执行 `oixc-proxy reload-config [--config PATH]` 热重载正在运行的 `serve` 实例。支持 token、API 地址/备用地址、节点过滤、超时、连接/拨号并发、复用参数、刷新间隔及性能日志采样。token 或 API 地址变化时先在线获取并验证目录，不使用旧账户缓存；校验、获取或路由准备失败会保留整套当前配置。过滤变化保留未变节点的连接池和诊断；拨号/复用参数或 token 变化会重建客户端并关闭旧空闲连接，已有隧道继续使用原参数。客户端连接上限包含已有连接，调低上限时等待已有连接退出后再放行新连接。

`listen`、`nodelist-listen`、`outbound-ip`、`udp-port-range`、`udp-advertise-address` 需要重启；热重载发现这些字段变化会拒绝整次修改。命令不修改配置文件，使用与 `refresh-nodes` 相同的私有控制 socket；`serve-map` 不支持热重载。

保留故障现场并导出脱敏诊断包：

```sh
oixc-proxy diagnose --output diagnostics.json
# root 服务或自定义配置
sudo oixc-proxy diagnose --config /path/to/oixc-proxy.conf --output diagnostics.json
```

输出为权限 `0600` 的 JSON，文件必须不存在。内容包括运行实例的版本/构建信息、PID、启动时间、当前生效配置摘要、目录/证书库/匿名节点状态、最近 128 条刷新及重载事件和每节点最近 16 条 ECH 建连事件。事件只保存时间、固定类型、错误类别和失败阶段，成功事件的 `error` 为 `null`。不复制原始日志或配置，不输出 token、PSK、API/节点地址、访问目标、IP、接口名、本地路径、节点名或过滤条件；节点仅使用包内的 `node-1` 等编号，编号不保证跨包稳定。即使磁盘配置已改坏，仍可导出正在运行的有效配置摘要。命令不重启服务、不主动测速或刷新目录；管理操作串行执行，若已有刷新在进行会等待完成。仅支持 `serve`。

管理命令通过配置目录内权限为 `0600` 的 Unix socket 操作 `serve` 实例，需以服务用户运行（root 服务使用 `sudo`）。命令等待实际结果，失败时退出码为 1。手动、定时及 ECH 触发刷新与热重载串行执行。`refresh-nodes` 使用当前运行配置中的 token，不读取磁盘上的新 token；刷新失败保留当前目录及连接池。`serve-map` 暂不提供此管理接口。

Clash provider 成功的 GET/HEAD 响应会附加有效的 `Subscription-Userinfo`，包含 API 实际提供的 `upload`、`download`、`total` 和可选的 `expire`。信息与当前账户的目录一起缓存；缺失、非法、超过 24 小时或时间戳异常时省略 header，不补零。目录没有变化时也会更新账户信息；认证失效或拒绝访问时清除内存中的信息。旧版缓存仍可加载节点，但获取新信息前不输出账户 header。该 header 不改变 provider 正文，Surge provider 不附加它。

四项筛选任意一项设置后，使用自定义筛选替代默认 Fusion/CIA 规则。每项内部用 `|` 表示“任一”，不同项之间同时满足，排除项优先；名称按不区分大小写的字面子串匹配，不执行正则。每项最多 64 个非空条件、4096 字节。当前目录没有独立地区字段，因此地区也按名称匹配。示例：

```ini
node-filter-lines=Fusion|CIA
node-filter-regions=香港|日本
node-filter-exclude=维护|测试
```

预览实际保留的名称和数量：

```sh
oixc-proxy preview-nodes
oixc-proxy preview-nodes --refresh
```

预览默认读取当前账户缓存，没有可用缓存时才请求 API；`--refresh` 强制获取。预览不写缓存、不修改运行服务或面板筛选，允许显示空结果；服务启动或刷新则拒绝空选集。删除四项配置恢复默认规则。`--disable-node-filter` 和 provider 的 `?all=1` 仍可绕过本地筛选，但无法恢复 API 未下发的节点。JSON 对应 `nodeFilterLines`、`nodeFilterRegions`、`nodeFilterInclude`、`nodeFilterExclude`；`serve-map` 支持同名 kebab-case 命令行选项。

API 回退只对网络错误、超时和 HTTP 5xx 生效。整个请求（包括响应读取）共用 `request-timeout` 预算，依次尝试时给剩余地址预留时间；401/403/407/429、格式或签名错误直接返回。所有地址继续使用 HTTPS 验证、签名校验和直连物理出口，不跟随重定向。备用地址默认为空，必须由你配置可信的同服务 API，配置后该地址会收到访问 token；JSON 配置对应 `apiBaseURL` 和 `apiFallbackURLs`。

排查连接异常时先查看状态，无需重启服务：

```sh
curl -fsS http://127.0.0.1:6173/status
```

`nodes` 按节点列出 ECH 连接健康状态（`unobserved`、`healthy`、`degraded`）、连续失败次数、最近连接的 DNS/TCP/TLS/总耗时（毫秒）、最近失败阶段，以及最近 64 次成功连接的 p50/p95。重试的阶段耗时会累加，超时也会保留已花费的耗时。统计来自真实物理建连，复用会话不重复计样；`healthy` 表示最近建连成功，并不保证任意目标网站可达。目录刷新保留未变节点的统计，节点连接参数变化或进程重启会重置。

`GET`/`HEAD /status` 返回 JSON（HEAD 无正文）。`ready` 表示目录已装载；`catalog` 包含最近刷新时间、累计失败次数及错误类别；`transport` 包含物理出口、根证书数量/代次/加载完整性和 ECH 建连结果。时间使用 Unix 秒，计数从进程启动累计，不主动测速；最近一次失败不会因为后来成功而从计数中消失。HTTP 401、403、407、429 分别归类为认证失效、拒绝访问、代理认证和限流，日志中的限流错误会附带有效的 `Retry-After` 秒数。状态不包含 token、PSK、节点地址或远端错误正文；和 provider 一样，仅向受信任网络开放诊断监听端口。

```text
oixc-proxy traffic [--config PATH | --file PATH] [--all] [--from TIME] [--to TIME] [--json]
oixc-proxy login [--config PATH] --output PATH
oixc-proxy information [--config PATH] --output PATH
oixc-proxy preview-nodes [--config PATH] [--refresh] [--disable-node-filter]

oixc-proxy serve [--config PATH] [--traffic-file PATH]
oixc-proxy serve-map [--token-file PATH] [--listen IP] [--base-port PORT] [--traffic-file PATH]
oixc-proxy version
oixc-proxy install-launch-agent [--config PATH]
oixc-proxy install-systemd [--config PATH]
oixc-proxy install-windows-service [--config PATH]
oixc-proxy uninstall-windows-service
```

`information` 发起只读账户/API 请求，并以 `0600` 权限创建新的 JSON 文件；它拒绝覆盖已有文件。

`serve` 是常规命名节点网关。生成的 provider 中，不同用户名/密码组合会在同一个混合 HTTP/SOCKS5 端口选择不同托管节点。它还会为 `/surge-proxies.conf`、`/clash-proxies.yaml` 和 `/healthz` 提供 `GET`/`HEAD`。默认声明 SOCKS5，附加 `?all=1` 可列出所有节点，附加 `?http=1` 可将代理声明为 HTTP。

`serve-map` 自行获取相同的 Fusion/CIA 目录，然后为每个节点分配一个回环 SOCKS5 端口，默认从 7200 开始。其默认受保护 token 文件为 `token.txt`。该命令不提供 HTTP 节点列表端点。目录每小时刷新一次：地址、PSK 或 ECH 配置变化的节点会在原端口上原地更新；新增或移除的节点只记录日志，因为重新编号端口会把客户端导向其他节点，需要重启 `serve-map` 才能重新映射。

`version` 会输出包版本、构建二进制时的 Git commit id（短 hash；工作区存在未提交变更时追加 `-dirty`）以及 UTC 构建时间。元数据由 `build.rs` 在编译时捕获；如果不在 Git checkout 中，则 commit id 显示为 `unknown`。

已移除的 `serve-provider`、单节点 `serve --index`、`dump-*`、`probe-*`、`seal-bundle`、`install-bundle` 和 `inspect-binary` 命令不会恢复。它们所依赖的逆向知识保留在 [`docs/protocol.md`](docs/protocol.md) 中。

## 在 Windows 上安装服务

支持 Windows x64，使用 Windows 原生 SCM 服务，不依赖 NSSM/WinSW。在**管理员 PowerShell** 中下载并检查 `install.ps1`，准备好配置后安装：

```powershell
gh release download --repo we11adam/oixc-proxy --pattern install.ps1
.\install.ps1 -InstallService -Config C:\secure\oixc-proxy.conf
Get-Service oixc-proxy
```

脚本将程序安装到 `%ProgramFiles%\oixc-proxy`，把首次提供的配置复制到 `%ProgramData%\oixc-proxy\oixc-proxy.conf`，并限制目录及新文件仅 SYSTEM/Administrators 可访问。已有配置和服务不会被覆盖。配置中的相对文件路径相对于复制后的配置目录；额外 token/密码文件须单独放到受保护位置或使用绝对路径。

服务以 LocalSystem 运行，延迟自动启动，失败后 5 秒重启；仅在代理与控制端点绑定完成后报告 Running。配置旁保存 `oixc-proxy.log`、节点缓存和 `traffic.jsonl`。管理命令使用受 ACL 保护、拒绝远程连接的本地命名管道，需管理员权限。无需开放额外管理端口，也不会自动修改防火墙。

```powershell
$proxy = "$env:ProgramFiles\oixc-proxy\oixc-proxy.exe"
& $proxy reload-config
& $proxy traffic --all
Restart-Service oixc-proxy
& $proxy uninstall-windows-service
```

SCM Stop/Shutdown 会触发最终不足一分钟的流量回写；`Restart-Service` 先 Stop 再 Start。强制结束进程、崩溃、断电或系统停止超时仍可能丢失未落盘数据。卸载仅停止并删除服务，保留程序、配置和历史。日志持续追加，需自行归档。

从源码构建时可在 Windows 安装 Rust MSVC 工具链和 Visual Studio C++ Build Tools，执行 `cargo build --release`，再用 `install.ps1 -BinaryPath .\target\release\oixc-proxy.exe -InstallService -Config C:\secure\oixc-proxy.conf` 安装本地构建。完整升级、回滚与时区说明见 [DEPLOY.md](DEPLOY.md#windows原生服务)。

## 在 macOS 上安装服务

以当前登录用户运行：

```sh
target/release/oixc-proxy install-launch-agent
```

该命令会验证配置，将当前可执行文件安装为 `/usr/local/bin/oixc-proxy`，创建 `~/Library/LaunchAgents/io.oixc.proxy.plist`，然后 bootstrap 并启动服务。如果复制二进制需要管理员权限，安装器只会为该复制操作请求 `sudo`。禁止对整个安装命令使用 `sudo`。

日志位置：

```text
~/Library/Logs/oixc-proxy.stdout.log
~/Library/Logs/oixc-proxy.stderr.log
```

检查服务状态：

```sh
launchctl print "gui/$(id -u)/io.oixc.proxy"
```

需要重启时，显式发送 SIGTERM，让服务先补写流量再退出：

```sh
launchctl kill SIGTERM "gui/$(id -u)/io.oixc.proxy"
```

安装器生成的 `KeepAlive=true` 会自动拉起新进程。命令返回仅表示信号已发送，应等待新 PID 和健康检查恢复。不要用 `kickstart -k` 保证补写：本机手册未承诺其具体停止信号。系统级 LaunchDaemon 使用 `sudo launchctl kill SIGTERM system/io.oixc.proxy`，以实际服务域和标签为准；更多更新步骤见 [部署文档](DEPLOY.md)。

当 `perf-trace-sample-every` 非零时，stderr 日志会包含已脱敏、按请求划分的性能事件，覆盖 SOCKS 解析、物理出口初始化与切换、连接使用的接口/源地址/地址族、DNS/TCP/TLS 建连、Snell transport 新建与复用、首个 Snell flight、双向首包和 relay 清理。追踪默认关闭，避免同步日志输出拖慢数据面。它绝不会记录 token、PSK、目标名称、远端地址、ECH 配置或派生密钥材料。

## 在 Linux 上安装服务

以当前登录用户运行：

```sh
target/release/oixc-proxy install-systemd
```

该命令同样会安装 `/usr/local/bin/oixc-proxy`，创建 `~/.config/systemd/user/oixc-proxy.service`，重新加载用户级 service manager 并启用服务。它拒绝覆盖已有 unit。

```sh
systemctl --user status oixc-proxy.service
journalctl --user -u oixc-proxy.service
```

重启使用 `systemctl --user restart oixc-proxy.service`。生成的 unit 默认先发送 SIGTERM，让进程补写流量后退出；`TimeoutStopSec=10s` 到期仍未退出才强杀。自定义 unit 的信号和超时设置可能不同，核对方法见 [部署文档](DEPLOY.md)。

在无头主机上，管理员可运行 `loginctl enable-linger USER`，使用户服务在注销后继续运行。

## 架构与安全属性

控制面流程：

1. 为每个托管请求生成新的 age/X25519 identity。
2. 发送 bearer token、Unix 时间戳、age recipient 和请求 HMAC。
3. 对准确的加密响应字符串验证 HMAC。
4. 严格解码 Base64、ASCII armor 和 age，并实施 8 MiB 限制。
5. 严格解析单个 YAML 文档并验证 Snell ECH 或 AnyTLS profile。
6. 对 Fusion/CIA 名称 allowlist 采取 fail-closed 策略。

数据面流程：

```text
Surge / Clash provider
  -> 共享混合 HTTP/SOCKS5 监听器
  -> 用户名选择托管节点
  -> cloud-nodes.com 的签名私有 DNS
  -> 验证证书且强制 ECH 的 TLS 1.3
  -> 与 TLS exporter 绑定的 Snell Identity v2
  -> Snell v4 TCP 或 UDP record
  -> 请求的目标地址
```

连接按需建立：加载目录时不会探测全部节点。新建 TCP 会话时，Identity v2 和加密 CONNECT record 会编码到一次 TLS write 中。SOCKS 成功响应不会等待 Snell CONNECT 状态，因此客户端可以立即发送首个 payload；该状态会在首次上游读取时消费。只有双方都交换 Snell zero record 后，可复用传输连接才会归还连接池。

所有节点 dialer 共用一个系统根证书库、密码学 provider 和签名 DNS 缓存。冷启动的签名 DNS A/AAAA 查询会并发执行，并按 host 合并相同请求；TCP 地址尝试使用错峰 Happy Eyeballs 竞争，并记住节点上次成功的地址。

ECH 外层 ClientHello 使用 `h2` / `http/1.1`，真实的 `snell-ech/1` ALPN 仅位于加密内层。仓库内保留了范围很小的 [rustls 补丁](vendor/README.md)，证书验证和强制 ECH 策略保持启用。

服务端拒绝 ECH 配置时，`serve` 和 `serve-map` 会立即请求刷新目录；跨节点并发失败合并，30 秒内最多触发一次。刷新失败保留原目录。握手仍优先使用经认证的服务端 ECH 重试配置，只重试一次；新目录用于后续连接，不重放已经发送的应用数据。

密码学和协议层均在本仓库实现。Rust crate 提供基础原语（`argon2`、`aes-gcm`、`hmac`、`sha2`）、age 和 ECH-TLS（`rustls`）；项目没有使用第三方 Snell 实现。

## 开发检查

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo build --release
```

单元测试包含 Go/Rust 兼容性的固定测试向量，覆盖请求 HMAC、Identity v2、Argon2id record key、CONNECT 编码和私有 DNS 签名。在线验证还应覆盖 `/healthz`、非空 Fusion/CIA provider、共享端口 SOCKS 路由、`serve-map` 和真实 HTTPS 请求。

可用临时端口、配置和缓存验证新功能，不修改现有服务：

```sh
OIXC_LIVE_CONFIG="$HOME/.config/oixc-proxy/oixc-proxy.conf" \
OIXC_LIVE_BINARY="$PWD/target/release/oixc-proxy" \
cargo test --test live_features -- --ignored
```

该测试使用配置中的 token 进行只读 API 请求，在临时目录启动独立实例，检查状态、筛选预览、Clash GET/HEAD 账户信息和实际 HTTPS 代理请求，结束时自动停止测试进程。

## Go/Rust Snell 客户端基准测试

仓库包含一个仅监听回环地址的 Rust 基准服务器，以及对应的 Go/Rust 客户端。服务器会验证真实 Identity v2 握手、解码 Snell v4 record、实现 zero-record 复用握手并回显应用 payload。两个客户端都使用各自的生产 Snell 客户端和连接池实现。

运行标准对比矩阵：

```sh
scripts/benchmark-go-vs-rust.sh
```

该脚本会构建优化客户端，在 `127.0.0.1:19090` 启动服务器，并比较新建连接、顺序复用、并行复用、按 32 KiB 应用写入拆分的生产式 1 MiB stream，以及单次写入 1 MiB 的 API 压力场景。工作线程的响应缓冲区会复用，避免将 allocator 噪声计入每次操作。若 Go 仓库不在 `/Users/adam/Projects/oixc-go`，可设置 `GO_OIXC_ROOT`；还可通过 `BENCH_LISTEN` 选择其他回环端口，或通过 `RESULTS_FILE` 保留原始 NDJSON 结果。

该基准有意用回环 TCP 和一个静态 exporter 值替代 ECH-TLS，用于隔离 Identity v2、Argon2id、Snell v4 framing/encryption、应用 I/O 和连接池性能。它不测量 DNS、TCP 网络 RTT、TLS/ECH 握手、SOCKS5 解析或远端节点性能。

另行运行仅 Rust 的端到端回环网关矩阵：

```sh
scripts/benchmark-rust-gateway.sh
```

该矩阵在保留认证 Snell 基准服务器的同时，为每个逻辑操作加入新的本地 TCP 连接、SOCKS5 协商、固定路由网关、relay task 和可选性能追踪。设置 `TRACE_SAMPLE_EVERY=1` 可量化完整追踪开销；不设置则测量默认的无追踪数据路径。
