# 更新日志

**中文** | [English](CHANGELOG.en.md)

本文件记录 `oixc-proxy` 各版本中值得注意的变更。版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [0.12.0] - 2027-01-01

### 新功能

- 可通过 `lan-auth-username` 和 `lan-auth-password` 为远程 Surge、Clash、raw 和 `/status` 请求开启 HTTP Basic 鉴权，支持热重载。远程 raw 仍需显式开启 `allow-remote-raw-provider`。
- 新增实验性团队支持。`teams` 可查询席位和用量，`team-member-id` 和 `team-token` 分别用于选择席位和配置独立团队凭据。各席位缓存相互隔离，切换失败保留原目录。**尚未实现新版设备登记与设备证明，要求这些凭据的面板会拒绝团队节点请求。**

### 网络恢复

- 双栈 DNS 可先返回可用地址并在后台补齐结果。备用 DNS 错峰查询，节点拨号失败或停滞时可在原时限内重查地址。raw 导出的兜底地址仅在同一网络代次内保留 5 分钟。
- Snell、AnyTLS 和 CDN 外层 TLS 握手被重置或提前关闭时，鉴权前等待 300 毫秒后重试一次。
- macOS 和 Linux 唤醒后重新检查出口、清理旧空闲连接并重新调度节点刷新，服务端冷却计入休眠时间。`/status` 和 `diagnose` 显示最近唤醒时间、刷新阶段和剩余等待时间。

## [0.11.1] - 2026-11-26

### 修复

- 修复 AnyTLS 和 WebSocket CDN 的半关闭行为，避免客户端结束上传时截断仍在接收的响应。改善 AnyTLS 握手并发、心跳、填充和 UDP 回包处理。
- 限制节点列表 HTTP 服务的并发、响应写入时间和 raw DNS 缓存容量。HTTP 代理独立计算请求头大小，SOCKS5 UDP 统一处理 IPv4 和映射的 IPv6 地址。
- 为 Snell UDP 关闭设置超时，定期清理空闲连接，在网络切换和服务退出时回收过期连接。

### 性能

- 后台更新物理出口快照，减少拨号等待。降低 DNS 缓存、AnyTLS 帧处理及流量计数开销，并批量写入 WebSocket 帧。
- 复用 AnyTLS 的 TLS 配置以支持会话恢复，并让 SOCKS5 上传缓冲对齐 Snell v4 记录大小。

## [0.11.0] - 2026-11-24

### 新功能

- `install.sh --restart` 可更新正在运行的 macOS launchd 和 Linux systemd 服务。原子替换二进制后优雅重启，验证新 PID、监听地址和 HTTP 端点，失败时自动恢复旧二进制并验证服务。

### 修复

- API 与普通节点解析识别 Fake-IP，通过物理出口进行有界 UDP/TCP DNS 恢复；按网络快照缓存并合并并发请求，单个请求取消不影响其他等待者。私有签名 DNS 同步增加 TCP 恢复和取消隔离。
- 后台刷新区分临时故障与明确 401 / 已验证空目录；明确失效时撤销旧节点并持久化失效标记，后续有效刷新可恢复。保留 `refresh=1` 失败返回 503 且不覆盖旧目录/缓存的约定；映射端口不因节点暂时失效而重排。
- 为刷新增加 5～300 秒退避，遵守秒数及 HTTP 日期形式的 `Retry-After`；手动、定时、ECH 和 provider 请求共享等待期限，网络切换不绕过服务器冷却。
- 统一 HTTP 认证与转发的请求头检查，拒绝重复认证头、无效头名、控制字符、歧义请求行及 CONNECT 请求体；SOCKS5 TCP/UDP 严格校验域名与 UTF-8，不再有损替换非法字节。

## [0.10.0] - 2026-11-08

### 新功能

- `raw=1` 按源协议混合导出 Snell 与 AnyTLS；CDN AnyTLS 使用 Spike 扩展 `obfs=wss-tls`、`obfs-host` 和 `obfs-uri`，分别保留拨号 IP、外层域名、内层 SNI 和 path。沿用筛选、原顺序、名称去重、访问控制及 DNS 最后成功缓存，跳过残缺或不安全参数；Snell 行保持原格式。
- 增加 AnyTLS TCP / UoT v2 UDP、鉴权、Settings / SYN-ACK、padding 更新、空闲心跳及带网络代次隔离的会话复用，接入现有 HTTP/SOCKS5 网关与业务字节统计。
- 增加 CDN 双层 TLS carrier（TLS → WebSocket → TLS → AnyTLS），使用现有私有 DNS、物理出口和证书库恢复；WebSocket 校验 HTTP 握手，限制缓冲，提供有序 flush 及取消清理。两层均要求证书验证。真实官方节点互通尚未验证。

### 修复

- 兼容节点订阅中的 `oixcloud`，保存可选 `traffic-rate`（支持非负小数）和 `warp` 元数据到缓存，修复新增字段导致整份节点目录不可用的问题。元数据不改变连接协议、provider 或真实字节统计，单独变化不重建连接池。
- 订阅文档、节点、ECH 选项和缓存封装统一忽略未知扩展字段；已知字段类型、协议/身份/证书校验、缓存账户绑定及格式版本仍严格检查，本地配置和管理命令保持严格解析。

## [0.9.0] - 2026-11-02

### 修复

- 兼容新版订阅省略 `identity-version`：缺失时默认使用 Identity v2，修复全部远程节点因缺少迁移字段而被跳过、强制刷新返回 503 的问题；本地缓存同样兼容。显式旧身份版本、Legacy 回退、非 ECH-TLS、错误 ALPN 和跳过证书验证仍被拒绝。

### 新功能

- Surge / Clash provider 支持 `refresh=1`：等待远程完整有效目录拉取、校验、缓存持久化及内存更新后返回，可组合 `all=1`、`raw=1`、`http=1`；失败返回 HTTP 503，不回退输出旧节点，并保留旧目录和磁盘缓存。raw 权限先检查，HTTP 强制刷新限制为单个待处理请求。

## [0.8.0] - 2026-10-23

### 变更与升级提示

- Surge / Clash provider 默认改为 SOCKS5；需要 HTTP 声明的客户端必须在订阅 URL 中显式添加 `http=1`，可与 `all=1` 组合。旧 `socks` 参数不再参与协议选择；`raw=1` 不受两者影响，混合监听器仍同时接受 HTTP 和 SOCKS5。
- 最低 Rust 版本、仓库工具链、CI 和 release 构建统一升级至 1.99.1；已编译的发布包不需要安装 Rust。

### 新功能

- `/surge-proxies.conf?raw=1` 可直接导出 Snell v4 ECH-TLS 节点，保留策略名清洗及重名后缀，支持 `all=1`；跳过不支持或无法安全表示的节点，并在状态/诊断中提供跳过计数。
- raw 地址解析复用现有签名私有 DNS / 系统解析，优先 IPv4；跨请求最多并发 8 个解析、单次超时 2 秒。失败时依次回退到进程内的最后成功地址、原始域名；缓存跨请求及目录刷新共享，重启清空，不持久化。
- raw 导出包含真实节点地址、PSK 和 ECH 配置，默认仅允许回环 TCP 对端；远程需显式开启 `allow-remote-raw-provider=true`，支持热重载。接口没有额外认证或加密，必须限制可信访问范围，响应保持 `Cache-Control: no-store`。

### 修复

- raw 导出允许现有私有 DNS 支持的下划线域名，避免有效节点因过严的主机名校验而缺失；仍拒绝参数注入字符。

## [0.7.0] - 2026-10-21

### 变更

- 最低 Rust 版本升至 1.99，本地工具链、CI 和 release 构建统一固定为 1.99.0。

### 新功能

- 增加 Windows x64 支持：原生 SCM 服务安装/卸载、延迟自动启动、失败重启、私有日志，以及 Stop/Shutdown 时最终流量回写。
- 新增 `install.ps1`，支持发布包 SHA256 校验、本地构建安装、受保护目录、保留旧二进制及可选服务安装；已有配置和服务不覆盖。
- Windows 使用受 ACL 保护的本地命名管道、原生网卡发现和接口绑定、文件锁与本地时区；新增 Windows 测试及 release ZIP 产物。

## [0.6.1] - 2026-10-07

### 修复

- 内置 rustls 更新到 0.23.45，修复 GHSA-2mjx-qc3c-rqvc（影响 0.23.13–0.23.44）；ECH 被服务端拒绝时，按 RFC 9849 改为以公开名称校验证书。
- 生成的 systemd unit 允许写入配置文件所在目录，节点缓存、流量日志和本地控制 socket 不再因 `ProtectSystem=strict` 写入失败。
- 本地控制 socket 在 SIGTERM、SIGINT 及正常退出时删除；accept 遇到临时错误（如文件描述符耗尽）时继续服务；路径超过系统 socket 长度限制时仅停用控制命令并告警，不再导致服务启动失败。
- 停止时直到最终补写前持续计入流量，退出过程中仍在传输的数据不再漏计。
- `login --output` 取得新 token 但保存失败时，输出该 token 供手动写入配置，避免原 token 已被重绑定而新 token 丢失。

### 使用说明与验证

- rustls 修改改为 `vendor/rustls-ech-outer-alpn.patch`，由 `scripts/vendor-rustls.sh` 从官方发布版本生成和校验；发布流程校验内置源码，并每周检查是否有更新的 rustls 0.23.x。

## [0.6.0] - 2026-10-06

### 新功能

- `traffic` 查询和人类可读输出尊重本机时区及 `TZ`；时间参数支持无后缀本地时间、`Z` 和显式 UTC 偏移，夏令时不存在/歧义时间要求显式偏移。磁盘及 JSON 仍保留 Unix 秒，旧统计文件无需迁移。
- 新增本地 TCP/UDP 应用层上传、下载流量统计，`serve`/`serve-map` 默认每分钟将时间戳和增量同步到配置/token 文件旁的 `0600` JSONL 文件；独立线程写盘，正常退出补写，重启保留历史。支持 `--traffic-file`，避免多实例共用文件；写入失败保留内存增量重试，未完成末行可恢复。
- 新增 `traffic [--all] [--from TIME] [--to TIME] [--json]`，只读查询累计历史或按采样时间筛选时段，分列 TCP/UDP 上传、下载；仅包含已落盘样本，不等同账户计费，异常退出可能丢失未落盘部分。中英文文档说明统计精度、故障和存储边界。
- 控制面请求对齐官方 v0.0.39 的 `User-Agent: oixCloud Helper` 和 `X-oixCloud-Client: oixcloud-helper`。
- 新增 `login --output PATH`，显式导入配置中的旧 token，调用官方重绑定接口取得 Helper 专属 token，并保存到新的 `0600` 配置；保留其他设置、不覆盖原配置、不自动重载服务，也不重试或回退到备用 API。启动和只读命令不会自动迁移 token；暂不提供邮箱/密码登录。

### 使用说明与验证

- SIGTERM、SIGINT（Ctrl-C）及正常退出会补写并同步不足一分钟的流量；新增真实进程信号和 TCP/UDP 流量回归测试。SIGKILL、崩溃或断电仍可能丢失未落盘部分。
- macOS 更新流程改为显式 SIGTERM 并等待 KeepAlive 拉起新进程；中英文 README、部署文档和部署 Skill 统一说明优雅重启、systemd 默认信号及生成 unit 的 10 秒停止超时。

## [0.5.0] - 2026-10-05

### 新功能

- 新增 `refresh-nodes`，通过私有控制 socket 手动刷新正在运行的节点目录，无需重启。命令等待实际结果；失败保留原目录和连接池，与定时及 ECH 触发的刷新串行执行。
- 新增 `reload-config`，支持热重载 token、API 地址、节点过滤、超时、并发、复用、刷新间隔和性能日志采样。先校验并准备新状态，失败保留完整当前配置；token 或 API 地址变化时先获取并验证新目录。已有隧道继续运行，调低客户端连接上限时计入已有连接。
- 新增 `diagnose --output PATH`，导出权限为 `0600`、禁止覆盖的脱敏 JSON 诊断包。包含当前生效配置摘要、运行信息、匿名节点状态、最近 128 条刷新/重载事件及每节点最近 16 条 ECH 建连事件；不包含 token、PSK、地址、路径、节点名、过滤条件或原始日志。磁盘配置损坏时仍可导出。
- 新增 `/status`，显示目录刷新结果、缓存年龄、物理出口、根证书状态和 ECH 建连统计；每节点提供健康状态、连续失败次数、DNS/TCP/TLS/总耗时及最近 64 次成功连接的 p50/p95。统计来自真实物理建连，不主动测速，也不重复统计复用会话。
- 新增 `api-fallback-urls`，允许最多三个可信的 HTTPS 备用 API 地址。网络错误、超时和 HTTP 5xx 可回退，全部尝试共用一个请求时间预算；认证、限流、格式及签名错误不回退。
- 新增 `node-filter-lines`、`node-filter-regions`、`node-filter-include`、`node-filter-exclude` 和 `preview-nodes`，支持按名称进行本地字面筛选和只读预览；保留默认 Fusion/CIA 筛选及现有绕过方式。
- Clash provider 成功响应附加有效的 `Subscription-Userinfo`，提供实际流量、额度及可选到期时间。元数据与账户绑定的节点缓存一起保存，缺失、无效或过期时省略；认证失效时清除。

### 修复

- ECH 外层 ClientHello 使用浏览器常见的 `h2` / `http/1.1` ALPN，Snell 协议标识只放在加密的内层。
- ECH 配置被服务端拒绝时触发节点目录刷新，多节点请求合并并限制为每 30 秒最多触发一次；刷新失败保留已有目录。
- DNS/TCP 连接错误保留底层错误类型，使诊断可以正确分类常见网络故障。

### 使用说明

- 新管理命令仅支持 `serve`，通过配置目录内权限为 `0600` 的 Unix socket 通信，需以服务用户运行（root 服务使用 `sudo`）。
- `listen`、`nodelist-listen`、`outbound-ip`、`udp-port-range` 和 `udp-advertise-address` 的变化需要重启，热重载会拒绝整次修改。
- 未变节点在刷新和仅调整过滤时保留连接池及统计；token 或拨号/复用参数变化会重建客户端并关闭旧空闲连接。账户绑定的旧版缓存仍可读取，账户元数据在首次成功刷新后补齐。
- 更新中英文命令示例、故障排查、脱敏范围和安装版本说明。

## [0.4.0] - 2026-10-01

### 新功能

- 新增 `tcp-idle-timeout` 配置，关闭长时间没有数据往来的 TCP 隧道。默认 1 小时，取值范围 1 分钟到 24 小时，适用于 SOCKS5、HTTP CONNECT 和普通 HTTP 转发。
- serve-map 每小时原地刷新节点路由，节点轮换地址、PSK 或 ECH 配置后无需重启；端口与节点名的对应关系保持不变，新增或移除的节点只记录日志。

### 行为变更

- 普通 HTTP 代理连接每条只转发一个请求，最终响应头始终带 `Connection: close`。这样可以避免 keep-alive 连接上的后续请求连同 `Proxy-Authorization` 被发往错误的上游。帧边界不明确的请求会在拨号前被拒绝；支持 `Expect: 100-continue`，1xx 中间响应原样透传；Upgrade 请求仍按不透明隧道转发。
- 监听器不再因单个连接的 accept 错误停止；资源耗尽（EMFILE、ENFILE、ENOBUFS、ENOMEM）时退避后重试；遇到其他无法恢复的错误时进程带错误退出，交由服务管理器重启。
- 选择 IPv6 源地址时会跳过 tentative 和 DAD 失败的地址，并按“全局优先于 ULA、preferred 优先于 deprecated、稳定地址优先于临时地址”排序。显式配置的非回环 `outbound-ip` 仍按原样使用。

### 修复

- Snell：每次写入记录后都会 flush，修复数据滞留在 TLS 缓冲区导致转发停顿的问题。
- Snell：复用空闲连接前先探测其是否仍然可用；连接回收限时 2 秒，关闭时不再逐个串行等待。
- ECH：服务端下发 retry configs 时使用新配置重试握手。
- SOCKS5：客户端半关闭后继续等待上游响应，不再被 2 秒关闭超时截断；上游先结束的连接视为正常结束，Snell 连接可以回到连接池复用。
- SOCKS5：UDP 关联遇到单个错误数据报时只丢弃该数据报，不再整体中断；空闲计时同时统计双向流量；无法建立关联时返回 SOCKS5 失败应答。
- HTTP：转发与 CONNECT 请求一起发出的首批数据；继续扫描后续请求头以查找代理凭据；绝对形式请求中的 IPv6 字面量地址可以正常拨号。
- DNS：忽略来源或问题段不匹配的响应，SERVFAIL 和截断响应会重试；只有 A/AAAA 都成功时才长期缓存，部分成功的结果只短暂缓存。
- TLS：系统信任库不完整时在后台重新加载，不阻塞拨号。
- 节点目录：忽略未知的顶层字段，单个无法使用的节点被跳过并记录日志，不再导致整个目录被拒绝。
- API：错误响应正文按字符边界截断，修复遇到中文等多字节文本时的崩溃。

### 性能

- Snell 下载方向直接从解密后的记录写出，省去一次拷贝。
- ECH 连接尝试失败时立即开始下一个地址的尝试（RFC 8305），不再等待 250ms 的错开间隔。
- macOS 上复用默认路由查询结果，最多每 30 秒重新检查一次，拨号不再排队等待 `route` 进程。
- 关闭 tracing 时不再构造 trace 字段。

### 文档

- 节点过滤说明中移除已不再适用的 IXP。

## [0.3.0] - 2026-10-01

### 性能

- Snell 记录层的 AES-128-GCM 改用 `ring` 实现。1 KiB 记录的加解密吞吐约为原来的 1.95–1.99 倍，最大记录约为 2.8–2.94 倍；64 字节的小帧略慢，端到端吞吐没有稳定可测的提升。

## [0.2.2] - 2026-09-29

### 修复

- TLS：系统信任库不完整导致 `UnknownIssuer` 时刷新信任库并重试一次，刷新之间有 30 秒冷却。

### 诊断

- 增加物理出口选择相关的 tracing。

## [0.2.1] - 2026-09-15

### 修复

- 在受限的 Linux 环境中无法枚举网卡（`getifaddrs` 被拒绝）时，仍保留固定的 `outbound-ip`；systemd 单元允许 `AF_NETLINK`。

## [0.2.0] - 2026-09-15

### 新功能

- 新增 `udp-port-range` 和 `udp-advertise-address`，用于固定 UDP 中继端口范围和对外通告的地址。
- 绑定并跟踪物理出口：macOS 上绑定网卡以绕过隧道接口；非回环的 `outbound-ip` 作为严格的源地址；网络变化时让 DNS 缓存、地址偏好和空闲连接失效。
- API 请求的 User-Agent 取自 Cargo 包版本。

### 修复

- 节点目录缓存与账号绑定（HMAC 指纹和带版本的封装），拒绝旧格式、超大或属于其他账号的缓存。

### 文档

- 提供中英文 README 和部署 skill 文档，补充 UDP 默认值说明。

## [0.1.0] - 2026-09-01

首个 Rust 版本。

### 新功能

- 混合 HTTP/SOCKS5 入站监听器；`socks5-listen` 更名为 `listen`，旧名称保留为别名。
- 节点过滤只发布名称包含 `Fusion` 或独立 `CIA` 标记的节点，可用 `--disable-node-filter` 或 `?all=1` 关闭。
- 节点列表默认通告 HTTP 代理，加 `socks=1` 改为 SOCKS5；提供 `/clash-proxies.yaml` Clash provider；Surge provider 不再包含 test-timeout。
- 启动时可直接使用节点缓存。
- `version` 子命令输出版本、提交和构建时间。
- 启动时提高 `RLIMIT_NOFILE`。
- 面向 macOS 和 Linux musl（x86_64/aarch64）的发布流水线和 `install.sh`，以及部署指南 `DEPLOY.md`。

### 性能

- Snell 热路径：原地 AES-GCM、缓冲读取和批量写入、ARMv8 加密指令，去掉异步互斥锁。
- DNS 与 TCP 竞速：共享传输上下文、合并签名 DNS 查询、A/AAAA 并发查询、错开的连接尝试。
- 拨号时间预算、采样的性能 tracing 和连接复用调优。

[0.12.0]: https://github.com/we11adam/oixc-proxy/compare/v0.11.1...v0.12.0
[0.11.1]: https://github.com/we11adam/oixc-proxy/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/we11adam/oixc-proxy/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/we11adam/oixc-proxy/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/we11adam/oixc-proxy/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/we11adam/oixc-proxy/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/we11adam/oixc-proxy/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/we11adam/oixc-proxy/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/we11adam/oixc-proxy/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/we11adam/oixc-proxy/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/we11adam/oixc-proxy/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/we11adam/oixc-proxy/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/we11adam/oixc-proxy/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/we11adam/oixc-proxy/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/we11adam/oixc-proxy/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/we11adam/oixc-proxy/releases/tag/v0.1.0
