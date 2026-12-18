# 演进规划与技术债待办 (Roadmap & Tech-Debt Backlog)

> **定位**：本文档是 `v5.0.0` 契约冻结后的**活待办清单（Living Backlog）**，集中登记已识别但刻意延后至 `v5.1+` 的结构拆解、类型/测试治理、可观测性升级、运维打包与访客体验增强事项，防止在日常迭代中遗忘或演变为失控的技术债。
>
> **维护纪律（随改随增、做完即删）**：
> - **新增**：在审计、代码审查或功能权衡中决定延后的非阻塞重构、运维项或体验项，**必须**在同一 PR 中按下方格式追加条目（编号、目标里程碑、涉及模块与验收口径），并在中英文镜像 `docs/TODO.md` 与 `docs/en/TODO.md` 保持同步；
> - **删减 / 收敛**：条目在某次 PR 中完成后，**必须**在同一 PR 中从本文移除（已完成里程碑变更统一沉淀到 `CHANGELOG.md`，避免本文沦为“打勾墓地”）；若仅完成其中一部分，只保留未完成的子项；
> - **与 `TODO(major):` 的分工**：涉及破坏线协议/配置契约或跨层不变量的源码妥协，仍须按 [核心原则第二节](./CONSTITUTION.md#二、变更尺度与演进机制) 在源码中标注可检索的 `TODO(major):`，并同步登记到下方 Track D；
> - **联动卡点**：本清单的增删检查已接入 `AGENTS.md`、[审查清单](./REVIEW_GUIDELINES.md)、[正式发版核对清单](./RELEASE_CHECKLIST.md) 与 PR 模板。

---

## Track A：`v5.1` 前端热点拆解与测试模块化

> 目标：在**零协议变更、零行为回归**前提下，优先在 `v5.1` Wave 3 拆解核心前端热点文件并推进测试模块化，低收益外观拆分顺延至 `v5.2+` 按需进行。

### 1. Service Worker 与门户热点拆解

- **`TD-FE-01`（`v5.1` Wave 3）拆解 `web/src/sw/fetch_router.ts`（约 3,000 行）**：按职责拆分为 `csp_rewriter.ts`（CSP 改写与 nonce 传播，拆解时顺带支持带路径的 `backendOrigin/path` 源表达式改写）、`response_headers.ts`（状态码表 / 头净化 / RFC 5987）、`request_headers.ts`（请求头与 Fetch Metadata / WebDAV 改写）、`fetch_auth.ts`（抗 CSRF 门禁）、`gateway_pages.ts`（网关合成错误与跨源提示页）、`download_handler.ts`（复用主路由通用隧道辅助，消除重复逻辑），使 `fetch_router.ts` 收敛至 ~350–400 行纯编排层。
- **`TD-FE-05`（`v5.1` Wave 3）抽离可单测的 `PortalController`（`web/src/portal/app.ts`，约 1,165 行）**：消除顶层模块级可变 `let` 与 import 即执行副作用，抽离 `PortalController` 与 `SandboxMountManager`，并为 `app.ts`、`signaling_client.ts`、`stats_collector.ts` 与 `sw.ts` 补齐单元测试。
- **`TD-FE-02`（延后 / 按需 `v5.2+`）拆解 `web/src/sw/session_registry.ts`（约 1,950 行）**：按需抽离 `enter_nonce_store.ts`、`download_token_store.ts`、`child_nav_queue.ts` 与 `client_pruner.ts`，统一泛型有界 TTL 集合淘汰逻辑。
- **`TD-FE-03`（延后 / 按需 `v5.2+`）拆解补丁单文件（`object_embed_patch.ts`、`cookie_patch.ts`、`child_iframe_patch.ts`、`nav_patch.ts`）**：在触及对应模块的功能或缺陷修复时顺势按关注点拆出子模块（MIME/CSP 白名单、W3C CookieStore Polyfill、`ChildRealmBridge` 类与下载/表单/Worker 子补丁）。
- **`TD-FE-04`（延后 / 按需 `v5.2+`）拆解 `portal/core/bridge.ts`、`sw/stream_bridge.ts` 与 `portal/ui/modals.ts`**：在触及对应模块时按需拆出 `http_bridge.ts` / `ws_bridge.ts`、`request_body.ts` 与独立弹窗视图模块。

### 2. 剩余类型契约与测试模块化

- **`TD-FE-06`（延后 / 按需 `v5.2+`）收口剩余前端重复工具与 `RealmWindow` 类型**：在 `shared/csp.ts`、`env.d.ts`、`GATEWAY_INTERNAL_HEADERS`、Cookie 路径卫生与核心 IPC 联合类型落地后，剩余项（`MessageChannel` 带超时 RPC 封装、属性描述符保存恢复、`setIdlHandler` 与 `RealmWindow` 类型消除剩余 `as unknown as` 强转）随热点模块拆解顺势收口。
- **`TD-FE-08`（`v5.1` Wave 3 / Phase B）按领域拆分前端测试并消除旧睡眠等待**：在 `test/web/_loader.mjs` 缓存与 Playwright Chromium / Firefox / WebKit 跨引擎冒烟套件落地后，继续将编年体追加的 `test/web/frontend.test.mjs` 与 `test/e2e/browser_suite.test.mjs` 按领域拆分为独立测试文件，替换 `frontend.test.mjs` 中既有短 `setTimeout` 等待为确定性条件等待（`waitFor` / 事件承诺），并补充移动端视口（390px）与键盘无障碍 CDP 自动化断言。

---

## Track B：`v5.1` Go 后端契约、结构化日志与解耦

> 目标：在保持 `pkg/` 无环 DAG 与既有锁序不变量的前提下，于 `v5.1` Wave 2 优先交付稳定的进程编排契约、入口拆解与 `log/slog` 结构化日志，低收益外观拆分顺延至 `v5.2+`。

### 1. 入口拆解与包解耦

- **`TD-GO-01`（`v5.1` Wave 2）拆解 `cmd/agent/main.go` 与 `cmd/signal/main.go`**：将 `runAgent` 与 `runSignal` 拆分为 `config.go`、`commands.go`（`-check` / `-health` / `-mint-link` / `-revoke-cap`）、`metrics_server.go` 与轻量 `main.go`，并抽取共享的 CLI 脱敏错误与指标服务初始化代码。
- **`TD-GO-02`（延后 / 按需 `v5.2+`）拆解 `pkg/proxy/` 高复杂度文件**：按需将 `ws_proxy.go` 中的 `HandleStream` 重构为 `wsBridge` 方法组、拆解 `http_proxy.go` 请求准备与编码协商、按关注点拆分 `policy.go` 并将 `SessionCookieManager` 独立为 `cookie_sessions.go`。
- **`TD-GO-03`（延后 / 按需 `v5.2+`）解除 `pkg/agent` / `cmd/agent` 对 `pkg/signaling` HTTP 服务包的耦合**：在 `AuthLockoutTable` 显式 `*Key` 方法修复后，择机将共享线 DTO、转录辅助函数、`AuthLockoutTable`、`RateLimitKey` 与 `IsLoopbackBindAddr` 下沉至轻量共享包（如 `pkg/sigproto`），避免 Agent 二进制链接信令 HTTP 服务与前端资产预渲染器；顺带合并 `CapabilityStore.Track` 与 `applyRevokeAndPersist` 重复锁盘流程并清理过时 `V7` / `p2pws` / `WS_CONT` 注释。

### 2. 进程编排契约、结构化日志与指标

- **`TD-GO-06`（`v5.1` Wave 2，`TD-GO-04` 前置）面向进程编排器与外部 UI 的稳定守护进程契约**：
  - **机器可读就绪与身份契约**：为 `agent` 与 `signal` 新增 `-ready-file <path>`（与一次性命令 Fail-Closed 互斥；`signal` 须先同步 `net.Listen` 绑定主监听与指标口后，再经 `pkg/state.WriteAtomic` 写入 `0600` 紧凑 JSON，优雅退出时尽力清理；明确 `agent` 就绪文件代表本地初始化与指标口就绪，信令注册态仍以 `/healthz` 为准）；在 Agent `/healthz` JSON 中增量追加公开非敏 `pk_hash`（不向可能非回环暴露的 `/healthz` 输出 `pinned_portal_url`）；
  - **跨平台孤儿进程回收**：新增仅限 CLI Flag（严禁入 YAML、默认关闭、与一次性命令互斥）的 `-exit-on-stdin-eof`，并通过 `signal.NotifyContext` 统一 `cmd/signal` 与 `cmd/agent` 退出 `context`（同步消除信号监听通道泄漏），使 stdin EOF 触发与 `SIGTERM` 一致的优雅停机（退出码 `0`）；
  - **既有稳定面契约锁定**：在文档与 `cmd/*_test.go` 中显式固化 `-version` 单行输出格式、`-check` 严格只读不落盘语义、`signal` 指标监听器 `/healthz` 路由及 `SIGNAL_SECRET` / `ACCESS_SECRET` / `TURN_PASS` 环境变量键名与优先级（只读状态查询一次性命令收敛至下方 Track D `TD-RFC-03` 的 `v6.0` 子命令体系）。
- **`TD-GO-04`（`v5.1` Wave 2）迁移至 `log/slog` 结构化日志并完善 Prometheus 指标**：为 `signal` 与 `agent` 引入标准库 `log/slog`（支持 `-log-level debug|info|warn|error` 与 `-log-format text|json`，以 `TD-GO-06` 机器可读就绪契约为前置）；统一监控指标前缀并补齐 `webrtc_agent_tx_bytes_total` / `webrtc_agent_rx_bytes_total`（DataChannel 帧层无锁 `atomic.Uint64` 累计字节计数器）、`signaling_connected`、`signaling_reconnects_total`、`ice_failed_total`、`upstream_errors_total`、信令拒绝码细分计数与 `build_info`。

---

## Track C：`v5.1` / `v5.2` 传输安全演进、运维打包与访客体验增强

- **`TD-SEC-01`（触发条件：`pion/webrtc/v5` 正式 GA）P2P 数据面升级至 DTLS 1.3 与混合后量子密钥交换**：升级 `go.mod` 至 `pion/webrtc/v5`（引入 `pion/dtls/v4`），在保持线协议零变更、前端零改动及向后兼容 DTLS 1.2 自动回退的前提下，与现代浏览器协商 **DTLS 1.3 + 混合 `X25519MLKEM768`**，消除数据面“先截获、后解密（HNDL）”暴露面；补充 Chrome CDP E2E 与 `coturn` 中继场景测试，验证较大后量子握手分片在受限 MTU 下的建联稳定性，并新增 DTLS 协商版本监控指标（保持 Go 默认混合 ML-KEM `CurvePreferences` 不被覆写）。
- **`TD-OPS-01`（`v5.1` Wave 2）版本化 `deploy/` 模板、Compose Profiles 与二进制制品溯源**：新增 `deploy/` 目录存放可校验的硬化 `systemd` 单元与 Nginx / Caddy 模板并随 Release 归档打包；为根目录 `docker-compose.yml` 增加 `profiles: [server]` / `profiles: [agent]` 与 Docker `secrets`（`*_FILE`）示例，消除单机强耦合；修复 `Dockerfile.server` 与 `Dockerfile.agent` `HEALTHCHECK` 无法感知 CLI 覆写参数（如 `-addr` / `-tls-auto` / `-metrics-addr`）的问题；为 `.github/workflows/release.yml` 二进制归档增加 `actions/attest-build-provenance`，并避免打标签时 `release.yml` 与 `docker.yml` 重复跑两遍全量门禁。
- **`TD-UX-01`（`v5.1` Wave 2）面向非技术访客的渐进式界面细节**：在能力分享访客模式下默认折叠 SmartPill 原始 RTT/信道与开发者日志（提供“诊断详情”开关按需展开）；在分享链接弹窗内置零依赖 SVG 二维码方便手机扫码；当能力分享访客按 F5 或新标签打开导致 `cap=` 已剥离时，在认证弹窗给出温和提示（说明“若你使用的是临时分享链接，请重新点击原链接打开”）。
- **`TD-COMPAT-03`（`v5.1` Wave 3）WebKit / Safari `libwebrtc` SCTP DataChannel 流式吞吐专项剖析**：第九轮黑盒测试在 Playwright WebKitGTK 27.2 上观测到经网关的 HTTP 二进制大响应与 2.5 MiB WebSocket 单消息均呈现约 `~1.6 s` 起步延迟与 `~1 MB/s` 节拍上限（同引擎非网关 SW 仅 15 ms，Chromium/Firefox 无此现象）；在 `proxyCopyBufPool` 对齐 `DefaultChunkSize`（`32760 B`）之后，需在真机 macOS Safari 与 WebKitGTK 环境抓取 SCTP / `bufferedAmountLowThreshold` / 信道窗口剖析数据，定位是否由 WebKit `libwebrtc` 进程间 IPC 节拍或默认流控参数导致并评估无副作用优化方案。
- **`TD-COMPAT-02`（延后 / 按需 `v5.2+`）P2PMux 响应 Cookie TLV 扩展 `SameSite` 标志位**：当前 V8 响应 Cookie TLV `opFlags` 仅保留 `Secure`/`HttpOnly` 标志位，导致浏览器侧 `window.cookieStore.getAll()` 对服务端下发条目统一默认显示 `sameSite: 'lax'`（Go `ProxyCookieJar` 侧已严格按上游真实 `SameSite` 规则执行）；在后续线协议演进时利用保留位透传 `Strict`/`Lax`/`None` 状态。

---

## Track D：`v6.0+` 重大架构重评候选（需 RFC）

> 任何进入本轨道的事项必须遵循 [核心原则第二节](./CONSTITUTION.md#二、变更尺度与演进机制) 与 [RFC 提案流程](./rfcs/index.md)，并在启动规划前全仓清查源码中的 `TODO(major):` 标记。

- **`TD-RFC-01` 传输层与重连重评候选**：依据 [设计边界与架构权衡](./DESIGN_TRADEOFFS.md#二、当前架构权衡与重评条件)，持续跟踪三项重评前提：① 浏览器标准化原生 P2P WebTransport / QUIC Streams 替代单 PC 12 条 SCTP 信道池；② 纯标准 RFC 8839 极简 ICE Restart 方案（无自研加密棘轮）在蜂窝/Wi-Fi 漫游下稳定保活长连接 WS 与大文件上传；③ 无需手工易错配置、可密码学验证的前端静态分发方案以进一步缩减信令 TCB。
- **`TD-RFC-02` 后量子身份签名与算法敏捷性候选（触发条件：Chrome / Firefox / Safari 全三大浏览器原生 WebCrypto `ML-DSA` 稳定发布且 Go 标准库就绪）**：面向 NSA PP-26-4956 / CNSA 2.0 长期演进趋势，在严守 [核心原则](./CONSTITUTION.md#原则二-零客户端)（零客户端、零实验 Flag）前提下通过 RFC 设计协议级算法敏捷性：① 规划节点身份与转录签名的 `Ed25519` 至混合/后量子签名平滑迁移；② 重构能力分享令牌载荷形态，避免数 KB 级后量子签名撑爆分享链接 URL 与二维码容量；③ 扩展 `pkg/agent/sdp.go` 支持 `sha-384` DTLS 证书指纹协商；④ 持续跟踪 IETF PQ-PAKE 标准化进展，评估未来升级通道内 RFC 9383 SPAKE2+。
- **`TD-RFC-03` 统一子命令 CLI 体系（替代扁平一次性管理标志）**：在 `v6.0` 通过子命令（如 `agent cap list --json`、`agent identity show --json`、`agent cap mint`、`agent cap revoke`）替代扁平一次性 CLI Flag（避免在 `v5.x` 持续堆叠 `-list-caps` / `-print-identity` / `-json` 等全局互斥参数，除非桌面 GUI 集成出现明确硬阻塞）；保持只读查询零落盘与绝不回显凭据/签名原文的 Fail-Closed 不变量。
