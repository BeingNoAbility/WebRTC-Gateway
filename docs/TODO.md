# 演进规划与技术债待办 (Roadmap & Tech-Debt Backlog)

> **定位**：本文档是 `v5.0.0` 契约冻结后的**活待办清单（Living Backlog）**，集中登记已识别但刻意延后至 `v5.1+` 的结构拆解、类型/测试治理、可观测性升级、运维打包与访客体验增强事项，防止在日常迭代中遗忘或演变为失控的技术债。
>
> **维护纪律（随改随增、做完即删）**：
> - **新增**：在审计、代码审查或功能权衡中决定延后的非阻塞重构、运维项或体验项，**必须**在同一 PR 中按下方格式追加条目（编号、目标里程碑、涉及模块与验收口径），并在中英文镜像 `docs/TODO.md` 与 `docs/en/TODO.md` 保持同步；
> - **删减 / 收敛**：条目在某次 PR 中完成后，**必须**在同一 PR 中从本文移除（已完成里程碑变更统一沉淀到 `CHANGELOG.md`，避免本文沦为“打勾墓地”）；若仅完成其中一部分，只保留未完成的子项；
> - **与 `TODO(major):` 的分工**：涉及破坏线协议/配置契约或跨层不变量的源码妥协，仍须按 [核心原则第二节](./CONSTITUTION.md#二、变更尺度与演进机制) 在源码中标注可检索的 `TODO(major):`，并同步登记到下方 Track D；
> - **联动卡点**：本清单的增删检查已接入 `AGENTS.md`、[审查清单](./REVIEW_GUIDELINES.md)、[正式发版核对清单](./RELEASE_CHECKLIST.md) 与 PR 模板。

---

## Track A：`v5.1` 前端结构拆解、契约类型与测试模块化

> 目标：在**零协议变更、零行为回归**前提下，拆解经多轮黑盒修复后膨胀的核心前端文件，消除未入契约的隐性 IPC 与字符串内联补丁，并将单测拆分为按域可独立运行的模块。

### 1. Service Worker 与补丁巨石拆解

- **`TD-FE-01` 拆解 `web/src/sw/fetch_router.ts`（约 3,000 行）**：按职责拆分为 `csp_rewriter.ts`（CSP 解析与 nonce 改写，拆解时顺带支持带路径的 `backendOrigin/path` 源表达式改写）、`response_headers.ts`（状态码表 / 头净化 / RFC 5987）、`request_headers.ts`（请求头与 Fetch Metadata / WebDAV 改写）、`fetch_auth.ts`（抗 CSRF 门禁）、`gateway_pages.ts`（网关合成错误与跨源提示页）、`download_handler.ts`（复主路由通用隧道辅助，消除重复逻辑），使 `fetch_router.ts` 收敛至 ~350–400 行纯编排层。
- **`TD-FE-02` 拆解 `web/src/sw/session_registry.ts`（约 1,950 行）**：抽离 `enter_nonce_store.ts`、`download_token_store.ts`、`child_nav_queue.ts` 与 `client_pruner.ts`，统一泛型有界 TTL 集合淘汰逻辑，让 `SessionRegistry` 专注 `TabSession` 生命周期与 `clientId ↔ tabId` 绑定。
- **`TD-FE-03` 拆解 `web/src/patch/object_embed_patch.ts`（约 1,740 行）、`cookie_patch.ts`（约 1,130 行）、`child_iframe_patch.ts`（约 830 行）与 `nav_patch.ts`（约 790 行）**：将 `object_embed_patch.ts` 按 MIME/CSP 响应校验白名单、Shadow DOM 观察与生命周期、`blob:` 对象池及 Blink 回退拆分；将 `cookie_patch.ts` 按 3 层拆为 `cookie_parser.ts`、`cookie_store.ts`（W3C CookieStore Polyfill）与 `cookie_patch.ts`；将 `nav_patch.ts` 单一闭包拆分为 `download_patch.ts`、`form_iframe_patch.ts`、`worker_patch.ts`、`route_sync_patch.ts`；并将 `child_iframe_patch.ts` 中的 `patchChildWindow` 闭包提炼为 `ChildRealmBridge` 类。
- **`TD-FE-04` 拆解 `web/src/portal/core/bridge.ts`（约 1,110 行）、`sw/stream_bridge.ts`（约 820 行）与 `portal/ui/modals.ts`（约 660 行）**：`TunnelBridge` 拆出 `http_bridge.ts` 与 `ws_bridge.ts`；`stream_bridge.ts` 拆出 `request_body.ts`；`modals.ts` 按认证 / TOFU / 分享 / 网络设置四个弹窗独立拆分。
- **`TD-FE-05` 抽离可单测的 `PortalController`（`web/src/portal/app.ts`，约 1,165 行）**：消除顶层模块级可变 `let` 与 import 即执行副作用，抽离 `PortalController` 与 `SandboxMountManager`，并为 `app.ts`、`signaling_client.ts`、`stats_collector.ts` 与 `sw.ts` 补齐单元测试。

### 2. 跨边界类型契约、构建产物与测试治理

- **`TD-FE-06` 统一前端 IPC 契约与全局声明**：将 Portal ↔ Bridge ↔ SW ↔ Patch 之间 25+ 种未入契约的 `postMessage` 载荷纳入 `web/src/shared/ipc.ts` 的可辨识联合类型与运行期守卫（移除 `bridge.ts` 中的 `as unknown as` 强转）；在 `web/src/env.d.ts` 中显式声明全部 7 个 `__P2P_GW_*` 运行期全局变量；提取重复工具（`MessageChannel` 带超时 RPC、RFC 9110 `tchar` 正则、属性描述符保存恢复、`setIdlHandler`、内部 `x-p2p-*` 头常量以及 `RealmWindow` 类型以消除 30+ 处 `as unknown as` 强转）。
- **`TD-FE-07` 用真实打包产物替代 ESM Worker 字符串补丁并加固前端构建**：在 `web/esbuild.config.mjs` 中新增独立 ESM Worker 补丁入口并产出内容哈希资产，在 SW 侧改为单行静态 `import "/__p2p_gw__/assets/worker_esm_patch.<hash>.js";`（严禁采用会破坏 `import.meta.url` 的 `?__raw=1` 二次转发壳），彻底消除与 `fetch_xhr_patch.ts` 的漂移及 ESM 静态 `import` 提升边界；开启 `portal.css` 压缩并修复 `npm run watch` 下 HTML/CSS 变更不复制的问题；补充 `tsconfig.worker.json` 校验 Worker 路径零 DOM 误引用，并评估开启 `noUnusedLocals` / `noUncheckedIndexedAccess`。
- **`TD-FE-08` 按领域拆分前端测试并加速执行**：将编年体追加至 14,400+ 行的 `test/web/frontend.test.mjs` 与 7,500+ 行的 `test/e2e/browser_suite.test.mjs` 按模块拆分，并在拆解时将 `frontend.test.mjs` 中既有约 51 处短 `setTimeout` 等待替换为确定性条件等待（`waitFor` / 事件承诺）；在 `test/web/_loader.mjs` 中为 `loadTsModule()` 增加构建缓存（避免单次运行重复执行数十次 `esbuild.build`）；补充移动端视口（390px）、键盘无障碍 CDP 自动化断言及夜间/发版前 Playwright Firefox & WebKit 跨引擎冒烟套件。

---

## Track B：`v5.1` Go 后端重构、解耦与结构化可观测性

> 目标：在保持 `pkg/` 无环 DAG 与既有锁序不变量的前提下，拆分过长的入口/代理函数，解除 Agent 对信令 HTTP 服务包的传递链接，并升级生产级结构化日志与监控指标。

### 1. 入口与代理模块拆解及包解耦

- **`TD-GO-01` 拆解 `cmd/agent/main.go`（约 1,040 行）与 `cmd/signal/main.go`（约 456 行）**：将约 610 行的 `runAgent` 与约 270 行的 `runSignal` 拆分为 `config.go`、`commands.go`（`-check` / `-health` / `-mint-link` / `-revoke-cap`）、`metrics_server.go` 与轻量 `main.go`，并抽取共享的 CLI 脱敏错误与指标服务初始化代码。
- **`TD-GO-02` 拆解 `pkg/proxy/` 高复杂度文件**：将 `ws_proxy.go` 中约 495 行的 `HandleStream` 重构为 `wsBridge` 结构体方法（`dialUpstream` / `pumpBackendToMux` / `pumpMuxToBackend` / `closeBackend`）；拆解 `http_proxy.go` 约 320 行 `HandleStream` 中的请求准备与编码协商；将 `policy.go`（约 1,210 行）按能力范围、URL/WebDAV 策略、请求头净化、Cookie TLV 适配 4 个关注点拆文件；将 `SessionCookieManager` 从 `cookie_jar.go` 独立为 `cookie_sessions.go`。
- **`TD-GO-03` 解除 `pkg/agent` / `cmd/agent` 对 `pkg/signaling` HTTP 服务包的耦合**：将共享线 DTO、转录辅助函数、`AuthLockoutTable`（抽离时解除 `AuthScopeKey` 与 `RateLimitKey` 的隐式耦合）、`RateLimitKey` 与 `IsLoopbackBindAddr` 下沉至轻量共享包（如 `pkg/sigproto` / 内部包），避免 Agent 二进制链接信令 HTTP 服务、自签证书生成器与前端资源预渲染器；合并 `CapabilityStore.Track` 与 `applyRevokeAndPersist` 重复锁盘流程，统一 `sanitizeLogField`，清理源码中残留的过时 `V7` / `p2pws` / `WS_CONT` 注释。

### 2. 结构化日志、运维指标与 CLI 体验

- **`TD-GO-04` 迁移至 `log/slog` 结构化日志并完善 Prometheus 指标**：为 `signal` 与 `agent` 引入标准库 `log/slog`（支持 `-log-level debug|info|warn|error` 与 `-log-format text|json`，且以 `TD-GO-06` 的机器可读就绪契约为前置条件，防止日志格式迁移破坏下游编排器）；统一监控指标前缀并补齐 `webrtc_agent_tx_bytes_total` / `webrtc_agent_rx_bytes_total`（DataChannel 帧层无锁 `atomic.Uint64` 累计字节计数器）、`signaling_connected`、`signaling_reconnects_total`、`ice_failed_total`、`upstream_errors_total`、信令拒绝码细分计数与 `build_info`。
- **`TD-GO-05` CLI 帮助分组、配置校验一致性与共享校验向量**：为 `cmd/agent` 与 `cmd/signal` 实现按“核心 / 进阶 / 一次性命令”分组的自定义 `-h` 输出；对齐 Agent 与 Signal 的 `SIGNAL_SECRET` 16 字节最小长度预检（兼容既有测试）；评估将 `node_id`、`portal_url`、`secret`、`turn_url` 与 `cap_path` 等规则的合法/非法黄金向量抽离至单一可执行 `test/fixtures/config_validation_vectors.json`，同时驱动 Go 单测与 `test/docs/config_generator.test.mjs` 自动拦截校验漂移（不维护脱离源码的手工字段清单或版本兼容矩阵）。
- **`TD-GO-06` 面向进程编排器与外部 UI 的稳定 CLI / 生命周期契约（`TD-GO-04` 前置）**：
  - **机器可读就绪与身份契约**：为 `agent` 与 `signal` 新增 `-ready-file <path>`（与一次性命令 Fail-Closed 互斥；`signal` 须先同步 `net.Listen` 绑定主监听与指标口后，再经 `pkg/state.WriteAtomic` 写入 `0600` 紧凑 JSON，优雅退出时尽力清理；明确 `agent` 就绪文件代表本地初始化与指标口就绪，信令注册态仍以 `/healthz` 为准）；在 Agent `/healthz` JSON 中增量追加公开非敏 `pk_hash`（不向可能非回环暴露的 `/healthz` 输出 `pinned_portal_url`）；
  - **跨平台孤儿进程回收**：新增仅限 CLI Flag（严禁入 YAML、默认关闭、与一次性命令互斥）的 `-exit-on-stdin-eof`，并通过 `signal.NotifyContext` 统一 `cmd/signal` 与 `cmd/agent` 退出 `context`（同步消除信号监听通道泄漏），使 stdin EOF 触发与 `SIGTERM` 一致的优雅停机（退出码 `0`）；
  - **严格只读状态查询命令（依赖 `TD-GO-01` 拆解 `commands.go`）**：复用已落地的零落盘只读加载器（`NewCapabilityStoreWithFileReadOnly`，`-check` 已接入验证）为 `agent` 新增纯只读不落盘的 `-list-caps`（同时覆盖活跃/历史记录与独立离线吊销墓碑且绝不回显签名/Token 原文）与 `-print-identity`（复用 `LoadIdentityIfExists`，不提供写盘创建参数），配合面向一次性只读命令的 `-json` 输出（常驻服务模式传 `-json` 须 Fail-Closed 拒绝，避免与 `-log-format json` 混淆）；
  - **既有稳定面契约锁定**：在文档与 `cmd/*_test.go` 中显式固化 `-version` 单行输出格式、`-check` 严格只读不落盘语义（不引入细粒度字段级 `-check -json` 错误码表）、`signal` 指标监听器 `/healthz` 路由及 `SIGNAL_SECRET` / `ACCESS_SECRET` / `TURN_PASS` 环境变量键名与优先级。

---

## Track C：`v5.1` / `v5.2` 传输安全演进、运维打包与访客体验增强

- **`TD-SEC-01` P2P 数据面升级至 DTLS 1.3 与混合后量子密钥交换（触发条件：`pion/webrtc/v5` 正式 GA）**：升级 `go.mod` 至 `pion/webrtc/v5`（引入 `pion/dtls/v4`），在保持线协议零变更、前端零改动及向后兼容 DTLS 1.2 自动回退的前提下，与现代浏览器协商 **DTLS 1.3 + 混合 `X25519MLKEM768`**，消除数据面“先截获、后解密（HNDL）”暴露面；补充 Chrome CDP E2E 与 `coturn` 中继场景测试，验证较大后量子握手分片在受限 MTU 下的建联稳定性；新增 DTLS 协商版本监控指标，并评估为 `signal` 内置 HTTPS 增加可选 `-tls-min-version` 硬化开关（同时保持 Go 默认混合 ML-KEM `CurvePreferences` 不被覆写）。
- **`TD-OPS-01` 版本化 `deploy/` 模板、Compose Profiles 与二进制制品溯源**：新增 `deploy/` 目录存放可校验的硬化 `systemd` 单元与 Nginx / Caddy 模板并随 Release 归档打包；为根目录 `docker-compose.yml` 增加 `profiles: [server]` / `profiles: [agent]` 与 Docker `secrets`（`*_FILE`）示例，消除单机强耦合；修复 `Dockerfile.server` 与 `Dockerfile.agent` `HEALTHCHECK` 无法感知 CLI 覆写参数（如 `-addr` / `-tls-auto` / `-metrics-addr`）的问题；为 `.github/workflows/release.yml` 二进制归档增加 `actions/attest-build-provenance`，并避免打标签时 `release.yml` 与 `docker.yml` 重复跑两遍全量门禁。
- **`TD-UX-01` 面向非技术访客的渐进式界面细节**：在能力分享访客模式下默认折叠 SmartPill 原始 RTT/信道与开发者日志（提供“诊断详情”开关按需展开）；在分享链接弹窗内置零依赖 SVG 二维码方便手机扫码；当能力分享访客按 F5 或新标签打开导致 `cap=` 已剥离时，在认证弹窗给出温和提示（说明“若你使用的是临时分享链接，请重新点击原链接打开”）。
- **`TD-COMPAT-01` 沙箱主机回显 Cookie `Domain` 与 Host 派生 DOM 媒体 URL 兼容边界评估**：针对实景清扫与第八轮黑盒测试记录的两项 B 类架构权衡开展独立设计与安全评审：① 针对前端表单回传浏览器 `location.href`（例如 `code-server` `POST /login` 隐藏域 `<input name="href">` 回传当前沙箱地址，而非依赖 `Host`/`X-Forwarded-Host`）导致上游返回 `Set-Cookie: Domain=<sandboxHost>` 被 `ProxyCookieJar` 拒收（而前端 `cookie_patch.ts` 已接受 `sandboxHost`）的前后端不对称问题，在 `v5.1` 评估扩展 `p2pctrl` `TypeSettings` + 挂载前 ACK 控制帧以向 Agent 单会话传递精确 `sandbox_host`（受 5 条 Fail-Closed 不变量约束：仅鉴权后单会话一次性设定不可篡改、严格单主机 RFC 语法校验且禁止父域/通配符/PSL、挂载 `appFrame` 前等待 ACK 防 SCTP 竞态、仅大小写不敏感精确匹配归一化为 `EffectiveBaseURL()` 的 host-only Cookie、零放宽 `Secure`/`SameSite`/`__Host-`/`__Secure-`/PSL 与跨站隔离边界）；② 评估在不违反“纯管道不重写静态业务 HTML 正文”红线的前提下，仅为精确匹配 `backendOrigin` 的 DOM `HTMLImageElement` / `HTMLMediaElement` `src` 属性 setter 增加轻量改写是否具备充分通用收益。
- **`TD-COMPAT-02` P2PMux 响应 Cookie TLV 扩展 `SameSite` 标志位（`v5.1` 协议演进）**：当前 V8 响应 Cookie TLV `opFlags` 仅保留 `Secure`/`HttpOnly` 标志位，导致浏览器侧 `window.cookieStore.getAll()` 对服务端下发条目统一默认显示 `sameSite: 'lax'`（尽管 Go `ProxyCookieJar` 侧已严格按上游真实 `SameSite` 规则执行）；在 `v5.1` 线协议演进时利用保留位透传 `Strict`/`Lax`/`None` 状态以实现 `cookieStore` 属性 100% 对齐。
- **`TD-COMPAT-03` WebKit / Safari `libwebrtc` SCTP DataChannel 流式吞吐专项剖析**：第九轮黑盒测试在 Playwright WebKitGTK 27.2 上观测到经网关的 HTTP 二进制大响应与 2.5 MiB WebSocket 单消息均呈现约 `~1.6 s` 起步延迟与 `~1 MB/s` 节拍上限（同引擎非网关 SW 仅 15 ms，Chromium/Firefox 无此现象）；在 `proxyCopyBufPool` 对齐 `DefaultChunkSize`（`32760 B`）之后，需在真机 macOS Safari 与 WebKitGTK 环境抓取 SCTP / `bufferedAmountLowThreshold` / 信道窗口剖析数据，定位是否由 WebKit `libwebrtc` 进程间 IPC 节拍或默认流控参数导致并评估无副作用优化方案。

---

## Track D：`v6.0+` 重大架构重评候选（需 RFC）

> 任何进入本轨道的事项必须遵循 [核心原则第二节](./CONSTITUTION.md#二、变更尺度与演进机制) 与 [RFC 提案流程](./rfcs/index.md)，并在启动规划前全仓清查源码中的 `TODO(major):` 标记。

- **`TD-RFC-01` 传输层与重连重评候选**：依据 [设计边界与架构权衡](./DESIGN_TRADEOFFS.md#二、当前架构权衡与重评条件)，持续跟踪三项重评前提：① 浏览器标准化原生 P2P WebTransport / QUIC Streams 替代单 PC 12 条 SCTP 信道池；② 纯标准 RFC 8839 极简 ICE Restart 方案（无自研加密棘轮）在蜂窝/Wi-Fi 漫游下稳定保活长连接 WS 与大文件上传；③ 无需手工易错配置、可密码学验证的前端静态分发方案以进一步缩减信令 TCB。
- **`TD-RFC-02` 后量子身份签名与算法敏捷性候选（触发条件：Chrome / Firefox / Safari 全三大浏览器原生 WebCrypto `ML-DSA` 稳定发布且 Go 标准库就绪）**：面向 NSA PP-26-4956 / CNSA 2.0 长期演进趋势，在严守 [核心原则](./CONSTITUTION.md#原则二-零客户端)（零客户端、零实验 Flag）前提下通过 RFC 设计协议级算法敏捷性：① 规划节点身份与转录签名的 `Ed25519` 至混合/后量子签名平滑迁移；② 重构能力分享令牌载荷形态，避免数 KB 级后量子签名撑爆分享链接 URL 与二维码容量；③ 扩展 `pkg/agent/sdp.go` 支持 `sha-384` DTLS 证书指纹协商；④ 持续跟踪 IETF PQ-PAKE 标准化进展，评估未来升级通道内 RFC 9383 SPAKE2+。
