# 演进规划与技术债待办 (Roadmap & Tech-Debt Backlog)

> **定位**：本文档是 `v5.0.0` 契约冻结后的**活待办清单（Living Backlog）**，集中登记已识别但刻意延后至 `v5.1+` 的结构拆解、类型/测试治理、可观测性升级、运维打包与访客体验增强事项，防止在日常迭代中遗忘或演变为失控的技术债。
>
> **维护纪律（随改随增、做完即删）**：
> - **新增**：在审计、代码审查或功能权衡中决定延后的非阻塞重构、运维项或体验项，**必须**在同一 PR 中按下方格式追加条目（编号、目标里程碑、涉及模块与验收口径），并在中英文镜像 `docs/TODO.md` 与 `docs/en/TODO.md` 保持同步；
> - **删减 / 收敛**：条目在某次 PR 中完成后，**必须**在同一 PR 中从本文移除（已完成里程碑变更统一沉淀到 `CHANGELOG.md`，避免本文沦为“打勾墓地”）；若仅完成其中一部分，只保留未完成的子项；
> - **与 `TODO(major):` 的分工**：涉及破坏线协议/配置契约或跨层不变量的源码妥协，仍须按 [核心原则第二节](./CONSTITUTION.md#二、变更尺度与演进机制) 在源码中标注可检索的 `TODO(major):`，并同步登记到下方 Track D；
> - **联动卡点**：本清单的增删检查已接入 `AGENTS.md`、[审查清单](./REVIEW_GUIDELINES.md)、[正式发版核对清单](./RELEASE_CHECKLIST.md) 与 PR 模板。

---

## Track A：`< v5.2.0` 前端与配置生成器棘轮清零拆解及类型卫生

> 目标：在**零协议变更、零行为回归**前提下，依托 `.code-ratchet.json` 单向自动收紧棘轮（`v5.2.0` 硬日落熔断），于 **`v5.2.0` 之前**分波次清零所有超硬顶单文件（`prod-logic` `900` SLOC、`data-ui` `1,500` SLOC、函数 `150` SLOC / 认知复杂度 `45`）与历史巨型测试文件（`2,000` SLOC）。

### 1. 强制 `< v5.2.0` 棘轮清零拆解

- **`TD-DOCS-01`（`< v5.2.0` 棘轮清零）拆解配置生成器 `docs/.vitepress/theme/config-generator/generator.mjs`（2,203 SLOC）与 `ConfigGenerator.vue`（2,311 SLOC）**：将 892 SLOC / Cog 463 的 `generateConfigBundle` 按关注点拆分为校验、YAML/CLI 渲染、反向代理模板与 Compose/systemd 生成模块，并将 `ConfigGenerator.vue` 拆出独立子组件。
- **`TD-FE-02`（`< v5.2.0` 棘轮清零）拆解 `web/src/sw/session_registry.ts`（1,732 SLOC）**：抽离 `enter_nonce_store.ts`、`download_token_store.ts`、`child_nav_queue.ts` 与 `client_pruner.ts`，统一泛型有界 TTL 集合淘汰逻辑。
- **`TD-FE-03`（`< v5.2.0` 棘轮清零）拆解补丁单文件（`object_embed_patch.ts`、`cookie_patch.ts`、`nav_patch.ts`，含 `child_iframe_patch.ts` 超限函数）与 8 个超 2,000 SLOC 历史 JS 测试文件**：按关注点拆出子模块（MIME/CSP 白名单、W3C CookieStore Polyfill、`ChildRealmBridge` 类与下载/表单/Worker 子补丁）并同步将巨型测试文件按领域拆清。
- **`TD-FE-04`（`< v5.2.0` 棘轮清零）拆解 `portal/core/bridge.ts`、`portal/portal_controller.ts`、`protocol/mux.ts`（对齐 Go `stream.ts` + `mux.ts`）与超限 SW/Portal 巨石函数**：将 `bridge.ts`、`portal_controller.ts`、`protocol/mux.ts` 及 `.code-ratchet.json` 中登记的剩余前端超限函数压降至 `<= 900` SLOC / `<= 150` SLOC / `Cog <= 45`。

### 2. 剩余类型契约与辅助收口

- **`TD-FE-06`（延后 / 按需 `v5.2+`）收口剩余前端重复工具与 `RealmWindow` 类型**：在 `shared/csp.ts`、`env.d.ts`、`GATEWAY_INTERNAL_HEADERS`、Cookie 路径卫生与核心 IPC 联合类型落地后，剩余项（`MessageChannel` 带超时 RPC 封装、属性描述符保存恢复、`setIdlHandler` 与 `RealmWindow` 类型消除剩余 `as unknown as` 强转）随热点模块拆解顺势收口。

---

## Track B：`< v5.2.0` Go 后端棘轮清零拆解与解耦

> 目标：在保持 `pkg/` 无环 DAG 与既有锁序不变量的前提下，于 **`v5.2.0` 之前**清零 `.code-ratchet.json` 登记的 Go 超限文件/函数、B 类 lint 债并将 6 个核心安全包覆盖率提升至 `>= 80%`（`TD-GO-03` 低收益解耦可顺延 `v5.2+` 按需进行）。

- **`TD-GO-02`（`< v5.2.0` 棘轮清零）拆解 `pkg/proxy/` 高复杂度文件并清零 Go B 类 lint 与覆盖率目标**：将 `ws_proxy.go` 中的 `HandleStream` 重构为 `wsBridge` 方法组、拆解 `http_proxy.go` 请求准备与编码协商、按关注点拆分 `policy.go` 并将 `SessionCookieManager` 独立为 `cookie_sessions.go`；同步清零 `.golangci.ratchet.yml` 全部 B 类告警与剩余超限函数，将 6 个核心安全包实测覆盖率推进至 `>= 80%` 后合并规则至 `.golangci.yml`。
- **`TD-GO-03`（延后 / 按需 `v5.2+`）解除 `pkg/agent` / `cmd/agent` 对 `pkg/signaling` HTTP 服务包的耦合**：在 `AuthLockoutTable` 显式 `*Key` 方法修复后，择机将共享线 DTO、转录辅助函数、`AuthLockoutTable`、`RateLimitKey` 与 `IsLoopbackBindAddr` 下沉至轻量共享包（如 `pkg/sigproto`），避免 Agent 二进制链接信令 HTTP 服务与前端资产预渲染器；顺带合并 `CapabilityStore.Track` 与 `applyRevokeAndPersist` 重复锁盘流程并清理过时 `V7` / `p2pws` / `WS_CONT` 注释。

---

## Track C：`v5.2+` 传输安全演进与协议扩展

- **`TD-SEC-01`（触发条件：`pion/webrtc/v5` 正式 GA）P2P 数据面升级至 DTLS 1.3 与混合后量子密钥交换**：升级 `go.mod` 至 `pion/webrtc/v5`（引入 `pion/dtls/v4`），在保持线协议零变更、前端零改动及向后兼容 DTLS 1.2 自动回退的前提下，与现代浏览器协商 **DTLS 1.3 + 混合 `X25519MLKEM768`**，消除数据面“先截获、后解密（HNDL）”暴露面；补充 Chrome CDP E2E 与 `coturn` 中继场景测试，验证较大后量子握手分片在受限 MTU 下的建联稳定性，并新增 DTLS 协商版本监控指标（保持 Go 默认混合 ML-KEM `CurvePreferences` 不被覆写）。
- **`TD-COMPAT-02`（延后 / 按需 `v5.2+`）P2PMux 响应 Cookie TLV 扩展 `SameSite` 标志位**：当前 V8 响应 Cookie TLV `opFlags` 仅保留 `Secure`/`HttpOnly` 标志位，导致浏览器侧 `window.cookieStore.getAll()` 对服务端下发条目统一默认显示 `sameSite: 'lax'`（Go `ProxyCookieJar` 侧已严格按上游真实 `SameSite` 规则执行）；在后续线协议演进时利用保留位透传 `Strict`/`Lax`/`None` 状态。
- **`TD-COMPAT-04`（延后 / 按需 `v5.2+`）动态 `about:blank` / `about:srcdoc` 子帧 `<form>` 与 `<a>` 导航补丁覆盖**：涉及模块 `web/src/patch/child_iframe_patch.ts` 与 `web/src/patch/nav_patch.ts`；在后续按需拆解 `child_iframe_patch.ts`（`TD-FE-03`）时，将跨 Realm 桥接从脚本请求/Worker/Cookie 扩展至动态 `about:blank` / `about:srcdoc` 子帧内的 `<form>`、`<a>` 与 `window.open` 防泄密与目标分类逻辑，并补齐三引擎回归测试。

---

## Track D：`v6.0+` 重大架构重评候选（需 RFC）

> 任何进入本轨道的事项必须遵循 [核心原则第二节](./CONSTITUTION.md#二、变更尺度与演进机制) 与 [RFC 提案流程](./rfcs/index.md)，并在启动规划前全仓清查源码中的 `TODO(major):` 标记。

- **`TD-RFC-01` 传输层与重连重评候选**：依据 [设计边界与架构权衡](./DESIGN_TRADEOFFS.md#二、当前架构权衡与重评条件)，持续跟踪三项重评前提：① 浏览器标准化原生 P2P WebTransport / QUIC Streams 替代单 PC 12 条 SCTP 信道池；② 纯标准 RFC 8839 极简 ICE Restart 方案（无自研加密棘轮）在蜂窝/Wi-Fi 漫游下稳定保活长连接 WS 与大文件上传；③ 无需手工易错配置、可密码学验证的前端静态分发方案以进一步缩减信令 TCB。
- **`TD-RFC-02` 后量子身份签名与算法敏捷性候选（触发条件：Chrome / Firefox / Safari 全三大浏览器原生 WebCrypto `ML-DSA` 稳定发布且 Go 标准库就绪）**：面向 NSA PP-26-4956 / CNSA 2.0 长期演进趋势，在严守 [核心原则](./CONSTITUTION.md#原则二-零客户端)（零客户端、零实验 Flag）前提下通过 RFC 设计协议级算法敏捷性：① 规划节点身份与转录签名的 `Ed25519` 至混合/后量子签名平滑迁移；② 重构能力分享令牌载荷形态，避免数 KB 级后量子签名撑爆分享链接 URL 与二维码容量；③ 扩展 `pkg/agent/sdp.go` 支持 `sha-384` DTLS 证书指纹协商；④ 持续跟踪 IETF PQ-PAKE 标准化进展，评估未来升级通道内 RFC 9383 SPAKE2+。
- **`TD-RFC-03` 统一子命令 CLI 体系（替代扁平一次性管理标志）**：在 `v6.0` 通过子命令（如 `agent cap list --json`、`agent identity show --json`、`agent cap mint`、`agent cap revoke`）替代扁平一次性 CLI Flag（避免在 `v5.x` 持续堆叠 `-list-caps` / `-print-identity` / `-json` 等全局互斥参数，除非桌面 GUI 集成出现明确硬阻塞）；保持只读查询零落盘与绝不回显凭据/签名原文的 Fail-Closed 不变量。
