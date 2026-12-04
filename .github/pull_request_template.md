## 概述 / Overview
<!-- 简述问题、动机与影响边界 / Briefly describe the problem, motivation, and affected boundaries -->

### 类型 / Type of Change
- [ ] Bug 修复 / Bug Fix
- [ ] 新特性 / Feature
- [ ] 安全或协议加固 / Security or Protocol Hardening
- [ ] 性能 / Performance
- [ ] 文档 / Documentation
- [ ] 构建或 CI / Build or CI
- [ ] 架构重构 / Architectural Redesign (RFC in `docs/rfcs/`: <!-- link -->)

---

## 第一性自检 / First-Principles Check
> 对照 [CONSTITUTION](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/docs/en/CONSTITUTION.md)（[中文](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/docs/CONSTITUTION.md)）与 [DESIGN_TRADEOFFS](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/docs/en/DESIGN_TRADEOFFS.md)（[中文](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/docs/DESIGN_TRADEOFFS.md)）：

- [ ] **核心定位 / Core Principles**：零数据中继、零客户端、应用中立（无特定应用硬编码）。/ Zero data relay, zero client, application-agnostic (no app-specific hacks).
- [ ] **Fail-Closed 安全边界 / Security Invariants**：未放宽安全默认行为；兼容/降级开关默认关闭并写明边界。/ No weakened defaults; opt-in downgrade flags default off and are documented.
- [ ] **资源与并发 / Resources & Concurrency**：有明确上限与清理路径；无跨阻塞 I/O 持锁；不对非幂等请求盲目重试。/ Bounded resources & cleanup; no lock across blocking I/O; no blind non-idempotent retries.
- [ ] **跨端与文档同步 / Parity & Docs**：协议/配置/文档变更已同步双端、示例配置及中英文镜像；无私密数据、`file://` 或 `web/dist`。/ Cross-runtime, example configs, and CN/EN docs in sync; no secrets, `file://`, or `web/dist`.
- [ ] **演进待办同步 / Living Backlog Sync**：若本 PR 完成或延后了结构拆解、运维或体验待办，已在 `docs/TODO.md` 与 `docs/en/TODO.md` 中同步删减或新增。/ If this PR completes or defers tracked refactoring/ops/UX work, `docs/TODO.md` and `docs/en/TODO.md` have been pruned or updated accordingly.

## AI 辅助声明 / AI-Assisted Disclosure
- [ ] 纯人工或低风险文档/小改动 / Human-authored or low-risk docs/minor change
- [ ] 含 AI 辅助核心改动：已按 [AI_DEVELOPMENT_GUIDE](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/docs/en/AI_DEVELOPMENT_GUIDE.md)（[中文](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/docs/AI_DEVELOPMENT_GUIDE.md)）完成对抗审查、补齐负向测试并逐行审阅。/ Core AI-assisted code: adversarial review done, negative tests added, full diff reviewed.

## 验证 / Verification
- [ ] 通过 `scripts/gate.sh`（涉及协议/信令/沙箱/SW 时已通过 `scripts/gate.sh --full`）/ Passed `scripts/gate.sh` (`--full` for protocol/signaling/sandbox/SW)
- [ ] 边界/并发/安全修复附有确定性负向测试 / Deterministic negative test included: <!-- test name -->
