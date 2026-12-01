# 架构提案索引与 RFC 流程 (RFC Index & Process)

> 仅当变更会**破坏线协议/配置契约**、**改变跨层信任边界**，或**重评 [设计边界与架构权衡](../DESIGN_TRADEOFFS.md) 中的工程权衡**时，才需要提交 RFC。日常缺陷修复、通用兼容补齐或低架构冲击重构请直接按 [CONTRIBUTING.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CONTRIBUTING.md) 提交 PR。

---

## 一、已有 RFC 与演进说明

| 文档 | 状态 | 说明 |
| :--- | :--- | :--- |
| [V7 架构设计](./v7.0-architecture.md) | 历史架构决策记录（已实施并演进） | 确立诚实沙箱边界、3 态对称认证、双池 `ProxyCookieJar`、原子落盘与内嵌资产体系。现行线协议 `P2PMux V8` 在 V7 架构基础上将 12 通道池升级为统一有序多路复用流模型（单 PC 12 通道承载 HTTP 与流式 WS），当前精确规范统一以 [P2PMux V8 协议规范](../guide/protocol-specification.md) 与 [系统架构](../guide/architecture.md) 为单一事实源。 |

---

## 二、发起 RFC 前置步骤（先对齐、再撰写）

为避免贡献者在方向未达成共识前耗费精力撰写长篇中英文 RFC，请严格按以下两步推进：

1. **先开 Issue / Discussion 对齐方向**：简述问题、目标、涉及的 [核心原则](../CONSTITUTION.md) / [架构权衡](../DESIGN_TRADEOFFS.md) 与备选方案；确认方向契合项目定位后再起草 RFC。
2. **提交双语 RFC 文档**：在 `docs/rfcs/<slug>.md` 与 `docs/en/rfcs/<slug>.md` 同步提交（确保通过 `npm --prefix docs run docs:lint`），并在合入后将对应链接更新至 [架构文档](../guide/architecture.md) 或本索引。

---

## 三、最小 RFC 模板

```markdown
# RFC: <简明标题>

> **状态**：Draft | Accepted | Implemented | Superseded
> **目标版本**：`vX.Y.Z`
> **关联 Issue / Discussion**：#<id>

## 1. 背景与问题陈述
说明当前规范或架构的明确缺口，以及为何无法通过向后兼容的局部改动解决。

## 2. 核心原则与信任边界审查
逐条核对 [核心原则](../CONSTITUTION.md) 三大原则与 Fail-Closed 不变量，明确对 TCB、默认安全基线与资源上界的影响。
（如重评 [DESIGN_TRADEOFFS.md](../DESIGN_TRADEOFFS.md) 某项权衡，给出前提条件已满足的实测证据。）

## 3. 设计方案与替代方案
- 核心状态机、线协议/配置契约变化与清理边界；
- 已评估但否决的替代方案及否决理由。

## 4. 跨端迁移、负向测试与收口计划
- Go / TypeScript / 黄金向量 / 黑盒一致性 / Chrome CDP E2E 的同步迁移清单；
- 本次需一并清查收口的 `TODO(major):` 清单（如有）；
- 废弃逻辑的移除策略（不留长期双轨代码）。
```
