# RFC Index and Process

> An RFC is required ONLY when a change **breaks wire or configuration contracts**, **alters cross-layer trust boundaries**, or **re-evaluates an architectural trade-off in [Design Boundaries & Trade-offs](../DESIGN_TRADEOFFS.md)**. For routine bug fixes, standard compatibility fixes, or low-impact refactors, follow [CONTRIBUTING.md](https://github.com/BeingNoAbility/WebRTC-Gateway/blob/main/CONTRIBUTING.md) and open a PR directly.

---

## 1. Existing RFCs and Protocol Continuity

| Document | Status | Summary |
| :--- | :--- | :--- |
| [V7 Architecture Design](./v7.0-architecture.md) | Historical Decision Record (Implemented & Evolved) | Established honest sandbox boundaries, 3-state symmetric auth, split-pool `ProxyCookieJar`, atomic state persistence, and embedded hashed assets. The current `P2PMux V8` wire protocol evolved directly on top of this architecture by upgrading the 12-lane pool to unified ordered multiplexed streams (HTTP and streaming WS on one PC); current normative details live solely in [P2PMux V8 Wire Protocol](../guide/protocol-specification.md) and [Architecture](../guide/architecture.md). |

---

## 2. Before Writing an RFC (Align First)

To avoid spending effort authoring a full bilingual RFC on an out-of-scope direction, follow this two-step flow:

1. **Align direction in an Issue or Discussion first**: Summarize the problem, affected [Constitution](../CONSTITUTION.md) principles or [Design Trade-offs](../DESIGN_TRADEOFFS.md), and options considered before drafting the full document.
2. **Submit a bilingual RFC**: Author matching `docs/rfcs/<slug>.md` and `docs/en/rfcs/<slug>.md` files (passing `npm --prefix docs run docs:lint`) and list accepted RFCs in this index.

---

## 3. Minimal RFC Template

```markdown
# RFC: <Concise Title>

> **Status**: Draft | Accepted | Implemented | Superseded
> **Target Release**: `vX.Y.Z`
> **Related Issue / Discussion**: #<id>

## 1. Problem Statement and Motivation
Describe the concrete specification or architectural gap and why a backward-compatible routine change cannot resolve it.

## 2. Core Principles and Trust-Boundary Impact
Verify compliance against all three [Constitution](../CONSTITUTION.md) principles and Fail-Closed invariants, stating any impact on TCB, default security posture, and resource bounds.
(If revisiting a trade-off in [DESIGN_TRADEOFFS.md](../DESIGN_TRADEOFFS.md), include verifiable evidence that its re-evaluation criteria are met.)

## 3. Proposed Design and Rejected Alternatives
- Core state machines, wire/config contract changes, and lifecycle cleanup bounds;
- Considered alternatives and why they were rejected.

## 4. Cross-Runtime Migration, Negative Tests, and Cleanup Plan
- Coordinated migration across Go, TypeScript, golden vectors, conformance suites, and Chrome CDP E2E;
- Any existing `TODO(major):` items swept into this RFC;
- Removal plan for obsolete paths (no permanent dual-track code).
```
