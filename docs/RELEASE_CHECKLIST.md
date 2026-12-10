# 发布验收清单 (Release Checklist)

每次打 Tag 发布前按顺序完成下列检查，单一版本源为仓库根目录的 `VERSION` 文件。已发布标签不可覆写；预发布迭代按 `-alpha.N` / `-beta.N` / `-rc.N` 顺次递增。

---

## 1. 版本号同步与发布说明

在 `edge` 分支执行自动化版本同步脚本，并补充人工发布说明（提交为 `release: vX.Y.Z`）：

```bash
# 1. 先预演再执行：同步 VERSION、web/docs 包清单与锁文件、docker-compose、配置生成器、README、用例文档与 Issue 模板
node scripts/bump-version.mjs X.Y.Z --dry-run
node scripts/bump-version.mjs X.Y.Z
```

随后人工更新两处发布正文，并核验全部版本一致性：

- `CHANGELOG.md`：将 `[Unreleased]` 折叠为 `## [vX.Y.Z] - YYYY-MM-DD`（保留历史条目）；
- `docs/RELEASE_NOTES.md`：仅保留当前单一版本摘要与对应 `vX.Y.Z` 的 `docker pull` 命令；每条变更**必须用一行面向使用者的简明描述**说明修复或新增了什么，并在行末链接至对应 GitHub commit（所有技术细节写在对应 commit 的提交说明正文中，因此须先提交功能/修复 commit 再编写 `docs/RELEASE_NOTES.md` 并提交 `release: vX.Y.Z`）；
- `docs/TODO.md`（含 `docs/en/TODO.md`）：清理本版本已完成的演进待办条目，核对下一里程碑优先级；
- 若在预发布与正式版之间切换，同步核对 `README.md` 与 `README_en.md` 顶部的版本状态描述。

```bash
# 确认 VERSION、包清单、日志与目标 tag 完全一致，且零追踪 web/dist 或私密凭据
node scripts/verify-release-hygiene.mjs --check-tag "v$(cat VERSION)"
node --test test/hygiene/release_hygiene.test.mjs
```

---

## 2. 全量门禁与安全扫描

```bash
# 运行完整本地门禁（含内嵌 web.DistFS 的真实 Chrome CDP E2E）
scripts/gate.sh --full

# 验证生产前端依赖与 Go 模块零已知漏洞
npm --prefix web audit --omit=dev
govulncheck ./...
```

---

## 3. 分支合并、打标与发布后核验

```bash
# 1. 记录目标版本，将已通过门禁的 edge 合并至 dev 与 main，并在 main 创建注释标签
VER="v$(cat VERSION)"
git checkout dev && git merge --ff-only edge
git checkout main && git merge --no-ff dev -m "Merge branch 'dev' for ${VER}"
git tag -a "${VER}" -m "Release ${VER}"

# 2. 推送分支与标签触发 GitHub Release 与多架构容器构建，随后切回 edge
git push origin edge dev main
git push origin "${VER}"
git checkout edge
```

- 确认 GitHub Release 二进制校验和（`SHA256SUMS.txt`）与 tag 版本一致；
- 确认多架构容器镜像（`linux/amd64`、`linux/arm64`）附带 SBOM 与 Provenance 证明；
- 预发布 tag（含 `-alpha` / `-beta` / `-rc`）仅发布至对应预发布标签与通道标签（如 `:alpha`），不覆盖 `:latest`。
