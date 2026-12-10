# Release Checklist

Complete every step below in order before tagging a release. The root `VERSION` file is the single source of truth. Never force-overwrite a published tag; increment pre-releases sequentially (`-alpha.N`, `-beta.N`, `-rc.N`).

---

## 1. Version Bump and Release Notes

Run the automated version bumper on `edge`, then finalize the release notes in a dedicated `release: vX.Y.Z` commit:

```bash
# 1. Dry-run then apply: syncs VERSION, web/docs manifests & lockfiles, docker-compose, config generator, READMEs, guides, and issue templates
node scripts/bump-version.mjs X.Y.Z --dry-run
node scripts/bump-version.mjs X.Y.Z
```

Then update the human-authored release notes and verify full parity:

- `CHANGELOG.md`: fold `[Unreleased]` into `## [vX.Y.Z] - YYYY-MM-DD` above prior entries;
- `docs/RELEASE_NOTES.md`: keep only the current single-version summary and `vX.Y.Z` `docker pull` commands; each bullet MUST be a **single plain-language user-facing line** stating what was fixed or added and end with a GitHub commit link (`https://github.com/BeingNoAbility/WebRTC-Gateway/commit/<sha>`) pointing to the full technical details recorded in the commit message body (always commit feature/fix commits first before authoring `docs/RELEASE_NOTES.md` in `release: vX.Y.Z`);
- `docs/TODO.md` (and `docs/en/TODO.md`): prune items shipped in this release and review next-milestone priorities;
- When transitioning between pre-release and stable, verify the release-status banner wording in `README.md` and `README_en.md`.

```bash
# Verify VERSION, manifests, changelog, and requested tag align with zero tracked web/dist or secrets
node scripts/verify-release-hygiene.mjs --check-tag "v$(cat VERSION)"
node --test test/hygiene/release_hygiene.test.mjs
```

---

## 2. Full Machine Gate and Security Audit

```bash
# Run the complete local gate including real Chrome CDP E2E against embedded web.DistFS
scripts/gate.sh --full

# Verify zero known vulnerabilities in production web dependencies and Go modules
npm --prefix web audit --omit=dev
govulncheck ./...
```

---

## 3. Branch Merge, Tagging, and Post-Release Verification

```bash
# 1. Capture the target version, merge verified edge commits into dev and main, then tag main
VER="v$(cat VERSION)"
git checkout dev && git merge --ff-only edge
git checkout main && git merge --no-ff dev -m "Merge branch 'dev' for ${VER}"
git tag -a "${VER}" -m "Release ${VER}"

# 2. Push branches and release tag to trigger GitHub Release and Docker workflows, then return to edge
git push origin edge dev main
git push origin "${VER}"
git checkout edge
```

- Confirm GitHub Release binaries and `SHA256SUMS.txt` match the release tag;
- Confirm multi-arch container images (`linux/amd64`, `linux/arm64`) include SBOM and provenance attestations;
- Confirm pre-release tags (`-alpha` / `-beta` / `-rc`) publish only to pre-release and channel tags (such as `:alpha`) without updating `:latest`.
