# Release Guide

## Version and artifacts

The workspace version is defined in `Cargo.toml` under `workspace.package.version`. Releases use the tag `v<version>` and include four target packages, plus `SHA256SUMS`.

| Target | Architecture | C library |
| --- | --- | --- |
| `x86_64-unknown-linux-musl` | x86_64 | MUSL |
| `aarch64-unknown-linux-musl` | ARM64 | MUSL |
| `x86_64-unknown-linux-gnu` | x86_64 | glibc |
| `aarch64-unknown-linux-gnu` | ARM64 | glibc |

Each package contains:

- `usque-gateway`
- `usque`
- `application_library`
- `config.example.yaml`
- `README.md`, `LICENSE.md`, `CHANGELOG.md`, and release/security documentation

## Prerequisites

- Rust 1.92 or newer with all four targets installed.
- Zig available on `PATH` or at `.zig/zig` for local builds.
- `cargo-zigbuild` installed with `cargo install cargo-zigbuild --locked`.

## Build

```bash
cargo test --workspace
scripts/check-publication.sh
scripts/build-release.sh
```

The script writes target archives and `SHA256SUMS` to `dist/`. These artifacts are intentionally ignored by Git and uploaded only to the GitHub release.

## Verification

Before publishing:

- Run formatting, Clippy, and all workspace tests on Linux. Network integration tests also require root/CAP_NET_ADMIN privileges. macOS can run host-compatible crate tests, but the full suite and Ubuntu CI require Linux for MASQUE/TUN and socket-mark support.
- Build all four targets from the same source revision.
- Inspect binaries with `file` to confirm architecture and linkage.
- Compare archive checksums after any rebuild or upload.
- Smoke-test `usque-gateway --help` and `usque --help` on compatible Linux hosts.
- Validate `config.example.yaml` through the schema tests.
- Confirm no live configuration, keys, redb state, account identifiers, private addressing, or credentials are staged.

## Publish

Create a tagged GitHub release with `CHANGELOG.md` highlights and the complete build matrix. Upload all four archives and `SHA256SUMS`. Do not edit published artifacts without creating a new release and explaining the replacement.

The GitHub wiki is a separate repository. Update source under `wiki/`, then publish it with `scripts/publish-wiki.sh` after the main repository exists.

## Automated monthly releases

`.github/workflows/monthly-release.yml` runs at **06:17 UTC on the first day of each month**, subject to GitHub's scheduler availability and any repository inactivity restrictions.

- The workflow compares `main` with the latest GitHub release tag and skips when there are no new commits.
- Scheduled versions use **CalVer** (`vYYYY.M.N`), where `N` starts at 1 and increments to avoid collisions. The workspace version in `Cargo.toml` remains the semantic version for manual/source builds.
- A concurrency group prevents overlapping monthly releases.
- The workflow runs formatting, Clippy, privileged network integration tests, and the publication audit before building all four targets.
- Release notes are generated from the commits since the previous release, and `SHA256SUMS` is uploaded with every archive.
- **Run workflow → Monthly Release → force=true** manually publishes even without new commits. The default manual behavior uses the same change check.

GitHub scheduled runs are best-effort and can be delayed. Use manual dispatch for an urgent release rather than relying on the exact schedule time.

`scripts/next-release-version.py` implements change detection and version selection without modifying the source tree. It requires Git history and `GH_REPO`; `GH_TOKEN` is required for the GitHub API.

## CodeQL

`.github/workflows/codeql.yml` runs on pushes, pull requests, manual dispatch, and a weekly schedule. Rust analysis uses `build-mode: none`, which invokes `rust-analyzer` for build scripts and macros without requiring a full release build. Findings appear under **Security → Code scanning**.

All workflow actions are pinned to exact commit SHAs. Repository Actions permissions are restricted to `actions`, `github`, `dtolnay`, `Swatinem`, and `mlugg`, with full-SHA pinning required. Update these SHAs deliberately and run `actionlint .github/workflows/*.yml` after workflow changes.
