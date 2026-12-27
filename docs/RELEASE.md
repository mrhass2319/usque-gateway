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
