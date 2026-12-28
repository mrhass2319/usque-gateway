# Agent and Contributor Guidance

This file is the working contract for future coding agents and maintainers. Keep it current whenever service ownership, build commands, configuration authority, or operational constraints change.

## Project purpose

Usque Gateway is a modular Rust network gateway. It combines proxy and transparent ingress, Cloudflare MASQUE/Mesh connectivity, WireGuard/OpenVPN exits, encrypted DNS, policy routing, captive portals, optional TLS inspection, and an authenticated web/CLI control plane.

The main production design constraints are:

1. **Subsystems reconcile independently.** A configuration edit must not imply a full daemon restart unless shared runtime state genuinely requires it.
2. **The encrypted object store is authoritative after first migration.** Do not treat `config.yaml` as a continuously re-read production database.
3. **Secrets never enter Git, logs, tickets, screenshots, release archives, or examples.** Examples use environment variable names and documentation-only networks.
4. **Network changes must preserve rollback.** Avoid irreversible firewall, route, identity, or host operations and verify the affected path end to end.
5. **Traffic interception is opt-in and scoped.** Do not silently broaden MITM selection, capture, retention, or listener exposure.

## Repository map

| Area | Responsibility | Start here |
| --- | --- | --- |
| `crates/core` | Configuration schema, validation, flow metadata, application classification | `src/config.rs`, `src/flow.rs`, `src/classification.rs` |
| `crates/identity` | redb persistence, encryption, users, sessions, objects, retention, MITM records | `src/store.rs`, `src/crypto.rs`, `src/model.rs` |
| `crates/supervisor` | Service lifecycle, dependencies, control socket, shared runtime, resource sampling | `src/service.rs`, `src/runtime.rs`, `src/control.rs`, `src/process.rs` |
| `crates/daemon` | Process startup, subsystem adapters, transparent gateway implementation | `src/main.rs`, `src/services/`, `src/gateway.rs` |
| `crates/proxy` | Proxy listeners, routing, authentication, portals, UDP, MITM | `src/server.rs`, `src/router.rs`, `src/mitm.rs`, `src/portal*.rs` |
| `crates/masque` | MASQUE sessions, enrollment, Mesh forwarding, telemetry, DEX, VPN pools | `src/session.rs`, `src/mesh_ingress.rs`, `src/pool.rs` |
| `crates/firewall` | Policy evaluation, event logs, audit history | `src/policy.rs`, `src/log.rs`, `src/audit.rs` |
| `crates/dns` | DNS forwarding and encrypted DNS transports | `src/server.rs`, `src/doh.rs` |
| `crates/gui` | Axum API, sessions, embedded web UI, DNS and MITM API adapters | `src/server.rs`, `src/app.js`, `src/portal.js`, `src/mitm/` |
| `crates/cli` | Authenticated `usque` administration CLI | `src/main.rs` |
| `packaging` | OpenRC aliases, systemd unit, nftables/sysctl examples | `install-openrc.sh`, `usque-supervisor.openrc` |
| `vendor/h3` | Local `h3` patch used by the workspace | Match its upstream API and licensing |
| `docs` | Architecture, operations, security, release, and product briefs | Keep synchronized with behavior |
| `wiki` | Source for the GitHub wiki | Publish with `scripts/publish-wiki.sh` |

For an in-depth map, read `docs/ARCHITECTURE.md` before changing cross-crate behavior.

## Standard development workflow

Use the workspace root for all commands:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --no-deps -- -D warnings
cargo test --workspace
cargo build --workspace --locked
```

Run the full workspace suite on Linux; MASQUE/TUN and socket-mark code is Linux-specific. Some network integration tests also require root/CAP_NET_ADMIN privileges. On macOS, run host-compatible crate tests and all four Linux cross-builds, then require Ubuntu CI to pass the complete suite with the required privileges.

Before publishing Linux artifacts:

```bash
scripts/check-publication.sh
scripts/build-release.sh
```

`check-publication.sh` verifies that production state and known credential formats are not present in tracked publication files. Review every warning and perform a separate private-address/configuration audit; do not bypass either check to force an upload.

## Change boundaries

### Configuration

- Add fields to `crates/core/src/config.rs` with explicit defaults and validation suitable for upgrades.
- Preserve `deny_unknown_fields` behavior and schema version compatibility.
- Use `SecretRef` for credentials. Never introduce plaintext credential fields in examples or API responses.
- `IdentityStore::load_config` is preferred once an active configuration exists. Legacy YAML is a migration/bootstrap path.
- Update `config.example.yaml`, relevant docs, and schema tests together.

### Service lifecycle

- Implement `ManagedService` and `ServiceInstance` for supervised services.
- Declare real dependencies in `crates/daemon/src/services/mod.rs`.
- Use `ServiceReconciliation` for profile/service additions and removals. Scope reloads to affected services.
- Cancellation must terminate readers, writers, tunnels, and child tasks without leaving TUN devices, routes, or firewall rules behind.
- Report meaningful `Health` and `resources()` values; do not copy another service's metrics.

### Data plane and networking

- Preserve protocol correctness, bounded buffers, timeouts, backpressure, and byte accounting.
- Keep L3/L4 identification separate from L7 application classification.
- Do not weaken firewall defaults, authentication, or certificate validation to make a connectivity test pass.
- Test direct and tunneled paths separately. A successful TCP handshake does not prove application data forwarding.
- Do not enable source preservation or NAT changes without checking the return path.

### Identity, web, and RBAC

- Preserve role checks: Admin and Viewer may use the web UI; Admin and Proxy User may use proxy authorization according to listener configuration.
- Passwords use Argon2. Session cookies and secret values must not be logged.
- Keep objects in `IdentityStore`; new credential references must not reintroduce arbitrary host file pickers.
- Standard flows have 30-day retention. MITM records have independent retention and quota controls—do not conflate them.

### UI and API

- Keep API routes and embedded UI behavior synchronized.
- Poll only live widgets that need updates; do not refresh the whole application on a timer.
- Escape all user-controlled values rendered into HTML.
- Use accessible labels, keyboard-operable controls, and clear error states for new UI elements.

## Testing expectations

Add or update tests when changing behavior. Existing tests must remain valid; do not delete a failing test merely to publish.

Cover as appropriate:

- Configuration upgrade/default/validation cases.
- Encryption, persistence, atomic revision, retention, and RBAC behavior.
- Service reconciliation and rollback on partial failure.
- Protocol parsing, routing priority, application identification, and byte counts.
- API authorization and UI rendering regressions.
- All four release targets compile; run native tests on the host and smoke-test deployable artifacts on compatible Linux.

Never mark a release complete while a required build or test is failing.

## Security and publication checklist

Before every push or release:

- Check `git status --ignored` for local config, master keys, redb files, logs, certificates, build toolchains, and host-specific scripts.
- Do not publish real IP addressing, account IDs, registration IDs, tokens, passwords, private keys, or packet captures.
- Use RFC 5737 addresses and reserved example domains in documentation.
- Read `docs/SECURITY.md` when changing encryption, identity, capture, or key handling.
- Build from a clean tracked tree and verify `SHA256SUMS` after packaging.
- Keep release notes factual and avoid unsupported production, certification, or performance claims.

## Creating a release

1. Create a branch and update `VERSION`, `CHANGELOG.md`, and all affected documentation.
2. Run the checks in this file and inspect the publication diff. Never change `VERSION` merely to force an artifact build.
3. Open a pull request and obtain the required code-owner review. Preserve linear history and a valid signature on every commit.
4. Merge only when CI and CodeQL pass. The release workflow will build the version increase on `main`; manual dispatch still requires a verified commit and a version that has not already been released.
5. Verify artifacts, `SHA256SUMS`, and the Sigstore build-provenance attestation. Do not create release tags or upload artifacts manually.

Use a protected GPG key and register only its public key with GitHub. Never commit or expose private signing keys, keyrings, passphrases, or signing-agent data.

## Release ownership

- Workspace version: `Cargo.toml` → `workspace.package.version` for manual/source builds.
- Required release version: root `VERSION` with strict `MAJOR.MINOR.PATCH` SemVer. Releases use `v<VERSION>` and must increase; do not use CalVer or overwrite an existing release.
- Release eligibility: `scripts/next-release-version.py` requires a version increase, a changed version file (unless manual `force=true`), and a GitHub-verified signature on the exact commit. Unsigned commits fail closed.
- Release binaries: `usque-gateway`, `usque`, and `application_library`.
- Targets: x86_64/AArch64 × MUSL/glibc.
- Packaging: `scripts/build-release.sh` and `.github/workflows/monthly-release.yml` on the protected `production` environment, with Sigstore provenance attestation.
- Analysis: `.github/workflows/codeql.yml` uses Rust `build-mode: none`.
- Actions: exact commit SHAs are required and only `actions`, `github`, `dtolnay`, `Swatinem`, and `mlugg` are allowed. Update SHAs deliberately and run `actionlint .github/workflows/*.yml`.
- Documentation: `docs/RELEASE.md`, `CHANGELOG.md`, and the GitHub release notes must agree.

Do not commit release archives, local build toolchains, or the wiki clone. The source repository contains wiki source; the GitHub wiki is a separate publication target.
