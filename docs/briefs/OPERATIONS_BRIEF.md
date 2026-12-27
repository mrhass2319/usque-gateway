# Operations Brief

## Deployment objective

Install a validated Usque Gateway release with least-privilege service configuration, encrypted persistent state, recoverable backups, and subsystem-level operational controls.

## Target environments

- Alpine Linux with OpenRC for appliance-style and minimal deployments.
- systemd-based Linux distributions for standard server deployments.
- x86_64 or AArch64, selecting MUSL for self-contained binaries or glibc for distribution integration.

Transparent gateway, Mesh, and firewall operations require Linux networking privileges and compatible host networking. Review container/macvlan behavior where relevant.

## Rollout plan

### 1. Preflight

- Inventory interfaces, routes, local networks, return paths, DNS, and existing firewall rules.
- Select the exact release target and verify `SHA256SUMS`.
- Validate that Rust release binaries match the host C library and architecture.
- Create a dedicated configuration directory with restrictive permissions.
- Store bootstrap and API credentials in an approved secret manager, never in Git.

### 2. Staged installation

- Install binaries and packaging files without replacing active firewall or route configuration.
- Start from `config.example.yaml`; keep MASQUE, transparent gateway, DNS listeners, and MITM disabled initially.
- Configure TLS and administrator identity before exposing the web UI.
- Validate with `usque-gateway --config ... --validate`.
- Start only the supervisor, inspect service state, then enable one subsystem at a time.

### 3. Data-path acceptance

Test each enabled path independently:

- Web login and role-appropriate read/write access.
- Proxy authentication for global and listener-local users.
- Direct and selected tunnel egress, including denied destinations.
- DNS response, upstream failure, and service reload behavior.
- Captive portal grant, expiration, and revocation where enabled.
- Transparent and Mesh forwarding in both directions, including application payload—not just ping or TCP handshake.
- Service status, resource usage, and affected-only configuration reloads.

### 4. Production hardening

- Restrict UI exposure and require TLS for non-loopback access.
- Set firewall and kill-switch behavior intentionally.
- Configure flow and MITM retention/quota limits according to policy.
- Restrict master-key, redb, backup, and log access.
- Document ownership of Cloudflare enrollment, API tokens, and key rotation.
- Record the exact binary version and checksum deployed.

## Backup and recovery

Back up `/etc/usque-gateway` as a protected set, including `identity.redb`, `master.key`, and any required bootstrap material. A database-only backup is insufficient because encrypted records require the master key. Test restoration onto an isolated host before relying on it.

For a binary rollback:

1. Stop affected services or the supervisor according to the deployment scope.
2. Preserve the current binary and encrypted state.
3. Restore the previous known-good binary and compatible configuration revision.
4. Validate, start, and repeat data-path acceptance tests.
5. Confirm that routes, TUN interfaces, NAT, and firewall rules reflect the intended state.

## Operational ownership

| Area | Owner responsibility |
| --- | --- |
| Host | Kernel, packages, CPU/memory, storage, service account, and backups |
| Network | Interfaces, routes, MTU, NAT, firewall, and return path |
| Identity | Admin users, RBAC, proxy/portal credentials, sessions, and key rotation |
| Cloudflare | Enrollment, account API token scope, routes, and remote Gateway policy |
| Application | Release version, configuration validation, service health, and diagnostics |
| Data governance | Capture authorization, retention, access review, and secure deletion |

## Go-live gate

Do not declare production readiness until the deployment's actual users and routes pass end-to-end tests, backup restoration is demonstrated, no plaintext secrets are present in release artifacts, and rollback has been exercised. A healthy supervisor alone does not prove correct packet forwarding or remote Cloudflare policy.
