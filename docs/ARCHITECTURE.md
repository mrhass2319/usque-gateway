# Architecture and Code Map

## 1. System purpose

Usque Gateway is a single supervised Rust process composed of independently managed network subsystems. The daemon owns shared configuration and registries; service adapters expose lifecycle operations to the supervisor; the web UI and CLI use the same authenticated control plane.

The implementation separates four concerns:

1. **Control plane:** configuration revisions, RBAC, sessions, service controls, telemetry, diagnostics, and API responses.
2. **Data plane:** proxy and transparent packet forwarding, DNS, MASQUE/Mesh, WireGuard/OpenVPN, policy routing, and optional MITM.
3. **Lifecycle plane:** dependency-aware start/stop/restart/reconcile operations, health, backoff, resource usage, and shutdown.
4. **Persistence plane:** encrypted configuration, identities, secrets, objects, flow events, application assets, and MITM records in redb.

## 2. High-level flow

```text
                    ┌──────────────────────────────┐
 Web UI / usque ───▶│ Axum API + session RBAC      │
                    └──────────────┬───────────────┘
                                   │ validated mutations
                    ┌──────────────▼───────────────┐
                    │ IdentityStore (encrypted     │
                    │ redb, revisioned config)     │
                    └──────────────┬───────────────┘
                                   │ commit and scope
                    ┌──────────────▼───────────────┐
                    │ Supervisor / RuntimeContext  │
                    │ affected services only       │
                    └───┬─────────┬─────────┬──────┘
                        │         │         │
              ┌─────────▼──┐ ┌────▼────┐ ┌──▼─────────┐
              │ Ingress    │ │ Tunnels │ │ DNS / GUI  │
              │ + gateway  │ │ + Mesh  │ │ telemetry  │
              └──────┬─────┘ └────┬────┘ └────────────┘
                     │            │
              ┌──────▼────────────▼──────┐
              │ Policy engine + router   │
              │ ordered rules / exits    │
              └──────────────────────────┘
```

A configuration mutation follows this path:

1. The API authenticates the session and checks the role.
2. The candidate configuration is deserialized and validated against object, listener, tunnel, portal, and profile references.
3. The previous valid configuration and policy snapshot are retained for rollback.
4. The GUI applies affected policy, registries, and scoped service reconciliation; unrelated services keep running.
5. `IdentityStore::save_config` encrypts and atomically commits the accepted revision.
6. A reconciliation or persistence failure attempts rollback rather than leaving a partially applied configuration.

## 3. Workspace crates

### `crates/core` — shared types and invariants

**Entry:** `crates/core/src/lib.rs`

- `config.rs`: complete typed configuration model. Covers daemon tuning, gateway interfaces/MTU/NAT, listeners and authentication, captive portals, MASQUE/Mesh identities, DNS, reusable firewall objects, ordered rules, WireGuard, OpenVPN, MITM, and web TLS. Validation rejects unknown fields, invalid references, insecure listeners, unsupported ciphers, missing secrets, and conflicting settings.
- `flow.rs`: `FlowEvent`, `FlowMetadata`, `Protocol`, and `TargetAddress`. These are shared by proxy, Mesh, policy, flow storage, and analytics.
- `classification.rs`: domain/port/application identification and installed application catalog/icon lookup. Dynamic catalog matching supports parent-domain suffixes without requiring per-flow external requests.

**Change guidance:** every new field needs upgrade-safe defaults, validation, example configuration, and tests. Shared type changes affect nearly every crate.

### `crates/identity` — encrypted persistence and identity

**Entry:** `crates/identity/src/lib.rs`

- `store.rs`: owns redb tables and transactions for secrets, users, captive users, portal grants, sessions, objects, configurations, standard flows, MITM CA material, flows, messages, bodies, packets, saved responses, and counters. Provides atomic configuration revisions, migration, 30-day flow retention, object access, and catalog refresh.
- `crypto.rs`: AES-256-GCM record encryption with random nonces and associated data, Argon2 password hashing/verification, random master-key generation support, and zeroization of decrypted values.
- `model.rs`: public/internal records and metadata for users, roles, sessions, portal grants, objects, MITM flows/messages/packets, saved responses, retention, and storage statistics.
- `bin/application_library.rs`: administrative import utility for application definitions and matching icons into secure object storage.

**Roles:** Admin and Viewer can use the web UI; Admin and Proxy User can authorize proxy use. Listener rules and enabled state still apply.

**Persistence authority:** first startup can import legacy YAML. Once an active configuration exists in redb, it is the authoritative runtime configuration; YAML is not a second live database.

### `crates/supervisor` — lifecycle and shared runtime

**Entry:** `crates/supervisor/src/lib.rs`

- `service.rs`: `ManagedService`, `ServiceInstance`, `ServiceDefinition`, desired/current state, dependency graph, start/stop/restart/reload/reconcile operations, retry/backoff, and status snapshots.
- `control.rs`: Unix control socket protocol used by `usque-gateway service ...`; exposes list/start/stop/restart/status operations without a second daemon.
- `process.rs`: samples process CPU and RSS so service status can include host resource usage.
- `runtime.rs`: `RuntimeContext` shares configuration, policy, identity, egress registries, MITM registries, gateway router, supervisor handle, Mesh ingress, telemetry, DEX, and DNS handles. Implements scoped MITM reconciliation and periodic retention cleanup.

**Key invariant:** OpenRC service aliases call the supervisor; they never launch independent copies of `usque-gateway`.

### `crates/daemon` — executable and subsystem adapters

**Entry:** `crates/daemon/src/main.rs`

Startup sequence:

1. Parse `--config`, `--validate`, or `service` command.
2. Open the identity store and export in-memory secret references.
3. Load active redb configuration or migrate legacy YAML.
4. Purge expired standard flows and initialize logging/rustls/Tokio.
5. Create policy, runtime, and supervisor; register all subsystem definitions.
6. Start retention cleanup and the control socket.
7. Run until SIGINT/SIGTERM, then cancel tasks and stop services in dependency-aware order.

`src/services/` adapters:

| File | Managed responsibility |
| --- | --- |
| `mod.rs` | Registers services and explicit dependencies |
| `flow_store.rs` | Batches and persists flow events; reports write counts/errors |
| `mesh.rs` | Owns Mesh ingress TUN lifecycle and cached flows |
| `masque.rs` | Owns MASQUE tunnel pool and reconnection lifecycle |
| `telemetry.rs` | Reports host telemetry through active MASQUE transport |
| `dex.rs` | Runs connectivity/speed/DEX diagnostics |
| `wireguard.rs` | Manages WireGuard profiles and pool state |
| `openvpn.rs` | Manages OpenVPN profiles and pool state |
| `gateway.rs` | Transparent TUN gateway, kernel routes/rules, and forwarding |
| `ingress.rs` | Proxy listeners, portal delivery, and ingress connections |
| `dns.rs` | DNS listeners and forwarding service |
| `web.rs` | Web API/UI lifecycle |

`src/gateway.rs` implements the transparent Linux data path, policy routing, nftables/legacy iptables compatibility, local networks, bypasses, and route cleanup.

### `crates/proxy` — ingress, routing, portals, and MITM

**Entry:** `crates/proxy/src/lib.rs`

- `server.rs`: accepts ingress connections and coordinates protocol detection and relay.
- `http.rs`: HTTP proxy and CONNECT handling, request parsing, and limits.
- `socks.rs`: SOCKS4/4a and SOCKS5 negotiation/authentication.
- `shadowsocks.rs`: supported AEAD/2022 Shadowsocks transport; stream ciphers are rejected.
- `udp.rs`: UDP relay/accounting and DNS-related forwarding support.
- `auth.rs`: global/listener-local credential authorization and enabled-user checks.
- `router.rs`: selects direct, MASQUE, WireGuard, OpenVPN, and MITM exits using current policy and registries.
- `portal.rs`, `portal_delivery.rs`, `portal_firewall.rs`: portal sessions, HTTP/HTTPS delivery, grants, revocation, and firewall synchronization.
- `mitigation.rs`: profile registry and traffic modification orchestration.
- `mitm.rs`: independent MITM profile services, interception actions, traffic capture, and state.
- `mitm_ca.rs`: CA generation, per-host certificate issuance, trust metadata, and retention-aware storage.
- `upstream_ca.rs`: upstream certificate validation and custom CA handling.

### `crates/masque` — Cloudflare and VPN connectivity

**Entry:** `crates/masque/src/lib.rs`

- `session.rs`: QUIC/HTTP3 CONNECT-IP session, datagram send/receive, capsule processing, and bridging to Mesh, kernel, or netstack paths.
- `protocol.rs`: CONNECT-IP capsule and IP datagram encoding plus peer network state.
- `pool.rs`: supervised tunnel definitions, weighted selection, status, reconnects, and stream/socket abstractions.
- `mesh_ingress.rs`: `usque-mi0` TUN, local-network forwarding, flow decisions/statistics, return routes, optional NAT, and cleanup.
- `kernel.rs`: Mesh-private route selection and kernel forwarding.
- `enrollment.rs`: Cloudflare registration, profile conversion, and key rotation.
- `control.rs`: account inventory, registration control, and Mesh route administration.
- `telemetry.rs`: tunnel health and reporting.
- `host_telemetry.rs`: host resource snapshots.
- `dex.rs`: connectivity checks, speed tests, and diagnostics.
- `resolver.rs`: DNS resolution for tunnel endpoints.
- `wireguard.rs` / `openvpn.rs`: alternate egress pool implementations.
- `tls.rs`: rustls session configuration and provider setup.

### `crates/firewall` — policy, events, and audit

**Entry:** `crates/firewall/src/lib.rs`

- `policy.rs`: ordered evaluation for egress routes, ACLs, and Mesh ingress. Matches protocol, source/destination groups, domains, ports, regions, proxy listeners, opposite selectors, and tunnel pools. Produces allow/reject/exit decisions.
- `log.rs`: bounded event log and summaries for application and flow screens.
- `audit.rs`: records configuration and policy mutations for operational review.

Rule processing is top-to-bottom with default behavior at the end. Reordering and enable switches therefore change runtime policy without replacing the daemon.

### `crates/dns` — DNS data plane

**Entry:** `crates/dns/src/lib.rs`

- `server.rs`: UDP/TCP listeners, query forwarding, rule actions, statistics, and upstream error accounting.
- `doh.rs`: DNS-over-HTTPS upstream transport. The shared configuration model also describes DoT/DoH listeners and their certificate objects.

DNS is configured and reported separately from general proxy settings so it can reload independently.

### `crates/gui` — API and embedded UI

**Entry:** `crates/gui/src/lib.rs`, `src/server.rs`

The Axum router covers:

- Authentication, users, captive users/grants, objects, and application icons.
- Status, services/resources, interfaces, tunnels, enrollment, Cloudflare inventory/routes, and diagnostics.
- DNS statistics, logs, flows, Insights, and WebSocket application events.
- Configuration, firewall CRUD/reorder/enable/kill-switch, audit, and secrets.
- Nested MITM profile, capture, trust, saved-response, and service APIs.

`src/session.rs` enforces expiring authenticated sessions and role authorization. `src/dns.rs` adapts DNS statistics. `src/mitm/` contains MITM-specific API handlers.

Frontend assets:

- `app.js`: main application state, targeted polling, service/settings/tunnel/policy/user/log/Insights screens.
- `portal.js`: captive portal delivery and user interactions.
- `style.css`: shared dark operations-console theme and responsive controls.
- Additional MITM UI assets expose inspection profiles and recorded flows without mixing them into unrelated services.

### `crates/cli` — administration client

**Entry:** `crates/cli/src/main.rs`

`usque` authenticates to the local HTTPS API with `USQUE_ADMIN_PASSWORD` and provides status, services, tunnels, diagnostics, DEX, config, logs, gateway/tunnel/firewall toggles, restart, connectivity tests, and proxy tests. It supports human-readable and JSON output.

### `packaging` — operating-system integration

- `usque-supervisor.openrc`: single privileged daemon, validation in `start_pre`, logs, PID, and shutdown retry.
- `openrc-service.sh`: template for subsystem aliases backed by the supervisor socket.
- `usque-gateway-alias.openrc`: compatibility alias for the supervisor.
- `install-openrc.sh`: installs aliases and logical dependencies without spawning duplicate daemons.
- `usque-gateway.service`: hardened systemd unit with restricted capabilities and writable paths.
- `gateway.nft`, `90-usque-gateway.conf`: baseline firewall and kernel networking examples; review before use.

### `vendor/h3`

Workspace patch for the `h3` dependency. Preserve its upstream interfaces and license. Changes here require full MASQUE tests because HTTP/3 datagram and capsule behavior depends on it.

## 4. Service dependency map

```text
usque-supervisor
├── flow-store
├── mesh-ingress
│   └── masque
│       ├── telemetry
│       └── dex
├── wireguard
├── openvpn
├── gateway-tun
├── proxy-ingress
├── dns
└── web-gui

mitm-profile:<id> services are registered and reconciled independently.
```

Dependencies describe lifecycle relationships, not necessarily hard networking requirements for every disabled profile. Disabled services report `disabled` rather than `failed`.

## 5. Request paths

### Web configuration change

```text
Browser → Axum session/RBAC → validate candidate → retain previous revision
→ encrypted atomic commit → identify affected services → supervisor reconcile
→ update API status/events (or roll back)
```

### Explicit proxy flow

```text
Client → listener protocol/auth → flow metadata → policy/router
→ direct or selected tunnel exit → response relay
→ counters + classification + optional encrypted flow event
```

### Transparent/Mesh flow

```text
Client packet → gateway/Mesh TUN → policy decision → optional SNAT/routes
→ physical interface or selected exit → return packet through matching path
→ TUN return queue → peer → flow statistics/expiry
```

### MITM profile flow

```text
Listener/profile selection → interception decision → CA/certificate handling
→ upstream connection → modification/saved-response decision
→ bounded flow/message/body/packet records → retention and quota cleanup
```

## 6. Persistence map

| redb table family | Contents | Retention/notes |
| --- | --- | --- |
| `secrets` | Encrypted credential material | Master-key protected; never log decrypted values |
| `users`, `captive_users` | Argon2 hashes, roles, enabled state | No plaintext passwords |
| `sessions`, `portal_grants` | Expiring web and portal authorization | Revocable and scoped |
| `objects` | Certificates, portal assets, application definitions/icons | Access-controlled object names |
| `configurations` | Encrypted active config with revision/timestamp | Atomic revision increments |
| `flows` | Standard flow decisions and byte/packet metadata | 30 days |
| `mitm_*` | CA, flows, messages, bodies, packets, saved responses, counters | Independent quotas and retention |

The master key and database are host-local secrets. A database copy without the key is not a usable backup; a key without access controls is a critical exposure.

## 7. Performance and reliability principles

- Bounded packet queues, capture sizes, connection counts, retention, and record pages.
- No cloud lookup required for routine application classification.
- Service-specific reconciliation instead of global restart.
- Structured logs and counters with error visibility.
- Cancellation tokens for task and tunnel cleanup.
- Backpressure on persistence and live event streams.
- Atomic configuration commits and rollback for partial reconciliation failures.

## 8. Release architecture

The same workspace produces `usque-gateway`, `usque`, and `application_library` for:

- `x86_64-unknown-linux-musl`
- `aarch64-unknown-linux-musl`
- `x86_64-unknown-linux-gnu`
- `aarch64-unknown-linux-gnu`

MUSL artifacts favor self-contained deployment; glibc artifacts integrate with distribution libraries. All variants share the same source, configuration schema, service model, and security expectations.
