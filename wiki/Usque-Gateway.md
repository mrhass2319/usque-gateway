# Complete Usque Gateway Reference

## 1. What Usque Gateway is

Usque Gateway is a modular Linux network gateway written in Rust. It brings multiple network services into one authenticated operations console while preserving logical separation between their implementations and lifecycles.

It supports:

- Explicit HTTP/CONNECT, SOCKS4/4a, SOCKS5, and Shadowsocks proxy listeners.
- Transparent gateway forwarding for routed LAN traffic.
- Cloudflare MASQUE and Mesh connectivity, enrollment, private routes, and diagnostics.
- WireGuard and OpenVPN egress profiles.
- Policy-based routing and firewall ACLs with reusable objects and ordered rules.
- Independent DNS forwarding with encrypted upstream support.
- Global, listener-local, and captive-portal authentication.
- Role-based web access for Admin and Viewer roles.
- Optional, independently managed TLS inspection profiles.
- Flow history, application/client analytics, service health, resource usage, and audit events.

The central design goal is to change one subsystem without forcing a whole-service restart.

## 2. Architectural planes

### Control plane

The Axum web API and `usque` CLI expose configuration, identity, service, diagnostics, and status operations. Web sessions use expiring cookies and RBAC rather than a long-lived bearer token. Candidate configuration is validated before an encrypted revision is committed.

### Data plane

Listeners, TUN devices, DNS, and tunnel pools forward traffic according to the policy engine and current egress registries. L3/L4 metadata and L7 classification are recorded separately from policy decisions.

### Lifecycle plane

The supervisor manages desired and actual service state, dependencies, failures, retries, health, resource samples, and shutdown. OpenRC aliases send commands to this supervisor rather than starting additional daemons.

### Persistence plane

`IdentityStore` uses redb for atomic storage and AES-256-GCM for protected records. It stores active configuration, identities, secrets, sessions, objects, standard flows, application assets, and detailed MITM data.

## 3. Managed services

| Service | Responsibility | Notes |
| --- | --- | --- |
| `flow-store` | Batches encrypted flow records | Reports batches, records, and write errors |
| `mesh-ingress` | Mesh TUN, forwarding decisions, return queue, flow cache | Prerequisite for MASQUE Mesh |
| `masque` | MASQUE tunnel pool and sessions | Supports reconnect and enrollment state |
| `telemetry` | Host/tunnel reports | Depends on MASQUE |
| `dex` | Connectivity, speed, and diagnostic tests | Depends on MASQUE |
| `wireguard` | WireGuard profiles and pool | Disabled when no enabled profile |
| `openvpn` | OpenVPN profiles and pool | Disabled when no enabled profile |
| `gateway-tun` | Transparent forwarding and kernel networking | Routes, rules, TUN, bypass, and cleanup |
| `proxy-ingress` | Explicit listeners and portal delivery | Reloads affected listeners |
| `dns` | DNS listeners, forwarding, and counters | Separate from proxy settings |
| `web-gui` | API, embedded web UI, and service controls | Authenticated and role checked |
| `mitm-profile:<id>` | Independent inspection profile | Added/removed/replaced by reconciliation |

Dependency chain: `mesh-ingress → masque → telemetry/dex`. Other services have feature-specific egress relationships rather than a requirement to run every tunnel type.

## 4. Proxy listeners and authentication

Each listener has a unique name and socket address plus selected protocols. Supported protocol families are HTTP/CONNECT, SOCKS4/4a, SOCKS5/UDP, and Shadowsocks with approved AEAD methods. Unsupported stream ciphers are rejected.

Authentication has three independently controllable areas:

- **Global users:** enabled Admin and Proxy User accounts from the identity store, optionally narrowed per listener.
- **Captive portal users:** browser-based grants scoped to an assigned portal and client.
- **Listener-local proxy authentication:** credentials defined only for that listener, stored through secret references.

Listener authentication is dynamically applied. Changes reload the affected ingress service rather than unrelated DNS, tunnel, or web services.

## 5. Captive portals

Multiple portals can define:

- Identity, title, welcome text, terms, and button labels.
- Enabled state and allowed users.
- Session timeout and post-login destination.
- Logo/background object references and visual presentation.
- Secure HTTP/HTTPS delivery settings.

A listener can be assigned one portal. Grants bind a portal, user, client address, and expiration. Revocation and expiration synchronize with portal firewall state. Transparent gateway interception requires compatible gateway, portal, listener, and HTTPS settings.

## 6. Transparent gateway and Mesh

The transparent gateway uses a Linux TUN device and kernel routing/firewall rules to accept selected local-network traffic. It supports interface selection, MTU, allowed and bypass networks, source preservation, inter-LAN NAT, and cleanup.

Mesh ingress uses `usque-mi0` and a return queue. It matches local destinations, evaluates Mesh policy, tracks bytes/packets, installs return routes, and optionally applies SNAT. Source preservation requires a valid return path; NAT changes the return destination to the gateway.

Troubleshooting must test application payload, not just ping or TCP handshake. Remote Cloudflare Gateway policies can block traffic before the Usque TUN receives it.

## 7. Tunnels and egress routing

### MASQUE

The MASQUE implementation handles QUIC/HTTP3 CONNECT-IP sessions, datagrams, capsules, endpoint resolution, enrollment, route control, telemetry, and reconnection. A pool exposes stream and UDP abstractions to the router.

### WireGuard and OpenVPN

Alternate profiles provide additional egress choices. Profiles are validated for interface names, required peers/configuration, credentials, and listener/client scope. Services can remain disabled independently.

### Policy-based routing

Egress routes, ingress ACLs, and Mesh rules use ordered evaluation. Selectors include:

- Protocol and port ranges.
- Source/destination IP groups and custom networks.
- Domain and region groups.
- Proxy listeners, including Transparent Gateway.
- Opposite source/destination/port matching.
- Direct, reject, MASQUE, WireGuard, or OpenVpn actions.

Rules can be reordered and enabled/disabled at runtime. Default behavior applies after ordered rules.

## 8. DNS

DNS configuration and statistics are separate from general proxy settings. The DNS service supports UDP/TCP listeners, DoT/DoH listener models, encrypted upstreams, forwarding/reject/redirect actions, message limits, timeouts, and forwarding/error counters.

This separation lets DNS reload independently when only upstreams, DNS rules, or listeners change.

## 9. Firewall and network objects

Reusable network objects include IP groups, domain groups, port groups, and region groups. The policy engine evaluates these against live flow metadata. The firewall API supports rule CRUD, priority reordering, enable switches, kill-switch state, and audit history.

Network objects used as secure storage are different from reusable network-selector objects. Secure storage can hold certificates, portal assets, application definitions, and icons; the Settings UI separates object management from network-list management.

## 10. Identity and secure storage

`IdentityStore` contains table families for:

- Encrypted secrets and configuration revisions.
- Users, captive users, sessions, and portal grants.
- Arbitrary secure objects.
- Standard flows.
- MITM CA material, flow metadata, messages, bodies, packets, saved responses, and counters.

Passwords use Argon2. Protected records use AES-256-GCM. Standard flow records expire after 30 days; MITM retention and quotas are configured independently.

The database and `master.key` form one sensitive backup set. Never upload either to GitHub or include them in ordinary support logs.

## 11. Application identification and Insights

Classification uses local domain/application definitions, port information, HTTP/TLS metadata where available, and installed application definitions/icons. It does not require a cloud API request for each flow.

The Logs area separates:

- **Flows:** client, application, destination, policy, protocol/service, and byte history.
- **Network Activity:** routing and firewall events.
- **Application:** subsystem and service events.
- **Insights:** time-range application/client aggregation, download/upload totals, top clients/apps, and selectable filters.

Application rows exclude unknown generic port chatter where a real application cannot be identified. Client aggregation groups the same client rather than duplicating it for every source port. Port services use recognized service names where available.

## 12. Optional TLS inspection

MITM profiles are independent services with their own enabled state and configuration. Capabilities include:

- Listener/profile selection and interception decisions.
- Local CA and per-host certificate handling.
- Modification and saved-response rules.
- Bounded flow, message, body, and packet capture.
- Concurrency limits, queues, timeouts, quotas, and retention cleanup.

Inspection is disabled in the safe example. Enabling it creates significant privacy and key-management obligations. Protect the CA, restrict scope, notify affected users where required, and define deletion procedures.

## 13. Web interface map

| Area | Contents |
| --- | --- |
| Home/Status | Service and tunnel health, resource usage, and runtime status |
| Users | Admin, Proxy User, Viewer accounts and enabled state |
| Listener Management | Protocol listeners and all authentication modes |
| Captive Portal | Portal designer and listener-ready definitions |
| Captive Portal Management | Portal users, assignments, grants, and active clients |
| Gateway | Transparent interfaces, local networks, MTU, NAT, and portal interception |
| Cloudflare One Client / Mesh / Control | Tunnels, enrollment, routes, account state, and diagnostics |
| WireGuard / OpenVPN | Alternate profiles and status |
| Egress Routing / Mesh Ingress / Firewall | Ordered policy, enable switches, and rule editing |
| Network Objects | Reusable selector lists |
| Logs / Insights | Flow history, events, applications, and clients |
| DNS | Listeners, upstreams, rules, and statistics |
| Settings | Web UI, services, secure objects, and daemon configuration |
| MITM | Inspection profiles, capture, trust, saved responses, and service state |

Live widgets use targeted polling; the entire web application should not refresh on a fixed timer.

## 14. API and CLI

The Axum API groups routes for authentication, users, objects, status, services, resources, interfaces, tunnels, Cloudflare control/diagnostics, DNS, logs, flows, Insights, configuration, firewall, audit, secrets, and MITM.

`usque` provides `status`, `services`, `tunnels`, `diagnostics`, `dex`, `config`, `logs`, gateway/tunnel/firewall toggles, restart, connectivity tests, and proxy tests. `usque-gateway service ...` communicates directly with the supervisor socket for lifecycle operations.

Credentials come from protected sources such as `USQUE_ADMIN_PASSWORD`; they must not appear in scripts or CI logs.

## 15. Operating-system integration

OpenRC uses one supervisor and logical subsystem aliases. systemd uses a hardened unit with restricted capabilities, explicit writable paths, and process limits.

Transparent networking requires Linux and network administration privileges. Review nftables/iptables compatibility, service accounts, and any additional privileges required by enabled VPN implementations.

## 16. Release matrix

- `x86_64-unknown-linux-musl`: static x86_64 deployment.
- `aarch64-unknown-linux-musl`: static ARM64 deployment.
- `x86_64-unknown-linux-gnu`: x86_64 glibc deployment.
- `aarch64-unknown-linux-gnu`: ARM64 glibc deployment.

Packages include `usque-gateway`, `usque`, `application_library`, a safe configuration example, and release documentation. Verify `SHA256SUMS` before installation.

## 17. Operations and troubleshooting

1. Confirm service state and exact release target.
2. Validate configuration and required secret references.
3. Inspect the interface and route.
4. Test ICMP, TCP handshake, application payload, TLS, and HTTP separately.
5. Inspect both local and remote policy decisions.
6. Capture on both gateway interfaces before changing MTU, NAT, or certificates.
7. Roll back to the previous binary/configuration if reconciliation or upgrade fails.

For detailed instructions, use the Operations, Security, Architecture, and Release guides linked from the wiki Home page.
