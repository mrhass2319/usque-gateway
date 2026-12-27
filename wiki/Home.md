# Usque Gateway Wiki

Welcome to the operational and technical reference for Usque Gateway, a modular Rust platform for proxy ingress, transparent routing, Cloudflare Mesh, VPN exits, encrypted DNS, firewall policy, captive portals, and authorized TLS inspection.

## Start here

- **[Complete Gateway Reference](Usque-Gateway)** — features, services, data paths, storage, UI, APIs, security, packaging, and troubleshooting.
- **[Architecture and Code Map](https://github.com/mrhass2319/usque-gateway/blob/main/docs/ARCHITECTURE.md)** — crate and module ownership for maintainers.
- **[Operations Guide](https://github.com/mrhass2319/usque-gateway/blob/main/docs/OPERATIONS.md)** — deployment, backup, service control, and recovery.
- **[Security Guide](https://github.com/mrhass2319/usque-gateway/blob/main/docs/SECURITY.md)** — identity, encryption, TLS inspection, and hardening.
- **[Releases](https://github.com/mrhass2319/usque-gateway/releases)** — MUSL and glibc packages for x86_64 and ARM64.

## Design in one paragraph

One supervisor owns the runtime. Independent services implement proxy, gateway, Mesh, MASQUE, DNS, telemetry, DEX, flow storage, GUI, VPN, and MITM responsibilities. An encrypted redb store holds authoritative configuration and sensitive state. Web and CLI changes validate and commit configuration atomically, then reconcile only affected subsystems.

## Important security constraint

TLS inspection and packet capture are optional, scoped features. Use them only with explicit authorization, protected CA keys, bounded capture, minimal retention, and secure deletion. Never publish live configuration, credentials, production network details, packet captures, `master.key`, or `identity.redb`.
