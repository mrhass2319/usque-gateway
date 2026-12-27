# Product Brief

## Vision

Provide a commercially polished, self-hosted network control plane that makes sophisticated proxy, tunnel, DNS, firewall, and inspection workflows manageable without turning every configuration change into a full service outage.

## Target users

- **Network administrators** managing segmented networks, remote access, and multiple egress paths.
- **Security operators** who need explicit RBAC, auditable policy changes, bounded capture, and clear retention controls.
- **Homelab and appliance operators** running Alpine/OpenRC or systemd-based Linux on x86_64 or ARM64.
- **Maintainers and integrators** who need typed configuration, a crate-level architecture, service APIs, and portable release artifacts.

## Problems addressed

- Disparate proxy, DNS, VPN, portal, and firewall tools are difficult to operate consistently.
- Monolithic services force broad restarts for small configuration changes.
- Static credential files and bearer tokens create avoidable secret-management risk.
- Generic TCP/UDP logs provide limited application and client visibility.
- Cross-platform network services are hard to package consistently across C libraries and CPU architectures.

## Product pillars

1. **Modularity:** logically isolated services, scoped reconciliation, and explicit dependencies.
2. **Control:** ordered routing and firewall policy, listener authentication, portal assignment, and runtime enable/reorder controls.
3. **Security:** encrypted object persistence, Argon2 identities, expiring sessions, role-based access, and opt-in inspection.
4. **Observability:** health, resource use, flow history, application/client Insights, diagnostics, and audit events.
5. **Portability:** one Rust workspace and four Linux release variants.

## Primary use cases

### Managed internet and tunnel egress

Create proxy listeners with global or local credentials, assign egress rules to direct/MASQUE/WireGuard/OpenVPN exits, and change priority without restarting unrelated services.

### Segmented or guest access

Deploy multiple captive portals, assign one to a listener, select authorized users, and synchronize grants and revocation with the firewall.

### Remote private-network access

Use Cloudflare Mesh ingress with explicit source/destination policy and NAT/source-return behavior appropriate to the network.

### Secure DNS operations

Run independent DNS forwarding with encrypted upstream choices and service-specific statistics and controls.

### Authorized application inspection

Apply independent MITM profiles with scoped selection, modifications, saved responses, bounded capture, and defined retention. This is an explicitly authorized use case, not a default requirement.

## Non-goals

- Replacing organizational identity providers or Cloudflare policy administration.
- Guaranteeing identification of every application or evading endpoint controls.
- Providing anonymous or censorship-resistant infrastructure as a product promise.
- Making TLS interception safe without host, key, retention, and legal controls.
- Running without Linux network administration privileges for transparent modes.

## Release success criteria

- Workspace tests pass and all four release targets build.
- Packages contain the expected binaries, documentation, and safe example configuration.
- No credentials, production state, private keys, account identifiers, or private network details are published.
- A fresh deployment can validate the example and start with external services disabled.
- Service status and lifecycle actions are available through both UI and CLI.
- Operators can back up and restore encrypted state with its key and roll back a release.

## Near-term roadmap

- Expand automated Linux integration tests across both C library families and architectures.
- Add signed provenance/SBOM and reproducible release verification.
- Broaden API reference and configuration migration documentation.
- Improve application catalog update workflows and icon attribution reporting.
- Add policy simulation and pre-commit impact preview for complex rule sets.
- Strengthen backup encryption, restore drills, and high-availability guidance.

## Commercial presentation principles

Use precise, verifiable claims. Prefer operational clarity and deployment evidence to absolute terms such as “unbreakable,” “zero overhead,” or “fully secure.” Security-sensitive features must include their constraints and operational responsibilities.
