# Contributing

Thank you for improving Usque Gateway.

## Before you start

Read `AGENTS.md` and `docs/ARCHITECTURE.md`. For networking, identity, or capture changes, also read `docs/SECURITY.md` and `docs/OPERATIONS.md`.

Use a focused branch and keep unrelated cleanup out of the change. Do not commit production configuration, credentials, host details, release archives, or local toolchains.

## Development

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Add or update tests for behavior changes. Keep configuration defaults upgrade-safe and service reloads scoped. Update the example configuration and documentation whenever behavior changes.

## Pull requests

- Explain the problem, implementation, and verification.
- Link the relevant issue where available.
- Include API/UI consequences and operational risks.
- Identify any service restart, migration, privilege, or rollback requirement.
- Run `scripts/check-publication.sh` before publishing.

Do not include AI attribution trailers or credentials in commits. Review your own diff first.

## Security

Do not open a public issue for an unpatched vulnerability. Follow `SECURITY.md` for private reporting.
