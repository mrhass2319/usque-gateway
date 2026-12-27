## Summary

<!-- What changed and why? -->

## Impact

<!-- Affected services, APIs, configuration, migrations, and operational risks. -->

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --locked`
- [ ] `scripts/check-publication.sh`
- [ ] Relevant end-to-end network/service behavior tested

## Documentation and security

- [ ] Example configuration and docs updated where needed
- [ ] No secrets, production state, private keys, or host-specific details included
- [ ] Rollback and restart implications described where applicable
