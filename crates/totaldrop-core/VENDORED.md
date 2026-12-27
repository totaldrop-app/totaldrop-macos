# Vendored `totaldrop-core` Provenance

`crates/totaldrop-core` in `totaldrop-macos` is vendored from the upstream monorepo (`https://github.com/totaldrop-app/totaldrop`, crate version `0.2.0-beta.5` at import time; see `Cargo.toml`).

## Synced Changes (PR #26 / #24)

- `src/stop.rs`: Matches upstream `totaldrop#926` (merged as `c66782358f0ff5651945bcecde7360a6ff5ed925`: `CleanupDec`, `register_cleanup`, cancel-safe and multi-waiter-safe `wait_cleanup`) plus `totaldrop#966` (merged as `f97a11e999cf035ea866dd17738b82c3a65db8a8`: made `CleanupDec` `pub(crate)`, added `Stop::begin_cleanup()`, and routed `register_cleanup` through it). Minor comment and unit-test naming/structure differences remain relative to upstream `src/stop.rs`.
- `src/transfer.rs` (`read_chunk`, `scan_file`, `walk`, `scan_with`, `#[cfg(test)]` chunk hook) and `src/lib.rs` (`ScanCleanupGuard`, `PreparedSend::new_with`, `prepare_with_scan`): Synced with upstream `totaldrop#966` (`f97a11e999cf035ea866dd17738b82c3a65db8a8`), except `prepare_with_scan` omits upstream's `check_hosted_relay_limit` guard.

## Known Differences from Upstream `totaldrop` (Partial List)

As of upstream `totaldrop#966` (`f97a11e999cf035ea866dd17738b82c3a65db8a8`), this vendored snapshot diverges in 11 existing files (`error.rs`, `lib.rs`, `pairing.rs`, `path.rs`, `portmap.rs`, `relay.rs`, `rendezvous.rs`, `secure.rs`, `stop.rs`, `transfer.rs`, `transport.rs`) and omits 2 upstream-only modules (`relay_directory.rs`, `sandbox.rs`). Notable absent features include (non-exhaustive):

- Receive-side `PlacementGate` / `ReceiveCleanup` (`src/transfer.rs`; `totaldrop-macos#33` tracks `PlacementGate` parity).
- Signed community relay directory verification (`src/relay_directory.rs`).
- Hosted relay transfer size limit enforcement (`check_hosted_relay_limit` in `src/lib.rs`).
- Flatpak `/proc/self/mountinfo` sandbox helpers (`src/sandbox.rs`).
- Network-change signaling (`NetworkChange` / `network_change` in `src/path.rs`).
- Post-drain stop-linger helpers (`linger_or_wait`, `spawn_stop_linger`, `finish_lingering_stops` in `src/lib.rs`, `Fallback::lingers` in `src/path.rs`).

This list is intentionally partial: the remaining differing files (`error.rs`, `pairing.rs`, `portmap.rs`, `relay.rs`, `rendezvous.rs`, `secure.rs`, `transport.rs`) have not been audited line-by-line here. Full upstream crate resync should reconcile `src/` together (alongside sibling vendored crates) rather than cherry-picking individual functions.
