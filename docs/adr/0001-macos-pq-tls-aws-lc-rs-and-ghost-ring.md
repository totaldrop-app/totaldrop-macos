# ADR 0001 (macOS): Outer-TLS `aws-lc-rs` Migration & Post-Quantum Boundary

- **Status:** Proposed
- **Date:** 2026-12-28
- **Issue:** `totaldrop-app/totaldrop-macos#70` (Audit finding `M-01`)
- **Upstream Alignment:**
  - `totaldrop-app/totaldrop-core#46` (`ZeroizingNoiseResolver`, constant-time `WireKey` equality, zero-DOM CBOR; closes `totaldrop-core#45`)
  - `totaldrop-app/totaldrop-core#50` (ADR 0033 — proposed `TD1` Ghost Ring hybrid authentication, ephemeral `ML-KEM-768`, hedged `Ed25519 + ML-DSA-65`, transcript-bound `v1` KDF)
  - `totaldrop-app/totaldrop-core#52` (`LICENSING.md` and `docs/threat-model.md` accuracy)

---

## Context

In the current vendored `totaldrop-macos` workspace (`TD0` wire protocol):

- `crates/totaldrop-core/Cargo.toml` configures `rustls 0.23.46` (`default-features = false`, `features = ["ring", "std"]`), `quinn 0.11.12` (`features = ["runtime-tokio", "rustls-ring"]`), `ring 0.17.14`, `tokio-tungstenite 0.30.0` (`rustls-tls-webpki-roots`), and `snow 0.10.3`.
- `crates/totaldrop-crypto/Cargo.toml` requires `ml-kem = "0.3.3"` (`Cargo.lock` resolves `ml-kem 0.3.4`) and `getrandom = "0.4.3"`, while `Cargo.lock` retains `getrandom 0.2.17` transitively solely via `ring 0.17.14`.
- The outer TLS 1.3 / QUIC transport uses `ring` (classical ECDHE key exchange). `crates/totaldrop-core/src/transport.rs` (`lines 18, 74, 76, 78, 98`) also directly uses `ring::rand::SystemRandom` and `ring::signature::Ed25519KeyPair` in `EndpointKey::{generate, sign}`.
- `rustls::crypto::ring::default_provider()` is deprecated starting in `rustls 0.23.49` (locked here at `0.23.46`; tracked in open PR `totaldrop-macos#53`).
- End-to-end payload encryption inside the session is protected by `ML-KEM-768` against passive Harvest-Now-Decrypt-Later (HNDL) collection, **whereas**:
  1. Outer TLS 1.3 / QUIC metadata (rendezvous/relay transport) remains classical until `rustls`/`quinn` adopt a hybrid post-quantum provider (`X25519MLKEM768`) with post-quantum preference enabled.
  2. Active post-quantum authentication (`Ghost Ring`: `Ed25519 + ML-DSA-65`), ephemeral `ML-KEM-768`, and full transcript binding (`PROLOGUE_V1_PREFIX`) belong to the proposed `TD1` protocol specification in upstream `totaldrop-core#50` (ADR 0033).
  3. `snow 0.10.3` internal key-zeroization gaps are addressed upstream via `ZeroizingNoiseResolver` (`totaldrop-core#46`) alongside macOS audit finding `L-04` (`totaldrop-macos#59`, currently open).

Because `totaldrop-macos` ships dual-architecture (`arm64` + `x86_64`) signed/notarized binaries built reproducibly in release/packaging workflows (`macos-15`, `SOURCE_DATE_EPOCH: "1760000000"` in `macos-release.yml` and `pkg-*.yml`) with strict `cargo-deny` licensing (`GPL-3.0-or-later` app/bridge/FFI; `MIT OR Apache-2.0` vendored core crates), changing the TLS/QUIC cryptographic provider requires verifying toolchain, reproducibility, and license constraints before implementation.

---

## Current `TD0` Post-Quantum Security Boundary (macOS)

| Layer | Current Mechanism (`totaldrop-macos` `TD0`) | Post-Quantum Status |
| --- | --- | --- |
| **Transfer payload & session key** | `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2b` + `ML-KEM-768` (`ml-kem 0.3.4`) | Passive HNDL protection via `ML-KEM-768` hybrid encapsulation |
| **Outer rendezvous/relay TLS 1.3 & QUIC** | `rustls 0.23.46` + `quinn 0.11.12` + `ring 0.17.14` | Classical (no `X25519MLKEM768` yet) — Phase 1 target |
| **Active peer authentication** | Classical / PAKE (`CPace`) + SAS verification | Classical until `TD1` Ghost Ring (`Ed25519 + ML-DSA-65`, upstream ADR 0033) — Phase 2 target |
| **Zeroization of Noise / KEM buffers** | Partial until open PR `#59` (`L-04`) + upstream `#46` | Tracked in `totaldrop-macos#59` and `totaldrop-core#46` |

---

## Decision

Adopt a **two-phase migration path** coordinated with `totaldrop-app/totaldrop-core`:

### Phase 1 — Outer TLS 1.3 / QUIC: `ring 0.17.14` -> `aws-lc-rs`

Move `totaldrop-core` (upstream first, then sync to `totaldrop-macos`) from `ring` to `aws-lc-rs` (`rustls` `aws_lc_rs` provider and `quinn` `rustls-aws-lc-rs` feature) to negotiate **`X25519MLKEM768`** hybrid key exchange on `wss://` rendezvous/relay connections and QUIC transport where supported by peers:

1. **Dependencies, Post-Quantum Preference & `EndpointKey` Migration:**
   - Replace `rustls` `["ring", "std"]` with **`["aws_lc_rs", "prefer-post-quantum", "std"]`** (or explicit `kx_groups` ordering). With `default-features = false`, omitting `prefer-post-quantum` leaves `X25519MLKEM768` *last* in `rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS`, after classical groups.
   - Replace `quinn` `"rustls-ring"` with `"rustls-aws-lc-rs"`.
   - Migrate `EndpointKey::{generate, sign}` in `crates/totaldrop-core/src/transport.rs` off `ring::rand::SystemRandom` and `ring::signature::Ed25519KeyPair` (e.g., to `ed25519-dalek` / `getrandom 0.4.3`, or `aws-lc-rs`). Without migrating `EndpointKey`, switching `rustls`/`quinn` alone will **not** remove `ring 0.17.14` or transitive `getrandom 0.2.17` from `Cargo.lock`.
   - Retire the `rustls::crypto::ring::default_provider()` deprecation allowance (if open PR `#53` has merged).
2. **License & `deny.toml` Gate:**
   - Inspect and verify the exact SPDX license expression of the pinned `aws-lc-rs` and `aws-lc-sys` versions against `deny.toml` (noting `OpenSSL` is not currently allowlisted) and `GPL-3.0-or-later` / `MIT OR Apache-2.0` compatibility before adding any allowlist entry.
   - Confirm zero new `cargo-deny` advisories or wildcards.
3. **macOS Dual-Arch Build & Reproducibility Gate:**
   - Validate cross-compilation on `macos-15` for both `aarch64-apple-darwin` and `x86_64-apple-darwin` (checking `cmake` / `nasm` / prebuilt-NASM behavior in `aws-lc-sys`, `MACOSX_DEPLOYMENT_TARGET=15.0`, and absence of non-system dynamic library leaks via `otool -L` in `tools/verify-macos-bundle.py --check-native`).
   - Confirm `SOURCE_DATE_EPOCH` deterministic archive/bundle behavior in release/packaging workflows (`macos-release.yml`, `pkg-*.yml`) and `cargo test --workspace --locked` across Linux and `macos-15`.
4. **Native-UI Boundary Invariant:**
   - All TLS/QUIC and post-quantum primitives remain strictly inside Rust (`totaldrop-crypto` / `totaldrop-core` with `unsafe_code = "forbid"`). Swift layers (`TotalDropMac`, `FinderShareExtension`) never import `CryptoKit` or `CommonCrypto` or negotiate TLS directly.
5. **Dual-Server Parity:**
   - Coordinate Cloudflare Workers / Rust `rendezvous` & `relay` endpoints so `X25519MLKEM768` fallback to classical ECDHE remains seamless during rollout.

### Phase 2 — Active Post-Quantum Auth & `TD1` Ghost Ring

Do **not** fork `TD1` cryptography inside `totaldrop-macos`. Track and sync upstream `totaldrop-app/totaldrop-core` directly:

- `totaldrop-core#46`: `ZeroizingNoiseResolver`, constant-time `WireKey` equality, and zero-DOM CBOR hygiene (closes `totaldrop-core#45`; complements macOS audit finding `L-04` in open PR `totaldrop-macos#59`).
- `totaldrop-core#50` (ADR 0033): Ghost Ring hybrid authentication (`Ed25519 + ML-DSA-65`, hedged via `sign_randomized`), `EphemeralKem` (`ML-KEM-768`, `ZeroizeOnDrop`), `PROLOGUE_V1_PREFIX` canonical certificate binding, and domain-separated `v1` transcript KDF (`VERSIONS = [0]` retained until formal verification and cross-implementation test vectors complete).
- `totaldrop-core#52`: ecosystem-wide `threat-model.md` accuracy aligning active `TD0` vs planned `TD1` guarantees.

---

## Consequences

- **Positive:**
  - Closes the outer-TLS/QUIC classical HNDL gap once Phase 1 lands with `prefer-post-quantum` enabled and peers support `X25519MLKEM768`.
  - Retires the `ring::default_provider()` deprecation workaround (`totaldrop-macos#53`) and, once `EndpointKey` migrates off `ring`, removes `ring 0.17.14` and duplicate `getrandom 0.2.17`.
  - Prevents cryptographic drift between `totaldrop-macos` and `totaldrop-core` by keeping Phase 2 single-sourced in ADR 0033.
  - Provides honest, auditable post-quantum claims for macOS users and reviewers today.
- **Trade-offs / Risks:**
  - `aws-lc-sys` introduces C/assembly build tooling (`cmake`, optional `nasm`) and longer clean compile times on `macos-15` dual-arch CI.
  - Requires explicit license review of the pinned `aws-lc-rs` / `aws-lc-sys` crate terms in `deny.toml` before merging Phase 1.
  - Does not change wire compatibility in `TD0`; `TD1` activation remains gated on upstream ADR 0033 formal verification.

---

## Exit Criteria for Phase 1 Implementation PR

- [ ] Upstream `totaldrop-core` `#44` -> `#46` -> `#48` -> `#50` merged and `VENDORED.md` synced.
- [ ] `rustls` configured with `prefer-post-quantum` (or explicit `kx_groups` placing `X25519MLKEM768` first).
- [ ] `EndpointKey::{generate, sign}` in `crates/totaldrop-core/src/transport.rs` migrated off `ring` so `ring 0.17.14` and `getrandom 0.2.17` can be evaluated for full removal.
- [ ] Pinned `aws-lc-rs` / `aws-lc-sys` license compatibility verified and recorded in `deny.toml` PR rationale.
- [ ] Clean `aarch64-apple-darwin` and `x86_64-apple-darwin` builds pass `tools/verify-macos-bundle.py --check-native`, `tools/e2e/verify_macho_hardening.py`, and `otool -L` hygiene checks on `macos-15`.
- [ ] Reproducibility check confirms `SOURCE_DATE_EPOCH` determinism is preserved with `aws-lc-sys` linked in release/packaging workflows.
- [ ] Deprecation allow (`totaldrop-macos#53`, if merged) removed and `cargo deny check` green.
