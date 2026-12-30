# ADR 0001 (macOS): Outer-TLS Post-Quantum Migration (ADR 0029 Alignment) & Ghost Ring Boundary

- **Status:** Proposed
- **Date:** 2026-12-28 (revised 2026-12-30)
- **Issue:** `totaldrop-app/totaldrop-macos#70` (Audit finding `M-01`)
- **Upstream Alignment:**
  - `totaldrop-app/totaldrop#728` (ADR 0029 — `ring` + `ml-kem` custom `rustls::crypto::CryptoProvider` for `X25519MLKEM768`, avoiding `aws-lc-rs`)
  - `totaldrop-app/totaldrop-core#46` (`ZeroizingNoiseResolver`, constant-time `WireKey` equality, zero-DOM CBOR; closes `totaldrop-core#45`)
  - `totaldrop-app/totaldrop-core#50` (ADR 0033 — proposed `TD1` Ghost Ring hybrid authentication, ephemeral `ML-KEM-768`, hedged `Ed25519 + ML-DSA-65`, transcript-bound `v1` KDF)
  - `totaldrop-app/totaldrop-core#52` (`LICENSING.md` and `docs/threat-model.md` accuracy)

---

## Context

In the current vendored `totaldrop-macos` workspace (`TD0` wire protocol):

- `crates/totaldrop-core/Cargo.toml` configures `rustls 0.23.46` (`default-features = false`, `features = ["ring", "std"]`), `quinn 0.11.12` (`features = ["runtime-tokio", "rustls-ring"]`), `ring 0.17.14`, `tokio-tungstenite 0.30.0` (`rustls-tls-webpki-roots`), and `snow 0.10.3`.
- `crates/totaldrop-crypto/Cargo.toml` requires `ml-kem = "0.3.3"` (`Cargo.lock` resolves `ml-kem 0.3.4`) and `getrandom = "0.4.3"`, while `Cargo.lock` retains `getrandom 0.2.17` transitively via `ring 0.17.14`.
- The outer TLS 1.3 / QUIC transport uses `ring` (classical ECDHE key exchange) via two provider call sites: `crates/totaldrop-core/src/transport.rs:53` and `crates/totaldrop-core/src/rendezvous.rs:70`. `crates/totaldrop-core/src/transport.rs` (`lines 18, 77, 79, 81, 101`) also directly uses `ring::rand::SystemRandom` and `ring::signature::Ed25519KeyPair` in `EndpointKey::{generate, sign}`.
- `rustls::crypto::ring::default_provider()` is deprecated starting in `rustls 0.23.48` (locked here at `0.23.46`; `#[allow(deprecated)]` landed in merged `totaldrop-macos#53`, commit `f6b78ba4`).
- End-to-end payload encryption inside the session is protected by `ML-KEM-768` against passive Harvest-Now-Decrypt-Later (HNDL) collection, **whereas**:
  1. Outer TLS 1.3 / QUIC metadata (rendezvous/relay transport) remains classical until `rustls`/`quinn` negotiate a hybrid post-quantum key exchange with `X25519MLKEM768` preferred first.
  2. Active post-quantum authentication (`Ghost Ring`: `Ed25519 + ML-DSA-65`), ephemeral `ML-KEM-768`, and full transcript binding (`PROLOGUE_V1_PREFIX`) belong to the proposed `TD1` protocol specification in upstream `totaldrop-core#50` (ADR 0033).
  3. `snow 0.10.3` internal key-zeroization gaps are addressed upstream via `ZeroizingNoiseResolver` (`totaldrop-core#46`) alongside macOS audit finding `L-04` (`totaldrop-macos#59`, currently open).

Because `totaldrop-macos` shares its core crates with `totaldrop-app/totaldrop` and ships dual-architecture (`arm64` + `x86_64`) signed/notarized binaries with strict `cargo-deny` licensing (`GPL-3.0-or-later` app/bridge/FFI; `MIT OR Apache-2.0` vendored core crates), outer-TLS post-quantum migration must avoid cryptographic drift from upstream `totaldrop` ADR 0029. In current workflows (`macos-15`, `SOURCE_DATE_EPOCH: "1760000000"`), `.github/workflows/macos-release.yml` builds unsigned `arm64`, `x86_64`, and `universal` `TotalDrop.app` bundles once (`totaldrop-unsigned-bundles.tar`) before downstream Developer ID timestamped signing and notarization (`target-{arm64,x86_64}/codesign-and-notarize.sh`), while automated double-build byte-for-byte `SHA256SUMS` comparison today covers only the Homebrew sub-platform archives (`.github/workflows/pkg-homebrew-arm64.yml`, `.github/workflows/pkg-homebrew-x86_64.yml`, and `subplatforms/homebrew/*/build.sh`).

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

Adopt a **two-phase migration path** aligned with upstream `totaldrop-app/totaldrop` and `totaldrop-app/totaldrop-core`:

### Phase 1 — Outer TLS 1.3 / QUIC: Sync Upstream ADR 0029 (`ring` + `ml-kem` `X25519MLKEM768`)

Do **not** switch the shared workspace to `aws-lc-rs`. Instead, align with the monorepo's **ADR 0029 (`totaldrop-app/totaldrop#728`, approved, status Proposed)**: sync upstream's `ring` + `ml-kem` custom `rustls::crypto::CryptoProvider` (`crates/totaldrop-core/src/tls.rs`) placing **`X25519MLKEM768`** first across both TLS/QUIC provider call sites:

1. **Shared Provider & Call Sites:**
   - Vendor `crates/totaldrop-core/src/tls.rs` from upstream once `totaldrop#728` lands (and syncs via `totaldrop-core`), keeping `ring 0.17.14` and `ml-kem` already present in `Cargo.lock`.
   - Wire both provider call sites — `crates/totaldrop-core/src/transport.rs:53` (QUIC) and `crates/totaldrop-core/src/rendezvous.rs:70` (WebSocket TLS) — to install the ADR 0029 provider with `X25519MLKEM768` preferred over classical groups.
   - Re-evaluate the `#[allow(deprecated)]` attributes for `rustls::crypto::ring::default_provider()` (deprecated since `rustls 0.23.48`; merged in `totaldrop-macos#53`, commit `f6b78ba4`) once the custom provider replaces direct calls to `ring::default_provider()`.
2. **No Additional `aws-lc-sys` Toolchain & Reproducibility Gate:**
   - `ring 0.17.14` already compiles bundled C and assembly sources via its `cc` build script (`Cargo.lock:1264-1275`), whereas `ml-kem` is pure Rust. ADR 0029 does not remove `ring`'s existing `cc` build requirement, but it avoids adding `aws-lc-sys`'s extra `cmake` / optional `nasm` toolchain requirements and matches Android NDK, Windows ARM64, and offline Flatpak builds.
   - **Native hardening & dylib hygiene gates (two distinct checks):**
     - `tools/verify-macos-bundle.py --check-native` and `tools/e2e/verify_macho_hardening.py` enforce Mach-O flags, `Info.plist` `LSMinimumSystemVersion == "15.0"` (checked on every bundle run) and `LC_BUILD_VERSION` min macOS `>= 15.0.0`, and the dylib prefix allowlist (`/System/Library/`, `/usr/lib/`, `@rpath/`, `@executable_path/` with zero `..` traversal or external `/opt/homebrew/` / `/usr/local/` leaks).
     - Because that allowlist permits `@rpath/` and `@executable_path/`, Phase 1 also requires a separate `otool -L` and bundle-layout check confirming `Contents/MacOS/TotalDropMac` and `Contents/PlugIns/FinderShareExtension.appex/Contents/MacOS/FinderShareExtension` link only `/System/Library/` and `/usr/lib/` libraries (with zero third-party `.dylib` files bundled under `Contents/Frameworks/`).
   - **Unsigned reproducibility gate:** Verify `SOURCE_DATE_EPOCH=1760000000` determinism by comparing `SHA256` digests across two clean builds of the **unsigned** `arm64`, `x86_64`, and `universal` Mach-O executables directly (or of a normalized `tar` archive with fixed `--mtime`, owner/group, and sorted entries, since `.github/workflows/macos-release.yml:112-115` currently uses plain `tar -cf`) **prior to** timestamped Developer ID signing in `target-{arm64,x86_64}/codesign-and-notarize.sh`, alongside the existing double-build archive comparison in `.github/workflows/pkg-homebrew-*.yml`.
3. **Native-UI Boundary Invariant:**
   - All TLS/QUIC and post-quantum primitives remain strictly inside Rust (`totaldrop-crypto` / `totaldrop-core` with `unsafe_code = "forbid"`). Swift layers (`TotalDropMac`, `FinderShareExtension`) never import `CryptoKit` or `CommonCrypto` or negotiate TLS directly.
4. **Dual-Server Parity:**
   - Coordinate Cloudflare Workers / Rust `rendezvous` & `relay` endpoints so `X25519MLKEM768` fallback to classical ECDHE remains seamless during rollout.

### Rejected Alternative — Switching `rustls`/`quinn` to `aws-lc-rs`

Switching `totaldrop-core` from `ring` to `aws-lc-rs` / `aws-lc-sys` (with `rustls` `["aws_lc_rs", "prefer-post-quantum", "std"]`, `quinn` `"rustls-aws-lc-rs"`, and migrating `EndpointKey::{generate, sign}` in `transport.rs`) was evaluated and **rejected** for Phase 1:

- **Contradicts upstream ADR 0029 (`totaldrop#728`):** Forking macOS onto `aws-lc-rs` would diverge from the monorepo's decision to keep the existing `cc`-compiled `ring` + pure-Rust `ml-kem` graph across Android NDK, Windows ARM64, and offline Flatpak builds.
- **Does not remove `ring` from `Cargo.lock`:** Even after migrating `EndpointKey` off `ring`, both `ring 0.17.14` and `getrandom 0.2.17` remain in `Cargo.lock` because `quinn-proto`, `rustls-webpki`, and `snow` still declare `ring` dependencies (they would only stop being built on macOS rather than being removed from `Cargo.lock`).
- **Additional build-system overhead:** `aws-lc-sys` adds `cmake` (and optional `nasm`) build-toolchain requirements beyond `ring`'s existing `cc`-based build script and lengthens clean dual-arch compile times on `macos-15`.
- **License note (for future re-evaluation):** Current `aws-lc-rs 1.20.0` and `aws-lc-sys 0.48.0` no longer carry `OpenSSL` in their SPDX license expressions, though any future revisit must still verify exact pinned versions against `deny.toml` and `GPL-3.0-or-later` / `MIT OR Apache-2.0` compatibility.

If upstream later decides to supersede ADR 0029 in favor of `aws-lc-rs`, this ADR should be revised only after that decision is settled upstream.

### Phase 2 — Active Post-Quantum Auth & `TD1` Ghost Ring

Do **not** fork `TD1` cryptography inside `totaldrop-macos`. Track and sync upstream `totaldrop-app/totaldrop-core` directly:

- `totaldrop-core#46`: `ZeroizingNoiseResolver`, constant-time `WireKey` equality, and zero-DOM CBOR hygiene (closes `totaldrop-core#45`; complements macOS audit finding `L-04` in open PR `totaldrop-macos#59`).
- `totaldrop-core#50` (ADR 0033): Ghost Ring hybrid authentication (`Ed25519 + ML-DSA-65`, hedged via `sign_randomized`), `EphemeralKem` (`ML-KEM-768`, `ZeroizeOnDrop`), `PROLOGUE_V1_PREFIX` canonical certificate binding, and domain-separated `v1` transcript KDF (`VERSIONS = [0]` retained until formal verification and cross-implementation test vectors complete).
- `totaldrop-core#52`: ecosystem-wide `threat-model.md` accuracy aligning active `TD0` vs planned `TD1` guarantees.

---

## Consequences

- **Positive:**
  - Closes the outer-TLS/QUIC classical HNDL gap once Phase 1 syncs ADR 0029 (`totaldrop#728`) and peers support `X25519MLKEM768`.
  - Avoids cryptographic drift from `totaldrop-app/totaldrop`, Android NDK, Windows ARM64, and offline Flatpak builds.
  - Adds zero new crates and avoids adding `aws-lc-sys` (`cmake` / optional `nasm`) on top of `ring`'s existing `cc` build script on dual-arch `macos-15` builds.
  - Provides honest, auditable post-quantum claims for macOS users and reviewers today.
- **Trade-offs / Risks:**
  - Retains `ring 0.17.14` (and its `cc`-compiled C/assembly build) plus transitive `getrandom 0.2.17` in the build and lockfile alongside custom hybrid composition code in `crates/totaldrop-core/src/tls.rs`.
  - Requires keeping `tls.rs` synchronized with upstream `totaldrop` / `totaldrop-core` and watching `rustls` deprecation/API updates (`>= 0.23.48`).
  - Does not change wire compatibility in `TD0`; `TD1` activation remains gated on upstream ADR 0033 formal verification.

---

## Exit Criteria for Phase 1 Implementation PR

- [ ] Upstream `totaldrop#728` (ADR 0029) and `totaldrop-core` `#46` -> `#48` -> `#50` merged (`totaldrop-core#44` is already merged) and `VENDORED.md` synced.
- [ ] `crates/totaldrop-core/src/tls.rs` synced and wired into both `crates/totaldrop-core/src/transport.rs:53` and `crates/totaldrop-core/src/rendezvous.rs:70` with `X25519MLKEM768` preferred first.
- [ ] `#[allow(deprecated)]` attributes for `rustls::crypto::ring::default_provider()` (`>= 0.23.48`, merged in `totaldrop-macos#53`) updated to match the custom provider.
- [ ] `cargo deny check` green with zero new unvetted crates or license allowlist additions.
- [ ] Clean `aarch64-apple-darwin` and `x86_64-apple-darwin` builds pass `tools/verify-macos-bundle.py --check-native` and `tools/e2e/verify_macho_hardening.py` (allowlist + Mach-O hardening) **plus** a separate `otool -L` / bundle-layout check confirming both executables link only `/System/Library/` and `/usr/lib/` with zero third-party `.dylib` files in `Contents/Frameworks/`.
- [ ] Unsigned reproducibility check confirms identical `SHA256` digests across two clean `SOURCE_DATE_EPOCH=1760000000` builds of the unsigned `arm64`, `x86_64`, and `universal` Mach-O executables directly (or a normalized `tar` archive with fixed metadata/ordering, since `macos-release.yml:112-115` currently runs plain `tar -cf`) prior to timestamped Developer ID signing, alongside the existing `.github/workflows/pkg-homebrew-*.yml` double-build `SHA256SUMS` check.
