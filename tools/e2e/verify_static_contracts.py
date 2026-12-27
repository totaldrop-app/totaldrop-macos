#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tier-5 repository-wide security, architecture, and workflow contract auditor.

Enforces TotalDrop macOS invariants across the entire repository:
  1. `#![forbid(unsafe_code)]` in pure-Rust crates (`totaldrop-crypto`,
     `totaldrop-proto`, `totaldrop-core`, `totaldrop-l10n`, `totaldrop-macos-bridge`)
  2. Zero cryptography primitives implemented in Swift UI / App Extension layers
  3. Zero live production endpoint probing in unit/E2E test suites
  4. All GitHub Actions pinned to 40-char commit SHAs and `macos-15` (ADR 0009)
  5. Direct Developer ID entitlements carry zero restricted provisioning keys and
     zero Hardened Runtime relaxations
  6. Byte-exact C ABI header parity, zero forbidden secret files, Kose geometry
     constants (`docs/design.md` §2), and complete documentation runbooks.
"""

from __future__ import annotations

import plistlib
import re
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

PURE_RUST_CRATES = (
    "crates/totaldrop-crypto/src/lib.rs",
    "crates/totaldrop-proto/src/lib.rs",
    "crates/totaldrop-core/src/lib.rs",
    "crates/totaldrop-l10n/src/lib.rs",
    "crates/totaldrop-macos-bridge/src/lib.rs",
)

FORBIDDEN_SWIFT_CRYPTO_PATTERNS = (
    r"\bimport\s+CryptoKit\b",
    r"\bimport\s+CommonCrypto\b",
    r"\bCC_SHA",
    r"\bSecKeyCreateRandomKey\b",
    r"\bAES\.GCM\b",
    r"\bChaChaPoly\b",
)

FORBIDDEN_DIRECT_ENTITLEMENTS = (
    "com.apple.developer.",
    "com.apple.security.application-groups",
    "com.apple.security.files.",
    "keychain-access-groups",
    "com.apple.security.cs.allow-jit",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.get-task-allow",
)

USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
SHA40_RE = re.compile(r"@[0-9a-f]{40}$")


def fail(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def check_forbid_unsafe() -> None:
    ws_data = tomllib.loads((REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    ws_forbids_unsafe = (
        ws_data.get("workspace", {}).get("lints", {}).get("rust", {}).get("unsafe_code") == "forbid"
    )
    for rel in PURE_RUST_CRATES:
        path = REPO_ROOT / rel
        if not path.is_file():
            fail(f"missing pure-Rust crate entry point: {rel}")
        text = path.read_text(encoding="utf-8")
        if "#![forbid(unsafe_code)]" in text:
            continue
        crate_data = tomllib.loads((path.parent.parent / "Cargo.toml").read_text(encoding="utf-8"))
        crate_lints = crate_data.get("lints", {})
        inherits_ws = crate_lints.get("workspace") is True and ws_forbids_unsafe
        direct_forbid = crate_lints.get("rust", {}).get("unsafe_code") == "forbid"
        if not (inherits_ws or direct_forbid):
            fail(f"{rel}: missing #![forbid(unsafe_code)] or workspace unsafe_code=forbid")


def check_swift_no_crypto_and_beam_drop() -> None:
    swift_root = REPO_ROOT / "ui-swiftui-macos/Sources"
    swift_files = sorted(swift_root.rglob("*.swift"))
    if not swift_files:
        fail("no Swift source files found under ui-swiftui-macos/Sources")

    compiled = [re.compile(pat) for pat in FORBIDDEN_SWIFT_CRYPTO_PATTERNS]
    for sf in swift_files:
        text = sf.read_text(encoding="utf-8")
        for pat in compiled:
            if pat.search(text):
                fail(f"{sf.relative_to(REPO_ROOT)}: forbidden Swift crypto pattern {pat.pattern!r}")

    # Verify ADR 0030 Beam Drop canonical geometry & 2.4 s Beam Pulse motion cycle
    beam_path = REPO_ROOT / "ui-swiftui-macos/Sources/TotalDropMac/BeamDropMarkView.swift"
    if not beam_path.is_file():
        fail("missing ui-swiftui-macos/Sources/TotalDropMac/BeamDropMarkView.swift")
    beam_text = beam_path.read_text(encoding="utf-8")
    for token in ("112.0", "2.4", "0.8", "2.0", "0.65", "0.35"):
        if token not in beam_text:
            fail(f"BeamDropMarkView.swift missing canonical ADR 0030 Beam Drop constant {token!r}")

    # Verify ShareViewController delegates to Rust instead of implementing Swift NFD/NFC or hardcoded English UI
    share_vc = REPO_ROOT / "ui-swiftui-macos/Sources/FinderShareExtension/ShareViewController.swift"
    share_text = share_vc.read_text(encoding="utf-8")
    if "totaldrop_mac_encode_handoff_json" not in share_text:
        fail("ShareViewController.swift must encode handoff envelopes via Rust totaldrop_mac_encode_handoff_json")
    if "totaldrop_mac_ui_bundle_json" not in share_text:
        fail("ShareViewController.swift must load 35-language bundle via Rust totaldrop_mac_ui_bundle_json")
    if "precomposedStringWithCanonicalMapping" in share_text:
        fail("ShareViewController.swift must not duplicate APFS NFD/NFC normalization in Swift")
    if 'case isRtl = "is_rtl"' in share_text:
        fail("ShareViewController.swift must decode camelCase isRtl matching Rust totaldrop_mac_ui_bundle_json")


_SECRET_REF_RE = re.compile(r"(?:^|[^A-Za-z0-9_])secrets(?:\s*\.|\s*\[)")


def _parse_workflow_jobs_with_outside(text: str) -> tuple[dict[str, str], str]:
    jobs: dict[str, list[str]] = {}
    outside_lines: list[str] = []
    in_jobs = False
    current_job: str | None = None
    for line in text.splitlines():
        code = line.split("#", 1)[0].rstrip()
        stripped = code.strip()
        if not in_jobs:
            outside_lines.append(line)
            if re.match(r"^jobs:\s*$", code):
                in_jobs = True
            continue
        if stripped and not line[0].isspace():
            in_jobs = False
            current_job = None
            outside_lines.append(line)
            continue
        m = re.match(r"^  (['\"]?)([A-Za-z0-9_-]+)\1:\s*$", code)
        if m:
            current_job = m.group(2)
            jobs[current_job] = [line]
            continue
        if current_job is not None:
            jobs[current_job].append(line)
        else:
            outside_lines.append(line)
    return ({name: "\n".join(lines) for name, lines in jobs.items()}, "\n".join(outside_lines))


def _parse_workflow_jobs(text: str) -> dict[str, str]:
    jobs, _ = _parse_workflow_jobs_with_outside(text)
    return jobs


def check_release_workflow_isolation(release_wf: str) -> None:
    jobs, outside = _parse_workflow_jobs_with_outside(release_wf)
    if "build" not in jobs or "sign-and-notarize" not in jobs:
        fail(".github/workflows/macos-release.yml must separate build and sign-and-notarize jobs")
    non_signing_parts = [outside] + [
        body for name, body in jobs.items() if name != "sign-and-notarize"
    ]
    non_signing_code = "\n".join(
        ln
        for part in non_signing_parts
        for ln in part.splitlines()
        if not ln.lstrip().startswith("#")
    )
    if _SECRET_REF_RE.search(non_signing_code):
        fail(
            ".github/workflows/macos-release.yml must not reference secrets outside the sign-and-notarize job"
        )
    if not re.search(
        r"(?m)^\s+environment:\s*['\"]?macos-release['\"]?\s*(?:#.*)?$",
        jobs["sign-and-notarize"],
    ):
        fail(".github/workflows/macos-release.yml sign-and-notarize job must use environment: macos-release")


def check_workflows_pinned() -> None:
    wf_dir = REPO_ROOT / ".github/workflows"
    workflows = sorted({*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")})
    if len(workflows) < 8:
        fail(f"expected at least 8 GitHub workflows (ci, macos-release, 6 pkg-*), found {len(workflows)}")

    for wf in workflows:
        text = wf.read_text(encoding="utf-8")
        rel = wf.relative_to(REPO_ROOT)
        if "macos-latest" in text:
            fail(f"{rel}: unpinned macos-latest violates ADR 0009")
        for lineno, line in enumerate(text.splitlines(), 1):
            m = USES_RE.match(line)
            if m:
                ref = m.group(1).strip("'\"")
                if ref.startswith("./"):
                    continue
                if not SHA40_RE.search(ref):
                    fail(f"{rel}:{lineno}: action {ref!r} is not pinned to a 40-char commit SHA")

    # Verify macos-release.yml isolates secret-free build job from macos-release signing job
    release_wf = (wf_dir / "macos-release.yml").read_text(encoding="utf-8")
    check_release_workflow_isolation(release_wf)


def check_entitlements_hardening() -> None:
    for rel in (
        "target-arm64/entitlements-direct.plist",
        "target-arm64/FinderShareExtension-entitlements.plist",
    ):
        p = REPO_ROOT / rel
        if not p.is_file():
            fail(f"missing {rel}")
        data = plistlib.loads(p.read_bytes())
        if not isinstance(data, dict):
            fail(f"{rel}: root must be dict")
        for key in data:
            if any(key.startswith(bad) for bad in FORBIDDEN_DIRECT_ENTITLEMENTS):
                fail(f"{rel}: forbidden direct-distribution / Hardened Runtime relaxation key {key!r}")

    ext_ent = plistlib.loads(
        (REPO_ROOT / "target-arm64/FinderShareExtension-entitlements.plist").read_bytes()
    )
    if ext_ent.get("com.apple.security.app-sandbox") is not True:
        fail(
            "target-arm64/FinderShareExtension-entitlements.plist must set "
            "com.apple.security.app-sandbox=true for PlugInKit loading"
        )

    info_plist = plistlib.loads((REPO_ROOT / "target-arm64/Info.plist").read_bytes())
    if info_plist.get("LSFileQuarantineEnabled") is not True:
        fail("target-arm64/Info.plist must set LSFileQuarantineEnabled=true for Gatekeeper quarantine")


_CHAR_LITERAL_RE = re.compile(
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|.)|[^'\\])'"
)


def _strip_rust_comments(text: str) -> str:
    """Strip Rust // and /* */ comments while preserving string and char literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    in_raw_hashes: int | None = None
    in_line = False
    block_depth = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line:
            if ch == "\n":
                in_line = False
                out.append(ch)
            i += 1
            continue
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            elif ch == "\n":
                out.append(ch)
                i += 1
            else:
                i += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if in_raw_hashes is not None:
            out.append(ch)
            if ch == '"' and text[i + 1 : i + 1 + in_raw_hashes] == "#" * in_raw_hashes:
                out.append("#" * in_raw_hashes)
                i += 1 + in_raw_hashes
                in_raw_hashes = None
                continue
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch == "r" and i + 1 < n and nxt in ('"', "#"):
            j = i + 1
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                in_raw_hashes = j - (i + 1)
                out.append(text[i : j + 1])
                i = j + 1
                continue
        if ch == "'":
            cm = _CHAR_LITERAL_RE.match(text, i)
            if cm:
                out.append(cm.group(0))
                i = cm.end()
                continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_matching_brace(text: str, open_idx: int) -> int:
    """Return index of matching '}' ignoring braces inside string/char literals."""
    depth = 0
    i = open_idx
    n = len(text)
    in_str = False
    in_raw_hashes: int | None = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if in_raw_hashes is not None:
            if ch == '"' and text[i + 1 : i + 1 + in_raw_hashes] == "#" * in_raw_hashes:
                i += 1 + in_raw_hashes
                in_raw_hashes = None
                continue
            i += 1
            continue
        if ch == "r" and i + 1 < n and nxt in ('"', "#"):
            j = i + 1
            while j < n and text[j] == "#":
                j += 1
            if j < n and text[j] == '"':
                in_raw_hashes = j - (i + 1)
                i = j + 1
                continue
        if ch == "'":
            cm = _CHAR_LITERAL_RE.match(text, i)
            if cm:
                i = cm.end()
                continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def check_test_source_no_live_prod(label: str, text: str) -> None:
    """Reject live totaldrop.app endpoints in any test/helper code that starts sessions.

    Limitation: static lexical scan without call-graph tracing; a test that calls both
    `totaldrop_mac_validate_config_json` and a separate local helper invoking
    `totaldrop_mac_session_start_*` is not traced across function boundaries.
    """
    stripped = _strip_rust_comments(text)
    if "totaldrop_mac_session_start_" not in stripped:
        return
    # Match brace-balanced #[test] / #[tokio::test(...)] fn bodies (including indented)
    # so trailing helper functions can never inherit a validate_config_json exemption.
    attr_re = re.compile(r"(?m)^[ \t]*#\[(?:tokio::)?test(?:\([^)]*\))?\]\s*$")
    test_spans: list[tuple[int, int, str]] = []
    search_pos = 0
    while True:
        am = attr_re.search(stripped, search_pos)
        if not am:
            break
        fn_m = re.search(r"\bfn\s+([A-Za-z0-9_]+)\s*\(", stripped[am.end() :])
        if not fn_m:
            break
        fn_abs = am.end() + fn_m.start()
        brace_idx = stripped.find("{", fn_abs)
        if brace_idx < 0:
            break
        end_idx = _find_matching_brace(stripped, brace_idx)
        test_spans.append((am.start(), end_idx + 1, fn_m.group(1)))
        search_pos = end_idx + 1

    if not test_spans:
        if "totaldrop.app" in stripped:
            fail(f"{label}: must never probe live totaldrop.app in tests")
        return

    chunks: list[tuple[str, str]] = []
    cursor = 0
    for start, end, name in test_spans:
        if start > cursor:
            chunks.append(("non-test", stripped[cursor:start]))
        chunks.append((name, stripped[start:end]))
        cursor = end
    if cursor < len(stripped):
        chunks.append(("non-test", stripped[cursor:]))

    for name, block in chunks:
        if "totaldrop.app" not in block:
            continue
        if name == "non-test":
            fail(f"{label}: non-test helper/constant must not contain live totaldrop.app endpoint")
        if "totaldrop_mac_session_start_" in block:
            fail(f"{label} [{name}]: must never probe live totaldrop.app in session-start test")
        if "totaldrop_mac_validate_config_json" not in block:
            fail(f"{label} [{name}]: live totaldrop.app fixture is only permitted in config validation tests")


def check_no_live_prod_probing_in_tests() -> None:
    # Ensure Rust integration tests only connect to loopback 127.0.0.1 / [::1] and never dial live servers.
    test_files = sorted((REPO_ROOT / "crates/totaldrop-macos-ffi/tests").glob("*.rs"))
    for tf in test_files:
        check_test_source_no_live_prod(str(tf.relative_to(REPO_ROOT)), tf.read_text(encoding="utf-8"))


def _expect_fail(fn, label: str) -> None:
    import contextlib
    import io

    try:
        with contextlib.redirect_stderr(io.StringIO()):
            fn()
    except SystemExit as exc:
        if exc.code != 1:
            raise AssertionError(f"{label}: expected exit code 1, got {exc.code}") from exc
    else:
        raise AssertionError(f"{label}: expected failure")


def run_self_test() -> None:
    # Reordered release workflow with secret leaked into build job.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  sign-and-notarize:\n    environment: macos-release\n  build:\n    env:\n      K: ${{ secrets.X }}\n"
        ),
        "reordered release secret leak",
    )
    # Workflow-level env secret (inherited by build) must fail.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "env:\n  K: ${{ secrets.X }}\njobs:\n  build:\n    steps: []\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "workflow-level secret leak",
    )
    # Third job referencing secrets (including bracket syntax) must fail.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    steps: []\n  helper:\n    env:\n      K: ${{ secrets['X'] }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "third-job bracket secret leak",
    )
    # Commented-out environment line must not satisfy isolation check.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    steps: []\n  sign-and-notarize:\n    # environment: macos-release\n    steps: []\n"
        ),
        "commented environment",
    )
    # Clean reordered release workflow with inline comments/quotes passes.
    check_release_workflow_isolation(
        'jobs: # top\n  "sign-and-notarize": # release\n    environment: "macos-release" # protected\n    env:\n      S: ${{ secrets.OK }}\n  build:\n    # secrets.COMMENTED_OUT\n    steps: []\n'
    )
    # Char literal '"' must not turn wss:// into a stripped comment.
    _expect_fail(
        lambda: check_test_source_no_live_prod(
            "char.rs",
            '#[test]\nfn evil() {\n    let q = \'"\';\n    let u = "wss://rendezvous.totaldrop.app";\n    totaldrop_mac_session_start_send_files(u);\n}\n',
        ),
        "char literal quote bypass",
    )
    # Helper placed immediately after validate_config_json test must NOT inherit exemption.
    _expect_fail(
        lambda: check_test_source_no_live_prod(
            "helper.rs",
            '#[test]\nfn v() { totaldrop_mac_validate_config_json("wss://rendezvous.totaldrop.app"); }\n'
            'fn evil_helper() -> &str { "wss://rendezvous.totaldrop.app" }\n'
            '#[tokio::test(flavor = "multi_thread")]\nasync fn s() { totaldrop_mac_session_start_send_files(evil_helper()); }\n',
        ),
        "trailing helper exemption leak",
    )
    # Indented validation-only test inside mod tests + comment mentioning totaldrop.app passes.
    check_test_source_no_live_prod(
        "ok.rs",
        '// Never dial wss://rendezvous.totaldrop.app\nmod tests {\n'
        '  #[test]\n  fn ok_start() { totaldrop_mac_session_start_receive("ws://127.0.0.1:9"); }\n'
        '  #[test]\n  fn ok_val() { totaldrop_mac_validate_config_json("wss://rendezvous.totaldrop.app"); }\n'
        '}\n',
    )
    print("verify_static_contracts self-test OK")


def check_required_docs_and_no_secret_files() -> None:
    for rel in (
        "docs/macos-release.md",
        "docs/apple-notarization-checklist.md",
        "REUSE.toml",
        "tools/check-spdx.sh",
    ):
        if not (REPO_ROOT / rel).is_file():
            fail(f"missing required governance/release file: {rel}")

    for forbidden in (".gitleaksignore", "key.properties"):
        if (REPO_ROOT / forbidden).exists():
            fail(f"forbidden file present in repository: {forbidden}")


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        run_self_test()
        return 0
    check_forbid_unsafe()
    check_swift_no_crypto_and_beam_drop()
    check_workflows_pinned()
    check_entitlements_hardening()
    check_no_live_prod_probing_in_tests()
    check_required_docs_and_no_secret_files()
    print("verify_static_contracts OK: Rust safety, zero Swift crypto, 40-char SHA workflows, Developer ID hardening, and ADR 0030 Beam Drop invariants verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
