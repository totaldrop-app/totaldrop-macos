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


_SECRET_REF_RE = re.compile(r"(?:^|[^A-Za-z0-9_])secrets(?:\s*\.|\s*\[)", re.IGNORECASE)
_SECRET_IDENT_RE = re.compile(r"\bsecrets\b", re.IGNORECASE)
_YAML_IF_KEY_RE = re.compile(r"^(['\"]?)if\1\s*:(.*)$", re.IGNORECASE)
_YAML_SECRETS_KEY_RE = re.compile(r"^(['\"]?)secrets\1\s*:", re.IGNORECASE)
_VALIDATE_CONFIG_CALL_RE = re.compile(r"\btotaldrop_mac_validate_config_json\s*\(")
_BLOCK_SCALAR_IND_RE = re.compile(r"^[|>](?:[+-]([1-9])?|([1-9])[+-]?)?$")
_JOB_KEY_RE = re.compile(r"^( +)(?:(['\"])([A-Za-z0-9_-]+)\2|([A-Za-z0-9_-]+)):(?:([ \t]+)(.*)|(\{.*))?$")
_JOBS_HEADER_RE = re.compile(r"^(['\"]?)jobs\1:\s*(.*)$")


def _unquote_yaml_scalar(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if len(s) >= 2 and s[0] == s[-1] == '"':
        return _decode_yaml_double_quoted_scalars(s)[1:-1]
    return s


def _block_scalar_min_indent(code: str) -> int | None:
    """Return minimum content indentation if `code` opens a YAML block scalar.

    Handles sequence prefixes (`- key: |`, `- - |`), unquoted keys containing
    non-space `:` or `#`, quoted keys, YAML tags (`!!str`), anchors (`&a`), and
    explicit indentation indicators (`|2`..`|9`).
    """
    n = len(code)
    i = 0
    while i < n and code[i] == " ":
        i += 1
    if i >= n:
        return None

    col = i
    last_dash_col: int | None = None
    while code.startswith("-", i) and (i + 1 == n or code[i + 1] in " \t"):
        last_dash_col = i
        i += 1
        while i < n and code[i] in " \t":
            i += 1
        col = i

    if i >= n:
        return None

    # Detect optional mapping key ending in `:` followed by whitespace (not inside quotes/flow).
    has_key = False
    key_col = col
    val_start = i
    if code[i] == "'":
        j = i + 1
        while j < n:
            if code[j] == "'":
                if j + 1 < n and code[j + 1] == "'":
                    j += 2
                    continue
                j += 1
                break
            j += 1
        k = j
        while k < n and code[k] in " \t":
            k += 1
        if k < n and code[k] == ":" and k + 1 < n and code[k + 1] in " \t":
            has_key = True
            k += 1
            while k < n and code[k] in " \t":
                k += 1
            val_start = k
    elif code[i] == '"':
        j = i + 1
        while j < n:
            if code[j] == "\\" and j + 1 < n:
                j += 2
                continue
            if code[j] == '"':
                j += 1
                break
            j += 1
        k = j
        while k < n and code[k] in " \t":
            k += 1
        if k < n and code[k] == ":" and k + 1 < n and code[k + 1] in " \t":
            has_key = True
            k += 1
            while k < n and code[k] in " \t":
                k += 1
            val_start = k
    else:
        j = i
        while j < n:
            ch = code[j]
            if ch == ":" and j + 1 < n and code[j + 1] in " \t":
                has_key = True
                k = j + 1
                while k < n and code[k] in " \t":
                    k += 1
                val_start = k
                break
            j += 1

    if not has_key and last_dash_col is None:
        return None

    # Skip optional YAML tags (`!tag`, `!!str`) and anchors (`&name`) before `|` / `>`.
    pos = val_start
    while pos < n and code[pos] in "!&":
        while pos < n and code[pos] not in " \t,[]{}":
            pos += 1
        if pos >= n or code[pos] not in " \t":
            return None
        while pos < n and code[pos] in " \t":
            pos += 1

    tail = code[pos:].strip()
    m = _BLOCK_SCALAR_IND_RE.match(tail)
    if not m:
        return None

    parent_col = key_col if has_key else last_dash_col
    assert parent_col is not None
    explicit = m.group(1) or m.group(2)
    return parent_col + (int(explicit) if explicit else 1)


def _scan_yaml_lines(text: str) -> list[tuple[str, str, bool, bool]]:
    """Return (raw_line, code_line, is_block_content, started_in_quote) per line.

    Real YAML comments (outside quotes and block scalars, at start-of-line or
    preceded by whitespace) are stripped from `code_line`. Block-scalar content
    lines are returned verbatim so `# ${{ secrets.X }}` remains visible.
    """
    result: list[tuple[str, str, bool, bool]] = []
    block_min_indent: int | None = None
    in_quote: str | None = None
    flow_depth = 0

    for raw in text.splitlines():
        if block_min_indent is not None:
            if not raw.strip():
                result.append((raw, raw, True, False))
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if ind >= block_min_indent:
                result.append((raw, raw, True, False))
                continue
            block_min_indent = None

        started_in_quote = in_quote is not None
        expect_scalar_start = not started_in_quote
        just_closed_quote = False
        code_end = len(raw)
        i = 0
        n = len(raw)
        while i < n:
            ch = raw[i]
            if in_quote == "'":
                if ch == "'":
                    if i + 1 < n and raw[i + 1] == "'":
                        i += 2
                        continue
                    in_quote = None
                    expect_scalar_start = False
                    just_closed_quote = True
                i += 1
                continue
            if in_quote == '"':
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == '"':
                    in_quote = None
                    expect_scalar_start = False
                    just_closed_quote = True
                i += 1
                continue
            if ch in " \t":
                just_closed_quote = False
                i += 1
                continue
            if ch == "#" and (i == 0 or raw[i - 1] in " \t"):
                code_end = i
                break
            if expect_scalar_start and ch in ("'", '"'):
                in_quote = ch
                expect_scalar_start = False
                just_closed_quote = False
                i += 1
                continue
            if expect_scalar_start and ch in "!&":
                just_closed_quote = False
                while i < n and raw[i] not in " \t,[]{}":
                    i += 1
                continue
            if ch in "[{" and (expect_scalar_start or flow_depth > 0):
                flow_depth += 1
                expect_scalar_start = True
                just_closed_quote = False
                i += 1
                continue
            if ch in "]}" and flow_depth > 0:
                flow_depth -= 1
                expect_scalar_start = False
                just_closed_quote = False
                i += 1
                continue
            if ch == "," and flow_depth > 0:
                expect_scalar_start = True
                just_closed_quote = False
                i += 1
                continue
            if ch == ":" and (
                i + 1 == n
                or raw[i + 1] in " \t"
                or (flow_depth > 0 and raw[i + 1] in ",]}")
                or just_closed_quote
            ):
                expect_scalar_start = True
                just_closed_quote = False
                i += 1
                continue
            if ch == "-" and (i + 1 == n or raw[i + 1] in " \t") and expect_scalar_start:
                expect_scalar_start = True
                just_closed_quote = False
                i += 1
                continue
            expect_scalar_start = False
            just_closed_quote = False
            i += 1

        code = raw[:code_end].rstrip()
        result.append((raw, code, False, started_in_quote))
        if in_quote is None and not started_in_quote:
            min_ind = _block_scalar_min_indent(code)
            if min_ind is not None:
                block_min_indent = min_ind

    return result


def _iter_flow_map_entries(flow_text: str) -> list[tuple[str, str]] | None:
    """Parse depth-1 entries of a YAML flow mapping `{k: v, ...}` in one pass."""
    s = flow_text.strip()
    if not s.startswith("{"):
        return None
    entries: list[tuple[str, str]] = []
    brace_depth = 0
    bracket_depth = 0
    in_quote: str | None = None
    expect_scalar_start = True
    just_closed_quote = False
    entry_start = 1
    entry_colon: int | None = None
    i = 0
    n = len(s)

    def _finish_entry(end: int) -> bool:
        chunk = s[entry_start:end].strip()
        if not chunk:
            return True
        if entry_colon is None:
            return False
        key = _unquote_yaml_scalar(s[entry_start:entry_colon])
        val = s[entry_colon + 1 : end].strip()
        entries.append((key, val))
        return True

    while i < n:
        ch = s[i]
        if in_quote == "'":
            if ch == "'":
                if i + 1 < n and s[i + 1] == "'":
                    i += 2
                    continue
                in_quote = None
                expect_scalar_start = False
                just_closed_quote = True
            i += 1
            continue
        if in_quote == '"':
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_quote = None
                expect_scalar_start = False
                just_closed_quote = True
            i += 1
            continue
        if ch in " \t\r\n":
            just_closed_quote = False
            i += 1
            continue
        if expect_scalar_start and ch in ("'", '"'):
            in_quote = ch
            expect_scalar_start = False
            just_closed_quote = False
            i += 1
            continue
        if expect_scalar_start and ch in "!&":
            just_closed_quote = False
            while i < n and s[i] not in " \t\r\n,[]{}":
                i += 1
            continue
        if ch == "{":
            brace_depth += 1
            expect_scalar_start = True
            just_closed_quote = False
            i += 1
            continue
        if ch == "}":
            if brace_depth == 1 and bracket_depth == 0:
                if not _finish_entry(i):
                    return None
                if s[i + 1 :].strip():
                    return None
                return entries
            brace_depth -= 1
            if brace_depth < 0:
                return None
            expect_scalar_start = False
            just_closed_quote = False
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
            expect_scalar_start = True
            just_closed_quote = False
            i += 1
            continue
        if ch == "]":
            bracket_depth -= 1
            if bracket_depth < 0:
                return None
            expect_scalar_start = False
            just_closed_quote = False
            i += 1
            continue
        if ch == ",":
            if brace_depth == 1 and bracket_depth == 0:
                if not _finish_entry(i):
                    return None
                entry_start = i + 1
                entry_colon = None
            expect_scalar_start = True
            just_closed_quote = False
            i += 1
            continue
        if ch == ":" and (
            i + 1 == n or s[i + 1] in " \t\r\n,}]" or just_closed_quote
        ):
            if brace_depth == 1 and bracket_depth == 0 and entry_colon is None:
                entry_colon = i
            expect_scalar_start = True
            just_closed_quote = False
            i += 1
            continue
        expect_scalar_start = False
        just_closed_quote = False
        i += 1

    return None


def _parse_workflow_jobs_with_outside_scanned(
    text: str,
) -> tuple[dict[str, list[tuple[str, str, bool, bool]]], list[tuple[str, str, bool, bool]]]:
    jobs: dict[str, list[tuple[str, str, bool, bool]]] = {}
    outside: list[tuple[str, str, bool, bool]] = []
    in_jobs = False
    seen_jobs = False
    job_indent: int | None = None
    current_job: str | None = None
    for raw, code, is_block, started_in_quote in _scan_yaml_lines(text):
        stripped = code.strip()
        if not in_jobs:
            if not is_block and not started_in_quote:
                jm = _JOBS_HEADER_RE.match(code)
                if jm and not jm.group(2).strip():
                    if seen_jobs:
                        fail(".github/workflows/macos-release.yml contains duplicate top-level jobs key")
                    seen_jobs = True
                    in_jobs = True
                    job_indent = None
                    outside.append((raw, code, is_block, started_in_quote))
                    continue
            outside.append((raw, code, is_block, started_in_quote))
            continue
        if not is_block and not started_in_quote and stripped and not raw[0].isspace():
            in_jobs = False
            job_indent = None
            current_job = None
            if _JOBS_HEADER_RE.match(code):
                fail(".github/workflows/macos-release.yml contains duplicate top-level jobs key")
            outside.append((raw, code, is_block, started_in_quote))
            continue
        if not is_block and not started_in_quote and stripped:
            m = _JOB_KEY_RE.match(code)
            if m:
                ind = len(m.group(1))
                if job_indent is None:
                    job_indent = ind
                if ind == job_indent:
                    current_job = m.group(3) or m.group(4)
                    if current_job in jobs:
                        fail(f".github/workflows/macos-release.yml contains duplicate job key {current_job!r}")
                    jobs[current_job] = [(raw, code, is_block, started_in_quote)]
                    continue
        if current_job is not None:
            jobs[current_job].append((raw, code, is_block, started_in_quote))
        else:
            outside.append((raw, code, is_block, started_in_quote))
    return jobs, outside


def _parse_workflow_jobs_with_outside(text: str) -> tuple[dict[str, str], str]:
    jobs, outside = _parse_workflow_jobs_with_outside_scanned(text)
    return (
        {name: "\n".join(raw for raw, _, _, _ in lines) for name, lines in jobs.items()},
        "\n".join(raw for raw, _, _, _ in outside),
    )


def _parse_workflow_jobs(text: str) -> dict[str, str]:
    jobs, _ = _parse_workflow_jobs_with_outside(text)
    return jobs


def _job_has_macos_release_env(job_lines: list[tuple[str, str, bool, bool]]) -> bool:
    """Verify `environment: macos-release` as a unique direct property of the signing job."""
    header_raw, header_code, _, _ = job_lines[0]
    hm = _JOB_KEY_RE.match(header_code)
    if not hm:
        return False
    header_val = (hm.group(6) or hm.group(7) or "").strip()
    if header_val.startswith("{"):
        flow_parts = [header_val]
        for _, code, is_block, _ in job_lines[1:]:
            if not is_block:
                flow_parts.append(code)
        entries = _iter_flow_map_entries("\n".join(flow_parts))
        if entries is None:
            return False
        env_vals = [_unquote_yaml_scalar(v) for k, v in entries if k == "environment"]
        return env_vals == ["macos-release"]

    job_indent = len(header_raw) - len(header_raw.lstrip(" "))
    prop_indent: int | None = None
    env_vals: list[str] = []
    for _, code, is_block, started_in_quote in job_lines[1:]:
        if is_block or started_in_quote:
            continue
        stripped = code.strip()
        if not stripped:
            continue
        ind = len(code) - len(code.lstrip(" "))
        if ind <= job_indent:
            continue
        if prop_indent is None:
            prop_indent = ind
        if ind != prop_indent:
            continue
        em = re.match(r"^ *(['\"]?)environment\1:[ \t]+(.*)$", code)
        if em:
            env_vals.append(_unquote_yaml_scalar(em.group(2)))
    return env_vals == ["macos-release"]


_YAML_SIMPLE_ESCAPES = {
    "0": "\x00",
    "a": "\a",
    "b": "\b",
    "t": "\t",
    "\t": "\t",
    "n": "\n",
    "v": "\v",
    "f": "\f",
    "r": "\r",
    "e": "\x1b",
    " ": " ",
    '"': '"',
    "/": "/",
    "\\": "\\",
    "N": "\x85",
    "_": "\xa0",
}


def _decode_yaml_double_quoted_scalars(text: str) -> str:
    """Decode YAML double-quoted escape sequences and line continuations across `text`.

    Leaves single-quoted scalars and unquoted text untouched so `\\x73ecrets` or
    `sec\\\\\\n  rets` inside double quotes becomes visible to secret scanners.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    in_single = False
    in_double = False
    while i < n:
        ch = text[i]
        if in_single:
            out.append(ch)
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if nxt in ("\n", "\r"):
                    # YAML escaped line break drops the newline and leading indentation.
                    i += 2
                    if nxt == "\r" and i < n and text[i] == "\n":
                        i += 1
                    while i < n and text[i] in " \t":
                        i += 1
                    continue
                if nxt == "x" and i + 3 < n:
                    hx = text[i + 2 : i + 4]
                    if all(c in "0123456789abcdefABCDEF" for c in hx):
                        out.append(chr(int(hx, 16)))
                        i += 4
                        continue
                if nxt == "u" and i + 5 < n:
                    hx = text[i + 2 : i + 6]
                    if all(c in "0123456789abcdefABCDEF" for c in hx):
                        out.append(chr(int(hx, 16)))
                        i += 6
                        continue
                if nxt == "U" and i + 9 < n:
                    hx = text[i + 2 : i + 10]
                    if all(c in "0123456789abcdefABCDEF" for c in hx):
                        cp = int(hx, 16)
                        if 0 <= cp <= 0x10FFFF:
                            out.append(chr(cp))
                            i += 10
                            continue
                if nxt in _YAML_SIMPLE_ESCAPES:
                    out.append(_YAML_SIMPLE_ESCAPES[nxt])
                    i += 2
                    continue
                out.append(nxt)
                i += 2
                continue
            out.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            # Only enter single-quote mode at scalar start (not mid-word apostrophes).
            if i == 0 or text[i - 1] in " \t\r\n:,[{":
                in_single = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            if i == 0 or text[i - 1] in " \t\r\n:,[{":
                in_double = True
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _iter_gha_expressions(text: str) -> list[str]:
    """Extract GitHub Actions `${{ ... }}` expressions while respecting single-quoted literals.

    Prevents bypasses such as `${{ format('}} {0}', secrets) }}` where `}}` appears
    inside a single-quoted GHA string literal. Unclosed `${{` fails closed by returning
    the remainder of `text`.
    """
    exprs: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        start = text.find("${{", i)
        if start < 0:
            break
        j = start + 3
        in_single = False
        closed = False
        while j < n:
            ch = text[j]
            if in_single:
                if ch == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        j += 2
                        continue
                    in_single = False
                j += 1
                continue
            if ch == "'":
                in_single = True
                j += 1
                continue
            if ch == "}" and j + 1 < n and text[j + 1] == "}":
                exprs.append(text[start + 3 : j])
                i = j + 2
                closed = True
                break
            j += 1
        if not closed:
            exprs.append(text[start + 3 :])
            break
    return exprs


def _strip_yaml_leading_props(s: str) -> tuple[str, int]:
    """Strip leading indentation, sequence dashes, YAML tags (`!tag`), and anchors (`&a`).

    Returns `(remainder, effective_key_column)`.
    """
    n = len(s)
    i = 0
    while i < n and s[i] == " ":
        i += 1
    key_col = i
    while i < n:
        if s[i] == "-" and (i + 1 == n or s[i + 1] in " \t"):
            i += 1
            while i < n and s[i] in " \t":
                i += 1
            key_col = i
            continue
        if s[i] in "!&":
            while i < n and s[i] not in " \t,[]{}":
                i += 1
            while i < n and s[i] in " \t":
                i += 1
            continue
        break
    return s[i:], key_col


def _strip_flow_leading_props(s: str) -> str:
    """Strip leading YAML tags (`!tag`) and anchors (`&a`) inside flow collections."""
    t = s.strip()
    while t and t[0] in "!&":
        j = 0
        while j < len(t) and t[j] not in " \t\r\n,[]{}":
            j += 1
        t = t[j:].lstrip()
    return t


def _iter_flow_seq_items(flow_text: str) -> list[str] | None:
    """Parse depth-1 items of a YAML flow sequence `[a, b, ...]`."""
    s = flow_text.strip()
    if not s.startswith("["):
        return None
    items: list[str] = []
    bracket_depth = 0
    brace_depth = 0
    in_quote: str | None = None
    expect_scalar_start = True
    item_start = 1
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_quote == "'":
            if ch == "'":
                if i + 1 < n and s[i + 1] == "'":
                    i += 2
                    continue
                in_quote = None
                expect_scalar_start = False
            i += 1
            continue
        if in_quote == '"':
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_quote = None
                expect_scalar_start = False
            i += 1
            continue
        if ch in " \t\r\n":
            i += 1
            continue
        if expect_scalar_start and ch in ("'", '"'):
            in_quote = ch
            expect_scalar_start = False
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
            expect_scalar_start = True
            i += 1
            continue
        if ch == "]":
            if bracket_depth == 1 and brace_depth == 0:
                chunk = s[item_start:i].strip()
                if chunk:
                    items.append(chunk)
                return items if not s[i + 1 :].strip() else None
            bracket_depth -= 1
            if bracket_depth < 0:
                return None
            expect_scalar_start = False
            i += 1
            continue
        if ch == "{":
            brace_depth += 1
            expect_scalar_start = True
            i += 1
            continue
        if ch == "}":
            brace_depth -= 1
            if brace_depth < 0:
                return None
            expect_scalar_start = False
            i += 1
            continue
        if ch == "," and bracket_depth == 1 and brace_depth == 0:
            chunk = s[item_start:i].strip()
            if chunk:
                items.append(chunk)
            item_start = i + 1
            expect_scalar_start = True
            i += 1
            continue
        if ch == ":" and (i + 1 == n or s[i + 1] in " \t\r\n,]}"):
            expect_scalar_start = True
            i += 1
            continue
        expect_scalar_start = False
        i += 1
    return None


def _flow_node_has_secret_leak(flow_text: str) -> bool:
    """Recursively check a YAML flow mapping/sequence for `secrets:` keys or `if:` referencing secrets."""
    s = _strip_flow_leading_props(flow_text)
    if s.startswith("{"):
        entries = _iter_flow_map_entries(s)
        if entries is None:
            return True  # fail closed on malformed flow mapping
        for raw_key, raw_val in entries:
            key = _unquote_yaml_scalar(_decode_yaml_double_quoted_scalars(_strip_flow_leading_props(raw_key))).lower()
            if key == "secrets":
                return True
            decoded_val = _decode_yaml_double_quoted_scalars(raw_val)
            if key == "if" and _SECRET_IDENT_RE.search(decoded_val):
                return True
            if _flow_node_has_secret_leak(raw_val):
                return True
        return False
    if s.startswith("["):
        items = _iter_flow_seq_items(s)
        if items is None:
            return True  # fail closed on malformed flow sequence
        return any(_flow_node_has_secret_leak(item) for item in items)
    return False


def _scan_part_inline_flow_secrets(part: list[tuple[str, str, bool, bool]]) -> bool:
    """Find every YAML flow mapping/sequence in non-block lines and scan it recursively."""
    non_block_text = "\n".join(
        code for _, code, is_block, _ in part if not is_block
    )
    n = len(non_block_text)
    i = 0
    in_quote: str | None = None
    expect_scalar_start = True
    while i < n:
        ch = non_block_text[i]
        if in_quote == "'":
            if ch == "'":
                if i + 1 < n and non_block_text[i + 1] == "'":
                    i += 2
                    continue
                in_quote = None
                expect_scalar_start = False
            i += 1
            continue
        if in_quote == '"':
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_quote = None
                expect_scalar_start = False
            i += 1
            continue
        # Skip GitHub Actions `${{ ... }}` expressions so their braces are not misread as YAML flow maps.
        if non_block_text.startswith("${{", i):
            j = i + 3
            expr_sq = False
            while j < n:
                ec = non_block_text[j]
                if expr_sq:
                    if ec == "'":
                        if j + 1 < n and non_block_text[j + 1] == "'":
                            j += 2
                            continue
                        expr_sq = False
                    j += 1
                    continue
                if ec == "'":
                    expr_sq = True
                    j += 1
                    continue
                if ec == "}" and j + 1 < n and non_block_text[j + 1] == "}":
                    j += 2
                    break
                j += 1
            i = j
            expect_scalar_start = False
            continue
        if ch in " \t\r\n":
            if ch in "\r\n":
                expect_scalar_start = True
            i += 1
            continue
        if expect_scalar_start and ch in ("'", '"'):
            in_quote = ch
            expect_scalar_start = False
            i += 1
            continue
        if expect_scalar_start and ch in "!&":
            while i < n and non_block_text[i] not in " \t\r\n,[]{}":
                i += 1
            continue
        if expect_scalar_start and ch in "{[":
            open_ch = ch
            close_ch = "}" if ch == "{" else "]"
            depth = 0
            fq: str | None = None
            f_expect = True
            j = i
            while j < n:
                fc = non_block_text[j]
                if fq == "'":
                    if fc == "'":
                        if j + 1 < n and non_block_text[j + 1] == "'":
                            j += 2
                            continue
                        fq = None
                        f_expect = False
                    j += 1
                    continue
                if fq == '"':
                    if fc == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if fc == '"':
                        fq = None
                        f_expect = False
                    j += 1
                    continue
                if f_expect and fc in ("'", '"'):
                    fq = fc
                    f_expect = False
                    j += 1
                    continue
                if fc == open_ch:
                    depth += 1
                    f_expect = True
                elif fc == close_ch:
                    depth -= 1
                    f_expect = False
                    if depth == 0:
                        if _flow_node_has_secret_leak(non_block_text[i : j + 1]):
                            return True
                        i = j + 1
                        expect_scalar_start = False
                        break
                elif fc in ":,[{":
                    f_expect = True
                elif fc not in " \t\r\n":
                    f_expect = False
                j += 1
            else:
                return True  # unclosed flow collection fails closed
            continue
        if ch == ":" and (i + 1 == n or non_block_text[i + 1] in " \t\r\n{["):
            expect_scalar_start = True
            i += 1
            continue
        if ch == "-" and expect_scalar_start and (i + 1 == n or non_block_text[i + 1] in " \t"):
            expect_scalar_start = True
            i += 1
            continue
        expect_scalar_start = False
        i += 1
    return False


def check_release_workflow_isolation(release_wf: str) -> None:
    jobs, outside = _parse_workflow_jobs_with_outside_scanned(release_wf)
    if "build" not in jobs or "sign-and-notarize" not in jobs:
        fail(".github/workflows/macos-release.yml must separate build and sign-and-notarize jobs")
    non_signing_parts = [outside] + [
        lines for name, lines in jobs.items() if name != "sign-and-notarize"
    ]
    non_signing_code = "\n".join(code for part in non_signing_parts for _, code, _, _ in part)
    decoded_non_signing = _decode_yaml_double_quoted_scalars(non_signing_code)

    for candidate in (non_signing_code, decoded_non_signing):
        if _SECRET_REF_RE.search(candidate):
            fail(
                ".github/workflows/macos-release.yml must not reference secrets outside the sign-and-notarize job"
            )
        for expr in _iter_gha_expressions(candidate):
            if _SECRET_IDENT_RE.search(expr):
                fail(
                    ".github/workflows/macos-release.yml must not reference secrets in expressions outside the sign-and-notarize job"
                )

    for part in non_signing_parts:
        for idx, (_, code, is_block, started_in_quote) in enumerate(part):
            if is_block or started_in_quote:
                continue
            rem, key_col = _strip_yaml_leading_props(code)
            rem = _decode_yaml_double_quoted_scalars(rem)
            if _YAML_SECRETS_KEY_RE.match(rem):
                fail(
                    ".github/workflows/macos-release.yml must not declare secrets: outside the sign-and-notarize job"
                )
            if_m = _YAML_IF_KEY_RE.match(rem)
            if if_m:
                val_lines = [if_m.group(2)]
                j = idx + 1
                while j < len(part):
                    _, next_code, next_block, next_in_quote = part[j]
                    if next_block or next_in_quote or not next_code.strip():
                        val_lines.append(next_code)
                        j += 1
                        continue
                    next_ind = len(next_code) - len(next_code.lstrip(" "))
                    if next_ind > key_col:
                        val_lines.append(next_code)
                        j += 1
                        continue
                    break
                joined_if = "\n".join(val_lines)
                decoded_if = _decode_yaml_double_quoted_scalars(joined_if)
                if _SECRET_IDENT_RE.search(joined_if) or _SECRET_IDENT_RE.search(decoded_if):
                    fail(
                        ".github/workflows/macos-release.yml must not reference secrets in if-conditions outside the sign-and-notarize job"
                    )
        if _scan_part_inline_flow_secrets(part):
            fail(
                ".github/workflows/macos-release.yml must not declare secrets: or reference secrets in flow collections outside the sign-and-notarize job"
            )

    if not _job_has_macos_release_env(jobs["sign-and-notarize"]):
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


def _strip_rust_strings(text: str) -> str:
    """Replace Rust string/raw-string literal bodies with empty quotes `""` while keeping code intact."""
    out: list[str] = []
    i = 0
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
                out.append('"')
            i += 1
            continue
        if in_raw_hashes is not None:
            if ch == '"' and text[i + 1 : i + 1 + in_raw_hashes] == "#" * in_raw_hashes:
                out.append('"')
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
                out.append('"')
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
            out.append('"')
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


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
        if not _VALIDATE_CONFIG_CALL_RE.search(_strip_rust_strings(block)):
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
    # Block-scalar line starting with '#' is data, NOT a YAML comment, so secret ref must fail.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      REVIEW_FIXTURE: |\n        # ${{ secrets.REVIEW_FIXTURE }}\n    steps: []\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "block-scalar hash secret in build env",
    )
    # Workflow-level block-scalar secret ref starting with '#' must fail.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "env:\n  FIXTURE: >-\n    # ${{ secrets.TOP }}\njobs:\n  build:\n    steps: []\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "workflow-level block-scalar hash secret",
    )
    # Quoted string containing '#' and secret ref must fail.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            'jobs:\n  build:\n    env:\n      K: "# ${{ secrets.QUOTED }}"\n    steps: []\n  sign-and-notarize:\n    environment: macos-release\n'
        ),
        "quoted hash secret in build env",
    )
    # Apostrophe in plain scalar must not poison quote tracking for following lines.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    name: Verify app's bundle\n    env:\n      K: |\n        # ${{ secrets.AFTER_APOS }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "apostrophe before block scalar secret",
    )
    # 4-space indented jobs must be accepted when clean and rejected when leaking secrets.
    check_release_workflow_isolation(
        "jobs:\n    build:\n        runs-on: macos-15\n        steps: []\n    sign-and-notarize:\n        environment: macos-release\n        steps: []\n"
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n    build:\n        env:\n            K: ${{ secrets.FOUR_SPACE }}\n    sign-and-notarize:\n        environment: macos-release\n"
        ),
        "4-space build secret leak",
    )
    # Flow-style job headers must be accepted when clean and rejected when leaking secrets.
    check_release_workflow_isolation(
        "jobs:\n  build: {runs-on: macos-15, steps: []}\n  sign-and-notarize: {environment: macos-release, steps: []}\n"
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build: {runs-on: macos-15, env: {K: ${{ secrets.FLOW }}}}\n  sign-and-notarize: {environment: macos-release, steps: []}\n"
        ),
        "flow-style build secret leak",
    )
    # Fake environment: macos-release inside a block scalar must not satisfy signing guard.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    steps: []\n  sign-and-notarize:\n    steps:\n      - run: |\n          environment: macos-release\n"
        ),
        "block-scalar fake environment",
    )
    # 1A: Space-preceded quote in plain scalar (`Build '26`) must not poison `# '` comment stripping.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    name: Build '26\n    env:\n      REVIEW_FIXTURE: | # '\n        # ${{ secrets.REVIEW_FIXTURE }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "plain scalar quote poisoning secret leak",
    )
    # 1B: Space-preceded quote must not turn fake block-scalar environment into non-block code.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    name: Build '26\n    steps: []\n  sign-and-notarize:\n    steps:\n      - run: | # '\n          environment: macos-release\n"
        ),
        "plain scalar quote poisoning fake environment",
    )
    # 1C: Plain scalar quote at top level must not prevent recognizing `jobs: # main`.
    check_release_workflow_isolation(
        "name: Release '26\njobs: # main\n  build:\n    steps: []\n  sign-and-notarize:\n    environment: macos-release\n"
    )
    # 2A: Nested step `with: environment: macos-release` must not satisfy signing guard.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    steps: []\n  sign-and-notarize:\n    runs-on: macos-15\n    steps:\n      - uses: some/action@0000000000000000000000000000000000000000\n        with:\n          environment: macos-release\n"
        ),
        "nested step with environment bypass",
    )
    # 2B: Nested flow mapping `{env: {environment: macos-release}}` must not satisfy signing guard.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    steps: []\n  sign-and-notarize: {runs-on: macos-15, env: {environment: macos-release}, steps: []}\n"
        ),
        "nested flow environment bypass",
    )
    # 2C: Multiline quoted string containing `environment: macos-release` must not satisfy signing guard.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            'jobs:\n  build:\n    steps: []\n  sign-and-notarize:\n    runs-on: macos-15\n    steps:\n      - name: "Deploy\n          environment: macos-release\n        "\n'
        ),
        "multiline quoted environment bypass",
    )
    # 3A: Unquoted key containing `:` or `#` (`foo:bar: |`, `foo#bar: |`) must preserve block scalar.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      foo:bar: |\n        # ${{ secrets.COLON_KEY }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "colon key block scalar secret",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      foo#bar: |\n        # ${{ secrets.HASH_KEY }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "hash key block scalar secret",
    )
    # 3B: YAML tag (`!!str |`) and anchor (`&a |`) must preserve block scalar.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      REVIEW_FIXTURE: !!str |\n        # ${{ secrets.TAGGED }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "tagged block scalar secret",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      REVIEW_FIXTURE: &a |\n        # ${{ secrets.ANCHORED }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "anchored block scalar secret",
    )
    # 4: Real comment aligned with `run:` key inside `- run: |` ends the block scalar.
    check_release_workflow_isolation(
        'jobs:\n  build:\n    steps:\n      - run: |\n          echo "ok"\n        # Documentation example: ${{ secrets.NOT_A_SECRET }}\n        shell: bash\n  sign-and-notarize:\n    environment: macos-release\n'
    )
    # Explicit indent indicator `|2`: content at parent+2 is preserved; comment at parent+1 ends block.
    check_release_workflow_isolation(
        "jobs:\n  build:\n    env:\n      DOC: |2\n        ok\n       # ${{ secrets.COMMENT_AFTER_EXPLICIT }}\n  sign-and-notarize:\n    environment: macos-release\n"
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      DOC: |2\n        # ${{ secrets.INSIDE_EXPLICIT }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "explicit indent block scalar secret",
    )
    # Multiline flow-style `sign-and-notarize` with direct `environment: macos-release` passes.
    check_release_workflow_isolation(
        "jobs:\n  build: { runs-on: macos-15, steps: [] }\n  sign-and-notarize: {\n    runs-on: macos-15,\n    environment: macos-release,\n    steps: []\n  }\n"
    )
    # Mismatched quotes on `environment:` must fail.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    steps: []\n  sign-and-notarize:\n    environment: 'macos-release\"\n"
        ),
        "mismatched quotes on environment",
    )
    # Duplicate top-level `jobs:` key must fail.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      K: ${{ secrets.X }}\njobs:\n  build:\n    steps: []\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "duplicate top-level jobs key",
    )
    # Round-2 1A: Comma before quote inside block-context plain scalar must not poison comment stripping.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    name: Build arm64, '26\n    env:\n      REVIEW_FIXTURE: | # '\n        # ${{ secrets.COMMA_QUOTE_BYPASS }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "comma-quote plain scalar secret bypass",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            'jobs:\n  build:\n    name: Build arm64, "26\n    steps: []\n  sign-and-notarize:\n    steps:\n      - run: | # "\n          environment: macos-release\n'
        ),
        "comma-double-quote fake environment bypass",
    )
    # Round-2 2: Apostrophes in flow-context plain scalars must not hide `{`/`}` and promote nested `environment:`.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    steps: []\n  sign-and-notarize: {\n    name: a's,\n    env: { x: b'c, environment: macos-release, y: d'e },\n    z: f'g\n  }\n"
        ),
        "flow apostrophe nested environment bypass",
    )
    # Valid flow mapping with apostrophe in plain scalar value must pass.
    check_release_workflow_isolation(
        "jobs:\n  build: { steps: [] }\n  sign-and-notarize: { note: app's, environment: macos-release }\n"
    )
    # Unquoted keys containing comma or brackets before block scalar must preserve `# secrets`.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      foo,bar: |\n        # ${{ secrets.COMMA_KEY }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "comma key block scalar secret",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      foo[0]: |\n        # ${{ secrets.BRACKET_KEY }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "bracket key block scalar secret",
    )
    # Duplicate `environment:` key inside signing job must fail.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    steps: []\n  sign-and-notarize:\n    environment: macos-release\n    environment: other\n"
        ),
        "duplicate environment key",
    )
    # Escape ordering in double-quoted scalar helper.
    assert _unquote_yaml_scalar(r'"\\"') == "\\"
    assert _unquote_yaml_scalar(r'"a\"b"') == 'a"b'
    # Round-3: Embedded `":'` in plain scalars must not trigger quote mode after `:`.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            'jobs:\n  build:\n    name: See "note":\'26\n    env:\n      REVIEW_FIXTURE: | # \'\n        # ${{ secrets.BYPASS }}\n  sign-and-notarize:\n    environment: macos-release\n'
        ),
        "embedded quote-colon-quote secret bypass",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    steps: []\n  sign-and-notarize: {\n    name: a\":'b,\n    env: { x: c'd, environment: macos-release, y: e\":'f },\n    z: g'h\n  }\n"
        ),
        "flow embedded quote-colon-quote bypass",
    )
    # Valid JSON-style quoted key/value with no space after colon passes.
    check_release_workflow_isolation(
        'jobs:\n  "build":{"steps":[]}\n  "sign-and-notarize":{"environment":"macos-release","steps":[]}\n'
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
    # String literal mentioning validate_config_json without an actual call must NOT grant exemption.
    _expect_fail(
        lambda: check_test_source_no_live_prod(
            "literal.rs",
            '#[test]\nfn s() { totaldrop_mac_session_start_receive("ws://127.0.0.1:9"); }\n'
            '#[test]\nfn bypass() { let _ = "totaldrop_mac_validate_config_json"; let _ = "wss://rendezvous.totaldrop.app"; }\n',
        ),
        "validate_config_json string literal bypass",
    )
    # Round-4 (M-10): toJSON(secrets), format(..., secrets), uppercase SECRETS.FOO,
    # bare if-conditions, and secrets: inherit (block & flow) must all fail.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      DUMP: ${{ toJSON(secrets) }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "toJSON(secrets) leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      DUMP: ${{ format('{0}', secrets) }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "format(..., secrets) leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      K: ${{ SECRETS.FOO }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "uppercase SECRETS.FOO leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    uses: org/repo/.github/workflows/x.yml@0000000000000000000000000000000000000000\n    secrets: inherit\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "build job secrets: inherit leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    steps: []\n  helper:\n    uses: org/repo/.github/workflows/x.yml@0000000000000000000000000000000000000000\n    secrets: inherit\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "third job secrets: inherit leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build: { uses: org/repo/.github/workflows/x.yml@0000000000000000000000000000000000000000, secrets: inherit }\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "flow-style secrets: inherit leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    if: toJSON(secrets) != '{}'\n    steps: []\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "if-condition bare secrets leak",
    )
    # Round-5: quote-aware GHA expressions, multiline if, inline/nested flow steps,
    # YAML tag prefixes, and double-quoted escape / line-continuation obfuscation.
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    env:\n      DUMP: ${{ format('}} {0}', secrets) }}\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "format('}} {0}', secrets) quoted-brace bypass",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    if: >-\n      toJSON(secrets) != '{}'\n    steps: []\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "block-scalar multiline if secrets leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    if:\n      toJSON(secrets) != '{}'\n    steps: []\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "plain multiline if secrets leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            'jobs:\n  build:\n    if: "true &&\n      toJSON(secrets) != \'{}\'"\n    steps: []\n  sign-and-notarize:\n    environment: macos-release\n'
        ),
        "quoted multiline if secrets leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            'jobs:\n  build:\n    steps:\n      - { if: "toJSON(secrets) != \'{}\'", run: echo hi }\n  sign-and-notarize:\n    environment: macos-release\n'
        ),
        "inline flow step if secrets leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            'jobs:\n  build:\n    steps: [{ if: "toJSON(secrets) != \'{}\'", run: echo hi }]\n  sign-and-notarize:\n    environment: macos-release\n'
        ),
        "inline flow sequence step if secrets leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            'jobs:\n  build: { runs-on: macos-15, steps: [{ if: "toJSON(secrets) != \'{}\'", run: echo hi }] }\n  sign-and-notarize:\n    environment: macos-release\n'
        ),
        "flow job nested flow step if secrets leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    uses: org/repo/.github/workflows/x.yml@0000000000000000000000000000000000000000\n    !!str secrets: inherit\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "tagged !!str secrets: inherit leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            "jobs:\n  build:\n    !!str if: toJSON(secrets) != '{}'\n    steps: []\n  sign-and-notarize:\n    environment: macos-release\n"
        ),
        "tagged !!str if secrets leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            'jobs:\n  build:\n    env:\n      K: "${{ \\x73ecrets.FOO }}"\n  sign-and-notarize:\n    environment: macos-release\n'
        ),
        "double-quoted hex escape secrets leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            'jobs:\n  build:\n    env:\n      K: "${{ sec\\\n  rets.FOO }}"\n  sign-and-notarize:\n    environment: macos-release\n'
        ),
        "double-quoted line-continuation secrets leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            'jobs:\n  build:\n    uses: org/repo/.github/workflows/x.yml@0000000000000000000000000000000000000000\n    "\\x73ecrets": inherit\n  sign-and-notarize:\n    environment: macos-release\n'
        ),
        "double-quoted escaped secrets key leak",
    )
    _expect_fail(
        lambda: check_release_workflow_isolation(
            'jobs:\n  build: { "\\x69f": "toJSON(secrets) != \'{}\'", steps: [] }\n  sign-and-notarize:\n    environment: macos-release\n'
        ),
        "double-quoted escaped flow if key leak",
    )
    # Benign English prose mentioning 'secrets' in workflow input description / job name passes.
    check_release_workflow_isolation(
        'on:\n  workflow_dispatch:\n    inputs:\n      require_notarization:\n        description: "Fail if Apple secrets are absent"\n'
        "jobs:\n  build:\n    name: Build Unsigned Bundles (zero secrets)\n    steps: []\n"
        "  sign-and-notarize:\n    environment: macos-release\n"
    )
    print("verify_static_contracts self-test OK")


_SKIP_SECRET_SCAN_DIRS = frozenset({".git", "target", "dist", ".build"})
_FORBIDDEN_SECRET_NAMES = frozenset({".gitleaksignore", "key.properties"})
_FORBIDDEN_SECRET_SUFFIXES = (".jks", ".keystore", ".p12", ".pfx", ".pepk")


def check_required_docs_and_no_secret_files() -> None:
    for rel in (
        "docs/macos-release.md",
        "docs/apple-notarization-checklist.md",
        "REUSE.toml",
        "tools/check-spdx.sh",
    ):
        if not (REPO_ROOT / rel).is_file():
            fail(f"missing required governance/release file: {rel}")

    import os

    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_SECRET_SCAN_DIRS]
        for fname in filenames:
            lower = fname.lower()
            if lower in _FORBIDDEN_SECRET_NAMES or lower.endswith(_FORBIDDEN_SECRET_SUFFIXES):
                rel_path = (Path(dirpath) / fname).relative_to(REPO_ROOT)
                fail(f"forbidden secret/signing file present in repository: {rel_path}")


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
