#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later

"""Deterministic 35-locale Apple `.lproj/*.strings` generator and verifier for
TotalDrop on macOS (`InfoPlist.strings` and `ServicesMenu.strings`, ADR 0008).

Reads directly from `l10n/app/app_*.arb` via `tools/check-xcstrings-parity.py`
so there is a single source of truth for:
  - `TotalDrop.app/Contents/Resources/<locale>.lproj/InfoPlist.strings`
    (`NSLocalNetworkUsageDescription`)
  - `TotalDrop.app/Contents/Resources/<locale>.lproj/ServicesMenu.strings`
    (`Send with TotalDrop`, `Send text with TotalDrop`)
  - `TotalDrop.app/Contents/PlugIns/FinderShareExtension.appex/Contents/Resources/<locale>.lproj/InfoPlist.strings`
    (`CFBundleDisplayName`)
"""

from __future__ import annotations

import argparse
import importlib.util
import plistlib
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_parity_module():
    parity_path = Path(__file__).resolve().parent / "check-xcstrings-parity.py"
    spec = importlib.util.spec_from_file_location("check_xcstrings_parity", parity_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {parity_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_PARITY = _load_parity_module()

APP_INFO_PLIST_KEYS: tuple[tuple[str, str], ...] = (
    ("NSLocalNetworkUsageDescription", "macosLocalNetworkUsage"),
)
SERVICES_MENU_KEYS: tuple[tuple[str, str], ...] = (
    ("Send with TotalDrop", "desktopSendWith"),
    ("Send text with TotalDrop", "macosServiceSendText"),
)
EXT_INFO_PLIST_KEYS: tuple[tuple[str, str], ...] = (
    ("CFBundleDisplayName", "desktopSendWith"),
)


def escape_strings_value(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def format_strings_file(entries: list[tuple[str, str]]) -> str:
    lines = [
        f'"{escape_strings_value(k)}" = "{escape_strings_value(v)}";'
        for k, v in entries
    ]
    return "\n".join(lines) + "\n"


def _unescape_strings_token(text: str, start_quote: int) -> tuple[str, int]:
    out: list[str] = []
    i = start_quote + 1
    n = len(text)
    escapes = {"\\": "\\", '"': '"', "n": "\n", "r": "\r", "t": "\t"}
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError("unterminated escape sequence in .strings file")
            nxt = text[i + 1]
            if nxt not in escapes:
                raise ValueError(f"unsupported escape sequence \\{nxt!r} in .strings file")
            out.append(escapes[nxt])
            i += 2
            continue
        if ch == '"':
            return ("".join(out), i + 1)
        out.append(ch)
        i += 1
    raise ValueError("unterminated quoted string in .strings file")


def parse_strings_file(content: str) -> dict[str, str]:
    """Parse strict UTF-8 `.strings` output produced by `format_strings_file`.

    Intentionally does not accept arbitrary Xcode/OpenStep syntax such as
    `\\UXXXX`/`\\uXXXX`, octal escapes, BOM prefixes, or comments.
    """
    parsed: dict[str, str] = {}
    i = 0
    n = len(content)
    while i < n:
        while i < n and content[i].isspace():
            i += 1
        if i >= n:
            break
        if content[i] != '"':
            raise ValueError(f"expected quoted key at offset {i}, got {content[i]!r}")
        key, i = _unescape_strings_token(content, i)
        while i < n and content[i].isspace():
            i += 1
        if i >= n or content[i] != "=":
            raise ValueError(f"expected '=' after key {key!r}")
        i += 1
        while i < n and content[i].isspace():
            i += 1
        if i >= n or content[i] != '"':
            raise ValueError(f"expected quoted value for key {key!r}")
        val, i = _unescape_strings_token(content, i)
        while i < n and content[i].isspace():
            i += 1
        if i >= n or content[i] != ";":
            raise ValueError(f"expected ';' after value for key {key!r}")
        i += 1
        if key in parsed:
            raise ValueError(f"duplicate key {key!r} in .strings file")
        parsed[key] = val
    return parsed


def verify_plist_source_alignment(repo_root: Path, en_map: dict[str, str]) -> None:
    app_plist = plistlib.loads((repo_root / "target-arm64/Info.plist").read_bytes())
    ext_plist = plistlib.loads(
        (repo_root / "target-arm64/FinderShareExtension-Info.plist").read_bytes()
    )

    for plist_key, arb_key in APP_INFO_PLIST_KEYS:
        plist_val = app_plist.get(plist_key)
        arb_val = en_map.get(arb_key)
        if plist_val != arb_val:
            raise ValueError(
                f"target-arm64/Info.plist {plist_key}={plist_val!r} != app_en.arb {arb_key}={arb_val!r}"
            )

    service_defaults = [
        item.get("NSMenuItem", {}).get("default")
        for item in app_plist.get("NSServices", [])
        if isinstance(item, dict)
    ]
    expected_service_keys = [k for k, _ in SERVICES_MENU_KEYS]
    if service_defaults != expected_service_keys:
        raise ValueError(
            f"target-arm64/Info.plist NSServices defaults {service_defaults!r} "
            f"!= ServicesMenu.strings keys {expected_service_keys!r}"
        )
    for en_key, arb_key in SERVICES_MENU_KEYS:
        if en_map.get(arb_key) != en_key:
            raise ValueError(
                f"app_en.arb {arb_key}={en_map.get(arb_key)!r} != ServicesMenu.strings key {en_key!r}"
            )

    for plist_key, arb_key in EXT_INFO_PLIST_KEYS:
        plist_val = ext_plist.get(plist_key)
        arb_val = en_map.get(arb_key)
        if plist_val != arb_val:
            raise ValueError(
                f"FinderShareExtension-Info.plist {plist_key}={plist_val!r} "
                f"!= app_en.arb {arb_key}={arb_val!r}"
            )


def _check_no_symlink_components(base: Path, rel_path: Path) -> None:
    cur = base
    for part in rel_path.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"refusing symlink in localized strings path: {cur}")


def render_all_lproj_files(l10n_dir: Path, repo_root: Path = REPO_ROOT) -> dict[Path, str]:
    bundle, errors = _PARITY.load_and_validate(l10n_dir)
    if errors or bundle is None:
        raise ValueError("l10n validation failed:\n" + "\n".join(errors))

    en_map = bundle.effective_app_strings(_PARITY.TEMPLATE_LOCALE)
    verify_plist_source_alignment(repo_root, en_map)

    rendered: dict[Path, str] = {}
    for tag in _PARITY.CANONICAL_TAGS:
        loc_map = bundle.effective_app_strings(tag)
        for rel_dir, mapping in (
            (Path("Contents/Resources") / f"{tag}.lproj" / "InfoPlist.strings", APP_INFO_PLIST_KEYS),
            (Path("Contents/Resources") / f"{tag}.lproj" / "ServicesMenu.strings", SERVICES_MENU_KEYS),
            (
                Path("Contents/PlugIns/FinderShareExtension.appex/Contents/Resources")
                / f"{tag}.lproj"
                / "InfoPlist.strings",
                EXT_INFO_PLIST_KEYS,
            ),
        ):
            entries: list[tuple[str, str]] = []
            for plist_key, arb_key in mapping:
                val = loc_map.get(arb_key, "")
                if not val:
                    raise ValueError(f"{tag}: missing/empty ARB key {arb_key!r}")
                for ch in val:
                    if _PARITY.is_forbidden_char(ch):
                        raise ValueError(f"{tag}: forbidden char U+{ord(ch):04X} in {arb_key!r}")
                entries.append((plist_key, val))
            text = format_strings_file(entries)
            round_tripped = parse_strings_file(text)
            if round_tripped != dict(entries):
                raise ValueError(f"{tag}: .strings round-trip mismatch for {rel_dir}")
            rendered[rel_dir] = text
    return rendered


def write_lproj_files(app_bundle: Path, rendered: dict[Path, str]) -> None:
    for rel_path, content in rendered.items():
        _check_no_symlink_components(app_bundle, rel_path)
        dst = app_bundle / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content, encoding="utf-8")


def check_lproj_files(app_bundle: Path, rendered: dict[Path, str]) -> None:
    for rel_path, expected in rendered.items():
        _check_no_symlink_components(app_bundle, rel_path)
        dst = app_bundle / rel_path
        if not dst.is_file():
            raise ValueError(f"missing localized strings file: {dst}")
        actual = dst.read_text(encoding="utf-8")
        if actual != expected:
            raise ValueError(f"localized strings drift in {dst}")

    discovered: set[Path] = set()
    for res_dir in (
        app_bundle / "Contents/Resources",
        app_bundle / "Contents/PlugIns/FinderShareExtension.appex/Contents/Resources",
    ):
        if res_dir.is_dir():
            for lproj in res_dir.glob("*.lproj"):
                if lproj.is_symlink():
                    raise ValueError(f"refusing symlink in localized strings path: {lproj}")
                for sf in lproj.glob("*.strings"):
                    if sf.is_symlink():
                        raise ValueError(f"refusing symlink in localized strings path: {sf}")
                    discovered.add(sf.relative_to(app_bundle))
    extra = sorted(str(p) for p in (discovered - set(rendered)))
    if extra:
        raise ValueError(f"unexpected extra localized strings file(s): {extra}")


def run_self_test() -> None:
    sample = [
        ("ASCII", 'Quote "here" and slash \\ end'),
        ("Multiline", "line1\r\nline2\rline3\nline4\tindented"),
        ("RTL", "تم الإبقاء على النص المكتوب، ولم يُستخدم النص المشارَك."),
        ("CJK", "TotalDrop でテキストを送信"),
    ]
    encoded = format_strings_file(sample)
    decoded = parse_strings_file(encoded)
    if decoded != dict(sample):
        raise AssertionError(f"round-trip mismatch: {decoded!r} != {dict(sample)!r}")

    for bad in ('"k" = "unterminated;', 'unquoted = "v";', '"k" = "v"\n"k" = "w";'):
        try:
            parse_strings_file(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected parse_strings_file to reject {bad!r}")

    # Verify plist alignment rejects mismatches.
    en_bundle, errs = _PARITY.load_and_validate(REPO_ROOT / "l10n")
    if errs or en_bundle is None:
        raise AssertionError(f"l10n validation failed in self-test: {errs}")
    bad_en = dict(en_bundle.effective_app_strings(_PARITY.TEMPLATE_LOCALE))
    bad_en["macosServiceSendText"] = "Mismatched title"
    try:
        verify_plist_source_alignment(REPO_ROOT, bad_en)
    except ValueError:
        pass
    else:
        raise AssertionError("expected verify_plist_source_alignment to reject mismatch")

    rendered = render_all_lproj_files(REPO_ROOT / "l10n", repo_root=REPO_ROOT)
    expected_count = len(_PARITY.CANONICAL_TAGS) * 3
    if len(rendered) != expected_count:
        raise AssertionError(f"expected {expected_count} files, got {len(rendered)}")

    if not _PARITY.is_forbidden_char("\u202e"):
        raise AssertionError("expected Bidi override U+202E to be flagged as forbidden")

    with tempfile.TemporaryDirectory() as tmp:
        app = Path(tmp) / "TotalDrop.app"
        write_lproj_files(app, rendered)
        check_lproj_files(app, rendered)

        # Negative test: missing file.
        missing_target = app / "Contents/Resources/tr.lproj/ServicesMenu.strings"
        saved_tr = missing_target.read_text(encoding="utf-8")
        missing_target.unlink()
        try:
            check_lproj_files(app, rendered)
        except ValueError as exc:
            if "missing localized strings file" not in str(exc):
                raise AssertionError(f"unexpected error: {exc}") from exc
        else:
            raise AssertionError("expected missing tr.lproj/ServicesMenu.strings to fail")

        # Negative test: drifted file contents.
        missing_target.write_text('"Send with TotalDrop" = "drift";\n', encoding="utf-8")
        try:
            check_lproj_files(app, rendered)
        except ValueError as exc:
            if "localized strings drift" not in str(exc):
                raise AssertionError(f"unexpected drift error: {exc}") from exc
        else:
            raise AssertionError("expected drifted ServicesMenu.strings to fail")
        missing_target.write_text(saved_tr, encoding="utf-8")

        # Negative test: unexpected extra .strings file.
        extra_file = app / "Contents/Resources/xx.lproj/InfoPlist.strings"
        extra_file.parent.mkdir(parents=True, exist_ok=True)
        extra_file.write_text('"k" = "v";\n', encoding="utf-8")
        try:
            check_lproj_files(app, rendered)
        except ValueError as exc:
            if "unexpected extra localized strings" not in str(exc):
                raise AssertionError(f"unexpected extra-file error: {exc}") from exc
        else:
            raise AssertionError("expected unexpected extra .strings file to fail")
        extra_file.unlink()
        extra_file.parent.rmdir()

        # Negative test: symlink target refused by both check and write.
        real_file = Path(tmp) / "outside.strings"
        real_file.write_text(saved_tr, encoding="utf-8")
        missing_target.unlink()
        missing_target.symlink_to(real_file)
        for fn in (check_lproj_files, write_lproj_files):
            try:
                fn(app, rendered)
            except ValueError as exc:
                if "symlink" not in str(exc):
                    raise AssertionError(f"unexpected symlink error: {exc}") from exc
            else:
                raise AssertionError(f"expected {fn.__name__} to reject symlink")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Write all .lproj/*.strings files into --app.")
    parser.add_argument("--check", action="store_true", help="Validate all 35 locales and optional --app contents.")
    parser.add_argument("--self-test", action="store_true", help="Run escaping/round-trip/missing-file self-tests.")
    parser.add_argument("--l10n-dir", type=Path, default=REPO_ROOT / "l10n")
    parser.add_argument("--app", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.self_test:
        run_self_test()
        print("render-macos-lproj self-test OK")
        return 0

    if not args.write and not args.check:
        args.check = True

    rendered = render_all_lproj_files(args.l10n_dir)
    if args.write:
        if args.app is None:
            parser.error("--write requires --app <TotalDrop.app>")
        write_lproj_files(args.app, rendered)
        print(f"wrote {len(rendered)} localized .strings files into {args.app}")
    if args.check:
        if args.app is not None:
            check_lproj_files(args.app, rendered)
        print(
            f"macos .lproj strings OK: {len(_PARITY.CANONICAL_TAGS)} locales, "
            f"{len(rendered)} files verified against Info.plist & l10n/."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
