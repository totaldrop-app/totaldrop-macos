#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later

"""Verifier for assembled TotalDrop.app bundles and .dmg outputs on macOS.

Validates:
  - TotalDrop.app bundle structure (`Contents/Info.plist`, `PkgInfo`, `MacOS/TotalDropMac`,
    `Resources/AppIcon.icns`, `Resources/Localizable.xcstrings`,
    `Resources/apple-app-site-association`, `PlugIns/FinderShareExtension.appex`)
  - Info.plist keys (`CFBundleIdentifier`, `CFBundleShortVersionString`, strictly numeric
    `CFBundleVersion`, `CFBundleIconFile`, `LSMinimumSystemVersion`, `CFBundleURLTypes`)
  - AppIcon.icns header magic and all 7 required PNG sizes (16..1024)
  - Localizable.xcstrings 35-locale parity and localized `.lproj/*.strings`
    (`InfoPlist.strings` and `ServicesMenu.strings`) across app & extension
  - On macOS (`--check-native`): Mach-O architecture slices (`lipo -archs`),
    non-system dylib hygiene (`otool -L`), `plutil -lint` on all `.lproj/*.strings`,
    and strict ad-hoc/Developer ID `codesign --verify`
  - Optional `.dmg` + `SHA256SUMS` verification (`--dmg <path>`)
  - `--self-test` synthetic bundle validation for Linux static CI checks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
REQUIRED_ICNS_SLOTS: tuple[tuple[bytes, int], ...] = (
    (b"icp4", 16),
    (b"icp5", 32),
    (b"icp6", 64),
    (b"ic07", 128),
    (b"ic08", 256),
    (b"ic09", 512),
    (b"ic10", 1024),
)


def verify_icns(icns_path: Path) -> None:
    data = icns_path.read_bytes()
    if len(data) < 8 or data[:4] != b"icns":
        raise ValueError(f"{icns_path}: invalid icns magic")
    total_len = struct.unpack(">I", data[4:8])[0]
    if total_len != len(data):
        raise ValueError(f"{icns_path}: length mismatch ({total_len} != {len(data)})")
    pos = 8
    found: dict[bytes, tuple[int, int]] = {}
    while pos < len(data):
        ostype = data[pos : pos + 4]
        clen = struct.unpack(">I", data[pos + 4 : pos + 8])[0]
        if clen < 8 or pos + clen > len(data):
            raise ValueError(f"{icns_path}: invalid chunk length {clen}")
        payload = data[pos + 8 : pos + clen]
        if payload.startswith(PNG_SIGNATURE) and len(payload) >= 24:
            found[ostype] = struct.unpack(">II", payload[16:24])
        pos += clen
    for ostype, expected in REQUIRED_ICNS_SLOTS:
        if found.get(ostype) != (expected, expected):
            raise ValueError(
                f"{icns_path}: slot {ostype.decode('ascii')}={found.get(ostype)} != {(expected, expected)}"
            )


MACHO_MAGICS: set[bytes] = {
    b"\xcf\xfa\xed\xfe",  # MH_MAGIC_64 (little-endian)
    b"\xfe\xed\xfa\xcf",  # MH_CIGAM_64 (big-endian)
    b"\xca\xfe\xba\xbe",  # FAT_MAGIC
    b"\xbe\xba\xfe\xca",  # FAT_CIGAM
    b"\xca\xfe\xba\xbf",  # FAT_MAGIC_64
    b"\xbf\xba\xfe\xca",  # FAT_CIGAM_64
}


def verify_macho_magic(bin_path: Path, label: str) -> None:
    head = bin_path.read_bytes()[:4]
    if head not in MACHO_MAGICS:
        raise ValueError(f"{label} ({bin_path}) is not a Mach-O binary (magic={head!r})")


ALLOWED_DYLIB_PREFIXES: tuple[str, ...] = (
    "/System/Library/",
    "/usr/lib/",
    "@rpath/",
    "@executable_path/",
)


def is_allowed_dylib_path(dep: str) -> bool:
    if ".." in dep.split("/"):
        return False
    return any(dep.startswith(prefix) for prefix in ALLOWED_DYLIB_PREFIXES)


def verify_native_binary(
    bin_path: Path,
    label: str,
    expected_arch: str | None,
    require_extension_main: bool = False,
) -> None:
    file_out = subprocess.check_output(["file", str(bin_path)], text=True).strip()
    if "Mach-O" not in file_out or "executable" not in file_out or "shared library" in file_out:
        raise ValueError(f"{label} must be a Mach-O executable, got: {file_out!r}")

    lipo_out = subprocess.check_output(["lipo", "-archs", str(bin_path)], text=True).strip()
    archs = set(lipo_out.split())
    if expected_arch == "universal":
        if archs != {"arm64", "x86_64"}:
            raise ValueError(f"{label}: expected universal Mach-O (arm64 x86_64), got {lipo_out!r}")
    elif expected_arch:
        if expected_arch not in archs:
            raise ValueError(f"{label}: expected Mach-O arch {expected_arch!r}, got {lipo_out!r}")

    otool_out = subprocess.check_output(["otool", "-L", str(bin_path)], text=True)
    for dep in parse_otool_dependencies(otool_out):
        if not is_allowed_dylib_path(dep):
            raise ValueError(f"non-system dylib dependency leaked into {label}: {dep}")

    if require_extension_main:
        nm_out = subprocess.check_output(["nm", "-u", str(bin_path)], text=True)
        if "_NSExtensionMain" not in nm_out:
            raise ValueError(f"{label} does not reference _NSExtensionMain entry point")


DIRECT_APP_ALLOWED_ENTITLEMENTS: frozenset[str] = frozenset(
    {
        "com.apple.security.network.client",
        "com.apple.security.network.server",
    }
)

PROFILED_APP_ALLOWED_ENTITLEMENTS: frozenset[str] = DIRECT_APP_ALLOWED_ENTITLEMENTS | frozenset(
    {
        "com.apple.security.app-sandbox",
        "com.apple.security.files.user-selected.read-write",
        "com.apple.security.files.downloads.read-write",
        "com.apple.developer.associated-domains",
        "com.apple.security.application-groups",
    }
)

DIRECT_EXT_ALLOWED_ENTITLEMENTS: frozenset[str] = frozenset(
    {
        "com.apple.security.app-sandbox",
    }
)

PROFILED_EXT_ALLOWED_ENTITLEMENTS: frozenset[str] = DIRECT_EXT_ALLOWED_ENTITLEMENTS | frozenset(
    {
        "com.apple.security.application-groups",
    }
)

RESTRICTED_PROFILE_ENTITLEMENT_PREFIXES: tuple[str, ...] = (
    "com.apple.security.application-groups",
    "com.apple.developer.",
    "keychain-access-groups",
)


def verify_entitlements_profile_pairing(
    bundle_path: Path,
    entitlements: dict[str, object],
    label: str,
    allowed_unprofiled: frozenset[str] | None = None,
    allowed_profiled: frozenset[str] | None = None,
    required_true_entitlements: frozenset[str] = frozenset(),
) -> None:
    """Validate signed entitlements against an exact allowlist, required flags, and embedded provisioning profile."""
    for req_key in sorted(required_true_entitlements):
        if entitlements.get(req_key) is not True:
            raise ValueError(f"{label} missing required entitlement {req_key}=true")

    profile_path = bundle_path / "Contents" / "embedded.provisionprofile"
    has_profile = profile_path.is_file() and profile_path.stat().st_size > 0

    claimed_restricted = sorted(
        key
        for key in entitlements
        if any(key.startswith(prefix) for prefix in RESTRICTED_PROFILE_ENTITLEMENT_PREFIXES)
    )
    if claimed_restricted and not has_profile:
        raise ValueError(
            f"{label} claims profile-restricted entitlement(s) {claimed_restricted!r} "
            f"without non-empty {profile_path} (causes amfid SIGKILL on macOS)"
        )

    allowlist = allowed_profiled if has_profile else allowed_unprofiled
    if allowlist is not None:
        unexpected = sorted(key for key in entitlements if key not in allowlist)
        if unexpected:
            raise ValueError(
                f"{label} contains unexpected entitlement(s) {unexpected!r} "
                f"(allowed: {sorted(allowlist)!r}, has_profile={has_profile})"
            )


def read_codesign_entitlements(bundle_path: Path) -> dict[str, object]:
    proc = subprocess.run(
        ["codesign", "-d", "--entitlements", ":-", "--xml", str(bundle_path)],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        out = proc.stdout.decode("utf-8", errors="replace").strip()
        detail = err or out or f"exit {proc.returncode}"
        raise ValueError(f"codesign failed to read entitlements for {bundle_path}: {detail}")
    raw = proc.stdout.strip()
    if not raw or b"<plist" not in raw:
        return {}
    xml_start = raw.index(b"<?xml") if b"<?xml" in raw else raw.index(b"<plist")
    parsed = plistlib.loads(raw[xml_start:])
    return parsed if isinstance(parsed, dict) else {}


def verify_bundle(
    app_bundle: Path,
    expected_version: str,
    expected_build: str,
    expected_arch: str | None = None,
    check_native: bool = False,
    require_developer_id: bool = False,
) -> None:
    contents = app_bundle / "Contents"
    info_plist_path = contents / "Info.plist"
    exe_path = contents / "MacOS" / "TotalDropMac"
    pkg_info_path = contents / "PkgInfo"
    icns_path = contents / "Resources" / "AppIcon.icns"
    xcstrings_path = contents / "Resources" / "Localizable.xcstrings"
    aasa_path = contents / "Resources" / "apple-app-site-association"
    ext_root = contents / "PlugIns" / "FinderShareExtension.appex"
    ext_contents = ext_root / "Contents"
    ext_plist_path = ext_contents / "Info.plist"
    ext_exe_path = ext_contents / "MacOS" / "FinderShareExtension"

    for req in (
        info_plist_path,
        exe_path,
        pkg_info_path,
        icns_path,
        xcstrings_path,
        aasa_path,
        ext_plist_path,
        ext_exe_path,
    ):
        if not req.is_file() or req.stat().st_size == 0:
            raise ValueError(f"missing or empty bundle component: {req}")

    if pkg_info_path.read_text(encoding="utf-8").strip() != "APPL????":
        raise ValueError("PkgInfo must contain APPL????")

    plist = plistlib.loads(info_plist_path.read_bytes())
    if plist.get("CFBundleIdentifier") != "app.totaldrop.mac":
        raise ValueError(f"unexpected CFBundleIdentifier: {plist.get('CFBundleIdentifier')!r}")
    if plist.get("CFBundleExecutable") != "TotalDropMac":
        raise ValueError(f"unexpected CFBundleExecutable: {plist.get('CFBundleExecutable')!r}")
    if plist.get("CFBundleShortVersionString") != expected_version:
        raise ValueError(
            f"CFBundleShortVersionString {plist.get('CFBundleShortVersionString')!r} != {expected_version!r}"
        )
    bundle_ver = str(plist.get("CFBundleVersion", ""))
    if bundle_ver != expected_build or not bundle_ver.isdigit():
        raise ValueError(f"CFBundleVersion must be numeric {expected_build!r}, got {bundle_ver!r}")
    if plist.get("CFBundleIconFile") != "AppIcon":
        raise ValueError(f"CFBundleIconFile must be 'AppIcon', got {plist.get('CFBundleIconFile')!r}")
    if plist.get("LSMinimumSystemVersion") != "15.0":
        raise ValueError(f"LSMinimumSystemVersion must be '15.0', got {plist.get('LSMinimumSystemVersion')!r}")
    if plist.get("LSFileQuarantineEnabled") is not True:
        raise ValueError("Info.plist must set LSFileQuarantineEnabled=true for macOS Gatekeeper quarantine")
    if not str(plist.get("NSLocalNetworkUsageDescription", "")).strip():
        raise ValueError("Info.plist missing NSLocalNetworkUsageDescription for macOS 15 LAN P2P")

    doc_types = plist.get("CFBundleDocumentTypes") or []
    doc_utis = {u for dt in doc_types for u in dt.get("LSItemContentTypes", [])}
    if "public.item" not in doc_utis:
        raise ValueError("Info.plist missing CFBundleDocumentTypes public.item for Dock drops")

    services = plist.get("NSServices") or []
    service_msgs = {s.get("NSMessage") for s in services if isinstance(s, dict)}
    if not {"sendFilesFromService", "sendTextFromService"}.issubset(service_msgs):
        raise ValueError(f"Info.plist missing required NSServices handlers, found {service_msgs!r}")

    url_types = plist.get("CFBundleURLTypes") or []
    schemes = [s for ut in url_types for s in ut.get("CFBundleURLSchemes", [])]
    if "totaldrop" not in schemes:
        raise ValueError("Info.plist missing totaldrop:// URL scheme")

    ext_plist = plistlib.loads(ext_plist_path.read_bytes())
    if ext_plist.get("CFBundleIdentifier") != "app.totaldrop.mac.FinderShareExtension":
        raise ValueError(f"unexpected extension bundle ID: {ext_plist.get('CFBundleIdentifier')!r}")
    ext_exe_name = ext_plist.get("CFBundleExecutable")
    if ext_exe_name != "FinderShareExtension" or str(ext_exe_name).endswith(".dylib"):
        raise ValueError(
            f"extension CFBundleExecutable must be 'FinderShareExtension' (not a dylib), got {ext_exe_name!r}"
        )
    if ext_plist.get("CFBundlePackageType") != "XPC!":
        raise ValueError(f"unexpected extension CFBundlePackageType: {ext_plist.get('CFBundlePackageType')!r}")
    ext_exe_path = ext_contents / "MacOS" / str(ext_exe_name)
    if not ext_exe_path.is_file() or ext_exe_path.stat().st_size == 0:
        raise ValueError(f"missing or empty extension executable: {ext_exe_path}")
    if ext_plist.get("CFBundleShortVersionString") != expected_version:
        raise ValueError("extension CFBundleShortVersionString mismatch")
    if str(ext_plist.get("CFBundleVersion", "")) != expected_build:
        raise ValueError("extension CFBundleVersion mismatch")
    ns_ext = ext_plist.get("NSExtension") or {}
    if ns_ext.get("NSExtensionPointIdentifier") != "com.apple.share-services":
        raise ValueError("extension missing com.apple.share-services point identifier")
    if ns_ext.get("NSExtensionPrincipalClass") != "TotalDropShareViewController":
        raise ValueError(
            f"unexpected NSExtensionPrincipalClass: {ns_ext.get('NSExtensionPrincipalClass')!r}"
        )
    act_rule = (ns_ext.get("NSExtensionAttributes") or {}).get("NSExtensionActivationRule") or {}
    if act_rule.get("NSExtensionActivationSupportsText") is not True:
        raise ValueError("FinderShareExtension missing NSExtensionActivationSupportsText=true")

    verify_macho_magic(exe_path, "TotalDropMac")
    verify_macho_magic(ext_exe_path, "FinderShareExtension")
    verify_icns(icns_path)

    parity_script = Path(__file__).resolve().parent / "check-xcstrings-parity.py"
    parity_proc = subprocess.run(
        [sys.executable, str(parity_script), "--check", "--xcstrings", str(xcstrings_path)],
        capture_output=True,
        text=True,
    )
    if parity_proc.returncode != 0:
        detail = (parity_proc.stderr or parity_proc.stdout).strip()
        raise ValueError(f"Localizable.xcstrings failed full 35-locale parity check: {detail}")

    lproj_script = Path(__file__).resolve().parent / "render-macos-lproj.py"
    lproj_proc = subprocess.run(
        [sys.executable, str(lproj_script), "--check", "--app", str(app_bundle)],
        capture_output=True,
        text=True,
    )
    if lproj_proc.returncode != 0:
        detail = (lproj_proc.stderr or lproj_proc.stdout).strip()
        raise ValueError(f"localized .lproj/*.strings failed 35-locale check: {detail}")

    aasa = json.loads(aasa_path.read_text(encoding="utf-8"))
    app_ids = aasa.get("applinks", {}).get("details", [{}])[0].get("appIDs", [])
    if not any(aid.endswith(".app.totaldrop.mac") for aid in app_ids):
        raise ValueError("apple-app-site-association missing app.totaldrop.mac")

    if check_native:
        if shutil.which("plutil"):
            strings_files = sorted(
                [
                    *contents.glob("Resources/*.lproj/*.strings"),
                    *ext_contents.glob("Resources/*.lproj/*.strings"),
                ]
            )
            if not strings_files:
                raise ValueError("no localized .lproj/*.strings files found for plutil -lint")
            lint_proc = subprocess.run(
                ["plutil", "-lint", *(str(sf.resolve()) for sf in strings_files)],
                capture_output=True,
                text=True,
            )
            if lint_proc.returncode != 0:
                detail = (lint_proc.stderr or lint_proc.stdout).strip()
                raise ValueError(f"plutil -lint failed on localized .strings files: {detail}")

        verify_native_binary(exe_path, "TotalDropMac", expected_arch, require_extension_main=False)
        verify_native_binary(
            ext_exe_path,
            "FinderShareExtension",
            expected_arch,
            require_extension_main=True,
        )

        subprocess.run(
            ["codesign", "--verify", "--strict", "--verbose=2", str(ext_root)],
            check=True,
        )
        subprocess.run(
            ["codesign", "--verify", "--deep", "--strict", "--verbose=2", str(app_bundle)],
            check=True,
        )

        verify_entitlements_profile_pairing(
            app_bundle,
            read_codesign_entitlements(app_bundle),
            "TotalDrop.app",
            allowed_unprofiled=DIRECT_APP_ALLOWED_ENTITLEMENTS,
            allowed_profiled=PROFILED_APP_ALLOWED_ENTITLEMENTS,
        )
        verify_entitlements_profile_pairing(
            ext_root,
            read_codesign_entitlements(ext_root),
            "FinderShareExtension.appex",
            allowed_unprofiled=DIRECT_EXT_ALLOWED_ENTITLEMENTS,
            allowed_profiled=PROFILED_EXT_ALLOWED_ENTITLEMENTS,
            required_true_entitlements=frozenset({"com.apple.security.app-sandbox"}),
        )

        if require_developer_id:
            # `macos-release.yml` notarizes and staples the outer `.dmg` and `.pkg` installers
            # (never the raw `.app` bundle), so `.app` verifies Developer ID + Hardened Runtime here
            # while `spctl` and `xcrun stapler validate` run in `verify_dmg` / `verify_pkg`.
            verify_developer_id_codesign(ext_root, "FinderShareExtension.appex", require_runtime=True)
            verify_developer_id_codesign(app_bundle, "TotalDrop.app", require_runtime=True)


def verify_developer_id_codesign_output(
    output: str,
    label: str,
    *,
    require_runtime: bool = True,
) -> None:
    """Validate `codesign -dv --verbose=4` output for leaf Developer ID Application + Hardened Runtime."""
    authorities = [
        line.split("=", 1)[1].strip()
        for line in output.splitlines()
        if line.startswith("Authority=")
    ]
    if not authorities or not authorities[0].startswith("Developer ID Application:"):
        raise ValueError(
            f"{label}: expected leaf Developer ID Application signing authority, got {authorities!r}"
        )
    if require_runtime:
        has_runtime = False
        for line in output.splitlines():
            if not line.startswith("CodeDirectory "):
                continue
            match = re.search(r"\bflags=0x[0-9a-fA-F]+\(([^)]*)\)", line)
            if match:
                flags = {flag.strip() for flag in match.group(1).split(",") if flag.strip()}
                if "runtime" in flags:
                    has_runtime = True
                    break
        if not has_runtime:
            raise ValueError(f"{label}: missing Hardened Runtime flag (runtime) in CodeDirectory")


def verify_developer_id_pkgutil_output(output: str, label: str) -> None:
    """Validate `pkgutil --check-signature` output for Apple distribution status and leaf Developer ID Installer."""
    if "Status: signed by a developer certificate issued by Apple for distribution" not in output:
        raise ValueError(f"{label}: pkgutil missing Apple distribution signature status")
    if not re.search(r"(?m)^\s*1\.\s+Developer ID Installer:", output):
        raise ValueError(f"{label}: pkgutil missing leaf '1. Developer ID Installer:' authority")


DEVELOPER_ID_APP_REQUIREMENT = (
    "anchor apple generic "
    "and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ "
    "and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */"
)


def verify_developer_id_codesign(
    target: Path,
    label: str,
    *,
    require_runtime: bool = True,
) -> None:
    req_proc = subprocess.run(
        ["codesign", "--verify", "--strict", f"-R={DEVELOPER_ID_APP_REQUIREMENT}", str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    if req_proc.returncode != 0:
        detail = (req_proc.stderr or req_proc.stdout).strip() or f"exit {req_proc.returncode}"
        raise ValueError(
            f"{label}: failed Apple-anchored Developer ID Application requirement: {detail}"
        )
    proc = subprocess.run(
        ["codesign", "-dv", "--verbose=4", str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(f"{label}: codesign -dv failed (rc={proc.returncode}): {proc.stderr.strip()}")
    verify_developer_id_codesign_output(
        proc.stdout + "\n" + proc.stderr,
        label,
        require_runtime=require_runtime,
    )


def parse_otool_dependencies(otool_output: str) -> list[str]:
    """Extract dylib paths from single-arch or universal (fat) `otool -L` output."""
    deps: list[str] = []
    for raw_line in otool_output.splitlines():
        if not raw_line or not raw_line[0].isspace():
            # Header lines like `<path>:` or `<path> (architecture x86_64):` are unindented.
            continue
        dep = raw_line.strip().split(" ", 1)[0]
        if dep:
            deps.append(dep)
    return deps


def verify_sha256_entry(file_path: Path, sums_path: Path | None) -> None:
    if sums_path is None:
        return
    actual_sha = hashlib.sha256(file_path.read_bytes()).hexdigest()
    lines = sums_path.read_text(encoding="utf-8").splitlines()
    matched = False
    for line in lines:
        parts = line.strip().split()
        if len(parts) >= 2 and Path(parts[-1].lstrip("*")).name == file_path.name:
            if parts[0].lower() != actual_sha:
                raise ValueError(f"SHA256SUMS mismatch for {file_path.name}")
            matched = True
    if not matched:
        raise ValueError(f"SHA256SUMS missing entry for {file_path.name}")


def _hdiutil_verify_with_retry(
    dmg_path: Path,
    max_attempts: int = 5,
    base_delay: float = 1.5,
    runner=subprocess.run,
    sleeper=time.sleep,
) -> None:
    transient_markers = (
        "resource temporarily unavailable",
        "temporarily unavailable",
        "resource busy",
        "eagain",
        "ebusy",
    )
    last_detail = ""
    for attempt in range(1, max_attempts + 1):
        proc = runner(
            ["hdiutil", "verify", str(dmg_path)],
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return
        combined = "\n".join(p.strip() for p in (proc.stderr or "", proc.stdout or "") if p and p.strip())
        last_detail = combined or f"exit status {proc.returncode}"
        lowered = last_detail.lower()
        is_transient = any(marker in lowered for marker in transient_markers)
        if not is_transient or attempt == max_attempts:
            raise RuntimeError(
                f"hdiutil verify failed for {dmg_path} after {attempt} attempt(s) (rc={proc.returncode}): {last_detail}"
            )
        sleeper(base_delay * attempt)


def verify_dmg(
    dmg_path: Path,
    sums_path: Path | None,
    check_native: bool = False,
    require_developer_id: bool = False,
) -> None:
    if not dmg_path.is_file() or dmg_path.stat().st_size == 0:
        raise ValueError(f"missing or empty DMG: {dmg_path}")
    verify_sha256_entry(dmg_path, sums_path)
    if check_native and shutil.which("hdiutil"):
        _hdiutil_verify_with_retry(dmg_path)
    if require_developer_id:
        subprocess.run(
            ["codesign", "--verify", "--strict", "--verbose=2", str(dmg_path)],
            check=True,
        )
        verify_developer_id_codesign(dmg_path, dmg_path.name, require_runtime=False)
        subprocess.run(
            [
                "spctl",
                "--assess",
                "--type",
                "open",
                "--context",
                "context:primary-signature",
                "--verbose=4",
                str(dmg_path),
            ],
            check=True,
        )
        subprocess.run(["xcrun", "stapler", "validate", str(dmg_path)], check=True)


def _parse_safe_xml(xml_text: str, label: str) -> ET.Element:
    upper = xml_text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValueError(f"{label}: XML must not contain DOCTYPE or ENTITY declarations")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f"{label}: invalid XML ({exc})") from exc
    for elem in root.iter():
        if "{" in elem.tag or "}" in elem.tag:
            raise ValueError(f"{label}: XML namespaces are forbidden ({elem.tag!r})")
    return root


def _parse_macos_version_tuple(raw: str) -> tuple[int, int]:
    parts = raw.strip().split(".")
    if not parts or not all(part.isdigit() for part in parts):
        raise ValueError(f"invalid macOS version string: {raw!r}")
    major = int(parts[0])
    minor = int(parts[1]) if len(parts) > 1 else 0
    return (major, minor)


def verify_pkg_distribution_xml(
    xml_text: str,
    expected_arch: str | None = None,
    min_major: int = 15,
) -> None:
    root = _parse_safe_xml(xml_text, "Distribution")
    if root.tag != "installer-gui-script":
        raise ValueError(f"Distribution: unexpected root tag {root.tag!r}")

    if root.findall(".//script"):
        raise ValueError("Distribution: embedded <script> blocks are forbidden")

    options_elems = root.findall("options")
    if len(options_elems) != 1:
        raise ValueError(f"Distribution: expected exactly one <options> element, found {len(options_elems)}")
    options = options_elems[0]
    if options.attrib.get("require-scripts") != "false":
        raise ValueError(
            f"Distribution: <options require-scripts> must be 'false', got {options.attrib.get('require-scripts')!r}"
        )
    if options.attrib.get("customize") != "never":
        raise ValueError(
            f"Distribution: <options customize> must be 'never', got {options.attrib.get('customize')!r}"
        )

    host_archs_raw = options.attrib.get("hostArchitectures", "")
    host_archs = {a.strip() for a in host_archs_raw.split(",") if a.strip()}
    if not host_archs:
        raise ValueError("Distribution: <options hostArchitectures> must not be empty")
    if expected_arch == "universal":
        if host_archs != {"arm64", "x86_64"}:
            raise ValueError(
                f"Distribution: expected hostArchitectures arm64,x86_64 for universal, got {sorted(host_archs)}"
            )
    elif expected_arch in ("arm64", "x86_64"):
        if host_archs != {expected_arch}:
            raise ValueError(
                f"Distribution: expected hostArchitectures {expected_arch!r}, got {sorted(host_archs)}"
            )

    os_versions = root.findall("./volume-check/allowed-os-versions/os-version")
    if not os_versions:
        raise ValueError("Distribution: missing <volume-check>/<allowed-os-versions>/<os-version>")
    for elem in os_versions:
        min_attr = elem.attrib.get("min")
        if not min_attr:
            raise ValueError("Distribution: <os-version> missing min attribute")
        ver = _parse_macos_version_tuple(min_attr)
        if ver < (min_major, 0):
            raise ValueError(f"Distribution: <os-version min={min_attr!r}> is below {min_major}.0")


def verify_pkg_component_package_info(xml_text: str) -> None:
    root = _parse_safe_xml(xml_text, "PackageInfo")
    if root.tag != "pkg-info":
        raise ValueError(f"PackageInfo: unexpected root tag {root.tag!r}")
    if root.attrib.get("relocatable") == "true":
        raise ValueError("PackageInfo: pkg-info relocatable='true' is forbidden")
    for relocate_elem in root.findall(".//relocate"):
        # Apple pkgbuild emits an empty <relocate/> element when BundleIsRelocatable=false;
        # reject any child element (e.g. <bundle id="..."/>), attribute, or text content.
        if list(relocate_elem) or relocate_elem.attrib or (relocate_elem.text or "").strip():
            raise ValueError("PackageInfo: bundle relocation (<relocate>) must be disabled")
    if root.findall(".//scripts"):
        raise ValueError("PackageInfo: installer <scripts> are forbidden")


def _validate_xar_toc_entry(pkg_path: Path, entry: str) -> None:
    if not entry or entry.startswith("/") or entry.startswith("-") or "\\" in entry or "\x00" in entry:
        raise ValueError(f"{pkg_path}: unsafe XAR TOC path: {entry!r}")
    segments = entry.split("/")
    if any(seg in (".", "..") for seg in segments):
        raise ValueError(f"{pkg_path}: unsafe XAR TOC path segment: {entry!r}")


def verify_pkg(
    pkg_path: Path,
    sums_path: Path | None,
    check_native: bool = False,
    expected_arch: str | None = None,
    require_developer_id: bool = False,
) -> None:
    if not pkg_path.is_file() or pkg_path.stat().st_size < 4:
        raise ValueError(f"missing or empty PKG: {pkg_path}")
    header = pkg_path.read_bytes()[:4]
    if header != b"xar!":
        raise ValueError(f"{pkg_path}: invalid macOS flat .pkg magic {header!r} (expected b'xar!')")
    verify_sha256_entry(pkg_path, sums_path)
    if check_native and shutil.which("xar"):
        toc = subprocess.check_output(["xar", "-tf", str(pkg_path)], text=True).splitlines()
        for entry in toc:
            _validate_xar_toc_entry(pkg_path, entry)
        if "Distribution" not in toc:
            raise ValueError(f"{pkg_path}: XAR archive missing Distribution manifest (entries={toc!r})")
        if not any(entry.endswith(".pkg") or ".pkg/" in entry for entry in toc):
            raise ValueError(f"{pkg_path}: XAR archive missing component package payload")
        if any("scripts" in [p.lower() for p in entry.split("/")] for entry in toc):
            raise ValueError(f"{pkg_path}: XAR archive must not contain installer Scripts payload")

        pkg_info_entries = [entry for entry in toc if entry.endswith("/PackageInfo") or entry == "PackageInfo"]
        if not pkg_info_entries:
            raise ValueError(f"{pkg_path}: XAR archive missing component PackageInfo manifest")

        abs_pkg = pkg_path.resolve()
        with tempfile.TemporaryDirectory() as xar_tmp:
            extract_dir = Path(xar_tmp).resolve()
            # Apple's xar_extract_tofile() does not mkdir -p parent directories when
            # extracting nested entries without also extracting their parent directory entries.
            for entry in pkg_info_entries:
                parent = (extract_dir / entry).parent.resolve()
                if not parent.is_relative_to(extract_dir):
                    raise ValueError(f"{pkg_path}: XAR entry parent escapes extract dir: {entry!r}")
                parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                ["xar", "-xf", str(abs_pkg), "Distribution", *pkg_info_entries],
                cwd=extract_dir,
                check=True,
            )
            dist_path = extract_dir / "Distribution"
            if dist_path.is_symlink() or not dist_path.is_file() or not dist_path.resolve().is_relative_to(extract_dir):
                raise ValueError(f"{pkg_path}: extracted Distribution is not a confined regular file")
            verify_pkg_distribution_xml(
                dist_path.read_text(encoding="utf-8"),
                expected_arch=expected_arch,
            )
            for entry in pkg_info_entries:
                info_path = extract_dir / entry
                if info_path.is_symlink() or not info_path.is_file() or not info_path.resolve().is_relative_to(extract_dir):
                    raise ValueError(f"{pkg_path}: extracted {entry} is not a confined regular file")
                verify_pkg_component_package_info(info_path.read_text(encoding="utf-8"))
    if require_developer_id:
        sig_out = subprocess.check_output(
            ["pkgutil", "--check-signature", str(pkg_path)],
            text=True,
        )
        verify_developer_id_pkgutil_output(sig_out, pkg_path.name)
        subprocess.run(
            ["spctl", "--assess", "--type", "install", "--verbose=4", str(pkg_path)],
            check=True,
        )
        subprocess.run(["xcrun", "stapler", "validate", str(pkg_path)], check=True)


def run_self_test() -> None:
    repo = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        app = tmp_path / "TotalDrop.app"
        (app / "Contents" / "MacOS").mkdir(parents=True)
        (app / "Contents" / "Resources").mkdir(parents=True)
        ext_root = app / "Contents" / "PlugIns" / "FinderShareExtension.appex"
        ext_macos_dir = ext_root / "Contents" / "MacOS"
        ext_macos_dir.mkdir(parents=True)
        (app / "Contents" / "MacOS" / "TotalDropMac").write_bytes(b"\xcf\xfa\xed\xfe\x00" * 16)
        ext_bin = ext_macos_dir / "FinderShareExtension"
        ext_bin.write_bytes(b"\xcf\xfa\xed\xfe\x00" * 16)
        (app / "Contents" / "PkgInfo").write_text("APPL????\n", encoding="utf-8")

        for src, dst in (
            ("target-arm64/Info.plist", app / "Contents" / "Info.plist"),
            (
                "target-arm64/FinderShareExtension-Info.plist",
                ext_root / "Contents" / "Info.plist",
            ),
        ):
            raw = (repo / src).read_text(encoding="utf-8")
            dst.write_text(
                raw.replace("@VERSION@", "0.3.0-beta.6").replace("@BUILD_NUMBER@", "6"),
                encoding="utf-8",
            )

        shutil.copyfile(
            repo / "ui-swiftui-macos/Resources/AppIcon.icns",
            app / "Contents" / "Resources" / "AppIcon.icns",
        )
        shutil.copyfile(
            repo / "ui-swiftui-macos/Resources/Localizable.xcstrings",
            app / "Contents" / "Resources" / "Localizable.xcstrings",
        )
        shutil.copyfile(
            repo / "ui-swiftui-macos/apple-app-site-association",
            app / "Contents" / "Resources" / "apple-app-site-association",
        )
        lproj_script = Path(__file__).resolve().parent / "render-macos-lproj.py"
        subprocess.run(
            [sys.executable, str(lproj_script), "--write", "--app", str(app)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        verify_bundle(app, "0.3.0-beta.6", "6", check_native=False)

        # Negative test: missing localized ServicesMenu.strings must be rejected.
        tr_services = app / "Contents" / "Resources" / "tr.lproj" / "ServicesMenu.strings"
        tr_services_backup = tr_services.read_text(encoding="utf-8")
        tr_services.unlink()
        try:
            verify_bundle(app, "0.3.0-beta.6", "6", check_native=False)
        except ValueError as exc:
            if "localized .lproj/*.strings" not in str(exc):
                raise AssertionError(f"unexpected missing-lproj error: {exc}") from exc
        else:
            raise AssertionError("expected missing tr.lproj/ServicesMenu.strings to fail")
        tr_services.write_text(tr_services_backup, encoding="utf-8")

        # Entitlement / provisioning-profile pairing self-tests:
        # 1. Direct Developer ID entitlements need no embedded.provisionprofile.
        direct_app_ent = plistlib.loads((repo / "target-arm64/entitlements-direct.plist").read_bytes())
        direct_ext_ent = plistlib.loads(
            (repo / "target-arm64/FinderShareExtension-entitlements.plist").read_bytes()
        )
        verify_entitlements_profile_pairing(
            app,
            direct_app_ent,
            "TotalDrop.app",
            allowed_unprofiled=DIRECT_APP_ALLOWED_ENTITLEMENTS,
            allowed_profiled=PROFILED_APP_ALLOWED_ENTITLEMENTS,
        )
        verify_entitlements_profile_pairing(
            ext_root,
            direct_ext_ent,
            "FinderShareExtension.appex",
            allowed_unprofiled=DIRECT_EXT_ALLOWED_ENTITLEMENTS,
            allowed_profiled=PROFILED_EXT_ALLOWED_ENTITLEMENTS,
            required_true_entitlements=frozenset({"com.apple.security.app-sandbox"}),
        )

        # 1b. Extension without app-sandbox=true MUST fail.
        try:
            verify_entitlements_profile_pairing(
                ext_root,
                {},
                "FinderShareExtension.appex",
                allowed_unprofiled=DIRECT_EXT_ALLOWED_ENTITLEMENTS,
                allowed_profiled=PROFILED_EXT_ALLOWED_ENTITLEMENTS,
                required_true_entitlements=frozenset({"com.apple.security.app-sandbox"}),
            )
        except ValueError:
            pass
        else:
            raise AssertionError("expected FinderShareExtension without app-sandbox=true to fail")

        # 1c. Unexpected com.apple.developer.* entitlement MUST fail even without matching legacy prefixes.
        try:
            verify_entitlements_profile_pairing(
                app,
                {"com.apple.developer.icloud-services": ["CloudKit"]},
                "TotalDrop.app",
                allowed_unprofiled=DIRECT_APP_ALLOWED_ENTITLEMENTS,
                allowed_profiled=PROFILED_APP_ALLOWED_ENTITLEMENTS,
            )
        except ValueError:
            pass
        else:
            raise AssertionError("expected unprofiled com.apple.developer.icloud-services to fail")

        # 1d. Non-zero codesign exit MUST raise instead of silently returning {}.
        import os

        fake_bin = Path(tmp) / "fake-bin"
        fake_bin.mkdir()
        fake_codesign = fake_bin / "codesign"
        fake_codesign.write_text("#!/bin/sh\necho 'synthetic codesign error' >&2\nexit 1\n", encoding="utf-8")
        fake_codesign.chmod(0o755)
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = f"{fake_bin}:{old_path}"
        try:
            try:
                read_codesign_entitlements(app)
            except ValueError as exc:
                if "synthetic codesign error" not in str(exc):
                    raise AssertionError(f"unexpected codesign error message: {exc}") from exc
            else:
                raise AssertionError("expected non-zero codesign exit to raise ValueError")
        finally:
            os.environ["PATH"] = old_path

        # 2. Opt-in App Group entitlements WITHOUT Contents/embedded.provisionprofile MUST fail.
        sandbox_app_ent = plistlib.loads((repo / "target-arm64/entitlements.plist").read_bytes())
        sandbox_ext_ent = plistlib.loads(
            (repo / "target-arm64/FinderShareExtension.entitlements.plist").read_bytes()
        )
        for target_bundle, ent_dict, label, allow_u, allow_p, req in (
            (
                app,
                sandbox_app_ent,
                "TotalDrop.app",
                DIRECT_APP_ALLOWED_ENTITLEMENTS,
                PROFILED_APP_ALLOWED_ENTITLEMENTS,
                frozenset(),
            ),
            (
                ext_root,
                sandbox_ext_ent,
                "FinderShareExtension.appex",
                DIRECT_EXT_ALLOWED_ENTITLEMENTS,
                PROFILED_EXT_ALLOWED_ENTITLEMENTS,
                frozenset({"com.apple.security.app-sandbox"}),
            ),
        ):
            try:
                verify_entitlements_profile_pairing(
                    target_bundle,
                    ent_dict,
                    label,
                    allowed_unprofiled=allow_u,
                    allowed_profiled=allow_p,
                    required_true_entitlements=req,
                )
            except ValueError:
                pass
            else:
                raise AssertionError(
                    f"expected {label} with application-groups and no embedded.provisionprofile to fail"
                )
            profile_file = target_bundle / "Contents" / "embedded.provisionprofile"
            profile_file.write_bytes(b"synthetic-profile-bytes")
            verify_entitlements_profile_pairing(
                target_bundle,
                ent_dict,
                label,
                allowed_unprofiled=allow_u,
                allowed_profiled=allow_p,
                required_true_entitlements=req,
            )
            profile_file.unlink()

        # Negative test: empty extension MacOS directory must be rejected.
        ext_bin.unlink()
        try:
            verify_bundle(app, "0.3.0-beta.6", "6", check_native=False)
        except ValueError:
            pass
        else:
            raise AssertionError("expected missing FinderShareExtension executable to fail")
        ext_bin.write_bytes(b"\xcf\xfa\xed\xfe\x00" * 16)

        # Negative test: dylib declared as extension CFBundleExecutable must be rejected.
        ext_plist_file = ext_root / "Contents" / "Info.plist"
        orig_ext_plist = ext_plist_file.read_text(encoding="utf-8")
        ext_plist_file.write_text(
            orig_ext_plist.replace(
                "<string>FinderShareExtension</string>",
                "<string>libFinderShareExtension.dylib</string>",
                1,
            ),
            encoding="utf-8",
        )
        try:
            verify_bundle(app, "0.3.0-beta.6", "6", check_native=False)
        except ValueError:
            pass
        else:
            raise AssertionError("expected dylib extension CFBundleExecutable to fail")
        ext_plist_file.write_text(orig_ext_plist, encoding="utf-8")

        # Positive & negative tests for flat XAR .pkg header and SHA256SUMS.
        valid_pkg = tmp_path / "TotalDrop-0.3.0-beta.6-arm64.pkg"
        valid_pkg.write_bytes(b"xar!\x00\x1c\x00\x01" + b"\x00" * 32)
        sums = tmp_path / "SHA256SUMS"
        sums.write_text(
            f"{hashlib.sha256(valid_pkg.read_bytes()).hexdigest()}  {valid_pkg.name}\n",
            encoding="utf-8",
        )
        verify_pkg(valid_pkg, sums, check_native=False)

        fake_gzip_pkg = tmp_path / "fake.pkg"
        fake_gzip_pkg.write_bytes(b"\x1f\x8b\x08\x00" + b"\x00" * 16)
        try:
            verify_pkg(fake_gzip_pkg, None, check_native=False)
        except ValueError:
            pass
        else:
            raise AssertionError("expected gzip archive masquerading as .pkg to fail")

        # Negative test: non-numeric CFBundleVersion must be rejected.
        bad_plist = app / "Contents" / "Info.plist"
        bad_plist.write_text(
            bad_plist.read_text(encoding="utf-8").replace("<string>6</string>", "<string>0.3.0-beta.6</string>"),
            encoding="utf-8",
        )
        try:
            verify_bundle(app, "0.3.0-beta.6", "6", check_native=False)
        except ValueError:
            pass
        else:
            raise AssertionError("expected non-numeric CFBundleVersion to fail")

        # Regression test: multi-architecture (fat) `otool -L` output contains unindented slice headers.
        fat_otool = (
            "dist/universal/TotalDrop.app/Contents/MacOS/TotalDropMac (architecture arm64):\n"
            "\t/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit (compatibility version 45.0.0)\n"
            "\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n"
            "dist/universal/TotalDrop.app/Contents/MacOS/TotalDropMac (architecture x86_64):\n"
            "\t/System/Library/Frameworks/Security.framework/Versions/A/Security (compatibility version 1.0.0)\n"
        )
        parsed = parse_otool_dependencies(fat_otool)
        assert parsed == [
            "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
            "/usr/lib/libSystem.B.dylib",
            "/System/Library/Frameworks/Security.framework/Versions/A/Security",
        ], f"unexpected parsed otool deps: {parsed!r}"

        # Regression test: dylib paths with '..' segments must be rejected even under allowed prefixes.
        for good_dep in (
            "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
            "/usr/lib/libSystem.B.dylib",
            "@rpath/TotalDrop.dylib",
            "@executable_path/TotalDropHelper",
        ):
            assert is_allowed_dylib_path(good_dep), f"expected allowed dylib {good_dep}"
        for bad_dep in (
            "@executable_path/../Frameworks/Helper.dylib",
            "@rpath/../../../opt/homebrew/lib/libssl.3.dylib",
            "/usr/lib/../../tmp/libevil.dylib",
            "/System/Library/../../evil.dylib",
            "/opt/homebrew/lib/libssl.3.dylib",
        ):
            assert not is_allowed_dylib_path(bad_dep), f"expected rejection for {bad_dep}"

        # Regression tests: Distribution XML and component PackageInfo verification.
        valid_dist_arm64 = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<installer-gui-script minSpecVersion="2">'
            '<options customize="never" require-scripts="false" hostArchitectures="arm64"/>'
            '<volume-check><allowed-os-versions><os-version min="15.0"/></allowed-os-versions></volume-check>'
            "</installer-gui-script>"
        )
        verify_pkg_distribution_xml(valid_dist_arm64, expected_arch="arm64")
        verify_pkg_distribution_xml(
            valid_dist_arm64.replace('hostArchitectures="arm64"', 'hostArchitectures="arm64,x86_64"'),
            expected_arch="universal",
        )
        for bad_label, bad_xml, arch in (
            (
                "old min OS",
                valid_dist_arm64.replace('min="15.0"', 'min="14.0"'),
                "arm64",
            ),
            (
                "require-scripts true",
                valid_dist_arm64.replace('require-scripts="false"', 'require-scripts="true"'),
                "arm64",
            ),
            (
                "embedded script",
                valid_dist_arm64.replace("</installer-gui-script>", "<script>alert()</script></installer-gui-script>"),
                "arm64",
            ),
            (
                "arch mismatch",
                valid_dist_arm64,
                "x86_64",
            ),
            (
                "doctype rejected",
                '<!DOCTYPE x><installer-gui-script/>',
                "arm64",
            ),
            (
                "duplicate options",
                valid_dist_arm64.replace(
                    "</installer-gui-script>",
                    '<options customize="always" require-scripts="true" hostArchitectures="arm64"/></installer-gui-script>',
                ),
                "arm64",
            ),
            (
                "namespaced script",
                valid_dist_arm64.replace(
                    "</installer-gui-script>",
                    '<script xmlns="http://example.invalid">alert()</script></installer-gui-script>',
                ),
                "arm64",
            ),
        ):
            try:
                verify_pkg_distribution_xml(bad_xml, expected_arch=arch)
            except ValueError:
                pass
            else:
                raise AssertionError(f"expected Distribution XML rejection for {bad_label}")

        for valid_pkg_info in (
            '<pkg-info identifier="app.totaldrop.mac.pkg"><bundle-version/></pkg-info>',
            '<pkg-info identifier="app.totaldrop.mac.pkg" relocatable="false"><bundle-version/><relocate/></pkg-info>',
            '<pkg-info identifier="app.totaldrop.mac.pkg"><bundle-version/><relocate>\n  </relocate></pkg-info>',
        ):
            verify_pkg_component_package_info(valid_pkg_info)
        for bad_label, bad_info in (
            ("relocate", '<pkg-info><relocate><bundle id="app.totaldrop.mac"/></relocate></pkg-info>'),
            ("nested appex relocate", '<pkg-info><relocate><bundle id="app.totaldrop.mac.FinderShareExtension"/></relocate></pkg-info>'),
            ("relocatable attr", '<pkg-info relocatable="true"><relocate/></pkg-info>'),
            ("relocate attr", '<pkg-info><relocate enabled="true"/></pkg-info>'),
            ("relocate text", '<pkg-info><relocate>true</relocate></pkg-info>'),
            ("scripts", '<pkg-info><scripts><postinstall file="./postinstall"/></scripts></pkg-info>'),
            ("wrong root", "<other/>"),
            ("namespaced relocate", '<pkg-info><relocate xmlns="http://example.invalid"/></pkg-info>'),
        ):
            try:
                verify_pkg_component_package_info(bad_info)
            except ValueError:
                pass
            else:
                raise AssertionError(f"expected PackageInfo rejection for {bad_label}")

        # Regression tests with a mock `xar` binary verifying parent-dir creation before
        # extraction, option-injection rejection, nested Scripts rejection, and missing PackageInfo.
        import os

        fake_xar_dir = tmp_path / "fake_xar_bin"
        fake_xar_dir.mkdir()
        fake_xar = fake_xar_dir / "xar"
        fake_xar.write_text(
            "#!/usr/bin/env python3\n"
            "import os, pathlib, sys\n"
            "mode = sys.argv[1]\n"
            "if mode == '-tf':\n"
            "    print(os.environ['FAKE_XAR_TOC'], end='')\n"
            "elif mode == '-xf':\n"
            "    for name in sys.argv[3:]:\n"
            "        p = pathlib.Path(name)\n"
            "        if not p.parent.is_dir():\n"
            "            raise SystemExit(f'ENOENT parent missing for {name}')\n"
            "        if name == 'Distribution':\n"
            "            p.write_text(os.environ['FAKE_XAR_DIST'], encoding='utf-8')\n"
            "        else:\n"
            "            p.write_text(os.environ['FAKE_XAR_PKGINFO'], encoding='utf-8')\n"
            "else:\n"
            "    raise SystemExit(f'unexpected xar mode {mode}')\n",
            encoding="utf-8",
        )
        fake_xar.chmod(0o755)
        old_path = os.environ.get("PATH", "")
        try:
            os.environ["PATH"] = f"{fake_xar_dir}:{old_path}"
            os.environ["FAKE_XAR_DIST"] = valid_dist_arm64
            os.environ["FAKE_XAR_PKGINFO"] = valid_pkg_info
            os.environ["FAKE_XAR_TOC"] = (
                "Distribution\nTotalDrop-component.pkg\nTotalDrop-component.pkg/PackageInfo\n"
            )
            verify_pkg(valid_pkg, sums, check_native=True, expected_arch="arm64")

            for bad_label, bad_toc in (
                ("missing PackageInfo", "Distribution\nTotalDrop-component.pkg\n"),
                (
                    "nested lowercase scripts",
                    "Distribution\nTotalDrop-component.pkg\nTotalDrop-component.pkg/PackageInfo\nTotalDrop-component.pkg/scripts/postinstall\n",
                ),
                (
                    "leading dash option injection",
                    "Distribution\nTotalDrop-component.pkg\n-C/PackageInfo\n",
                ),
            ):
                os.environ["FAKE_XAR_TOC"] = bad_toc
                try:
                    verify_pkg(valid_pkg, sums, check_native=True, expected_arch="arm64")
                except ValueError:
                    pass
                else:
                    raise AssertionError(f"expected native verify_pkg rejection for {bad_label}")
        finally:
            os.environ["PATH"] = old_path
            for k in ("FAKE_XAR_TOC", "FAKE_XAR_DIST", "FAKE_XAR_PKGINFO"):
                os.environ.pop(k, None)
        # Positive & negative tests for Developer ID Application + Hardened Runtime parsing.
        valid_dev_id = (
            "Executable=/tmp/TotalDrop.app/Contents/MacOS/TotalDropMac\n"
            "CodeDirectory v=20500 size=1024 flags=0x10000(runtime) hashes=24+7 location=embedded\n"
            "Authority=Developer ID Application: Example Org (TEAMID1234)\n"
            "Authority=Developer ID Certification Authority\n"
            "Authority=Apple Root CA\n"
        )
        verify_developer_id_codesign_output(valid_dev_id, "TotalDrop.app", require_runtime=True)

        multi_flag_dev_id = valid_dev_id.replace(
            "flags=0x10000(runtime)",
            "flags=0x10200(runtime,library-validation)",
        )
        verify_developer_id_codesign_output(multi_flag_dev_id, "TotalDrop.app", require_runtime=True)

        non_leaf_dev_id = (
            "Executable=/tmp/TotalDrop.app/Contents/MacOS/TotalDropMac\n"
            "CodeDirectory v=20500 size=1024 flags=0x10000(runtime) hashes=24+7 location=embedded\n"
            "Authority=Apple Development: Someone (TEAMID1234)\n"
            "Authority=Developer ID Application: Example Org (TEAMID1234)\n"
            "Authority=Apple Root CA\n"
        )
        for bad_label, bad_out in (
            ("non-leaf Developer ID Application", non_leaf_dev_id),
            (
                "Developer ID Installer",
                valid_dev_id.replace("Developer ID Application:", "Developer ID Installer:"),
            ),
            (
                "Apple Development",
                valid_dev_id.replace("Developer ID Application:", "Apple Development:"),
            ),
        ):
            try:
                verify_developer_id_codesign_output(bad_out, "TotalDrop.app", require_runtime=True)
            except ValueError:
                pass
            else:
                raise AssertionError(f"expected {bad_label} output to fail")

        no_runtime = valid_dev_id.replace("flags=0x10000(runtime)", "flags=0x0(none)")
        verify_developer_id_codesign_output(no_runtime, "TotalDrop.dmg", require_runtime=False)
        try:
            verify_developer_id_codesign_output(no_runtime, "TotalDrop.app", require_runtime=True)
        except ValueError:
            pass
        else:
            raise AssertionError("expected missing (runtime) flag to fail when require_runtime=True")

        adhoc_output = (
            "Executable=/tmp/TotalDrop.app/Contents/MacOS/TotalDropMac\n"
            "CodeDirectory v=20400 size=512 flags=0x2(adhoc) hashes=10+3 location=embedded\n"
            "Signature=adhoc\n"
        )
        try:
            verify_developer_id_codesign_output(adhoc_output, "TotalDrop.app", require_runtime=True)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ad-hoc signature without Developer ID Application to fail")

        # Positive & negative tests for pkgutil --check-signature parsing.
        valid_pkgutil = (
            "Package \"TotalDrop-0.3.0-beta.6-arm64.pkg\":\n"
            "   Status: signed by a developer certificate issued by Apple for distribution\n"
            "   Certificate Chain:\n"
            "    1. Developer ID Installer: Example Org (TEAMID1234)\n"
            "    2. Developer ID Certification Authority\n"
            "    3. Apple Root CA\n"
        )
        verify_developer_id_pkgutil_output(valid_pkgutil, valid_pkg.name)
        for bad_pkgutil_label, bad_pkgutil_out in (
            ("missing distribution status", valid_pkgutil.replace("for distribution", "for development")),
            (
                "non-leaf installer cert",
                valid_pkgutil.replace(
                    "    1. Developer ID Installer: Example Org (TEAMID1234)\n",
                    "    1. Evil Cert (Developer ID Installer: Fake)\n    2. Developer ID Installer: Example Org\n",
                ),
            ),
        ):
            try:
                verify_developer_id_pkgutil_output(bad_pkgutil_out, valid_pkg.name)
            except ValueError:
                pass
            else:
                raise AssertionError(f"expected pkgutil output with {bad_pkgutil_label} to fail")

        # Exercise verify_dmg and verify_pkg require_developer_id=True paths using synthetic PATH shims.
        shim_dir = tmp_path / "devid-shims"
        shim_dir.mkdir()
        valid_dmg = tmp_path / "TotalDrop-0.3.0-beta.6-arm64.dmg"
        valid_dmg.write_bytes(b"synthetic-dmg-bytes")
        dmg_sums = tmp_path / "SHA256SUMS.dmg"
        dmg_sums.write_text(
            f"{hashlib.sha256(valid_dmg.read_bytes()).hexdigest()}  {valid_dmg.name}\n",
            encoding="utf-8",
        )
        req_marker = tmp_path / "req-checked"
        shim_scripts = {
            "codesign": (
                "#!/bin/sh\n"
                "if [ \"$1\" = \"-dv\" ]; then\n"
                "  printf 'Authority=Developer ID Application: Example Org (TEAMID1234)\\n' >&2\n"
                "elif [ \"$1\" = \"--verify\" ] && [ \"$3\" = \"-R=" + DEVELOPER_ID_APP_REQUIREMENT + "\" ]; then\n"
                "  if [ \"${FAIL_CODESIGN_REQ:-0}\" = \"1\" ]; then\n"
                "    printf 'test failed to satisfy code requirement(s)\\n' >&2\n"
                "    exit 3\n"
                "  fi\n"
                f"  : > '{req_marker}'\n"
                "fi\n"
                "exit 0\n"
            ),
            "spctl": "#!/bin/sh\nexit 0\n",
            "xcrun": "#!/bin/sh\nexit 0\n",
            "hdiutil": "#!/bin/sh\nexit 0\n",
            "xar": (
                "#!/usr/bin/env python3\n"
                "import pathlib, sys\n"
                "mode = sys.argv[1]\n"
                "if mode == '-tf':\n"
                "    print('Distribution\\nTotalDrop-component.pkg\\nTotalDrop-component.pkg/PackageInfo')\n"
                "elif mode == '-xf':\n"
                "    for name in sys.argv[3:]:\n"
                "        p = pathlib.Path(name)\n"
                "        p.parent.mkdir(parents=True, exist_ok=True)\n"
                "        if name == 'Distribution':\n"
                "            p.write_text(" + repr(valid_dist_arm64) + ", encoding='utf-8')\n"
                "        else:\n"
                "            p.write_text(" + repr(valid_pkg_info) + ", encoding='utf-8')\n"
                "else:\n"
                "    raise SystemExit(f'unexpected xar mode {mode}')\n"
            ),
            "pkgutil": (
                "#!/bin/sh\n"
                "printf '   Status: signed by a developer certificate issued by Apple for distribution\\n'\n"
                "printf '    1. Developer ID Installer: Example Org (TEAMID1234)\\n'\n"
                "exit 0\n"
            ),
        }
        for name, body in shim_scripts.items():
            shim = shim_dir / name
            shim.write_text(body, encoding="utf-8")
            shim.chmod(0o755)
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = f"{shim_dir}:{old_path}"
        try:
            verify_dmg(valid_dmg, dmg_sums, check_native=True, require_developer_id=True)
            assert req_marker.is_file(), "expected Apple-anchored codesign -R check to run"
            verify_pkg(valid_pkg, sums, check_native=True, require_developer_id=True)
            os.environ["FAIL_CODESIGN_REQ"] = "1"
            try:
                verify_developer_id_codesign(valid_dmg, valid_dmg.name, require_runtime=False)
            except ValueError as exc:
                if "Apple-anchored Developer ID Application" not in str(exc):
                    raise AssertionError(f"unexpected anchor failure message: {exc}") from exc
            else:
                raise AssertionError("expected non-Apple-anchored signature to fail")
        finally:
            os.environ.pop("FAIL_CODESIGN_REQ", None)
            os.environ["PATH"] = old_path

        # Negative CLI test: --require-developer-id without --check-native must fail.
        cli_proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--dmg", str(valid_dmg), "--require-developer-id"],
            capture_output=True,
            text=True,
            check=False,
        )
        if cli_proc.returncode == 0 or "--require-developer-id requires --check-native" not in cli_proc.stderr:
            raise AssertionError(
                f"expected --require-developer-id without --check-native to fail, rc={cli_proc.returncode} err={cli_proc.stderr!r}"
            )

        # Unit test: _hdiutil_verify_with_retry recovers from transient resource contention.
        attempts = 0
        delays: list[float] = []

        def _transient_runner(cmd, **kwargs):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                return subprocess.CompletedProcess(
                    cmd,
                    1,
                    stdout="",
                    stderr="hdiutil: verify failed - Resource temporarily unavailable\n",
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        _hdiutil_verify_with_retry(
            valid_dmg,
            max_attempts=3,
            base_delay=0.5,
            runner=_transient_runner,
            sleeper=delays.append,
        )
        assert attempts == 2 and delays == [0.5], f"unexpected retry behavior: attempts={attempts}, delays={delays}"

        # Unit test: _hdiutil_verify_with_retry fails immediately on corrupt DMG errors.
        corrupt_attempts = 0

        def _corrupt_runner(cmd, **kwargs):
            nonlocal corrupt_attempts
            corrupt_attempts += 1
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout="",
                stderr="hdiutil: verify failed - image not recognized\n",
            )

        try:
            _hdiutil_verify_with_retry(
                valid_dmg,
                max_attempts=3,
                base_delay=0.5,
                runner=_corrupt_runner,
                sleeper=lambda _: (_ for _ in ()).throw(AssertionError("must not sleep on non-transient error")),
            )
        except RuntimeError as exc:
            assert corrupt_attempts == 1 and "image not recognized" in str(exc), f"unexpected error: {exc}"
        else:
            raise AssertionError("expected corrupt DMG error to raise RuntimeError")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="Run synthetic bundle verification self-test")
    parser.add_argument("--app", type=Path, help="Path to assembled TotalDrop.app")
    parser.add_argument("--version", default="0.3.0-beta.6")
    parser.add_argument("--build-number", default="6")
    parser.add_argument("--arch", choices=("arm64", "x86_64", "universal"), default=None)
    parser.add_argument("--check-native", action="store_true", help="Run macOS lipo, otool, hdiutil, xar, and codesign checks")
    parser.add_argument(
        "--require-developer-id",
        action="store_true",
        help="Require Developer ID Application/Installer signatures, Hardened Runtime, Gatekeeper spctl, and stapled notarization (requires --check-native)",
    )
    parser.add_argument("--dmg", type=Path, default=None, help="Optional .dmg path to verify")
    parser.add_argument("--pkg", type=Path, default=None, help="Optional .pkg path to verify")
    parser.add_argument("--sha256sums", type=Path, default=None, help="Optional SHA256SUMS file")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        print("verify-macos-bundle self-test OK")
        return 0

    if not args.app and not args.dmg and not args.pkg:
        parser.error("at least one of --app, --dmg, --pkg, or --self-test is required")
    if args.require_developer_id and not args.check_native:
        parser.error("--require-developer-id requires --check-native")

    if args.app is not None:
        verify_bundle(
            args.app,
            expected_version=args.version,
            expected_build=args.build_number,
            expected_arch=args.arch,
            check_native=args.check_native,
            require_developer_id=args.require_developer_id,
        )
    if args.dmg is not None:
        verify_dmg(
            args.dmg,
            args.sha256sums,
            check_native=args.check_native,
            require_developer_id=args.require_developer_id,
        )
    if args.pkg is not None:
        verify_pkg(
            args.pkg,
            args.sha256sums,
            check_native=args.check_native,
            expected_arch=args.arch,
            require_developer_id=args.require_developer_id,
        )

    target = args.app or args.pkg or args.dmg
    print(f"macOS artifact verified OK: {target} (v{args.version} build {args.build_number})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
