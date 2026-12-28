#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tier-5 Mach-O 64-bit and Universal Fat binary hardening verifier for macOS.

Parses Mach-O binary headers directly in pure Python (zero external dependencies)
so both Linux static self-tests and macOS 15 native CI verify:
  - Genuine `MH_EXECUTE` filetype on `TotalDropMac` and `FinderShareExtension`
  - Expected CPU slices (`arm64`, `x86_64`, or Universal `arm64 + x86_64`)
  - `MH_PIE` (ASLR) enabled and `MH_ALLOW_STACK_EXECUTION` disabled
  - `LC_BUILD_VERSION` targets `PLATFORM_MACOS` with minimum OS >= 15.0.0
  - `LC_LOAD_DYLIB` dependencies restricted strictly to Apple system libraries,
    `@rpath/`, or `@executable_path/`
"""

from __future__ import annotations

import argparse
import struct
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C
CPU_NAMES = {
    CPU_TYPE_X86_64: "x86_64",
    CPU_TYPE_ARM64: "arm64",
}

MH_EXECUTE = 0x2
MH_ALLOW_STACK_EXECUTION = 0x00020000
MH_PIE = 0x00200000

LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_RPATH = 0x8000001C
LC_CODE_SIGNATURE = 0x1D
LC_REEXPORT_DYLIB = 0x8000001F
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_DYLD_ENVIRONMENT = 0x27
LC_BUILD_VERSION = 0x32
PLATFORM_MACOS = 1
CSMAGIC_EMBEDDED_SIGNATURE = b"\xfa\xde\x0c\xc0"

DYLIB_LOAD_COMMANDS = frozenset(
    {
        LC_LOAD_DYLIB,
        LC_LOAD_WEAK_DYLIB,
        LC_REEXPORT_DYLIB,
        LC_LAZY_LOAD_DYLIB,
        LC_LOAD_UPWARD_DYLIB,
    }
)

ALLOWED_DYLIB_PREFIXES = (
    "/System/Library/",
    "/usr/lib/",
    "@rpath/",
    "@executable_path/",
)

ALLOWED_EXACT_RPATHS = frozenset(
    {
        "@executable_path",
        "@executable_path/../Frameworks",
        "@loader_path",
        "@loader_path/../Frameworks",
        "/usr/lib/swift",
    }
)

ALLOWED_RPATH_PREFIXES = (
    "/System/Library/",
    "/usr/lib/",
)


def is_allowed_dylib_path(dep: str) -> bool:
    if not dep or ".." in dep.split("/"):
        return False
    return any(dep.startswith(prefix) for prefix in ALLOWED_DYLIB_PREFIXES)


def is_allowed_rpath(rpath: str) -> bool:
    if not rpath:
        return False
    norm = rpath.rstrip("/") if rpath != "/" else rpath
    if norm in ALLOWED_EXACT_RPATHS:
        return True
    if ".." in norm.split("/"):
        return False
    return any(norm.startswith(prefix) for prefix in ALLOWED_RPATH_PREFIXES)


@dataclass(frozen=True)
class SliceAudit:
    arch: str
    filetype: int
    flags: int
    min_macos: tuple[int, int, int] | None
    dylibs: tuple[str, ...]
    rpaths: tuple[str, ...]
    has_code_signature: bool


def decode_version(packed: int) -> tuple[int, int, int]:
    return ((packed >> 16) & 0xFFFF, (packed >> 8) & 0xFF, packed & 0xFF)


def _read_lc_str(buf: bytes, cmd_pos: int, cmdsize: int, min_off: int, name_off: int, label: str) -> str:
    if not (min_off <= name_off < cmdsize):
        raise ValueError(f"invalid {label} offset {name_off} (cmdsize={cmdsize})")
    raw_slice = buf[cmd_pos + name_off : cmd_pos + cmdsize]
    nul = raw_slice.find(b"\x00")
    name_bytes = raw_slice if nul < 0 else raw_slice[:nul]
    return name_bytes.decode("utf-8", errors="replace")


def parse_macho_slice(buf: bytes, offset: int, size: int) -> SliceAudit:
    if size < 32 or offset + size > len(buf):
        raise ValueError(f"truncated Mach-O slice at offset={offset} size={size}")
    magic, cputype, _cpusub, filetype, ncmds, sizeofcmds, flags, _res = struct.unpack_from(
        "<IIIIIIII", buf, offset
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"expected MH_MAGIC_64 (0x{MH_MAGIC_64:x}), got 0x{magic:x}")

    arch = CPU_NAMES.get(cputype)
    if arch is None:
        raise ValueError(f"unsupported Mach-O CPU type: 0x{cputype:x}")

    cmd_pos = offset + 32
    cmd_end = cmd_pos + sizeofcmds
    if cmd_end > offset + size:
        raise ValueError("Mach-O load commands extend past slice bounds")

    min_macos: tuple[int, int, int] | None = None
    dylibs: list[str] = []
    rpaths: list[str] = []
    has_code_signature = False

    for _ in range(ncmds):
        if cmd_pos + 8 > cmd_end:
            raise ValueError("truncated Mach-O load command header")
        cmd, cmdsize = struct.unpack_from("<II", buf, cmd_pos)
        if cmdsize < 8 or cmd_pos + cmdsize > cmd_end:
            raise ValueError(f"invalid Mach-O load command size {cmdsize}")

        if cmd == LC_BUILD_VERSION:
            if cmdsize < 24:
                raise ValueError(f"truncated LC_BUILD_VERSION command (cmdsize={cmdsize})")
            platform, minos, _sdk, _ntools = struct.unpack_from("<IIII", buf, cmd_pos + 8)
            if platform == PLATFORM_MACOS:
                if min_macos is not None:
                    raise ValueError("duplicate PLATFORM_MACOS LC_BUILD_VERSION load command")
                min_macos = decode_version(minos)
        elif cmd in DYLIB_LOAD_COMMANDS:
            if cmdsize < 24:
                raise ValueError(f"truncated dylib load command 0x{cmd:x} (cmdsize={cmdsize})")
            (name_off,) = struct.unpack_from("<I", buf, cmd_pos + 8)
            dylibs.append(_read_lc_str(buf, cmd_pos, cmdsize, 24, name_off, "dylib name"))
        elif cmd == LC_RPATH:
            if cmdsize < 12:
                raise ValueError(f"truncated LC_RPATH command (cmdsize={cmdsize})")
            (path_off,) = struct.unpack_from("<I", buf, cmd_pos + 8)
            rpaths.append(_read_lc_str(buf, cmd_pos, cmdsize, 12, path_off, "LC_RPATH"))
        elif cmd == LC_DYLD_ENVIRONMENT:
            raise ValueError("forbidden LC_DYLD_ENVIRONMENT load command")
        elif cmd == LC_CODE_SIGNATURE:
            if cmdsize != 16:
                raise ValueError(f"invalid LC_CODE_SIGNATURE command size {cmdsize}")
            if has_code_signature:
                raise ValueError("duplicate LC_CODE_SIGNATURE load command")
            dataoff, datasize = struct.unpack_from("<II", buf, cmd_pos + 8)
            if datasize < 12 or dataoff < 32 + sizeofcmds or dataoff + datasize > size:
                raise ValueError(
                    f"invalid LC_CODE_SIGNATURE bounds (dataoff={dataoff}, datasize={datasize}, slice_size={size})"
                )
            sig_magic = buf[offset + dataoff : offset + dataoff + 4]
            if sig_magic != CSMAGIC_EMBEDDED_SIGNATURE:
                raise ValueError(
                    f"invalid LC_CODE_SIGNATURE SuperBlob magic {sig_magic!r} (expected {CSMAGIC_EMBEDDED_SIGNATURE!r})"
                )
            has_code_signature = True

        cmd_pos += cmdsize

    return SliceAudit(
        arch=arch,
        filetype=filetype,
        flags=flags,
        min_macos=min_macos,
        dylibs=tuple(dylibs),
        rpaths=tuple(rpaths),
        has_code_signature=has_code_signature,
    )


def _check_non_overlapping_ranges(path: Path, ranges: list[tuple[int, int, str]]) -> None:
    ordered = sorted(ranges, key=lambda item: (item[0], item[1]))
    for idx in range(1, len(ordered)):
        prev_start, prev_end, prev_arch = ordered[idx - 1]
        cur_start, cur_end, cur_arch = ordered[idx]
        if prev_end > cur_start:
            raise ValueError(
                f"{path}: overlapping fat slices {prev_arch}[{prev_start}:{prev_end}] "
                f"and {cur_arch}[{cur_start}:{cur_end}]"
            )


def inspect_macho_binary(path: Path) -> list[SliceAudit]:
    data = path.read_bytes()
    if len(data) < 32:
        raise ValueError(f"{path}: file too small to be a Mach-O binary ({len(data)} bytes)")

    be_magic = struct.unpack_from(">I", data, 0)[0]
    le_magic = struct.unpack_from("<I", data, 0)[0]

    if be_magic == FAT_MAGIC:
        (nfat,) = struct.unpack_from(">I", data, 4)
        if nfat == 0:
            raise ValueError(f"{path}: FAT_MAGIC archive contains zero slices")
        table_end = 8 + nfat * 20
        if table_end > len(data):
            raise ValueError(f"{path}: truncated FAT_MAGIC header table")
        slices: list[SliceAudit] = []
        ranges: list[tuple[int, int, str]] = []
        pos = 8
        for _ in range(nfat):
            cpu, _sub, off, size, _align = struct.unpack_from(">IIIII", data, pos)
            pos += 20
            if off < table_end:
                raise ValueError(f"{path}: fat slice offset {off} overlaps header table")
            expected_arch = CPU_NAMES.get(cpu)
            if expected_arch is None:
                raise ValueError(f"{path}: unsupported fat table CPU type: 0x{cpu:x}")
            audit = parse_macho_slice(data, off, size)
            if audit.arch != expected_arch:
                raise ValueError(
                    f"{path}: fat table CPU {expected_arch} does not match slice arch {audit.arch}"
                )
            ranges.append((off, off + size, expected_arch))
            slices.append(audit)
        _check_non_overlapping_ranges(path, ranges)
        return slices

    if be_magic == FAT_MAGIC_64:
        (nfat,) = struct.unpack_from(">I", data, 4)
        if nfat == 0:
            raise ValueError(f"{path}: FAT_MAGIC_64 archive contains zero slices")
        table_end = 8 + nfat * 32
        if table_end > len(data):
            raise ValueError(f"{path}: truncated FAT_MAGIC_64 header table")
        slices = []
        ranges = []
        pos = 8
        for _ in range(nfat):
            cpu, _sub, off, size, _align, _res = struct.unpack_from(">IIQQII", data, pos)
            pos += 32
            if off < table_end:
                raise ValueError(f"{path}: fat64 slice offset {off} overlaps header table")
            expected_arch = CPU_NAMES.get(cpu)
            if expected_arch is None:
                raise ValueError(f"{path}: unsupported fat64 table CPU type: 0x{cpu:x}")
            audit = parse_macho_slice(data, off, size)
            if audit.arch != expected_arch:
                raise ValueError(
                    f"{path}: fat64 table CPU {expected_arch} does not match slice arch {audit.arch}"
                )
            ranges.append((off, off + size, expected_arch))
            slices.append(audit)
        _check_non_overlapping_ranges(path, ranges)
        return slices

    if le_magic == MH_MAGIC_64:
        return [parse_macho_slice(data, 0, len(data))]

    raise ValueError(f"{path}: unrecognized Mach-O magic (be=0x{be_magic:08x}, le=0x{le_magic:08x})")


def verify_binary(
    path: Path,
    expected_arch: str | None = None,
    min_major: int = 15,
) -> list[SliceAudit]:
    slices = inspect_macho_binary(path)
    if not slices:
        raise ValueError(f"{path}: zero Mach-O slices found")

    arch_list = [s.arch for s in slices]
    if len(arch_list) != len(set(arch_list)):
        raise ValueError(f"{path}: duplicate Mach-O architecture slices: {arch_list!r}")

    found_archs = set(arch_list)
    if expected_arch == "universal":
        if found_archs != {"arm64", "x86_64"}:
            raise ValueError(f"{path}: expected universal (arm64+x86_64), got {sorted(found_archs)}")
    elif expected_arch:
        if found_archs != {expected_arch}:
            raise ValueError(f"{path}: expected single arch {expected_arch!r}, got {sorted(found_archs)}")

    for s in slices:
        if s.filetype != MH_EXECUTE:
            raise ValueError(f"{path} [{s.arch}]: filetype={s.filetype} != MH_EXECUTE ({MH_EXECUTE})")
        if (s.flags & MH_PIE) == 0:
            raise ValueError(f"{path} [{s.arch}]: MH_PIE (ASLR) flag is missing (flags=0x{s.flags:x})")
        if (s.flags & MH_ALLOW_STACK_EXECUTION) != 0:
            raise ValueError(f"{path} [{s.arch}]: forbidden MH_ALLOW_STACK_EXECUTION flag is set")
        if s.min_macos is None or s.min_macos[0] < min_major:
            raise ValueError(
                f"{path} [{s.arch}]: LC_BUILD_VERSION min macOS={s.min_macos!r} < {min_major}.0.0"
            )
        if not s.has_code_signature:
            raise ValueError(f"{path} [{s.arch}]: missing LC_CODE_SIGNATURE load command")
        for dep in s.dylibs:
            if not is_allowed_dylib_path(dep):
                raise ValueError(f"{path} [{s.arch}]: non-system dylib dependency leaked: {dep}")
        for rpath in s.rpaths:
            if not is_allowed_rpath(rpath):
                raise ValueError(f"{path} [{s.arch}]: forbidden LC_RPATH entry: {rpath}")

    return slices


def build_synthetic_macho(
    cputype: int,
    filetype: int = MH_EXECUTE,
    flags: int = MH_PIE,
    min_major: int = 15,
    dylib: str = "/usr/lib/libSystem.B.dylib",
    dylib_cmd: int = LC_LOAD_DYLIB,
    rpath: str | None = None,
    include_code_signature: bool = True,
) -> bytes:
    cmds_list: list[bytes] = []
    cmds_list.append(
        struct.pack("<IIIIII", LC_BUILD_VERSION, 24, PLATFORM_MACOS, min_major << 16, min_major << 16, 0)
    )

    raw_name = dylib.encode("utf-8") + b"\x00"
    pad = (8 - (len(raw_name) % 8)) % 8
    dylib_cmdsize = 24 + len(raw_name) + pad
    cmds_list.append(
        struct.pack("<IIIIII", dylib_cmd, dylib_cmdsize, 24, 0, 0x10000, 0x10000) + raw_name + (b"\x00" * pad)
    )

    if rpath is not None:
        raw_rpath = rpath.encode("utf-8") + b"\x00"
        rpad = (8 - ((12 + len(raw_rpath)) % 8)) % 8
        rpath_cmdsize = 12 + len(raw_rpath) + rpad
        cmds_list.append(struct.pack("<III", LC_RPATH, rpath_cmdsize, 12) + raw_rpath + (b"\x00" * rpad))

    sig_payload = b""
    if include_code_signature:
        sig_payload = b"\xfa\xde\x0c\xc0" + b"\x00" * 12
        cmds_len_with_sig = sum(len(c) for c in cmds_list) + 16
        dataoff = 32 + cmds_len_with_sig
        cmds_list.append(struct.pack("<IIII", LC_CODE_SIGNATURE, 16, dataoff, len(sig_payload)))

    cmds = b"".join(cmds_list)
    hdr = struct.pack("<IIIIIIII", MH_MAGIC_64, cputype, 0, filetype, len(cmds_list), len(cmds), flags, 0)
    return hdr + cmds + sig_payload


def _expect_value_error(fn, expected_substr: str, label: str) -> None:
    try:
        fn()
    except ValueError as exc:
        if expected_substr not in str(exc):
            raise AssertionError(
                f"{label}: expected ValueError containing {expected_substr!r}, got {str(exc)!r}"
            ) from exc
    else:
        raise AssertionError(f"{label}: expected ValueError containing {expected_substr!r}")


def run_self_test() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        # 1. Valid arm64 MH_EXECUTE + MH_PIE + macOS 15.0 + /usr/lib/libSystem.B.dylib
        arm_bin = tmp_path / "arm64_ok"
        arm_bytes = build_synthetic_macho(CPU_TYPE_ARM64)
        arm_bin.write_bytes(arm_bytes)
        verify_binary(arm_bin, expected_arch="arm64")

        # 2. Valid Universal Fat binary combining arm64 + x86_64
        x86_bytes = build_synthetic_macho(CPU_TYPE_X86_64)
        off_arm = 48
        off_x86 = off_arm + len(arm_bytes)
        fat = (
            struct.pack(">II", FAT_MAGIC, 2)
            + struct.pack(">IIIII", CPU_TYPE_ARM64, 0, off_arm, len(arm_bytes), 3)
            + struct.pack(">IIIII", CPU_TYPE_X86_64, 0, off_x86, len(x86_bytes), 3)
            + arm_bytes
            + x86_bytes
        )
        fat_bin = tmp_path / "universal_ok"
        fat_bin.write_bytes(fat)
        verify_binary(fat_bin, expected_arch="universal")

        # 2b. Valid Universal FAT_MAGIC_64 binary
        off64_arm = 72
        off64_x86 = off64_arm + len(arm_bytes)
        fat64 = (
            struct.pack(">II", FAT_MAGIC_64, 2)
            + struct.pack(">IIQQII", CPU_TYPE_ARM64, 0, off64_arm, len(arm_bytes), 3, 0)
            + struct.pack(">IIQQII", CPU_TYPE_X86_64, 0, off64_x86, len(x86_bytes), 3, 0)
            + arm_bytes
            + x86_bytes
        )
        fat64_bin = tmp_path / "universal64_ok"
        fat64_bin.write_bytes(fat64)
        verify_binary(fat64_bin, expected_arch="universal")

        # 3. Negative: non-PIE must fail
        no_pie = tmp_path / "no_pie"
        no_pie.write_bytes(build_synthetic_macho(CPU_TYPE_ARM64, flags=0))
        _expect_value_error(
            lambda: verify_binary(no_pie, expected_arch="arm64"),
            "MH_PIE (ASLR) flag is missing",
            "non-PIE",
        )

        # 4. Negative: executable stack must fail
        exec_stack = tmp_path / "exec_stack"
        exec_stack.write_bytes(build_synthetic_macho(CPU_TYPE_ARM64, flags=MH_PIE | MH_ALLOW_STACK_EXECUTION))
        _expect_value_error(
            lambda: verify_binary(exec_stack, expected_arch="arm64"),
            "MH_ALLOW_STACK_EXECUTION",
            "exec stack",
        )

        # 5. Negative: leaked Homebrew/non-system dylib must fail
        bad_dylib = tmp_path / "bad_dylib"
        bad_dylib.write_bytes(build_synthetic_macho(CPU_TYPE_ARM64, dylib="/opt/homebrew/lib/libssl.3.dylib"))
        _expect_value_error(
            lambda: verify_binary(bad_dylib, expected_arch="arm64"),
            "non-system dylib dependency leaked",
            "non-system dylib",
        )

        # 6. Negative: LC_LOAD_UPWARD_DYLIB non-system dependency must fail
        upward_dylib = tmp_path / "upward_dylib"
        upward_dylib.write_bytes(
            build_synthetic_macho(
                CPU_TYPE_ARM64,
                dylib="/opt/homebrew/lib/libupward.dylib",
                dylib_cmd=LC_LOAD_UPWARD_DYLIB,
            )
        )
        _expect_value_error(
            lambda: verify_binary(upward_dylib, expected_arch="arm64"),
            "non-system dylib dependency leaked",
            "LC_LOAD_UPWARD_DYLIB",
        )

        # 7. Negative: '..' path traversal inside allowed prefix must fail
        traversal_dylib = tmp_path / "traversal_dylib"
        traversal_dylib.write_bytes(
            build_synthetic_macho(CPU_TYPE_ARM64, dylib="@rpath/../../../opt/homebrew/lib/libevil.dylib")
        )
        _expect_value_error(
            lambda: verify_binary(traversal_dylib, expected_arch="arm64"),
            "non-system dylib dependency leaked",
            "dylib traversal",
        )

        # 8. Negative: fat-table CPU mismatch (table says x86_64/arm64 swapped) must fail
        swapped_fat = (
            struct.pack(">II", FAT_MAGIC, 2)
            + struct.pack(">IIIII", CPU_TYPE_X86_64, 0, off_arm, len(arm_bytes), 3)
            + struct.pack(">IIIII", CPU_TYPE_ARM64, 0, off_x86, len(x86_bytes), 3)
            + arm_bytes
            + x86_bytes
        )
        swapped_bin = tmp_path / "swapped_fat"
        swapped_bin.write_bytes(swapped_fat)
        _expect_value_error(
            lambda: verify_binary(swapped_bin, expected_arch="universal"),
            "does not match slice arch",
            "fat CPU mismatch",
        )

        swapped_fat64 = (
            struct.pack(">II", FAT_MAGIC_64, 2)
            + struct.pack(">IIQQII", CPU_TYPE_X86_64, 0, off64_arm, len(arm_bytes), 3, 0)
            + struct.pack(">IIQQII", CPU_TYPE_ARM64, 0, off64_x86, len(x86_bytes), 3, 0)
            + arm_bytes
            + x86_bytes
        )
        swapped64_bin = tmp_path / "swapped_fat64"
        swapped64_bin.write_bytes(swapped_fat64)
        _expect_value_error(
            lambda: verify_binary(swapped64_bin, expected_arch="universal"),
            "does not match slice arch",
            "fat64 CPU mismatch",
        )

        # 9. Negative: minimum macOS < 15 must fail
        old_macos = tmp_path / "old_macos"
        old_macos.write_bytes(build_synthetic_macho(CPU_TYPE_ARM64, min_major=14))
        _expect_value_error(
            lambda: verify_binary(old_macos, expected_arch="arm64"),
            "min macOS=(14, 0, 0) < 15.0.0",
            "min macOS < 15",
        )

        # 10. Negative: wrong single architecture must fail
        _expect_value_error(
            lambda: verify_binary(arm_bin, expected_arch="x86_64"),
            "expected single arch 'x86_64'",
            "wrong arch",
        )

        # 11. Negative: LC_LAZY_LOAD_DYLIB non-system dependency must fail
        lazy_dylib = tmp_path / "lazy_dylib"
        lazy_dylib.write_bytes(
            build_synthetic_macho(
                CPU_TYPE_ARM64,
                dylib="/opt/homebrew/lib/liblazy.dylib",
                dylib_cmd=LC_LAZY_LOAD_DYLIB,
            )
        )
        _expect_value_error(
            lambda: verify_binary(lazy_dylib, expected_arch="arm64"),
            "non-system dylib dependency leaked",
            "LC_LAZY_LOAD_DYLIB",
        )

        # 12. Positive & Negative: LC_RPATH allowlist enforcement
        ok_rpath = tmp_path / "ok_rpath"
        ok_rpath.write_bytes(build_synthetic_macho(CPU_TYPE_ARM64, rpath="@executable_path/../Frameworks"))
        verify_binary(ok_rpath, expected_arch="arm64")

        bad_rpath = tmp_path / "bad_rpath"
        bad_rpath.write_bytes(build_synthetic_macho(CPU_TYPE_ARM64, rpath="/opt/homebrew/lib"))
        _expect_value_error(
            lambda: verify_binary(bad_rpath, expected_arch="arm64"),
            "forbidden LC_RPATH entry",
            "LC_RPATH /opt/homebrew/lib",
        )

        traversal_rpath = tmp_path / "traversal_rpath"
        traversal_rpath.write_bytes(build_synthetic_macho(CPU_TYPE_ARM64, rpath="/usr/lib/../../opt/homebrew/lib"))
        _expect_value_error(
            lambda: verify_binary(traversal_rpath, expected_arch="arm64"),
            "forbidden LC_RPATH entry",
            "LC_RPATH traversal",
        )

        # 13. Negative: missing LC_CODE_SIGNATURE must fail
        unsigned_bin = tmp_path / "unsigned_bin"
        unsigned_bin.write_bytes(build_synthetic_macho(CPU_TYPE_ARM64, include_code_signature=False))
        _expect_value_error(
            lambda: verify_binary(unsigned_bin, expected_arch="arm64"),
            "missing LC_CODE_SIGNATURE",
            "missing LC_CODE_SIGNATURE",
        )

        # 14. Negative: duplicate arm64 slices in FAT_MAGIC must fail
        dup_fat = (
            struct.pack(">II", FAT_MAGIC, 2)
            + struct.pack(">IIIII", CPU_TYPE_ARM64, 0, off_arm, len(arm_bytes), 3)
            + struct.pack(">IIIII", CPU_TYPE_ARM64, 0, off_arm + len(arm_bytes), len(arm_bytes), 3)
            + arm_bytes
            + arm_bytes
        )
        dup_bin = tmp_path / "dup_fat"
        dup_bin.write_bytes(dup_fat)
        _expect_value_error(
            lambda: verify_binary(dup_bin, expected_arch="arm64"),
            "duplicate Mach-O architecture slices",
            "duplicate fat slices",
        )

        # 15. Negative: overlapping slices in FAT_MAGIC and FAT_MAGIC_64 must fail
        overlap_off_x86 = off_arm + len(arm_bytes) - 8
        overlap_fat = (
            struct.pack(">II", FAT_MAGIC, 2)
            + struct.pack(">IIIII", CPU_TYPE_ARM64, 0, off_arm, len(arm_bytes), 3)
            + struct.pack(">IIIII", CPU_TYPE_X86_64, 0, overlap_off_x86, len(x86_bytes), 3)
            + arm_bytes[:-8]
            + x86_bytes
        )
        # Keep both slices individually valid by placing x86_bytes starting at overlap_off_x86
        # while arm_bytes claims to extend 8 bytes into x86_bytes (trailing sig_payload).
        overlap_bin = tmp_path / "overlap_fat"
        overlap_bin.write_bytes(overlap_fat)
        _expect_value_error(
            lambda: verify_binary(overlap_bin, expected_arch="universal"),
            "overlapping fat slices",
            "overlapping fat slices",
        )

        overlap64_off_x86 = off64_arm + len(arm_bytes) - 8
        overlap_fat64 = (
            struct.pack(">II", FAT_MAGIC_64, 2)
            + struct.pack(">IIQQII", CPU_TYPE_ARM64, 0, off64_arm, len(arm_bytes), 3, 0)
            + struct.pack(">IIQQII", CPU_TYPE_X86_64, 0, overlap64_off_x86, len(x86_bytes), 3, 0)
            + arm_bytes[:-8]
            + x86_bytes
        )
        overlap64_bin = tmp_path / "overlap_fat64"
        overlap64_bin.write_bytes(overlap_fat64)
        _expect_value_error(
            lambda: verify_binary(overlap64_bin, expected_arch="universal"),
            "overlapping fat slices",
            "overlapping fat64 slices",
        )

        # 16. Positive: trailing-slash @loader_path/ is accepted
        slash_rpath = tmp_path / "slash_rpath"
        slash_rpath.write_bytes(build_synthetic_macho(CPU_TYPE_ARM64, rpath="@loader_path/"))
        verify_binary(slash_rpath, expected_arch="arm64")

        # 17. Negative: bogus zeroed LC_CODE_SIGNATURE SuperBlob magic must fail
        bad_sig = tmp_path / "bad_sig"
        bad_sig.write_bytes(arm_bytes[:-16] + b"\x00" * 16)
        _expect_value_error(
            lambda: verify_binary(bad_sig, expected_arch="arm64"),
            "invalid LC_CODE_SIGNATURE SuperBlob magic",
            "bad LC_CODE_SIGNATURE magic",
        )

        # 18. Negative: LC_DYLD_ENVIRONMENT must fail
        dyld_env = tmp_path / "dyld_env"
        lc_build = struct.pack("<IIIIII", LC_BUILD_VERSION, 24, PLATFORM_MACOS, 15 << 16, 15 << 16, 0)
        lc_env = struct.pack("<III", LC_DYLD_ENVIRONMENT, 24, 12) + b"DYLD_X=1\x00\x00\x00\x00"
        cmds_env = lc_build + lc_env
        dyld_env.write_bytes(
            struct.pack("<IIIIIIII", MH_MAGIC_64, CPU_TYPE_ARM64, 0, MH_EXECUTE, 2, len(cmds_env), MH_PIE, 0)
            + cmds_env
        )
        _expect_value_error(
            lambda: verify_binary(dyld_env, expected_arch="arm64"),
            "forbidden LC_DYLD_ENVIRONMENT",
            "LC_DYLD_ENVIRONMENT",
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="Run synthetic Mach-O hardening self-tests")
    parser.add_argument("--binary", type=Path, help="Path to Mach-O binary to audit")
    parser.add_argument("--arch", choices=("arm64", "x86_64", "universal"), default=None)
    parser.add_argument("--min-macos", type=int, default=15)
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        print("verify_macho_hardening self-test OK")
        return 0

    if not args.binary:
        parser.error("--binary or --self-test is required")

    slices = verify_binary(args.binary, expected_arch=args.arch, min_major=args.min_macos)
    summary = ", ".join(
        f"{s.arch}(PIE,min={s.min_macos[0]}.{s.min_macos[1]},dylibs={len(s.dylibs)})"
        for s in slices
    )
    print(f"Mach-O hardening OK: {args.binary} -> {summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
