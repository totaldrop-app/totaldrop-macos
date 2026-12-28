#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Mock hdiutil/sleep retry test suite and helper-parity check for all three
# isolated macOS DMG packaging scripts (ADR 0020). Bash 3.2 compatible.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPTS=(
  "${ROOT_DIR}/target-arm64/create-dmg.sh"
  "${ROOT_DIR}/target-x86_64/create-dmg.sh"
  "${ROOT_DIR}/target-arm64/create-universal-packages.sh"
)
LABELS=("arm64" "x86_64" "universal")
TEST_VERSION="0.3.0-beta.6"

TMP_BASE="$(mktemp -d "${TMPDIR:-/tmp}/totaldrop-retry-test.XXXXXX")"
ACTIVE_CHILD_PID=""
cleanup_tmp_base() {
  if [[ -n "${ACTIVE_CHILD_PID}" ]]; then
    kill "${ACTIVE_CHILD_PID}" 2>/dev/null || true
    wait "${ACTIVE_CHILD_PID}" 2>/dev/null || true
    ACTIVE_CHILD_PID=""
  fi
  rm -rf "${TMP_BASE}"
}
trap cleanup_tmp_base EXIT
trap 'cleanup_tmp_base; exit 130' INT
trap 'cleanup_tmp_base; exit 143' TERM

# Isolate mocks from any inherited Developer ID signing identities.
unset APPLE_DEVELOPER_ID_APPLICATION APPLE_DEVELOPER_ID_INSTALLER

# 1. Verify all three create_dmg_with_retry helpers stay byte-for-byte identical.
python3 - "${SCRIPTS[@]}" <<'PY'
import re
import sys
from pathlib import Path

helpers = []
pattern = re.compile(r"^create_dmg_with_retry\(\) \{.*?\n\}", re.M | re.S)
for arg in sys.argv[1:]:
    text = Path(arg).read_bytes().decode("utf-8")
    matches = pattern.findall(text)
    if len(matches) != 1:
        raise SystemExit(f"expected 1 create_dmg_with_retry in {arg}, found {len(matches)}")
    helpers.append((arg, matches[0]))

base_path, base_body = helpers[0]
for path, body in helpers[1:]:
    if body != base_body:
        raise SystemExit(f"create_dmg_with_retry mismatch between {base_path} and {path}")
print("helper parity OK: 3/3 copies byte-for-byte identical")
PY

make_mock_bin() {
  local bin_dir="$1"
  mkdir -p "${bin_dir}"

  cat >"${bin_dir}/hdiutil" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
count_file="${MOCK_STATE_DIR}/hdiutil-count"
n=0
if [[ -f "${count_file}" ]]; then
  n="$(cat "${count_file}")"
fi
n=$((n + 1))
echo "${n}" >"${count_file}"
dmg_out=""
for arg in "$@"; do
  dmg_out="${arg}"
done
if [[ -z "${dmg_out}" ]]; then
  echo "mock hdiutil: missing output path" >&2
  exit 98
fi
echo "partial-dmg-bytes-${n}" >"${dmg_out}"

case "${MOCK_MODE}" in
  retry_succeed)
    if [[ "${n}" -le 2 ]]; then
      echo "hdiutil: create failed - Resource busy" >&2
      exit 42
    fi
    echo "created: ${dmg_out}"
    exit 0
    ;;
  always_busy)
    echo "hdiutil: create failed - Resource busy" >&2
    exit 42
    ;;
  fatal_enospc)
    echo "hdiutil: create failed - No space left on device" >&2
    exit 28
    ;;
  sleep_forever)
    echo "hdiutil: create failed - Resource busy" >&2
    exit 42
    ;;
  *)
    echo "unknown MOCK_MODE=${MOCK_MODE}" >&2
    exit 99
    ;;
esac
EOF
  chmod +x "${bin_dir}/hdiutil"

  cat >"${bin_dir}/sleep" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "$1" >>"${MOCK_STATE_DIR}/sleeps"
if [[ "${MOCK_MODE:-}" == "sleep_forever" ]]; then
  exec /bin/sleep 30
fi
exit 0
EOF
  chmod +x "${bin_dir}/sleep"

  cat >"${bin_dir}/shasum" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
shift 2
for f in "$@"; do
  echo "0000000000000000000000000000000000000000000000000000000000000000  ${f}"
done
EOF
  chmod +x "${bin_dir}/shasum"

  cat >"${bin_dir}/pkgbuild" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""
for arg in "$@"; do
  out="${arg}"
done
if [[ "${1:-}" == "--analyze" ]]; then
  cat >"${out}" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><array><dict><key>BundleIsRelocatable</key><true/></dict></array></plist>
PLIST
  exit 0
fi
echo "mock-component-pkg" >"${out}"
EOF
  chmod +x "${bin_dir}/pkgbuild"

  cat >"${bin_dir}/productbuild" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
pkg_out=""
for arg in "$@"; do
  pkg_out="${arg}"
done
echo "mock-dist-pkg" >"${pkg_out}"
EOF
  chmod +x "${bin_dir}/productbuild"
}

run_case() {
  local idx="$1"
  local mode="$2"
  local delay="$3"
  local close_stderr="$4"
  local script="${SCRIPTS[$idx]}"
  local label="${LABELS[$idx]}"
  local case_dir="${TMP_BASE}/${label}-${mode}-d${delay}-stderr${close_stderr}"
  local bin_dir="${case_dir}/bin"
  local state_dir="${case_dir}/state"
  local out_dir="${case_dir}/out"
  local app_dir="${out_dir}/TotalDrop.app"
  local tmp_dir="${case_dir}/tmp"
  mkdir -p "${state_dir}" "${app_dir}/Contents" "${tmp_dir}"
  make_mock_bin "${bin_dir}"

  local rc=0
  if [[ "${close_stderr}" == "1" ]]; then
    PATH="${bin_dir}:${PATH}" \
      TMPDIR="${tmp_dir}" \
      TOTALDROP_VERSION="${TEST_VERSION}" \
      MOCK_STATE_DIR="${state_dir}" \
      MOCK_MODE="${mode}" \
      HDIUTIL_RETRY_DELAY_SECONDS="${delay}" \
      bash "${script}" "${out_dir}" "${app_dir}" >/dev/null 2>&- || rc=$?
  else
    PATH="${bin_dir}:${PATH}" \
      TMPDIR="${tmp_dir}" \
      TOTALDROP_VERSION="${TEST_VERSION}" \
      MOCK_STATE_DIR="${state_dir}" \
      MOCK_MODE="${mode}" \
      HDIUTIL_RETRY_DELAY_SECONDS="${delay}" \
      bash "${script}" "${out_dir}" "${app_dir}" >/dev/null 2>"${case_dir}/stderr" || rc=$?
  fi
  CASE_RC="${rc}"
  CASE_DIR="${case_dir}"
  CASE_STATE="${state_dir}"
  CASE_OUT="${out_dir}"
  CASE_TMP="${tmp_dir}"
}

assert_eq() {
  local got="$1"
  local want="$2"
  local msg="$3"
  if [[ "${got}" != "${want}" ]]; then
    echo "FAIL: ${msg} (got='${got}', want='${want}')" >&2
    exit 1
  fi
}

passed=0
for i in 0 1 2; do
  script="${SCRIPTS[$i]}"
  label="${LABELS[$i]}"
  dmg_name="TotalDrop-${TEST_VERSION}-${label}.dmg"

  # a) 2x Resource busy then success (default delay 5 -> sleeps 5, 10)
  run_case "${i}" retry_succeed 5 0
  assert_eq "${CASE_RC}" "0" "${label} retry_succeed rc"
  assert_eq "$(cat "${CASE_STATE}/hdiutil-count")" "3" "${label} retry_succeed calls"
  assert_eq "$(tr '\n' ',' <"${CASE_STATE}/sleeps")" "5,10," "${label} retry_succeed sleeps"
  [[ -f "${CASE_OUT}/SHA256SUMS" ]] || { echo "FAIL: ${label} missing SHA256SUMS" >&2; exit 1; }
  passed=$((passed + 1))

  # b) 3x Resource busy -> exit 42 preserved, no SHA256SUMS, no partial DMG left behind
  run_case "${i}" always_busy 5 0
  assert_eq "${CASE_RC}" "42" "${label} always_busy rc"
  assert_eq "$(cat "${CASE_STATE}/hdiutil-count")" "3" "${label} always_busy calls"
  [[ ! -f "${CASE_OUT}/SHA256SUMS" ]] || { echo "FAIL: ${label} unexpected SHA256SUMS" >&2; exit 1; }
  [[ ! -e "${CASE_OUT}/${dmg_name}" ]] || { echo "FAIL: ${label} partial DMG leaked after final busy failure" >&2; exit 1; }
  passed=$((passed + 1))

  # c) Fatal non-busy error -> 1 call, exit 28 preserved, no partial DMG left behind
  run_case "${i}" fatal_enospc 5 0
  assert_eq "${CASE_RC}" "28" "${label} fatal_enospc rc"
  assert_eq "$(cat "${CASE_STATE}/hdiutil-count")" "1" "${label} fatal_enospc calls"
  [[ ! -e "${CASE_OUT}/${dmg_name}" ]] || { echo "FAIL: ${label} partial DMG leaked after fatal failure" >&2; exit 1; }
  passed=$((passed + 1))

  # d) Closed stderr (2>&-) on retry_succeed -> still retries 3 times and succeeds
  run_case "${i}" retry_succeed 0 1
  assert_eq "${CASE_RC}" "0" "${label} closed-stderr retry_succeed rc"
  assert_eq "$(cat "${CASE_STATE}/hdiutil-count")" "3" "${label} closed-stderr retry_succeed calls"
  [[ -f "${CASE_OUT}/SHA256SUMS" ]] || { echo "FAIL: ${label} closed-stderr missing SHA256SUMS" >&2; exit 1; }
  passed=$((passed + 1))

  # e) Closed stderr (2>&-) on always_busy -> exit 42 preserved, 3 calls, no partial DMG
  run_case "${i}" always_busy 0 1
  assert_eq "${CASE_RC}" "42" "${label} closed-stderr always_busy rc"
  assert_eq "$(cat "${CASE_STATE}/hdiutil-count")" "3" "${label} closed-stderr always_busy calls"
  [[ ! -e "${CASE_OUT}/${dmg_name}" ]] || { echo "FAIL: ${label} closed-stderr partial DMG leaked" >&2; exit 1; }
  passed=$((passed + 1))

  # f) Closed stderr (2>&-) on fatal_enospc -> exit 28 preserved, 1 call, no partial DMG
  run_case "${i}" fatal_enospc 0 1
  assert_eq "${CASE_RC}" "28" "${label} closed-stderr fatal_enospc rc"
  assert_eq "$(cat "${CASE_STATE}/hdiutil-count")" "1" "${label} closed-stderr fatal_enospc calls"
  [[ ! -e "${CASE_OUT}/${dmg_name}" ]] || { echo "FAIL: ${label} closed-stderr fatal partial DMG leaked" >&2; exit 1; }
  passed=$((passed + 1))

  # g) Invalid non-empty delay values rejected before invoking hdiutil (empty uses default 5s)
  bad_idx=0
  for bad_delay in "abc" "-1" "301" "99999999999999999999999"; do
    bad_idx=$((bad_idx + 1))
    case_dir="${TMP_BASE}/${label}-baddelay-${bad_idx}"
    bin_dir="${case_dir}/bin"
    state_dir="${case_dir}/state"
    out_dir="${case_dir}/out"
    app_dir="${out_dir}/TotalDrop.app"
    tmp_dir="${case_dir}/tmp"
    mkdir -p "${state_dir}" "${app_dir}/Contents" "${tmp_dir}"
    make_mock_bin "${bin_dir}"
    rc=0
    PATH="${bin_dir}:${PATH}" \
      TMPDIR="${tmp_dir}" \
      TOTALDROP_VERSION="${TEST_VERSION}" \
      MOCK_STATE_DIR="${state_dir}" \
      MOCK_MODE="retry_succeed" \
      HDIUTIL_RETRY_DELAY_SECONDS="${bad_delay}" \
      bash "${script}" "${out_dir}" "${app_dir}" >/dev/null 2>"${case_dir}/stderr" || rc=$?
    assert_eq "${rc}" "1" "${label} bad_delay='${bad_delay}' rc"
    grep -Fq "HDIUTIL_RETRY_DELAY_SECONDS" "${case_dir}/stderr" || {
      echo "FAIL: ${label} bad_delay='${bad_delay}' missing validation error message" >&2
      exit 1
    }
    [[ ! -f "${state_dir}/hdiutil-count" ]] || { echo "FAIL: ${label} bad_delay='${bad_delay}' called hdiutil" >&2; exit 1; }
    passed=$((passed + 1))
  done

  # h) SIGTERM during backoff sleep exits 143 and removes temporary log
  case_dir="${TMP_BASE}/${label}-sigterm"
  bin_dir="${case_dir}/bin"
  state_dir="${case_dir}/state"
  out_dir="${case_dir}/out"
  app_dir="${out_dir}/TotalDrop.app"
  tmp_dir="${case_dir}/tmp"
  mkdir -p "${state_dir}" "${app_dir}/Contents" "${tmp_dir}"
  make_mock_bin "${bin_dir}"
  PATH="${bin_dir}:${PATH}" \
    TMPDIR="${tmp_dir}" \
    TOTALDROP_VERSION="${TEST_VERSION}" \
    MOCK_STATE_DIR="${state_dir}" \
    MOCK_MODE="sleep_forever" \
    HDIUTIL_RETRY_DELAY_SECONDS="30" \
    bash "${script}" "${out_dir}" "${app_dir}" >/dev/null 2>&1 &
  pid=$!
  ACTIVE_CHILD_PID="${pid}"
  for _ in $(seq 1 50); do
    [[ -f "${state_dir}/sleeps" ]] && break
    /bin/sleep 0.1
  done
  if [[ ! -f "${state_dir}/sleeps" ]]; then
    echo "FAIL: ${label} sigterm never entered sleep" >&2
    exit 1
  fi
  /bin/sleep 0.1
  kill -TERM "${pid}"
  rc=0
  wait "${pid}" || rc=$?
  ACTIVE_CHILD_PID=""
  assert_eq "${rc}" "143" "${label} sigterm rc"
  leftover="$(find "${tmp_dir}" -maxdepth 1 -name 'totaldrop-hdiutil.*' | wc -l | tr -d ' ')"
  assert_eq "${leftover}" "0" "${label} sigterm leftover temp logs"
  passed=$((passed + 1))
done

echo "hdiutil retry mock suite OK (${passed} checks passed across 3 scripts)"
