#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Packages TotalDrop.app (Apple Silicon arm64) into a compressed UDZO .dmg
# with an Applications drop-link, optionally signs with Developer ID Application,
# and emits SHA256SUMS.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERSION="${TOTALDROP_VERSION:-0.3.0-beta.6}"
OUT_DIR="${1:-${ROOT_DIR}/dist/arm64}"
APP_BUNDLE="${2:-${OUT_DIR}/TotalDrop.app}"
STAGING_DIR="${OUT_DIR}/dmg-staging"
DMG_NAME="TotalDrop-${VERSION}-arm64.dmg"
DMG_PATH="${OUT_DIR}/${DMG_NAME}"

if [[ ! -d "${APP_BUNDLE}" ]]; then
  echo "error: missing app bundle at ${APP_BUNDLE}" >&2
  exit 1
fi

HDIUTIL_LOG_FILE=""
SLEEP_PID=""
cleanup_hdiutil_log() {
  if [[ -n "${SLEEP_PID}" ]]; then
    kill "${SLEEP_PID}" 2>/dev/null || true
    SLEEP_PID=""
  fi
  if [[ -n "${HDIUTIL_LOG_FILE}" ]]; then
    rm -f "${HDIUTIL_LOG_FILE}"
    HDIUTIL_LOG_FILE=""
  fi
  rm -rf "${STAGING_DIR}"
}
trap cleanup_hdiutil_log EXIT
trap 'cleanup_hdiutil_log; exit 130' INT
trap 'cleanup_hdiutil_log; exit 143' TERM

mkdir -p "${OUT_DIR}"
rm -rf "${STAGING_DIR}" "${DMG_PATH}"
mkdir -p "${STAGING_DIR}"
cp -R "${APP_BUNDLE}" "${STAGING_DIR}/TotalDrop.app"
ln -s /Applications "${STAGING_DIR}/Applications"
if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
  python3 - "${STAGING_DIR}" "${SOURCE_DATE_EPOCH}" <<'PY'
import os, sys
root, epoch = sys.argv[1], int(sys.argv[2])
for dirpath, dirnames, filenames in os.walk(root, topdown=False):
    for name in filenames + dirnames:
        p = os.path.join(dirpath, name)
        try:
            os.utime(p, (epoch, epoch), follow_symlinks=False)
        except (NotImplementedError, OSError):
            pass
    try:
        os.utime(dirpath, (epoch, epoch), follow_symlinks=False)
    except (NotImplementedError, OSError):
        pass
PY
fi

create_dmg_with_retry() {
  local staging_dir="$1"
  local dmg_path="$2"
  local label="$3"
  local max_attempts=3
  local delay_seconds="${HDIUTIL_RETRY_DELAY_SECONDS:-5}"
  case "${delay_seconds}" in
    ""|*[!0123456789]*)
      echo "error: HDIUTIL_RETRY_DELAY_SECONDS must be a non-negative integer (0-300)" >&2
      return 1
      ;;
  esac
  delay_seconds="${delay_seconds#"${delay_seconds%%[!0]*}"}"
  if [[ -z "${delay_seconds}" ]]; then
    delay_seconds=0
  fi
  if [[ "${#delay_seconds}" -gt 3 ]] || [[ "${delay_seconds}" -gt 300 ]]; then
    echo "error: HDIUTIL_RETRY_DELAY_SECONDS must be a non-negative integer (0-300)" >&2
    return 1
  fi

  local attempt=1
  HDIUTIL_LOG_FILE="$(mktemp "${TMPDIR:-/tmp}/totaldrop-hdiutil.XXXXXX")"
  while true; do
    local rc=0
    hdiutil create \
      -volname "TotalDrop" \
      -srcfolder "${staging_dir}" \
      -ov \
      -format UDZO \
      "${dmg_path}" >"${HDIUTIL_LOG_FILE}" 2>&1 || rc=$?
    if [[ "${rc}" -eq 0 ]]; then
      cat "${HDIUTIL_LOG_FILE}"
      rm -f "${HDIUTIL_LOG_FILE}"
      HDIUTIL_LOG_FILE=""
      return 0
    fi
    cat "${HDIUTIL_LOG_FILE}" >&2 || true
    if [[ "${attempt}" -lt "${max_attempts}" ]] && LC_ALL=C grep -Fqi "Resource busy" "${HDIUTIL_LOG_FILE}"; then
      echo "==> [${label}] hdiutil create hit 'Resource busy' (attempt ${attempt}/${max_attempts}); retrying in ${delay_seconds}s" >&2 || true
      rm -f "${dmg_path}"
      if [[ "${delay_seconds}" -gt 0 ]]; then
        sleep "${delay_seconds}" &
        SLEEP_PID=$!
        wait "${SLEEP_PID}" || true
        SLEEP_PID=""
      fi
      attempt=$((attempt + 1))
      delay_seconds=$((delay_seconds * 2))
      continue
    fi
    rm -f "${dmg_path}" || true
    rm -f "${HDIUTIL_LOG_FILE}"
    HDIUTIL_LOG_FILE=""
    return "${rc}"
  done
}

create_dmg_with_retry "${STAGING_DIR}" "${DMG_PATH}" "arm64"

rm -rf "${STAGING_DIR}"

if [[ -n "${APPLE_DEVELOPER_ID_APPLICATION:-}" ]]; then
  echo "==> [arm64] Signing ${DMG_NAME} with Developer ID Application"
  codesign --force --timestamp --sign "${APPLE_DEVELOPER_ID_APPLICATION}" "${DMG_PATH}"
  codesign --verify --verbose=2 "${DMG_PATH}"
fi

(
  cd "${OUT_DIR}"
  shasum -a 256 "${DMG_NAME}" > "${DMG_NAME}.sha256"
  if [[ -f SHA256SUMS ]]; then
    awk -v name="${DMG_NAME}" '$2 != name && $2 != ("*" name)' SHA256SUMS > SHA256SUMS.tmp
    cat "${DMG_NAME}.sha256" >> SHA256SUMS.tmp
    mv SHA256SUMS.tmp SHA256SUMS
  else
    mv "${DMG_NAME}.sha256" SHA256SUMS
  fi
  rm -f "${DMG_NAME}.sha256"
)
echo "==> [arm64] Created ${DMG_PATH}"
