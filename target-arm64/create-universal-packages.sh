#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Packages the universal (arm64 + x86_64) TotalDrop.app bundle into both a
# compressed UDZO .dmg and a non-relocatable distribution .pkg, optionally signs
# both with Developer ID Application / Installer, and emits SHA256SUMS.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERSION="${TOTALDROP_VERSION:-0.3.0-beta.6}"
OUT_DIR="${1:-${ROOT_DIR}/dist/universal}"
APP_BUNDLE="${2:-${OUT_DIR}/TotalDrop.app}"
DMG_NAME="TotalDrop-${VERSION}-universal.dmg"
PKG_NAME="TotalDrop-${VERSION}-universal.pkg"
DMG_PATH="${OUT_DIR}/${DMG_NAME}"
PKG_PATH="${OUT_DIR}/${PKG_NAME}"

if [[ ! -d "${APP_BUNDLE}" ]]; then
  echo "error: missing universal app bundle at ${APP_BUNDLE}" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
HDIUTIL_LOG_FILE=""
SLEEP_PID=""
cleanup_work() {
  if [[ -n "${SLEEP_PID}" ]]; then
    kill "${SLEEP_PID}" 2>/dev/null || true
    SLEEP_PID=""
  fi
  if [[ -n "${HDIUTIL_LOG_FILE}" ]]; then
    rm -f "${HDIUTIL_LOG_FILE}"
    HDIUTIL_LOG_FILE=""
  fi
  rm -rf "${WORK_DIR}"
}
trap cleanup_work EXIT
trap 'cleanup_work; exit 130' INT
trap 'cleanup_work; exit 143' TERM

DMG_STAGING="${WORK_DIR}/dmg-staging"
PAYLOAD_ROOT="${WORK_DIR}/payload"
COMPONENT_PLIST="${WORK_DIR}/component.plist"
COMPONENT_PKG="${WORK_DIR}/TotalDrop-component.pkg"
DIST_XML="${WORK_DIR}/distribution.xml"

mkdir -p "${OUT_DIR}" "${DMG_STAGING}" "${PAYLOAD_ROOT}"
cp -R "${APP_BUNDLE}" "${DMG_STAGING}/TotalDrop.app"
ln -s /Applications "${DMG_STAGING}/Applications"
if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
  python3 - "${DMG_STAGING}" "${SOURCE_DATE_EPOCH}" <<'PY'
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

rm -f "${DMG_PATH}" "${PKG_PATH}"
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

create_dmg_with_retry "${DMG_STAGING}" "${DMG_PATH}" "universal"

if [[ -n "${APPLE_DEVELOPER_ID_APPLICATION:-}" ]]; then
  echo "==> [universal] Signing ${DMG_NAME} with Developer ID Application"
  codesign --force --timestamp --sign "${APPLE_DEVELOPER_ID_APPLICATION}" "${DMG_PATH}"
  codesign --verify --verbose=2 "${DMG_PATH}"
fi

cp -R "${APP_BUNDLE}" "${PAYLOAD_ROOT}/TotalDrop.app"
if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
  python3 - "${PAYLOAD_ROOT}" "${SOURCE_DATE_EPOCH}" <<'PY'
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
pkgbuild --analyze --root "${PAYLOAD_ROOT}" "${COMPONENT_PLIST}"
python3 - "${COMPONENT_PLIST}" <<'PY'
import plistlib
import sys
from pathlib import Path

p = Path(sys.argv[1])
data = plistlib.loads(p.read_bytes())
for entry in data:
    if isinstance(entry, dict):
        entry["BundleIsRelocatable"] = False
p.write_bytes(plistlib.dumps(data))
PY

pkgbuild \
  --root "${PAYLOAD_ROOT}" \
  --component-plist "${COMPONENT_PLIST}" \
  --identifier "app.totaldrop.mac.pkg" \
  --version "${VERSION}" \
  --install-location "/Applications" \
  "${COMPONENT_PKG}"

cat >"${DIST_XML}" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>TotalDrop ${VERSION}</title>
  <options customize="never" require-scripts="false" hostArchitectures="arm64,x86_64"/>
  <domains enable_localSystem="true"/>
  <volume-check>
    <allowed-os-versions>
      <os-version min="15.0"/>
    </allowed-os-versions>
  </volume-check>
  <choices-outline>
    <line choice="app.totaldrop.mac.choice"/>
  </choices-outline>
  <choice id="app.totaldrop.mac.choice" title="TotalDrop">
    <pkg-ref id="app.totaldrop.mac.pkg"/>
  </choice>
  <pkg-ref id="app.totaldrop.mac.pkg" version="${VERSION}" onConclusion="none">TotalDrop-component.pkg</pkg-ref>
</installer-gui-script>
EOF

if [[ -n "${APPLE_DEVELOPER_ID_INSTALLER:-}" ]]; then
  echo "==> [universal] Building signed distribution installer ${PKG_NAME}"
  productbuild \
    --distribution "${DIST_XML}" \
    --package-path "${WORK_DIR}" \
    --sign "${APPLE_DEVELOPER_ID_INSTALLER}" \
    --timestamp \
    "${PKG_PATH}"
  pkgutil --check-signature "${PKG_PATH}"
else
  echo "==> [universal] Building unsigned distribution installer ${PKG_NAME} (ADR 0009 account-free CI mode)"
  productbuild \
    --distribution "${DIST_XML}" \
    --package-path "${WORK_DIR}" \
    "${PKG_PATH}"
fi

(
  cd "${OUT_DIR}"
  shasum -a 256 "${DMG_NAME}" "${PKG_NAME}" > SHA256SUMS
)
echo "==> [universal] Created ${DMG_PATH} and ${PKG_PATH}"
