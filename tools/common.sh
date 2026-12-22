#!/usr/bin/env bash

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
local_root="${repo_root}/.local-toolchain"
tool_root="${local_root}/root"
export PICO_HOME="${PICO_HOME:-${local_root}}"
# The repo pins a TinyUSB-patched SDK; ignore an ambient PICO_SDK_PATH (e.g. from
# ~/.bashrc). Override explicitly with PICO_JCVM_SDK_PATH.
export PICO_SDK_PATH="${PICO_JCVM_SDK_PATH:-${PICO_HOME}/sdk}"
export MAVEN_OPTS="${MAVEN_OPTS:-} -Dmaven.repo.local=${local_root}/m2"
source "${repo_root}/tools/toolchain-path.sh"
toolchain_select_path "${local_root}"

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

require_host_usb_access() {
  local no_new_privileges
  if [[ "${PICO_JCVM_HOST_USB_ACCESS:-${PICO2_HOST_USB_ACCESS:-}}" != 1 ]]; then
    die "USB/PCSC commands require the explicit host-access marker; rerun this command with sandbox_permissions=require_escalated and PICO_JCVM_HOST_USB_ACCESS=1"
  fi
  no_new_privileges="$(awk '/^NoNewPrivs:/ { print $2; found=1 } END { if (!found) exit 1 }' /proc/self/status 2>/dev/null)" || \
    die "cannot verify USB/PCSC execution context; rerun with sandbox_permissions=require_escalated"
  if [[ "${no_new_privileges}" != 0 ]]; then
    die "USB/PCSC access is unavailable in this restricted context; rerun with sandbox_permissions=require_escalated"
  fi
}

require_sdk() {
  [[ -f "${PICO_SDK_PATH}/external/pico_sdk_import.cmake" ]] || \
    die "Pico SDK not found at ${PICO_SDK_PATH} (set PICO_SDK_PATH or PICO_HOME)"
}

# The list items ("- ...") of the handoff's "## Active PC/SC runs" section
# must be exactly "- none"; prose in the section is ignored. A missing file or
# section counts as an active run: fail closed (AGENTS.md).
# An entry carrying the field run=$PICO_JCVM_PCSC_OWN_RUN is the caller's own
# run and is ignored, so a run can be listed while it is in progress; every
# other entry, even on the same token, still makes the section busy.
pcsc_handoff_clear() {
  local handoff="${1:-${repo_root}/.agent/HANDOFF.md}" runs
  runs="$(awk -v own="${PICO_JCVM_PCSC_OWN_RUN:+run=${PICO_JCVM_PCSC_OWN_RUN}}" '
            /^## /{s=($0=="## Active PC/SC runs"); if(s)found=1; next}
            s&&/^- /{mine=0; if(own!="")for(i=2;i<=NF;i++)if($i==own)mine=1
                     if(mine)ours=1; else {print; others=1}}
            END{if(!found)print "missing"; else if(ours&&!others)print "- none"}' \
            "${handoff}" 2>/dev/null)" || return 1
  [[ "${runs}" == "- none" ]]
}

# Print why shared PC/SC must not be used now, or nothing when it is free:
# a live campaign process, or an active run recorded in the handoff.
pcsc_busy_reason() {
  local line pid chain ancestors=" " matches=""
  # -f also matches any shell whose command text names a pattern, such as the
  # caller's own wrapper and its forks (review M-4). Skip the caller's
  # ancestors and descendants and name the remaining matches in the reason.
  pid=$$
  while [[ "${pid}" =~ ^[0-9]+$ && "${pid}" -gt 1 ]]; do
    ancestors+="${pid} "
    pid="$(awk '{print $4}' "/proc/${pid}/stat" 2>/dev/null)" || break
  done
  while IFS= read -r line; do
    [[ -n "${line}" ]] || continue
    pid="${line%% *}"
    [[ "${ancestors}" == *" ${pid} "* ]] && continue
    chain="${pid}"
    while [[ "${chain}" =~ ^[0-9]+$ && "${chain}" -gt 1 && "${chain}" != "$$" ]]; do
      chain="$(awk '{print $4}' "/proc/${chain}/stat" 2>/dev/null)" || break
    done
    [[ "${chain}" == "$$" ]] && continue
    matches+="${pid}:${line:${#pid}+1:60};"
  done < <(pgrep -af '[A]lgTestJClient|[j]calgtest-apdu-watchdog|tools/[m]onitor' 2>/dev/null)
  if [[ -n "${matches}" ]]; then
    printf 'live_campaign matches=%s\n' "$(tr '\t' ' ' <<<"${matches}")"
  elif ! pcsc_handoff_clear; then
    echo handoff_active_run
  fi
}

# Restart pcscd through the approved helper only when it is needed and safe.
# The helper restarts pcscd.service, which drops every open PC/SC session on
# every token, including other sessions' campaigns, and even a reader listing
# can disturb them (AGENTS.md). While a JCAlgTest campaign or serial monitor
# is live, do neither: the caller's first GPPro command reports a missing
# reader. Otherwise list the readers and restart only if the exact reader is
# absent.
pcsc_refresh_if_reader_missing() {
  local reader="$1"
  local helper="${2:-/usr/local/sbin/pico2-pcsc-reader}"
  local listing busy
  busy="$(pcsc_busy_reason)"
  if [[ -n "${busy}" ]]; then
    printf 'PCSC:REFRESH_SKIPPED reason=%s reader=%s\n' "${busy}" "${reader}" >&2
    return 0
  fi
  listing="$("${repo_root}/tools/list-readers" 2>/dev/null || true)"
  if cut -f2- <<<"${listing}" | grep -Fxq -- "${reader}"; then
    return 0
  fi
  sudo -n "${helper}"
}

# Preserve grep's 0=present, 1=absent, >1=error distinction for custom wrappers.
gp_match_listing() {
  grep -Eq -- "$1" <<<"$2"
}

# A failed registry read is not proof that a package is absent. Keep cleanup
# disarmed until absence is proven, and never turn a failed final read into PASS.
# gp_listing retains the verified initial registry for existing-instance users.
gp_require_absent() {
  local pattern="$1" match_status=0
  gp_listing="$(gp --list 2>&1)" || die "initial GPPro list failed"
  gp_match_listing "${pattern}" "${gp_listing}" || match_status=$?
  case "${match_status}" in
    0) die "fixture package already installed; refusing to replace it" ;;
    1) return 0 ;;
    *) die "initial GPPro registry pattern match failed" ;;
  esac
}

gp_cleanup_check() {
  local label="$1" pattern="$2" listing match_status=0
  if listing="$(gp --list 2>&1)"; then
    gp_match_listing "${pattern}" "${listing}" || match_status=$?
    if [[ "${match_status}" == 1 ]]; then
      printf '%s:CLEANUP_PASS\n' "${label}" | tee -a "${log}"
      return 0
    fi
  fi
  printf '%s:CLEANUP_FAIL\n' "${label}" | tee -a "${log}"
  return 1
}

# INV-25: CPLC authenticates neither the artifact nor its mode. Require the
# running image's unique build ID and mode to match the build provenance.
# The firmware hash identifies the build UF2. An empty-card package adds storage blocks.
physical_identity() {
  local reader="$1" log="$2" chip provenance uf2 expected cplc actual mode
  local expected_id expected_mode identity_output identity actual_id actual_mode checksum
  chip="$(sed -nE 's/^Pico 2 CHOUPI CCID \[JCVM CCID\] \(([0-9A-F]{16})\) [0-9]{2} 00$/\1/p' <<<"${reader}")"
  [[ -n "${chip}" ]] || die "not an exact Pico JCVM reader name: ${reader}"
  provenance="${repo_root}/build/arm/build-provenance.txt"
  uf2="${repo_root}/build/arm/pico2_choupi.uf2"
  [[ -s "${provenance}" && -s "${uf2}" ]] || die "no build/arm image provenance; run tools/build arm"
  checksum="$(sha256sum "${uf2}")" || die "cannot hash ${uf2}"
  grep -Fxq -- "${checksum}" "${provenance}" ||
    die "build/arm UF2 hash does not match provenance"
  expected="$(sed -n 's/^cplc_source_id=0x//p' "${provenance}")"
  expected_id="$(sed -n 's/^image_build_id=//p' "${provenance}")"
  mode="$(sed -n 's/^mode=//p' "${provenance}")"
  [[ "${expected_id}" =~ ^[0-9A-Fa-f]{32}$ ]] ||
    die "build/arm has no unique image identity; rebuild with tools/build arm"
  expected_id="${expected_id^^}"
  case "${mode}" in
    normal) expected_mode=00 ;;
    diagnostic) expected_mode=01 ;;
    *) die "build/arm provenance has no full-image normal/diagnostic mode" ;;
  esac
  "${repo_root}/tools/env" javac -d "${repo_root}/build/apdu-timer" \
    "${repo_root}/tests/hardware/ApduTimer.java"
  identity_output="$(timeout 30s "${repo_root}/tools/env" java \
    -cp "${repo_root}/build/apdu-timer" ApduTimer "${reader}" \
    SELECT=00A4040000 CPLC=80CA9F7F00 IMAGE_IDENTITY=80CADF7F00)" ||
    die "cannot read CPLC and image identity from ${reader}"
  cplc="$(sed -nE 's/^APDU:RESULT label=CPLC round=0 sw=9000 data=9F7F2A([0-9A-F]{84}) .*/\1/p' <<<"${identity_output}")"
  [[ ${#cplc} -eq 84 ]] || die "cannot read CPLC from ${reader}"
  actual="${cplc:76:8}${cplc:60:8}"
  [[ "${actual}" == "${expected}" ]] ||
    die "token image ${actual} is not the local build/arm image ${expected}; flash it or rebuild"
  identity="$(sed -nE 's/^APDU:RESULT label=IMAGE_IDENTITY round=0 sw=9000 data=DF7F1201([0-9A-F]{32})(00|01) .*/\1\2/p' <<<"${identity_output}")"
  [[ ${#identity} -eq 34 ]] || die "cannot read image identity from ${reader}; rebuild and flash build/arm"
  actual_id="${identity:0:32}"
  actual_mode="${identity:32:2}"
  [[ "${actual_id}" == "${expected_id}" && "${actual_mode}" == "${expected_mode}" ]] ||
    die "token image identity ${actual_id} mode=${actual_mode} does not match build/arm ${expected_id} mode=${expected_mode}; flash it or rebuild"
  printf 'PHYSICAL:IDENTITY chip_id=%s reader=%s firmware_uf2_sha256=%s profile=%s mode=%s image_build_id=%s cplc_source_id=0x%s\n' \
    "${chip}" "${reader}" "${checksum%% *}" \
    "$(sed -n 's/^profile=//p' "${provenance}")" "${mode}" "${actual_id}" \
    "${actual}" | tee -a "${log}"
}
