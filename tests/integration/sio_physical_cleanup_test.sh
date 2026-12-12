#!/usr/bin/env bash
# Exercise the physical wrapper's EXIT cleanup without calling PC/SC.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
wrapper="${1:-${root}/tools/test-sio-cross-aid-physical}"
scratch="$(mktemp -d)"
trap 'rmdir "${scratch}"' EXIT

service=A000000151000003
applet=${service}01
fixture_aids=("${service}" "${applet}")
gp_list="${scratch}/list"
gp_delete="${scratch}/delete"
gp=(fake-gp)

# The package advertises an applet module even when no instance exists.
fake-gp() {
  case "$1" in
    --list)
      if [[ -e "${scratch}/package" ]]; then
        printf 'PKG: %s (LOADED)\n     Applet: %s\n' "${service}" "${applet}"
      fi
      if [[ -e "${scratch}/applet" ]]; then
        printf 'APP: %s (SELECTABLE)\n' "${applet}"
      fi
      ;;
    --delete)
      case "$2" in
        "${applet}") unlink "${scratch}/applet" ;;
        "${service}")
          [[ ! -e "${scratch}/applet" ]] && unlink "${scratch}/package"
          ;;
      esac
      ;;
  esac
}
timeout() {
  shift 3
  "$@"
}

source <(sed -n '/^cleanup() {$/,/^}$/p' "${wrapper}")
for state in partial absent; do
  touch "${scratch}/package"
  if [[ "${state}" == partial ]]; then touch "${scratch}/applet"; fi
  status=0
  # The old wrapper left this flag set after a failed same-AID reinstall.
  output="$(service_applet_deleted=1; trap cleanup EXIT; exit 7)" || status=$?
  if [[ "${status}" != 7 || "${output}" != 'SIO_PHYSICAL:CLEANUP result=PASS' ||
        -e "${scratch}/package" || -e "${scratch}/applet" ]]; then
    printf 'SIO_CLEANUP:FAIL case=%s status=%s\n%s\n' "${state}" "${status}" "${output}" >&2
    for path in package applet list delete; do
      if [[ -e "${scratch}/${path}" ]]; then unlink "${scratch}/${path}"; fi
    done
    exit 1
  fi
  printf 'SIO_CLEANUP:PASS case=%s\n' "${state}"
done
unlink "${gp_list}"
unlink "${gp_delete}"
