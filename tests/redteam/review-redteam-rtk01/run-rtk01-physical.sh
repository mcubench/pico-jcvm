#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/../../.." && pwd)"
source "$root/tools/common.sh"
reader="${RTK01_READER:-Pico 2 CHOUPI CCID [JCVM CCID] (EE116F37C7E4A04E) 00 00}"
# Shared PC/SC preflight (AGENTS.md): the caller grants host access; refuse
# while a campaign is live or the handoff lists an active run, and confirm the
# exact reader before the first GP command.
require_host_usb_access
busy="$(pcsc_busy_reason)"
[[ -z "$busy" ]] || die "shared PC/SC is busy: $busy"
"$root/tools/list-readers" --pico-only | cut -f2- | grep -Fxq -- "$reader" ||
  die "reader not attached: $reader"
work="$root/build/review-redteam-rtk01"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
log="$root/artifacts/logs/rtk01-physical-ee11-${timestamp}.log"
gp=("$root/tools/env" java -jar "$root/.local-toolchain/globalplatformpro/tool/target/gp.jar" "--reader=$reader")
aids=(A00000015100000301 A000000151000003 A00000015100000401 A000000151000004 A000000151000002)
mkdir -p "$work" "$root/artifacts/logs"
exec > >(tee "$log") 2>&1
printf 'RTK01_PHYSICAL:LOG %s\n' "$log"
printf 'RTK01_PHYSICAL:READER %s\n' "$reader"
printf 'RTK01_PHYSICAL:IMAGE_COORDINATOR source=84c610a3 uf2_sha256=24f9ef8a86a0742df65ad88b2b397c08f8dc776e570f799c85e44df46b2f3638\n'

cleanup() {
  local saved=$?
  trap - EXIT
  set +e
  local failed=0
  printf 'CLEANUP:START order=%s\n' "${aids[*]}"
  for aid in "${aids[@]}"; do
    local list="$work/cleanup-before-${aid}.log"
    if timeout --signal=TERM --kill-after=5s 45s "${gp[@]}" --list >"$list" 2>&1; then
      if grep -Fq "$aid" "$list"; then
        if timeout --signal=TERM --kill-after=5s 60s "${gp[@]}" --delete "$aid" >"$work/delete-${aid}.log" 2>&1; then
          printf 'CLEANUP:DELETE aid=%s result=PASS\n' "$aid"
        else
          printf 'CLEANUP:DELETE aid=%s result=FAIL log=%s\n' "$aid" "$work/delete-${aid}.log"
          failed=1
        fi
      else
        printf 'CLEANUP:DELETE aid=%s result=ABSENT\n' "$aid"
      fi
    else
      printf 'CLEANUP:LIST_BEFORE aid=%s result=FAIL log=%s\n' "$aid" "$list"
      failed=1
    fi
  done
  local final="$work/cleanup-final.log"
  if ! timeout --signal=TERM --kill-after=5s 45s "${gp[@]}" --list >"$final" 2>&1; then
    printf 'CLEANUP:FINAL_LIST result=FAIL log=%s\n' "$final"
    failed=1
  else
    for aid in "${aids[@]}"; do
      if grep -Fq "$aid" "$final"; then
        printf 'CLEANUP:VERIFY aid=%s result=FAIL_still_present\n' "$aid"
        failed=1
      else
        printf 'CLEANUP:VERIFY aid=%s result=ABSENT\n' "$aid"
      fi
    done
  fi
  if (( failed )); then
    printf 'CLEANUP:RESULT FAIL\n'
    exit 1
  fi
  printf 'CLEANUP:RESULT PASS all_five_absent=1\n'
  exit "$saved"
}

initial="$work/initial-list.log"
timeout --signal=TERM --kill-after=5s 45s "${gp[@]}" --list >"$initial" 2>&1
for aid in "${aids[@]}"; do
  if grep -Fq "$aid" "$initial"; then
    printf 'RTK01_PHYSICAL:PREEXISTING aid=%s refusing_to_replace\n' "$aid"
    exit 1
  fi
done
trap cleanup EXIT

timeout --signal=TERM --kill-after=5s 90s "${gp[@]}" --load \
  "$root/build/sio-cross-aid-fixture/contract-cap/sio/contract/javacard/contract.cap"
printf 'LOAD:PASS package=A000000151000002\n'
timeout --signal=TERM --kill-after=5s 90s "${gp[@]}" --install \
  "$root/build/sio-cross-aid-fixture/service-cap/sio/service/javacard/service.cap"
printf 'INSTALL:PASS package=A000000151000003 applet=A00000015100000301\n'
timeout --signal=TERM --kill-after=5s 90s "${gp[@]}" --install \
  "$root/build/sio-cross-aid-fixture/client-cap/sio/client/javacard/client.cap"
printf 'INSTALL:PASS package=A000000151000004 applet=A00000015100000401\n'

timeout --signal=TERM --kill-after=5s 120s "$root/tools/env" java \
  -cp "$work/classes" Rtk01PhysicalSender
printf 'RTK01_PHYSICAL:SENDER_COMPLETE see_APDU_RX_lines=1\n'
