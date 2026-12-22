#!/usr/bin/env bash
# Shared PC/SC preflight of tools/common.sh and tools/test-security-unit.
# Uses no USB or PC/SC: every runner case stops before host access.
set -uo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "${repo_root}/tools/common.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
failures=0
check() {
  if eval "$2"; then printf 'TEST:PASS %s\n' "$1"
  else printf 'TEST:FAIL %s\n' "$1"; failures=$((failures + 1)); fi
}

printf '# H\n## Active PC/SC runs\n- none\n\n## Next\n- x\n' > "${work}/clear.md"
printf '# H\n## Active PC/SC runs\n- 22A9 JCAlgTest jc305 until 18:00\n' > "${work}/busy.md"
printf '# H\n## Next\n- none\n' > "${work}/nosection.md"
printf '## Active PC/SC runs\n- none\n\nRunners refuse unless this is\n`- none`.\n## Next\n' > "${work}/prose.md"
printf '## Active PC/SC runs\n- none\n- EE11 campaign\n  until 18:00\n' > "${work}/two.md"
check handoff_none_is_clear 'pcsc_handoff_clear "${work}/clear.md"'
check handoff_entry_is_busy '! pcsc_handoff_clear "${work}/busy.md"'
check handoff_none_with_prose_is_clear 'pcsc_handoff_clear "${work}/prose.md"'
check handoff_none_plus_entry_is_busy '! pcsc_handoff_clear "${work}/two.md"'
check handoff_missing_section_is_busy '! pcsc_handoff_clear "${work}/nosection.md"'
check handoff_missing_file_is_busy '! pcsc_handoff_clear "${work}/absent.md"'
printf '## Active PC/SC runs\n- 22A9: run=20261210-0900-x security tier\n' > "${work}/own.md"
printf '## Active PC/SC runs\n- 22A9: run=20261210-0900-x tier\n- 22A9: other campaign\n' > "${work}/ownplus.md"
check own_entry_without_run_id_is_busy '! PICO_JCVM_PCSC_OWN_RUN= pcsc_handoff_clear "${work}/own.md"'
check own_entry_is_ignored 'PICO_JCVM_PCSC_OWN_RUN=20261210-0900-x pcsc_handoff_clear "${work}/own.md"'
check own_run_id_prefix_is_busy '! PICO_JCVM_PCSC_OWN_RUN=20261210-0900 pcsc_handoff_clear "${work}/own.md"'
check other_entry_on_same_token_is_busy \
  '! PICO_JCVM_PCSC_OWN_RUN=20261210-0900-x pcsc_handoff_clear "${work}/ownplus.md"'
printf '## Active PC/SC runs\n\n## Next\n' > "${work}/empty.md"
check empty_section_is_busy '! PICO_JCVM_PCSC_OWN_RUN=20261210-0900-x pcsc_handoff_clear "${work}/empty.md"'
check repository_handoff_has_section \
  'grep -qx "## Active PC/SC runs" "${repo_root}/.agent/HANDOFF.md"'

runner="${repo_root}/tools/test-security-unit"
# Replay only the runner's reader checks with a missing reader.
asymm_reader_order() (
  reader_name=mock
  ready=
  pcsc_refresh_if_reader_missing() { ready="$1"; }
  physical_identity() { [[ "$ready" == "$1" ]] && echo identified; }
  source <(grep -E '^(physical_identity|pcsc_refresh_if_reader_missing) ' \
    "${repo_root}/tools/test-asymm-crypto-pcsc")
)
check asymm_refresh_before_identity '[[ "$(asymm_reader_order)" == identified ]]'

for bad in 'x (EE116F37C7E4A04E) 00 00' \
           'Pico 2 CHOUPI CCID [JCVM CCID] (EE116F37C7E4A04E)' \
           'Pico 2 CHOUPI CCID [JCVM CCID] (ee116f37c7e4a04e) 00 00'; do
  out="$(PICO_JCVM_HOST_USB_ACCESS=1 "${runner}" --tier physical --reader "${bad}" 2>&1)"
  rc=$?
  check "physical_rejects_reader:${bad}" '(( rc == 2 )) && [[ "${out}" == *"exact name"* ]]'
done

out="$(PICO_JCVM_HOST_USB_ACCESS= PICO2_HOST_USB_ACCESS= "${runner}" --tier vpcd gp-get-data-vpcd 2>&1)"
rc=$?
check all_skipped_selection_exits_3 \
  '(( rc == 3 )) && [[ "${out}" == *"TEST:SKIP gp-get-data-vpcd reason=no_host_access"* ]]'
# DR-09-PCSC: a selection that runs something and skips something exits 0
# and reports both counts; only an all-skipped selection exits 3.
out="$(PICO_JCVM_HOST_USB_ACCESS= PICO2_HOST_USB_ACCESS= "${runner}" --tier vpcd \
  apdu-util gp-get-data-vpcd 2>&1)"
rc=$?
check mixed_pass_and_skip_selection_exits_0 \
  '(( rc == 0 )) && [[ "${out}" == *"TEST:PASS apdu-util"* ]] &&
   [[ "${out}" == *"TEST:SKIP gp-get-data-vpcd reason=no_host_access"* ]] &&
   [[ "${out}" == *"pass=1 fail=0 skip=1"* ]]'
check security_runners_do_not_invoke_pcsc_scan \
  '! grep -lE "^[^#]*\<pcsc_scan\>" "${repo_root}"/tools/test-* >/dev/null'

printf 'TEST:SUMMARY fail=%s\n' "${failures}"
(( failures == 0 ))
