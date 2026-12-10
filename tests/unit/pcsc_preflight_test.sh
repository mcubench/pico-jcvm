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
check repository_handoff_has_section \
  'grep -qx "## Active PC/SC runs" "${repo_root}/.agent/HANDOFF.md"'

runner="${repo_root}/tools/test-security-unit"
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
check security_runners_do_not_invoke_pcsc_scan \
  '! grep -lE "^[^#]*\<pcsc_scan\>" "${repo_root}"/tools/test-* >/dev/null'

printf 'TEST:SUMMARY fail=%s\n' "${failures}"
(( failures == 0 ))
