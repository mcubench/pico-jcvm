# NVM recovery model (SP-NVM-RECOVERY-MODEL)

What the host store, model and injection checks cover for interrupted
persistent operations, and what only a power-cut rig can show. State at
`20261210-2237-ownerpin-restore-failure`. Owners: INSTALL gaps go to
DR-09-INSTALL, PUT KEY to REV6-B7, physical tears to SP-PHYSICAL-TEAR.
No requirement status is assigned here.

Legend: **cut model** means a simulated power cut at every programmed
or erased byte (or a randomized sample) in the RP2350 overlay test
(`tests/unit/rp2350_fs_overlay`, `SimulatedPowerCut` thrown from
`flash_safe_execute`). **Failure injection** means a write or allocation
made to fail without losing power. **Hardware** means a physical
interruption on a token.

## Physical memory (NVM-02)

- Device: the 2 MiB RP2350 XIP QSPI flash. The firmware programs whole
  256-byte pages (`FLASH_PAGE_SIZE`, `flash_range_program`) and erases
  4 KiB sectors (`FLASH_SECTOR_SIZE`, `flash_range_erase`). Programming only
  clears bits; erased bytes read `FF`.
- Layout (`src/flash_layout.hpp`): two 160 KiB filesystem snapshot slots
  (`0x28000`), each with a one-sector header that carries the generation,
  a payload CRC-32 and a header CRC-32 (`src/pico_filesystem.cpp`
  `FilesystemHeader`); eight 68 KiB CAP slots, each with its registry
  header mirrored in its own sector.
- How the store uses it: a snapshot is written to the inactive slot and
  its header last, so the previous generation stays valid until the new
  header is complete. Journal entries are whole pages appended to the
  active slot, each ending in a CRC-32; a bad CRC ends replay, and the next
  commit is then a full snapshot in the other slot.
- Tear assumption: the cut model (`SimulatedPowerCut`) counts every byte
  the mock programs or erases (`before_flash_mutation` per byte in
  `flash_range_program`/`flash_range_erase`), so it produces partly
  programmed pages and partly erased sectors at byte granularity. A test-only
  hook also cuts journal replay before it starts, before each record and
  after replay. A separate injection drops one programmed byte while the
  call succeeds
  (`commit_tag_readback_mismatch_refuses_transactional_publication`). Not
  modeled: a byte with only some bits cleared, or weakly erased bits that
  read inconsistently. For those the design relies on the CRCs, falling back
  to the previous generation or the last valid journal entry. That is
  reasoned, not tested, and SP-PHYSICAL-TEAR has no rig.

## Matrix

| Operation | Old-or-new committed state | Retry state after recovery | Evidence | Gap |
| --- | --- | --- | --- | --- |
| Single tag commit (`fs_commit_tag`, the durable-write primitive) | Cut model: `commit_tag_every_power_cut_is_atomic` | — | `tools/test-rp2350-fs-overlay` | Hardware |
| Journal append and grouped records | Cut model: `journal_append_every_power_cut_is_atomic`, `journal_group_every_power_cut_is_atomic` | — | same | Hardware |
| Multi-record filesystem snapshot | Cut model: `filesystem_1000_randomized_multi_record_power_cuts_are_atomic`; CRC fallback to the previous generation | — | same | Hardware |
| Applet transaction (begin/commit/abort) | Cut model: 257 cuts through the native begin/commit API cover a scalar and atomic array update, including post-commit; functional rollback covers fields, arrays, created objects and nested commits | Every old-state transaction commits on retry; failed promotion and alias writes retry the same live object | `applet_transaction_every_commit_power_cut_is_atomic_and_retries`, `tools/test-rp2350-fs-overlay`, `tools/test-persistent-transaction` | Created-object and alias graphs are functional rather than separately cut-modeled; hardware |
| Transaction capacity and allocation | Functional: snapshot allocation/growth failure keeps commit capacity | — | `snapshot_allocation_failure_*`, `snapshot_growth_failure_*` | — |
| Non-atomic copy/fill | Cut model: 257 native range-commit cuts accept old, new or mixed old/new elements after a tear and require a complete new value after reported success; none of the cuts produced a mixed array | Every cut retries to the complete new value; overlapping atomic-write abort control remains functional | `non_atomic_array_range_cuts_preserve_valid_values_and_retry`, `non_atomic_array_range_survives_overlapping_atomic_write_and_abort`; scratch-allocation injection (`tools/test-scratch-alloc-vpcd`) | Partial results are permitted but not observed in this journal-backed case; hardware |
| INSTALL journal | Cut model: `install_journal_clear_1000_power_cuts_recover_old_or_cleared_state`; functional journal commit/rollback/erase | Lifecycle recovery removes unenabled staged loads | `tools/test-rp2350-fs-overlay`, `tools/test-install-failure-inventory-vpcd` | Full INSTALL under cuts: DR-09-INSTALL |
| Package DELETE | Cut model: `package_delete_compaction_recovers_atomically_after_power_cuts`; transactional prefix delete restores after partial erase | `lifecycle_recovery_finishes_package_delete_after_filesystem_commit` | same | Hardware |
| Persistent reclamation (GC) | Cut model: `persistent_reclamation_1000_power_cuts_recover_old_or_clean_state_and_retry` | Retry after recovery is part of that case | same | Hardware |
| CAP registry metadata | Cut model: `cap_registry_metadata_update_recovers_previous_header_after_cut`, `cap_registry_mirror_preserves_installed_header_after_cut` | — | same | Hardware |
| Legacy layout migration | Cut model: `legacy_migration_recovers_after_power_cut`; allocation failure in the legacy-tag copy returns NO_RESOURCE before identity allocation with unchanged live tag and legacy body | Existing failed-alias and post-failure store controls survive restart | `tools/test-rp2350-fs-overlay`, `legacy_tag_copy_allocation_failure_preserves_legacy_state`, `tools/test-persistent-transaction` | Physical legacy-store image and ARM allocation injection |
| Rollback sync failure | Failure injection: `failed_rollback_sync_quarantines_until_reset_restores_committed_state` | Quarantine until reset | same | — |
| OwnerPIN retry charging | Cut model: 771 composed presentations use the real durable-field write and native constant-time comparison; failed attempts recover three/two, and successful attempts report validation only after comparison and restoration. One explicit reset follows a completed charge before comparison | Every recovered two/three counter completes a failed or successful retry; failed restore also clears validation (`--inject-ownerpin-restore`) | `ownerpin_durable_charge_and_native_compare_cuts_preserve_order`, `tools/test-rp2350-fs-overlay`, `tools/test-scratch-alloc-vpcd` | Composed native sequence, not the linked Java `check()` caller under cuts; hardware |
| SCP03 failed-authentication counter (GP-03) | Cut model: 257 real `externalAuthenticate` charge cuts recover absent/zero or one; the attempt is refused and no session becomes active, including a cut after the final charge byte | Every recovered value accepts one further charged failed attempt and survives reboot | `scp03_failed_authentication_charge_cuts_persist_without_session`, `scp03_keys_test`, `tools/test-rp2350-fs-overlay` | Hardware |
| PUT KEY | Failure injection: rejected fixed-length write restores the previous record or absence | Later sync and reopen preserve the prior key record and an unrelated update | REV6-B7 | Physical failure and cut evidence and candidate key replacement: REV6-B7 |
| Interruption during recovery | Cut model: 517 paired cuts cover every journal-append byte and a post-commit append, followed by a cut at each replay step. Interrupted replay performs no flash mutation; the next boot recovers old-or-new state and an old-state retry commits. A separate case interrupts snapshot repair after 4,160 byte mutations | Journal replay and lifecycle cases (`*_recovered_again`) check retry | `journal_append_and_replay_paired_power_cuts_are_atomic`, `filesystem_snapshot_falls_back_after_interrupted_repair`, `tools/test-rp2350-fs-overlay` | Only one snapshot-repair interruption point is covered; hardware |

## Findings

- The commit primitives (tag commit, journal append and group, snapshot)
  have exhaustive or 1000-trial cut models. Unless separately cut-modeled in
  the matrix, every higher operation that reduces to them inherits atomicity
  only as far as that reduction is right, and the reduction itself is checked
  functionally, not under cuts.
- Paired journal append/replay cuts passed in the host overlay
  (`20261213-0941-nvm-paired-journal-cuts`). Replay changes RAM only, so each
  injected second cut left flash unchanged and the following boot recovered.
- Native applet scalar/array commit cuts passed
  (`20261213-1042-nvm-applet-transaction-cuts`). Created-object and alias-graph
  transaction behavior remains functional evidence rather than a separate cut
  model.
- Non-atomic array-range cuts accept the contract's permitted element mix;
  this journal-backed implementation recovered whole old/new arrays in all 257
  cases (`20261213-1052-nvm-nonatomic-array-cuts`).
- Real SCP03 failed-authentication charge cuts passed
  (`20261213-1112-nvm-scp03-charge-cuts`). All 257 attempts were refused without
  an active session, recovered a valid old/new counter and accepted a retry;
  the post-final-byte cut retained the charge even though no success result
  returned.
- OwnerPIN charge/comparison ordering passed 771 composed native-sequence cases
  (`20261213-1152-nvm-ownerpin-charge-cuts`). This uses the production durable
  write and comparison functions, with the Java caller sequence composed by the
  test; it is not a linked Java `check()` cut run. An explicit reset after the
  durable decrement and before comparison preserves the charge and requires a
  fresh validated result on retry.
- Not modeled: the full Java OwnerPIN `check()` caller under cuts. The OwnerPIN
  and SCP03 ordering models still need physical tear evidence.
- The targeted snapshot-repair cut passed in the host overlay
  (`20261211-1414-nvm-interrupted-repair`). Physical tear behavior remains
  open under SP-PHYSICAL-TEAR.
