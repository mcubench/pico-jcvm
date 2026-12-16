# Handoff

Updated 2026-12-16. See [v0.4 plan](../TODO_v04.md), [TODO](../TODO.md), and
[external requests](EXT_REQUESTS.md).

## Active PC/SC runs
- none

PC/SC runners refuse or skip unless this section is exactly `- none`.
A live run entry must name the chip, run ID and work. A runner started with
`PICO_JCVM_PCSC_OWN_RUN=<Step-Id>` ignores only its own entry.

## Last recorded physical evidence

- 07E74C5D7A038DEC (reader suffix `01 00`) ran the Linux empty-card campaign for candidate `36aa6d5a` (`20261215-5400-campaign-36aa6d5a`): clean-checkout empty-card UF2 `611a5e2a…6d88`, 25 physical security runners, 64/65-frame batch and three clean-flash support passes all pass. The token now runs that empty-card image with an ISD-only registry.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed all 24 runners of `tools/test-security-unit --tier physical` on source `cde25710` (`20261215-4100-physical-tier-final`), incl. the new `install-foreign-applet`, `aid-namespace` and `static-array-initializer` wrappers and `static-offset` with 4 cases. The last runner (`rollback-failure`) reflashes a normal max_crypto image, which the token now runs.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed all 21 runners of `tools/test-security-unit --tier physical` on source `fe0576c5` (`20261215-2300-capin12-physical-tier`): 10 on the cycle image `0cfc777b…831b`, then, after a re-cycle so the token matched `build/arm`, the 11 identity-checked ones on `9d4922a2…9a1e` (normal max_crypto). `allocation-pressure` and `rollback-failure` reflash the token. The token now runs `9d4922a2…9a1e`.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed `cycle choupi --profile max_crypto` (UF2 `0cfc777b…831b`, source `fe0576c5`, normal), the 14 RTK3-G01 review vectors with the A-3 victim-state value `8507`, the default cross-AID probe, `test-cap-malformed-physical` (36 images), `test-same-cap-library-static-physical`, `test-static-offset-physical` and `test-cap-upgrade-physical`, all with cleanup (`20261215-2200-capin12-physical`). It was first emptied with `package-empty-card-uf2` and `tools/flash`. F42DD9D07D6D2B07 now runs the normal max_crypto cycle image (UF2 `16034e06…f0ac`, same source); it briefly ran an old-source `baseline` image during bisecting.

Earlier per-token observations, including EE116F37C7E4A04E and the Windows
reader, remain in `git show c4f12bcf:.agent/HANDOFF.md` and progress.md.
No board was queried or changed during the architecture work.

## Work in progress

- 20261216-1250-functional-architecture reconstructed f93a9485 in
  docs/FUNCTIONAL_ARCHITECTURE.md. See its progress register for B1
  hashes, T1–19 passes, T20 SEC-NATIVE-INDEX failure and INV-03 gap.
  No board changes or new release evidence.

- 20261216-1102-architecture-review clarified admission, recovery and
  session semantics. Host rerun reproduced SEC-NATIVE-INDEX on both
  headers. No board, firmware or verdict changes.

- 20261216-0755-architecture completed the reconstruction at c4f12bcf.
  See docs/SECURITY_ARCHITECTURE.md and the Q1–Q6 register in
  security/SECURITY_ARCHITECTURE_PROGRESS.md. SEC-NATIVE-INDEX is a
  failed generated-header test assertion. Review the evidence before
  claiming all checks passed. No implementation or verdict changes.
- Candidate 36aa6d5a has the Linux record above. See progress.md
  20261215-5600-candidate-windows-results-36aa6d5a and 20261216-1246-windows-resume.
  Windows chip 4CDA5BC1B136E46A completed 1,933 cases across two sessions.
  DELETE took 4.934 s and left only the ISD.
  Apply AGENTS.md for candidate-specific power-removal decisions.
  The user set SEC_INV_001/002 to pass for that candidate. C12R2-D1
  remains an owner decision. No release decision was made here.
- The previous handoff reports a fresh recursive checkout blocked on
  remote submodule availability. Local pins were present except the
  nested STM32CubeF4 gitlink. Remote availability was not rechecked.
- Raw CCID ABORT requires coordinated USB and PC/SC access. Direct legacy
  migration replay needs a pre-migration store. Consult TODO_v04.md,
  TODO.md and progress.md for remaining work and prior board evidence.
