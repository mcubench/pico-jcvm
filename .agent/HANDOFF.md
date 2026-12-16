# Handoff

Updated 2026-12-13. See [v0.4 plan](../TODO_v04.md), [TODO](../TODO.md), and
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

- 07E74C5D7A038DEC (reader suffix `01 00`) was flashed with the empty-card normal max_crypto UF2 `3b696858…8f67` (firmware `e73339ed…b976`, clean checkout of `6efec0c0`) and passed 20 security-tier physical runners plus the 14 RTK3-G01 review vectors, all with cleanup (`20261214-3500-candidate-6efec0c0-physical`). The token now runs it; do not run `rollback-failure` or a development cycle on it if that image must stay exact.

- 22A9DEAAA3D09795 (reader suffix `03 00`) ran a diagnostic profiling image of `363913b1` for the A-5 flash metrics (`20261214-3400-rtk3-a5-flash-metrics`): sync_bytes=0, journal_bytes=256. It was restored to the normal max_crypto UF2 `d3bfb742…97f0` (cycle passed). The token now runs that image.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed all 21 runners of `tools/test-security-unit --tier physical` (the last 12 on the final image), including `rollback-failure` and `allocation-pressure`, on a normal max_crypto image of the main checkout at `dfc97c8b`, UF2 `59f649e2…b22a` (`20261214-3300-security-tier-physical-full`). The token now runs it. Development evidence, not empty-card acceptance.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed `sio-nested`, `sio-activity`, `cap-upgrade`, `exception-field` and `install-budget` through `tools/test-security-unit --tier physical` on a normal max_crypto image built from the main checkout at `4ce82357`, UF2 `edd57d6c…fdf8` (`20261214-3200-security-tier-physical-five`). The token now runs it. Development evidence, not empty-card acceptance.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed the 14 RTK3-G01 review vectors (`SIO_CROSS_AID_REVIEW_TEST=1 tools/test-sio-cross-aid-physical`) and the default cross-AID SIO probe, both with cleanup, on a normal max_crypto image built from the main checkout at `0df7e433` (tracked tree clean, three untracked review docs), UF2 `d5b5aeaa…b229` (`20261214-2700-rtk3-physical-review`). The token now runs it. Development evidence, not empty-card acceptance.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed the nested three-package SIO replay with six real firmware restarts (`SIO_NESTED_PHYSICAL_RESTART=1 tools/test-sio-nested-physical`, 97 vectors, cleanup PASS) on a clean-checkout normal max_crypto image of `5f862d21`, UF2 `49712d1b…6bba` (`20261213-3300-rv02-nested-post-restart`). The token now runs it.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed the runtime cycle, default cross-AID SIO, the cold foreign-root GC probe, the same-CAP library-static suite and the 36-image malformed-CAP suite, all with cleanup, on a clean-checkout normal max_crypto image of `43256b97`, UF2 `f3b7066a…6291` (`20261213-3160-dr10-legacy-foreign-hw`). The token now runs it.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed the runtime cycle, default cross-AID SIO, the cold foreign-root GC probe and its no-GC control, the same-CAP library-static suite and the 37-APDU nested SIO replay, all with cleanup, on a clean-checkout normal max_crypto image of `a64b8288`, UF2 `db3875ae…d62` (`20261213-3110-dr10-nested-settle-hw`). The token now runs it.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed the runtime cycle, cross-AID SIO, 37-APDU nested SIO, 36-image malformed-CAP and JCSystem transaction physical suites with cleanup on a clean-checkout normal max_crypto image of `e26bc698`, UF2 `e77a3ef2…e1ee` (`20261213-3050-sibling-frame-restore-hw`). The token now runs it.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed the runtime cycle, the cross-AID
  SIO suite, the 37-APDU nested SIO replay and the 36-image malformed-CAP suite with
  cleanup on a clean-checkout normal max_crypto image of `829aafa4`, UF2
  `60825f72…20be` (`20261213-2900-capin04-ext-header-hw`). The token now runs it.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed the 37-APDU three-package nested
  SIO replay with cleanup on a clean-checkout normal max_crypto image of `74b827d3`,
  UF2 `1a77bb6e…5adc` (`20261213-2710-rv02-nested-physical`). The token now runs it.

- 22A9DEAAA3D09795 ran a diagnostic profiling image of `fe14bcd3` for the REV6-A1
  static-write flash metrics (`20261213-2620-rev6-a1-static-metrics`) and was
  restored to the clean normal max_crypto UF2 `6d791247…efe4` (cycle passed).
  Static store APDU: sync_bytes=0, journal_bytes=256.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed the malformed-CAP physical suite
  (36 LOAD-rejected, 7 receiver, 1 runtime, 1 install-rejected images), the
  64/65-frame and nested caller-state checks and the cross-AID SIO suite on a
  clean-checkout normal max_crypto image of `a0753ed7`, UF2 `ddada6ff…74e7`
  (`20261213-2540-capin-physical-batch`). The token now runs that image.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed all 16 direct `externalAccess`
  contract vectors and the reset restore on a clean-checkout normal max_crypto
  UF2 `57a40660…6d5d` of `052fd839` (`20261213-2450-ctx01-direct-physical`).
  The token now runs that image.

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed the cold foreign-root probe
  with GC and the no-GC control from a clean checkout of `34450952` (normal
  max_crypto UF2 `3d4c7666…a270`, `20261213-2330-dr10-clean-checkout`). The token
  now runs that image.

- 22A9DEAAA3D09795 ran diagnostic profiling images for the DR-10 write cost
  (`20261213-2300-dr10-fs-metrics`) and was restored to normal max_crypto UF2
  `c91fe669…179d` (cycle passed). Store APDU `6B`: sync_bytes=0, journal_bytes
  768 before and 1024 after option A.

- 22A9DEAAA3D09795 (reader suffix `03 00`), normal max_crypto UF2 `2855640f…9a3b`,
  build ID `2DB352E1…`, passed the cold foreign-root probe with GC (5 APDUs) and
  the no-GC control (4 APDUs) with cleanup (`20261213-2230-dr10-cold-root-physical`).

- On 22A9DEAAA3D09795, normal max_crypto UF2 `815a2dd6…1c41` passed the
  four Cipher factory controls and cleanup (`20261213-1825-native-cipher-constructors`).

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed all 18 runtime checks,
  the focused Util.setShort transaction probe and the RMI probe with
  cleanup on normal max_crypto UF2 `815a2dd6…1c41` (`20261213-1823-native-util-set-short`).
  The BCD runtime probe remains open (`20261213-1821-native-bcd-format`).

- 07E74C5D7A038DEC runs the integrated normal max_crypto development image
  from `4bb08818`, UF2 `9d58cdfa…f674`. The development cycle passed all 18
  runtime checks and preserved installed storage
  (`20261213-1801-prepush-integration`).

- EE116F37C7E4A04E, normal max_crypto UF2 `b13abb43…49e7`, passed the BasicService
  incoming-state probe, all 124 Service calls, and the scoped physical API
  deployment and extended-support checks with cleanup.
- 22A9DEAAA3D09795, normal max_crypto UF2 `7582018b…d55b`, passed 18 runtime
  checks. The preceding exception-header image passed the targeted allocation
  failure and recovery probe.
- F42DD9D07D6D2B07, normal max_crypto UF2 `b94d287e…18ba`, passed 18 runtime
  checks and exact-hash diagnostics exclusion for the wrapper review.
- 07E74C5D7A038DEC (reader suffix `01 00`) has separate normal-image records
  from the integrated histories. RV17-OOM UF2 `a99f6fa3…aef7` passed 18 runtime
  checks and diagnostics exclusion. Its preceding image passed 76 physical
  transaction checks with cleanup. Profiling on a separate image measured
  60 graph APDUs with `sync_bytes=0 journal_bytes=12032`.
- On the CTX provenance correction, UF2 `a524a068…003a2` passed direct/app-owned
  argument, private denial and SIO-assisted reset controls with cleanup.
  On snapshot-allocation image `ef7c8599…2497`, the cold foreign-root test and
  its no-GC control both returned `6F00` after restart and PIN validation.
  Diagnose restored root/native-session state under DR-10-COLD-GC.
- Windows 4CDA passed mixed workload, DELETE and reconnect checks on
  `683cb68b`. The intermittent arrival timeout remains open under HOST-01.

## Work in progress

- 2026-12-16 (20261216-0732-security-architecture-plan) Planning complete in
  security/SECURITY_ARCHITECTURE_PLAN.md. Begin P only on a subsequent assignment.
  No hardware activity or release decision.

- 2026-12-15 (`20261215-5600-vpcd-tier-final`): the five second-review tasks
  `C12R2-01..05` are done on 22A9DEAAA3D09795 (normal `max_crypto`, no packages
  left); the VPCD security tier at `fa5d1c44` is `pass=53 fail=0 skip=0`. Still
  the user's: release-candidate designation (the HEAD bundle is not designated,
  firmware changed after `6efec0c0`), Windows and power-removal runs, AC-01/02,
  the `SEC_INV_001/002` verdict and `C12R2-D1` (Descriptor-free admission).

- Exact empty-card release acceptance remains open. Fresh recursive checkout
  is blocked by the three existing submodule pins, reconfirmed against their
  configured remotes during pre-push integration.
- Raw CCID ABORT requires coordinated USB and PC/SC access. Controlled physical
  tears require a rig, and direct legacy migration replay needs a pre-migration
  store. See the release plan and `progress.md` for evidence and remaining work.
