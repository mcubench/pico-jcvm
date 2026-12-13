# Handoff

Updated 2026-12-13. See [v0.4 plan](../TODO_v04.md), [TODO](../TODO.md), and
[external requests](EXT_REQUESTS.md).

## Active PC/SC runs
- none

PC/SC runners refuse or skip unless this section is exactly `- none`.
A live run entry must name the chip, run ID and work. A runner started with
`PICO_JCVM_PCSC_OWN_RUN=<Step-Id>` ignores only its own entry.

## Last recorded physical evidence

- 22A9DEAAA3D09795 passed all 18 runtime checks on normal max_crypto UF2
  `fd7d68ef…d78c`. The BCD probe loaded but INSTALL returned `6982`, and
  package cleanup passed (`20261213-1821-native-bcd-format`).

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed all 18 runtime checks
  and the BasicService setter probe with registry cleanup on normal
  max_crypto UF2 `94fb0c1f…d6c7` (`20261213-1820-native-service-status`).

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed all 18 runtime checks and the
  UtilException RMI probe with registry cleanup on normal max_crypto UF2
  `01f80566…a879` (`20261213-1817-native-utility-exceptions`).

- 22A9DEAAA3D09795 runs integrated normal max_crypto UF2 `91c255be…cd11`.
  The RuntimeBridge development cycle passed all 18 runtime checks
  (`20261213-1815-native-runtime-bridge`).

- 22A9DEAAA3D09795 (reader suffix `03 00`) passed all 18 runtime checks and the
  native exception constructor RMI probe with registry cleanup on normal
  max_crypto UF2 `9abacfb3…675e` (`20261213-1812-native-service-tx-exceptions`).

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

- Exact empty-card release acceptance remains open. Fresh recursive checkout
  is blocked by the three existing submodule pins, reconfirmed against their
  configured remotes during pre-push integration.
- Raw CCID ABORT requires coordinated USB and PC/SC access. Controlled physical
  tears require a rig, and direct legacy migration replay needs a pre-migration
  store. See the release plan and `progress.md` for evidence and remaining work.
