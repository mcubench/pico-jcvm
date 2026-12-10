# Stack and heap containment (SP-CONTAINMENT)

The first SP-CONTAINMENT step: what separates the VM's memory regions on the
ARM product today, and which controls share a failure mode. It proposes no
hardware change. HW-04 (MPU before untrusted execution) stays `fail` in the
ledger, and a design or a reduced attack-level claim is a user decision
(`SECURITY-POLICY-DECISIONS-20261210`, item 3).

## Layout (normal `max_crypto` ARM image, `build/arm/pico2_choupi.elf.map`)

| Region | Range | Grows | Holds |
| --- | --- | --- | --- |
| Main RAM | `0x20000000`–`0x20080000` | `.data`/`.bss`, then the C heap up to `__StackLimit` = `0x20080000` | VM objects, Java heap metadata, transient arrays, crypto workspaces, `Stack` object with the JCVM operand stack |
| SCRATCH_X | `0x20080000`–`0x20081000` | — | Reserved for a core-1 stack; core 1 is never launched (no `multicore_launch_core1` in `src/`), so the bank is unused |
| SCRATCH_Y | `0x20081000`–`0x20082000` | Core-0 native stack, down from `__StackTop` = `0x20082000`; nominal size 2 KiB (`__StackBottom` = `0x20081800`) | Interpreter and native C++ frames |
| XIP flash | `0x10000000`– | — | Code, ROM mask, CAP storage (`0x10100000`–`0x10200000`) |

## Controls

| Control | Protects | Mechanism | Where |
| --- | --- | --- | --- |
| JCVM operand stack and frame bounds | Java frames from each other and from the `Stack` object's neighbours | Software checks on every push, pop, local access, frame push and shuffle; `JCRE_STACK_OVERFLOW_PROTECTION` must be defined (the build fails otherwise) | `choupi/src/stack.cpp`, `frame.cpp`, `jc_config.h` (`JCVM_STACK_SIZE` 256 words) |
| Value-kind tags | Reference forging through the stack and locals | Software tags; SecurityException on mismatch | `stack.hpp` `ValueKind` |
| Heap ceiling | C heap growing into the stacks | Recoverable `operator new` refuses blocks past `__StackLimit`; allocation reserve checks | `src/recoverable_allocation.cpp`, `src/choupi_pico2.cpp` |
| Array and field bounds, firewall | Java objects from each other | Software checks | heap, `jc_array`, bytecode handlers |
| Native stack | Native frames overrunning SCRATCH_Y | **None.** `PICO_USE_STACK_GUARDS` is 0 (SDK default) and no MPU region is set. An overrun runs through SCRATCH_X into the top of the C heap | — |
| Execute-never | Executing data | **None.** RAM is executable; no XN region | — |
| Privilege | VM vs. card manager vs. natives | **None.** Everything runs privileged in one address space | — |

## Independence

- Every existing control is software in the same privileged context. A
  memory-safety bug in the interpreter, a native or mbedTLS can disable any
  of them. None is independent of the code it protects.
- The native stack has no bound. The interpreter's recursion depth is
  limited by the JCVM frame bound, but native depth (mbedTLS, PQC, RSA key
  generation) is bounded only by review. Overrun is silent until heap
  data is corrupted.
- The heap ceiling protects the stacks from the heap, not the heap from
  the stacks.

## Candidate design (for the decision, not implemented)

1. MPU (Cortex-M33 PMSAv8) guard region at the bottom of SCRATCH_Y, and
   `PICO_USE_STACK_GUARDS` for core 0. This turns a native stack overrun
   into a fault. Independent of the VM code, but it needs a fault handler
   and recovery policy: card reset versus halt.
2. XN on RAM regions. Cheap; independent of the VM.
3. Unprivileged applet execution (privilege split between the interpreter
   and card manager or natives). A large change: every native call becomes
   a supervisor call.

Items 1 and 2 are platform security configuration in firmware, not boot
security, OTP or machine configuration (AGENTS.md prohibitions). Changing
the product's claimed attack level is the user's decision.
