---
name: rp2350-development
description: Develop, optimize, and validate Pico JCVM on Raspberry Pi Pico 2. Covers board identity, silicon behavior, and measurement discipline.
---

# RP2350 / Pico 2 development

Establish board identity before writing code. Use the board, silicon and
measurement references for the hardware you are working on.

| Reference | Scope |
| --- | --- |
| [Board](reference/board.md) | Package, flash size, exposed pins and BOOTSEL recovery |
| [Silicon](reference/silicon.md) | RP2350 behavior and errata |
| [Method](reference/method.md) | Experimental controls and evidence |

## Repository workflow

Follow [AGENTS.md](AGENTS.md) for the ARM-only build gate, native VM boundary,
hardware safety and campaign rules. Use [the compilation guide](reference/compilation.md)
for wrapper details and [the physical-token procedure](reference/physical-token-access/SKILL.md)
for diagnostics.

## The two checks that catch the most

**Compute the physical floor.** Cycles per operation should be flat across clock
frequency. If it is, the clock is a pure multiplier, and any measurement beyond
the floor is a broken measurement rather than a fast chip.

**Label every claim** measured, derived, or read from source. An unmeasured
figure quoted without qualification becomes a fact in the next person's hands.

## Checklist

- [ ] Board, package and revision established from vendor documentation or the
      physical part — not inferred from an undocumented register
- [ ] Real flash size declared in the build, not inherited from a board header
- [ ] The repository ARM build passes without warnings
- [ ] Expected image visibly flashed, identity verified in the boot record
- [ ] Correctness suite and independent oracle pass **at this operating point**
- [ ] Serial capture complete, ordered, identity-matched
- [ ] Performance from comparable windows, with spread and sample count reported
- [ ] Result and failure class logged with artifact hashes
- [ ] Every claim labelled measured, derived, or read from source
- [ ] Rejected code restored exactly
- [ ] Device returned to a validated stock configuration after risky testing
