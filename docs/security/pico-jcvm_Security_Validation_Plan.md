# pico-jcvm – Security Validation Plan

**Project:** [mcubench/pico-jcvm](https://github.com/mcubench/pico-jcvm)
**Requirements baseline:** *Java Card Virtual Machine – Security Requirements, Invariants and Verification Strategy*, version 3.0 ([requirements](Java_Card_VM_Security_Requirements_v3.md))
**Development style:** agentic (LLM agents guided by `AGENTS.md`, `TODO.md`, `progress.md`, skills and acceptance gates)

> This plan is based on the project README only; the source code was not inspected. Adjust the steps to what the code actually contains.

## Guiding principles

- Order validation so that the cheapest, highest-impact evidence comes first.
- Keep **implementing**, **attacking** and **judging** as separate agent roles. An agent should not grade its own work.
- Every requirement status must be backed by evidence that can be re-run.
- Pre-authentication entry points (USB/CCID, APDU dispatcher, secure-channel setup) come first, because any host can reach them.

---

## Phase 0 – Set up the framework (about one day)

### Step 1 – Put the requirements into the repository as data

- Add the requirements document under `docs/security/`.
- Generate `security/requirements.yaml` with one entry per requirement:

  ```yaml
  - id: CCID-01
    applicability: applicable        # applicable | not-applicable | residual-risk
    rationale: ""
    status: not-assessed             # not-assessed | fail | partial | pass
    evidence: []                     # test names, commits, logs
    owner: ""
  ```

- Agents update this file. A script builds the dashboard from it.

### Step 2 – Add security rules to `AGENTS.md`

- No requirement can be marked `pass` without an evidence link.
- Agents must never weaken, skip or delete a security test to make a build pass.
- Every finding gets a requirement ID and a regression test **before** it is fixed.
- A test that reproduces a finding must fail before the fix and pass after it.

### Step 3 – Decide which requirements apply (human review required)

| Category | Families / sections | Reason |
|---|---|---|
| Not applicable | CL (contactless), MIF (multi-interface), logical-channel requirements | Not implemented |
| Residual risk only | 11.3 physical attacks, side channels, fault injection, CLIB-09 | The RP2350 is a general-purpose microcontroller, not a secure element |
| Fully applicable | CCID | USB/CCID runs on the same chip as the VM |
| Partly applicable | HW | Cortex-M33 has an MPU and TrustZone-M; the RP2350 has OTP memory and secure boot |
| Fully applicable | All remaining families | Core VM, firewall, CAP loading, transactions, crypto, GlobalPlatform |

---

## Phase 1 – Understand what exists (agent analysis plus human review)

### Step 4 – Document the actual architecture

- Memory map: SRAM vs flash placement for every structure in Section 8.2 of the requirements.
- Trust boundaries and the context/ownership model.
- **Key question:** is there any on-card bytecode verifier? CHOUPI-derived VMs typically rely on off-card verification. If there is none, the defensive runtime checks (Section 7) are the only barrier and become the top priority.

### Step 5 – List every security check

- For every opcode and every native API, record which checks the code actually performs.
- Compare against the per-instruction table in Section 7.1.
- The resulting gap list is the first security backlog.

### Step 6 – Static review by a separate reviewer agent

Use an agent that did not write the code, with the prompts from Sections 19.3 and 19.4. Review one family at a time, in this order:

1. CCID
2. APDU handling and GlobalPlatform/SCP03
3. CAP parser and linker
4. Interpreter
5. Firewall
6. Transactions and flash journal
7. Cryptography

Require file and line citations for every finding. Add CodeQL and clang-tidy to CI.

---

## Phase 2 – Find defects automatically (highest return)

### Step 7 – Host build with sanitizers and fuzzing

Build the VM for the host with ASan and UBSan and write libFuzzer harnesses. Fuzz the pre-authentication entry points first:

1. CCID bulk and control message parser
2. APDU dispatcher
3. SCP03 INITIALIZE UPDATE / EXTERNAL AUTHENTICATE
4. CAP parser and linker
5. Interpreter, fed random or mutated method bytecode
6. Native APIs and crypto

Run fuzzing nightly in CI. Every crash becomes a permanent regression test.

### Step 8 – Malicious-CAP suite (TOOL-01/02)

Combine a structured CAP mutator with hand-written attack applets:

- type confusion (forging a reference from a short value);
- stack underflow via `dup_x` / `swap_x`;
- abused Reference Location entries in the CAP file;
- casting a shared interface object to its implementation class;
- storing the APDU buffer in a field;
- deleting an applet and replaying its references.

Run the suite on both the host build and the Pico.

### Step 9 – Firewall test on hardware

Run the victim / attacker / cooperator test from Section 4.4 on real hardware. **Pass means the victim's state is unchanged**, not merely that an exception was thrown.

---

## Phase 3 – Persistence and power loss

### Step 10 – Emulated tears in the flash journal (host)

- Interrupt at every flash write and erase boundary.
- Check that the recovered state is either the old one or the new one (Section 10).
- Cover: transactions, `Util.arrayCopy`, install and delete, garbage collection, the PIN try counter (decremented before comparison, AT-46) and SCP03 counters.

### Step 11 – Physical tear bench

- Cut power under program control, e.g. per-port USB power switching (`uhubctl`) or a relay driven by a second Pico.
- Randomize the cut point during APDU loops; also cut power during recovery itself.
- Separately test that CCID `IccPowerOff` clears transient memory and authentication state (SEC_INV_024).

---

## Phase 4 – Crypto and protocol correctness

### Step 12 – Cryptographic library testing

- Run Project Wycheproof vectors: ECDH invalid points, ECDSA and RSA edge cases, and padding errors that look identical from outside.
- Measure timing at the APDU level for PIN verification, MAC checks and private-key operations.
- Check RSA and EC key generation statistically.

### Step 13 – GlobalPlatform configuration

- Check that the standard codebase contains and uses test keys only in KTV.
- Verify that a factory-state card accepts its default SCP03 provisioning key
  and that the customer can replace it using GlobalPlatform `PUT_KEY`.
- After replacement, verify that the new key works and the factory key is rejected.

---

## Phase 5 – Defense in depth

### Step 14 – Independent isolation, and proof that it works

- Add an MPU region or per-context heap bounds check that does not depend on object headers.
- Build instrumented images that switch off one check at a time, to show single-failure containment (Section 17.7).
- Apply mutation testing to the security-check inventory (Section 17.9).

### Step 15 – Platform hardening as policy

- Decide whether to use RP2350 secure boot and OTP, and whether to disable SWD debug; document the decision.
- Anyone holding the device can reflash it via BOOTSEL. Record this as residual risk (HW-10, HW-11).

---

## Phase 6 – Gate and keep it running

### Step 16 – Release gate

- Use the Section 25 checklist, computed automatically from `security/requirements.yaml`.
- Record each gate run in `progress.md`.

### Step 17 – Hidden adversarial test set

- Keep some adversarial tests in a separate repository or CI job that implementing agents cannot read, so agents cannot "fix" the tests instead of the bugs.
- Refresh the set after every confirmed finding, together with variant analysis that looks for the same bug elsewhere.

---

## Minimal starting point

If you want to start small, do **Steps 4, 5, 7 (CCID and the CAP parser first) and 10**. Together they will surface most of the critical issues in a VM written mostly by LLMs.

## Execution order summary

| Order | Step | Output |
|---|---|---|
| 1 | Requirements as data | `security/requirements.yaml`, dashboard script |
| 2 | `AGENTS.md` rules | Agent guardrails |
| 3 | Applicability decision | Reviewed applicability column |
| 4 | Architecture and memory map | Architecture document, verifier decision |
| 5 | Security-check inventory | Gap backlog |
| 6 | Independent static review | Findings with requirement IDs |
| 7 | Sanitizers and fuzzing | Fuzz harnesses, nightly CI, regression tests |
| 8 | Malicious-CAP suite | Attack CAP corpus and results |
| 9 | Firewall hardware test | Isolation evidence |
| 10 | Emulated tear testing | Recovery evidence |
| 11 | Physical tear bench | On-device recovery evidence |
| 12 | Crypto testing | Vector, timing and key-generation results |
| 13 | GlobalPlatform configuration | Release key gate |
| 14 | Independent isolation | MPU/bounds mechanism, containment and mutation results |
| 15 | Platform hardening | Documented policy and residual risks |
| 16 | Release gate | Automated checklist |
| 17 | Hidden adversarial tests | Separate test repository / CI job |
