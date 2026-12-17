# Pico JCVM architecture review (2026-12-16)

Independent review of the functional and security architectures, executed
from `docs/architecture_review_mythos52_20261216_plan.md`. Evidence is
limited to two documents. Nothing here was checked against source code,
tests or any other file.

Citations use **FA** for `docs/FUNCTIONAL_ARCHITECTURE.md` and **SA** for
`docs/SECURITY_ARCHITECTURE.md`, with section and line (`L`) numbers.
Register IDs such as `FA-17` refer to Appendix A.

## 1. Summary

### 1.1 Overall judgment

**Functional architecture.** The design is a credible single-context
interpreter with a well-reasoned durability core. Three things are done
well and should be kept: state is made durable before a response leaves
the card, the filesystem publishes through alternating snapshots with a
header written last plus journal groups that are located before they are
applied, and the build records enough identity to tie a claim to an image.
The weak part is everything that spans two mechanisms. Installation and
deletion span two durable stores and need a third recovery record to
bridge them. Session termination is spread over five event handlers with
different clear-lists. API dispatch has three paths. Opcode knowledge
lives in two tables. Each of these works only while several places agree,
and the documents show that agreement being repaired one review at a time.
Failures on cleanup and recovery paths are discarded in at least six
places, so the card can return a clean status or an ATR over state it
could not reconcile.

**Security architecture.** The SA is unusually candid, and its bottom line
("Do not rely on this platform for security-critical use", SA §1 L7) is
correct. Its main structural problem is that it never says which mechanism
is the isolation boundary. It lists structural admission checks, many of
which apply only when the CAP author chooses to supply a Descriptor, and
runtime checks on tagged words. Only the runtime tags can be a boundary
against a hostile CAP, and the SA gives no closed argument that tags are
preserved for every place a value can be stored. Three further boundaries
are not described at all: the private fields of ROM objects that an applet
owns, the tag namespace of the single flat store that holds management
keys beside applet data, and the USB interfaces other than CCID. The last
matters most for the threat model: FA describes a "reset interface" on the
normal composite device, while SA treats BOOTSEL as a physical capability.

**Together.** The two documents agree on almost every mechanism they both
describe, which is partly because they were written against the same
source and cite each other. They contradict each other on the USB
execution context, and the SA's own section-to-requirement index disagrees
with its traceability table in 17 places. Neither document has hardware
evidence for the commit it describes.

No finding is rated S1, because a document-only review cannot demonstrate
a defeated invariant. Five S2 findings would become S1 if their stated
hypothesis is confirmed in source: AR-DG-02, AR-DG-05, AR-DG-06, AR-UA-02
and AR-UA-03.

### 1.2 Findings that matter most

| # | Finding | Rating | Why it matters |
|---|---|---|---|
| 1 | AR-DG-01, AR-UA-08: the runtime kind and owner tags are the real isolation boundary, but no closed argument or proportionate test evidence exists for them | S2, High / Medium | Every isolation claim rests on this |
| 2 | AR-DG-06: the normal USB device carries CDC and a reset interface that the SA never mentions | S2, Medium | A host may reach BOOTSEL, and so all flash contents, without physical access |
| 3 | AR-DG-04, AR-DG-05: USB execution context is described two ways, and the effect of a bus reset during a running operation is not described | S2, High / Medium | Possible state teardown under a running interpreter |
| 4 | AR-DG-02: confinement of ROM-object internal state from crafted field access is not described | S2, Medium | Native code trusts that state |
| 5 | AR-DD-01, AR-DD-02, AR-DD-03: instance registry split across two stores, silent failure of cleanup, destructive reconciliation | S2 / S2 / S3 | Main source of recovery complexity and of unknowable state |
| 6 | AR-DG-03, AR-DG-07: no described namespace separation or reserved capacity for management records in the shared store | S2, Medium | Keys and counters share a pool with applet data |
| 7 | AR-UA-02, AR-UA-03: 2 KiB native stack with no guard, and reclamation that is safe only if the root set is complete | S2, Medium | Single points of failure for memory safety |
| 8 | AR-DD-07: opcode width and opcode dispatch are separate tables, and jsr/ret handlers exist at run time | S2, Medium | Control-flow confinement depends on their agreement |
| 9 | AR-UA-01: ledger "pass" for peer read and write isolation is stronger than the SA's own text | S2, High | Overstates the best-rated properties |
| 10 | AR-UA-04: the generator feeding keys, nonces and challenges is not identified | S2, Medium | A weak source defeats every asymmetric key |

### 1.3 Counts

| Class | S1 | S2 | S3 | S4 | Total |
|---|---|---|---|---|---|
| Design deficiency (DD) | 0 | 3 | 12 | 2 | 17 |
| Trade-off (TO) | 0 | 0 | 5 | 2 | 7 |
| Documentation gap (DG) | 0 | 7 | 9 | 3 | 19 |
| Unverified assumption (UA) | 0 | 6 | 4 | 0 | 10 |
| **Rated total** | 0 | 16 | 30 | 7 | 53 |

Confidence: 27 High, 24 Medium, 2 Low. In addition there are 12 strengths
(ST) and 21 improvement proposals (IM).

### 1.4 Recommended order of work

1. Decide and document the isolation boundary, then test it with ill-typed
   bytecode (AR-IM-01).
2. Remove host-reachable reset paths from normal builds and correct the
   threat model (AR-IM-02).
3. Put all session termination behind one routine and give running
   operations a cancellation flag (AR-IM-03).
4. Latch every discarded cleanup failure and expose it (AR-IM-04).
5. Add a stack guard and measure stack use (AR-IM-05).

All five are small changes. The one larger change worth planning is moving
the instance registry into the filesystem (AR-IM-07), which removes the
install journal and most of the reconciliation logic.

## 2. Scope, inputs and limits

| Key | File | SHA-256 at review time | Matches plan |
|---|---|---|---|
| FA | `docs/FUNCTIONAL_ARCHITECTURE.md` | `bd4a93afc44c6ae61d7a7a9cb045c0b3e2eb404ba8a5c740301916c5f9f790e8` | Yes |
| SA | `docs/SECURITY_ARCHITECTURE.md` | `cf7eef2c097c6883931cbcf4a1c4a8d65ae1e494bdce2e4ed4c2c32f7bd33966` | Yes |

Repository HEAD was `a5346cd5`.

**Baselines the documents use.** FA describes commit `f93a9485` (FA §2
L30). SA describes `c4f12bcf` (SA §2 L11). FA's measured build artifact,
which it calls B1, is `36aa6d5a` (FA §19 L541). SA's local binary is a
`baseline` profile build with CPLC source `FA5D1C445D13293C` (SA §2 L13).
Both documents state that the commits differ only in documentation and
tracking (FA §2 L32, SA §13 L357). This review accepts that statement as a
claim and did not verify it.

**What was not read.** No source, test, log, build output or other
document. Every link and every source range in FA and SA is a pointer that
was not followed.

**Consequences.**

- This review can show that a description is weak, contradictory or
  unsupported. It cannot show that the firmware is wrong or right.
- Product invariants (`INV-xx`) and security invariants (`SEC_INV_0xx`)
  are known only as FA §20.3, SA §7 and SA §14 paraphrase them. Where this
  report says a finding touches an invariant, read "as paraphrased".
- Statements marked *reviewer background* come from general knowledge of
  Java Card, GlobalPlatform, USB CCID, the Pico SDK and embedded storage.
  They are a yardstick and not a fact about this product. They may be
  wrong for the pinned SDK revision.
- Agreement between FA and SA is weak evidence. Both derive from the same
  source tree and FA was reconciled against SA (FA §23 L699–711).

## 3. Method as executed

The eight phases of the plan were followed. Deviations:

1. **File name.** The request named the plan
   `docs/architecture_review_20261216_plan.md`. The plan file on disk is
   `docs/architecture_review_mythos52_20261216_plan.md`, renamed at the
   user's instruction. That file was used.
2. **Claim register.** Appendix A lists the 90 claims that findings rely
   on, plus the main guarantees, bounds and disclaimers. It is not a
   sentence-by-sentence register of 1,129 lines.
3. **Finding record.** DD, TO, DG and UA findings carry every field of
   plan §10, with evidence and reasoning merged into one field. Strengths
   and improvement proposals use a reduced tabular record, because
   severity, consequence and "what would settle it" do not apply to them
   in the same way.
4. **Independent reading.** FA was analysed before SA as planned. Both
   had been read once in full when the plan was written, so the second
   document was not seen fresh. The cross-document phase compensates by
   comparing quoted text and not impressions.
5. **Scenario traces.** Section 8 gives the result of each walkthrough.
   Step-by-step state tables are given only where they changed a finding
   (Appendix C).

## 4. Scorecard

Verdicts: **sound**, **adequate** (with reservations), **weak**, **n/a**
(cannot be assessed from the documents). Only the primary criteria from
plan §§6–7 are scored.

### 4.1 Functional areas

| Area | Verdicts | Justification |
|---|---|---|
| F1 Decomposition | C1 weak · C2 weak · C3 adequate | Transport, routing, GP dispatch and SELECT share one file; `main.cpp` coordinates five concerns (FA §22 L684). AR-IM-16 |
| F2 Boot and concurrency | C1 adequate · C4 weak · C7 weak | Context model contradicted by SA; storage failure ends in a loop with no stated host-visible state. AR-DG-04, AR-DG-16 |
| F3 Build and profiles | C4 adequate · C5 weak · C14 adequate | Good provenance, but the default profile is not the validated one and seven of eight profiles have no binary evidence. AR-DD-10 |
| F4 Transport and routing | C1 sound · C7 adequate · C9 sound | Clear ordering and bounds. No cancellation. AR-DD-17 |
| F5 Management and registry | C1 adequate · C3 adequate · C7 weak | Three continuation mechanisms; one status word for several durable outcomes. AR-DD-05 |
| F6 Load, install, delete | C3 weak · C7 weak · C8 adequate | Works through replay and inference; cleanup results discarded. AR-DD-01 to 03 |
| F7 Interpreter | C3 adequate · C4 weak · C10 adequate | Parallel metadata and duplicated opcode tables depend on convention. AR-DD-07 |
| F8 Contexts and APDU | C1 adequate · C3 adequate · C7 adequate | Conceptual state machine is clear; flags implement it. APDU buffer hygiene is good |
| F9 Objects and reclamation | C3 adequate · C6 adequate · C8 n/a | Promotion model unstated; safety rests on root completeness. AR-DG-09, AR-UA-03 |
| F10 ROM and native bridge | C4 weak · C5 adequate · C10 adequate | Three dispatch paths; generated bridge itself is well bounded. AR-DD-08 |
| F11 Crypto structure | C3 adequate · C6 adequate · C7 sound | Honest gating; buffering peaks. AR-TO-07 |
| F12 Storage and transactions | C3 weak · C6 adequate · C7 adequate · C8 sound | Publication protocol is strong; five rollback and commit variants around it. AR-DD-06, AR-TO-01 |
| F13 Lifecycle and reset | C7 weak · C8 adequate · C15 adequate | Event semantics differ per handler and are partly unknown. AR-DD-04 |
| F14 Error model | C7 weak · C15 adequate | `6F00` has at least eight causes, `6581` spans both sides of a commit. AR-DD-05 |
| F15 Resources | C6 adequate | Budgets are stated and jointly analysed for the filesystem; RAM, stack, wear and latency are not. AR-UA-02, AR-UA-07 |
| F16 Verification | C14 adequate | Evidence is scoped honestly but never converges on one binary. AR-UA-05 |
| F17 Rationale and evolvability | C5 adequate · C13 weak | Good change guide; rationale is inferred by the authors and alternatives are absent. AR-DG-13 |

### 4.2 Security areas

| Area | Verdicts | Justification |
|---|---|---|
| S1 Scope and threat model | C9 adequate · C13 adequate · C15 weak | Principals are clear; availability and host-reachable firmware access are missing. AR-DG-06, AR-DG-19 |
| S2 TCB | C9 adequate · C12 weak | Whole image is trusted with no hardware separation; cheap hardening unused. AR-IM-05 |
| S3 Transport boundary | C9 sound · C10 adequate | Length checked before addition; single-channel rule explicit |
| S4 Manager and SCP03 | C7 adequate · C9 sound · C10 adequate | Charge-before-compare and marker gating are right; PUT KEY durability is not. AR-DD-11 |
| S5 Admission and identity | C9 adequate · C10 weak · C12 weak | Many checks are optional for the attacker or repeat the same parser. AR-DG-01, AR-DD-09 |
| S6 Execution confinement | C10 adequate · C11 adequate · C12 weak | Runtime checks exist; closure unargued; opcode tables duplicated. AR-DD-07 |
| S7 Isolation and delegation | C10 adequate · C11 n/a | Mechanisms named; identity model undefined; ROM-object state unaddressed. AR-DG-02, AR-DG-08 |
| S8 Native boundary | C9 sound · C10 adequate | Two independent closures of the bridge. Raw-reference methods are the residual |
| S9 Crypto and secrets | C10 adequate · C11 weak | Three live copies of persistent secrets; RNG path unidentified. AR-UA-04 |
| S10 Durable state | C8 sound · C10 adequate | Recovery cannot silently reinitialize; reconciliation can destroy. AR-DD-03 |
| S11 Authentication state | C8 sound · C10 sound | Best-argued area in either document |
| S12 Cross-cutting controls | C6 weak · C12 weak | One-hour budget, no cancellation, panic-capable allocation. AR-DD-17, AR-UA-09 |
| S13 Reset and termination | C7 weak · C10 weak | Correct only through a chain of handlers. AR-DD-04 |
| S14 Layering | C12 weak | SA concedes shared parsers; only the native bridge has independent layers |
| S15 Assurance | C14 adequate | Careful labelling; two statuses overstated; one red check left standing. AR-UA-01, AR-DD-14 |
| S16 Residual risk | C13 adequate · C15 adequate | Honest, but incomplete against this review's findings |

## 5. Functional architecture assessment

### F1. System decomposition and component boundaries

FA §1 presents six components, and FA §4 L42 says straight away that they
are "responsibilities within one image". That is accurate. The real module
boundaries are weaker than the diagram: the CCID driver "owns both
endpoint state and management dispatch" (FA §4 L42), and FA §8 L138–144
places INITIALIZE UPDATE through GET STATUS inside `process_message` in
the USB driver file. FA §22 L684 concedes that `J/main.cpp` "coordinates
context retention, applet callbacks, collection and response preparation".

The narrow seams that do exist are good ones: the routing decision is
isolated in its own header (FA §7 L120), and two small C interfaces cross
the board and runtime boundary (FA §4 L42). The framing in FA §1 L9, which
asks who received the command, which identity is used and which lifetime
applies, is the most useful orientation device in either document.

Weakness: the host build uses a different session layer (FA §6 L94), so it
is not stated whether the management dispatch that runs on the card is the
code the host tests exercise. Findings: AR-DG-14, AR-IM-16.

### F2. Boot, main loop and concurrency

The intended model is simple and suits the hardware: one context polls
USB, dispatches a queued message and runs it to completion, and long
native work calls back to keep USB alive (FA §5 L67–69, §19 L560). FA
states that a USB callback only queues and that "`choupi_ccid_task` alone
dispatches" (FA §19 L560). This is a strength (AR-ST-05).

Two problems. SA §3 L43 says "USB class callbacks can also run in a worker
IRQ", which contradicts FA §5 L67 (AR-DG-04). And because USB is serviced
from inside native operations, driver callbacks such as bus reset run
nested inside a command; what they may clear at that point is not
described (AR-DG-05).

At boot a storage failure "prints TEST:FAIL and loops" (FA §5 L69). That
is fail-stop, which is right for integrity (AR-ST-03), but neither
document says what the host sees or how the card is recovered
(AR-DG-16).

### F3. Build, generation and profiles

Provenance is strong: the build records source, selection, JNI, ROM and
image identities (FA §6 L91), the card reports a build identity object
(FA §8 L149), and both documents refuse to move a claim between images
without matching hashes (SA §2 L13). See AR-ST-07.

The generation chain is long: profile JSON, support generator, host ROM
build, token and JNI metadata, ROM record extraction, ARM link (FA §6
L73–90). FA §6 L90 notes that it "requires keeping generated tables
synchronized with both SDK and dispatch". The ARM build depends on a host
build step.

Eight profiles exist with 183 flags each (FA §6 L88). The default is
`baseline`, yet every hardware result cited is `max_crypto`, and FA §20.3
L654 records "Other profile binaries unverified" (AR-DD-10).

Host and target differ in exactly the areas that carry the most risk:
session layer, storage backend, DELETE rollback, random source, hash
backend and time budget (FA §6 L94, §14 L380, L386, §15.3 L465, §19 L556).
See AR-UA-06.

### F4. Transport, routing and APDU parsing

Sound. Lengths are bounded before use, reader-level and card-level errors
are separate domains (FA §7 L118, §18 L525), and the routing order is a
single table (FA §7 L122–128). The rule that a selected applet receives
every command, including ones that look like management, is simple and
removes a class of confusion.

Weaknesses: bulk Abort "returns slot status" and cancels nothing (FA §7
L120), which with a one-hour applet budget leaves the host no way to stop
a command (AR-DD-17). The sentence that a second client can use an applet
"independently of the management session" (FA §8 L146) hides that its
SELECT ends that session (AR-DG-17).

### F5. Card management and registry

The GP subset is modest and the documents say so (FA §22 L679). The
registry view borrows from the CAP store and projects it into responses
(FA §8 L136), which avoids a second copy.

There are three continuation mechanisms: a manager byte remainder, a
registry cursor and the applet `pending_apdu_response` (FA §8 L136, §11
L304). Each is cleared by a different set of events (FA §16, SA §11).
Status words are overloaded (AR-DD-05). PUT KEY reports success when
part of its state did not persist (AR-DD-11).

### F6. CAP loading, linking, publication and removal

This is the most complex area and the one with the most open items in
both documents. The cause is structural. Package code and the list of
instances live in the CAP store; the enable state, the applet root and
the install journal live in the filesystem (FA §9.2 L207, L213, §15.1
L411). INSTALL therefore commits in one store and then publishes in the
other, with a journal to replay the second step (AR-DD-01).

The consequences appear throughout: a cleanup whose result is discarded
(FA §9.2 L209), "late publication failure can leave committed work" (FA
§9.2 L213), `6581` "even after logical deletion" (FA §9.3 L217), and
reconciliation that deletes whichever half has no partner (FA §16 L489).
See AR-DD-02, AR-DD-03, AR-DD-05.

Worth keeping: packages stay in execute-in-place flash and are
interpreted by token, so nothing persisted contains a machine address
(FA §21 L669; AR-ST-12). Import cycles are refused at LOAD so deletion
stays possible (FA §9.2 L205). INSTALL runs inside a transaction so a
failed `install()` leaves no state (FA §9.2 L213).

### F7. Interpreter, frames, calls and exceptions

The frame model is small and explicit: 64 frames, 256 words, and a kind
and owner for every word (FA §10.2 L259). Frame insertion checks
arguments before it moves the caller's top, and a failed insertion leaves
the caller intact. Retired frames are wiped (FA §10.2 L270).

Brittleness: FA §21 L670 states that "owner and kind must follow every
stack copy, field store, exception and shareable return". That is a
convention across many handlers. FA §21 L669 states that an opcode change
"must agree with width decoding, admission, execution and operand kinds",
which means four places (AR-DD-07). Method bounds and several type checks
depend on a Descriptor that the CAP may omit (FA §9.1 L188, §10.2 L249).

Dispatch goes through a table, a category switch and a member-function
pointer for every instruction (FA §10.1 L223). That is a performance cost
the documents do not measure. It is not a correctness problem.

### F8. Runtime contexts, selection and APDU ownership

The state diagram in FA §11 L283–294 is clear, and FA is honest that
"these are conceptual states" implemented by flags (FA §11 L296). The
APDU buffer is a pinned global array whose unused bytes are cleared for
every command (FA §11 L300), and it cannot be retrieved after processing
(FA §13 L367). A command that returns with a transaction open is aborted
and answered `6F00` (FA §11 L304). These are correct, conservative
choices.

Open points: the buffer is allocated "on first use" at 260 or 1,029
bytes, and what happens when an extended applet follows an ordinary one
is not stated (AR-DG-14). Garbage collection runs before the response
returns (FA §11 L304), so its cost is on the response path.

### F9. Object model and reclamation

Objects are created in RAM and gain a persistent tag "if promoted" (FA
§12 L322, L333). Persistence by reachability, with automatic collection
of what never became reachable, is a sound way to avoid flash writes for
temporaries. Neither document states this model plainly (AR-DG-09).

Reclamation is safe only if the root set is complete, and a freed slot
"can be reused without renumbering surviving handles" (FA §12 L338). The
fail-safe that "a missing root inventory blocks persistent deletion" is
good (AR-ST-10). It does not help when an inventory is present but
incomplete (AR-UA-03).

The heap is "a C++ container-backed heap" (FA §12 L327), so each object
costs several allocator blocks and fragmentation is uncontrolled
(AR-TO-07).

### F10. ROM and native bridge

The generated bridge is well shaped: typed pops in a fixed order,
membership checked against a generated bitmap, and arrays converted with
heap and type checks (FA §13 L362). Uploaded code cannot reach it
(AR-ST-04).

There are three ways an API call is implemented: a ROM method that
enters native code, a ROM method written in Java (217 remain on B1, FA
§19 L545), and a hard-coded interception inside `bc_invokestatic` (FA
§15.3 L460). The third bypasses the generator and repeats its checks by
hand (AR-DD-08). The product invariant pushes toward native code; the
security cost of that direction is not discussed (AR-TO-05).

### F11. Cryptographic service structure

The separation into generated surface, enabled algorithm, initialized
key and active operation (FA §14 L376) is a good model and makes the
capability reporting honest (AR-ST-06). The streaming digest keeps
workspace independent of message length.

Weaknesses: buffered signature input doubles up to 32,767 bytes with old
and new buffers alive together, and a failure during growth has been
observed (FA §19 L555). A second SHA-256 helper exists whose use by the
streaming factory is not established (FA §14 L380). Digest state lives in
a Java byte array referenced from a ROM object (FA §14 L380), which is
relevant to AR-DG-02.

### F12. Persistent storage and transactions

The publication protocol is the best-engineered part of the system:
alternating snapshot slots, header programmed last, journal groups
validated to their end before any member is applied, and writes skipped
when nothing changed (FA §15.2 L434–436). Host tests enumerate every
power-cut point (FA §20.1 L594). See AR-ST-02.

Around that core sit several variants: VM before-images, the filesystem
journal, the install journal, a targeted single-record commit for PIN
counters, a path that preserves non-atomic writes across abort, nested
VM-owned and applet-owned transactions, and an ARM-only DELETE path that
rolls back by reopening the store (FA §15.2 L436, §15.3 L454–465). Each
has a reason. Together they make the transaction code the hardest part
of the system to change safely.

Specific problems: `fs_sync` "returns success without publishing during
an active persistent transaction" (FA §15.2 L434; AR-DD-06). The whole
store is mirrored in RAM (AR-TO-01). Fields are stored one record each
while arrays are one record whole (AR-TO-02). The index can reach a load
factor of one (AR-DD-13). Journal capacity and two constants in the
capacity formula are unexplained (AR-DG-07).

### F13. Lifecycle and reset semantics

FA §16 L493–497 and SA §11 L302–313 give event tables that mostly agree.
Their content is the problem: each event clears a different list, both
documents note that bus reset omits a clear that power events perform,
and suspend is declared unknown (AR-DD-04). Recovery and an instance
restore run on every card power-on, on the path to the ATR, and their
result is discarded (FA §16 L489; AR-DD-15, AR-DD-02).

### F14. Error model

FA §18 is a good reader's guide. The model underneath is lossy. `6F00`
is returned for a fetch failure, an uncaught exception, a failed sync, an
open transaction at return, an abort failure during selection, a
response-wrapping failure, a link failure and an incomplete outgoing
state (FA §7 L132, §9.2 L205, §10.1 L245, §11 L298, L304; SA §9 B2 L110).
`6581` is returned both before and after the commit point (SA §9 C2
L141). In a normal build, telemetry is off (FA §6 L91), so nothing else
tells the operator which case occurred (AR-DD-05, AR-IM-04).

### F15. Resource and performance architecture

The filesystem's joint limit is analysed correctly (FA §19 L551). Other
budgets are stated but not related to each other: the watchdog is 15 s,
the applet budget is 3,600 s, the extension interval is 1 s (FA §5 L69,
§19 L556, L560). The native stack is 2,048 bytes by linker symbol and
has no measured high-water mark (FA §19 L544; AR-UA-02). Wear and latency
have no requirement and no measurement (AR-UA-07). Section 8.2 gives the
arithmetic.

### F16. Verification strategy and traceability

FA §20 separates current host runs, artifact analysis and historical
reports, and attaches each historical result to its own image. That
discipline is a strength. The consequence it reveals is that no single
binary has source description, artifact analysis, host tests, hardware
campaign and power-cut evidence together (AR-UA-05). One check has been
red through two documentation reviews (AR-DD-14).

### F17. Design rationale and evolvability

FA §23 L690–697 is a useful change guide that follows each producer to
its consumers (AR-ST-11). FA §21 labels three of eight decisions
"Inferred", which means the authors reconstructed the rationale from the
code. No alternative is recorded for any decision (AR-DG-13).

## 6. Security architecture assessment

### S1. Scope, assets and threat model

SA §5 names eight principals and what each controls. The asset table in
SA §4 ties each asset to an authority and a lifetime. Both are well made.

Gaps. Availability is not an objective for any principal, although an
unauthenticated host can permanently block management (AR-DG-19,
AR-TO-03). The firmware replacer is treated as a physical actor (SA §5
L70, §6 L75), but FA §7 L118 lists a reset interface on the same USB
device (AR-DG-06). Fault injection is outside "demonstrated assurance"
and is also a failed security invariant (AR-DG-15).

### S2. Trusted computing base

SA §6 L75 is explicit that everything from SDK startup to the
cryptographic libraries is trusted, and SA §3 L45 that no MPU domain,
execute-never policy or privilege transition was found. That is an
honest description of a flat image.

The SA treats this as a fixed fact. Two cheap measures would reduce the
consequence of a native memory error without separating applets: a guard
region under the native stack and execute-never on data RAM (AR-IM-05).
The SA also does not weigh the direction of the native migration against
TCB growth (AR-TO-05).

### S3. Transport and routing boundary

Sound. The frame length is compared with the maximum before any addition
(SA §9 B1 L92), level parameters and reserved fields are rejected, and
the applet-versus-manager decision is made once. Nothing reaches the VM
from a USB callback (SA §11 L302), subject to AR-DG-04.

### S4. Manager authority and SCP03

Good decisions: failures are charged before the cryptogram comparison,
format checks come before charging, protected commands answer `6982`
whether or not a session exists, a failed MAC ends the session, and the
factory key is used only when both keyset and personalization marker are
missing (SA §9 B2 L98, L108, L112). See AR-ST-01 and AR-ST-08.

Weaknesses: the marker is written separately from the keys and its
failure is silent (AR-DD-11). Early malformed-length returns skip the
session reset (SA §9 B2 L110), which the SA notes without assessing. Ten
failures block management across resets with no documented unblock
(AR-TO-03).

### S5. CAP admission and identity

SA §9 C2 lists many structural checks. Their security value is uneven,
and the SA does not sort them. Checks that depend on the Descriptor
(SA §9 C2 L137, D2 L174–176, E L189, L212) can be switched off by the CAP
author, who decides whether a Descriptor is present. Even when present,
the Descriptor is more attacker-authored input. It can only be trusted to
the extent it is verified against the code, and verifying it fully is the
complete verifier the SA says does not exist (SA §1 L7). So these checks
catch honest mistakes and converter differences. They are not a boundary
(AR-DG-01).

Identity checks are spread over four sites, each added or corrected by a
separate review item (SA §9 C1 L133), and the SA warns not to infer
"universal pairwise inequality" (AR-DD-09).

### S6. Execution confinement

The runtime controls are the real defence: a bounded PC, an
instruction-boundary check for uploaded code, kind-checked pops,
owner-checked references, and frame wiping (SA §9 D1 L160–168). The SA
describes each well. It does not argue that together they are closed,
meaning that no sequence of legal instructions can turn a number into a
reference or change an owner, across stack, locals, instance fields,
statics, array elements, returns and exceptions (AR-DG-01). Test evidence
for this layer is small compared with its weight (AR-UA-08).

Admission and execution use separate opcode tables (AR-DD-07). The
partial fault-injection measures (sensitive result state) add machinery
for a property the SA says is not met (AR-TO-06).

### S7. Applet isolation and delegation

SA §9 E gives a clear table of six operations and the decision at each.
The shareable-call sequence is described with its two paths and its
return translation.

What is missing is a definition of the things isolation is defined over.
"Owner", "package", "context", "heap" and "instance" are all used, and
SA §9 E L184 says they "need not coincide" without giving their
cardinalities (AR-DG-08). The table does not cover instance fields that
belong to a ROM superclass or a ROM object the applet owns (AR-DG-02).
The ledger rates peer reads and writes as "pass" while SA §15 L399 says
"all-context firewall semantics" are unestablished (AR-UA-01).

### S8. Native boundary

The strongest control in the SA. Uploaded code cannot contain the bridge
instruction because the admission width table excludes it, and cannot
execute it because the handler checks the executing package (SA §9 D1
L162, F1 L218). These two checks use different data, so they are
independent. Imports of private ROM packages are refused at link time
(SA §9 C2 L139). See AR-ST-04.

Residuals: methods that take raw references validate for themselves
(SA §9 F1 L222, L224), so each is its own boundary. Whether non-exported
members of public ROM packages are unreachable by crafted tokens is not
stated (AR-UA-10).

### S9. Cryptographic authority and secret lifetime

The SA is careful about what zeroization covers and does not cover
(SA §9 F2 L239). Key bindings detect replacement of copied material.
Family self-tests gate the factories.

Weaknesses: which generator feeds key generation, signature nonces and
SCP03 challenges in each profile is not identified, and the SA's own
open question says so (SA §16 L407; AR-UA-04). A GCM cipher initialized
without a nonce uses twelve zero bytes (SA §9 F2 L236; AR-DD-12).
Persistent secrets exist in the Java heap, the RAM overlay and flash at
once (AR-TO-01).

### S10. Integrity of durable state and recovery

Recovery cannot silently produce an empty card: if no snapshot restores
and any CAP or filesystem magic is present, startup fails (SA §9 G1
L267). This matters more than the SA says, because an empty store would
bring back the public factory key (SA §9 B2 L112). See AR-ST-03.

The SA correctly states that CRCs detect accidents and authenticate
nothing (SA §9 G1 L263). Reconciliation resolves a mismatch by deleting
the side without a partner (SA §9 G1 L281), and a slot with invalid code
"can cause a slot to be skipped", so corruption is treated like an
interrupted operation (AR-DD-03). All management and applet records
share one store with no described namespace rule (AR-DG-03).

### S11. Authentication state and reclamation

PIN handling is the best-argued property in either document: the
decrement is committed on its own before comparison, it is exempt from
transaction rollback, and a failed restore clears validation (SA §9 G2
L285–287; FA §15.3 L463). Host tests cut power at each point (SA §13
L342). See AR-ST-01.

The sequencing lives in interpreted ROM code (SA §9 G2 L285). Every
interruption I can construct from the text fails closed. Reclamation is
covered under F9.

### S12. Cross-cutting controls

Weak. The execution budget is sampled every 256 instructions (SA §10
L293) and is one hour for an applet command (FA §19 L556). Allocation
outside a recovery scope uses a path "the source describes as
panic-capable" (SA §10 L294). The SA states that no redundant decision
exists (SA §10 L296). These are stated honestly and left as they are
(AR-DD-17, AR-UA-09).

### S13. Reset and termination

SA §11 is the most valuable table in the document, because it shows that
the events do not share one implementation. Bus reset omits the manager
queue clear that power events perform (SA §11 L307). Under the documented
rules this is closed by a chain: bus reset marks the slot inactive, an
inactive slot rejects transfers, and the power-on that must follow does
the full clear. The property is real but it is emergent (AR-DD-04). One
routine would make SEC_INV_024 much easier to close (AR-IM-03).

### S14. Layering claims

SA §12 L320 says that "repeating the same parser does not supply
independent verification". Applying that test to each layered claim:

| Property | Layers | Independent |
|---|---|---|
| Uploaded code cannot enter native dispatch | Admission width table; runtime package check | Yes |
| Branch stays on an instruction start | Admission control-flow check; runtime boundary check | No, both use the boundary decoder (SA §9 C2 L138, D1 L160) |
| Reference is authentic | Kind tag; owner tag; heap shape and live-slot check | Partly. Heap check is separate from the tags |
| Stored package is the admitted one | CRC; structural revalidation at restore | No independent authority. CRC is not authentication |
| Manager authority | SCP03 only | Single layer |
| Recovery coherence | Journal CRC and grouping; lifecycle reconciliation | Partly. Reconciliation infers intent |

Only the first row has two independent mechanisms. SEC_INV_014 is
"not-assessed" in the ledger; on the SA's own text it is weak.

### S15. Assurance and traceability

Reviewer's view of each security invariant, formed from SA §9–§13 before
reading the ledger column:

| ID | Ledger | Reviewer's view | Basis |
|---|---|---|---|
| 001 | pass | Partial | AR-UA-01. Evidence is source reading plus historical runs on another candidate |
| 002 | pass | Partial | As 001 |
| 003 | partial | Partial, well founded | Two independent checks (S8). Residual AR-DD-07, AR-UA-10 |
| 004 | partial | Partial | AR-DG-01 |
| 005 | partial | Partial | AR-UA-03 |
| 006 | partial | Partial | Depends on Descriptor or inferred bounds; AR-DD-07 |
| 007 | partial | Partial | Shared decoder; AR-DD-07 |
| 008 | not-assessed | At risk; assess first | AR-DG-02, AR-UA-02 |
| 009 | partial | Partial | Parser evidence is good; native paths open (AR-UA-02, AR-UA-09) |
| 010 | partial | Partial | Strong within the filesystem; weak across stores (AR-DD-01 to 03) |
| 011 | partial | Partial | Frame wipe and guards; three copies of secrets (AR-TO-01) |
| 012 | partial | Partial | AR-DG-05 for termination during a call |
| 013 | not-assessed | Undetermined | AR-DG-02, AR-DG-03, AR-UA-04 |
| 014 | not-assessed | Weak | S14 table |
| 015 | partial | Partial | Cleanup can fail silently (AR-DD-02) |
| 016 | partial | Partial | AR-UA-03 |
| 017 | not-assessed | Weak | AR-DD-17, AR-DG-07, AR-UA-09 |
| 018 | partial | Partial | No verifier; structural checks attacker-optional |
| 019 | partial | Partial | AR-DD-01, AR-DD-03 |
| 020 | partial | Partial, well founded | AR-ST-03; residual AR-DD-11 |
| 021 | partial | Partial | AR-DG-04 to 06. The cited failure key V10 concerns generated bindings, not transport |
| 022 | partial | Partial, well founded | AR-ST-01; only physical ordering is open |
| 023 | fail | Fail | Agreed. Scope question AR-DG-15 |
| 024 | fail | Fail, cheaply closable | AR-DD-04, AR-IM-03 |

The reviewer disagrees with the ledger on 001 and 002 and would press for
assessment of 008 before any other.

Other assurance observations: SA §13 L329 records that host units "use
their own CMake or compiler flags and stubs". The parser has fuzz
evidence (SA §13 L351). The runtime tag discipline does not. The
section-to-requirement index is internally inconsistent (AR-DG-11).

### S16. Residual risk statement

SA §15 is accurate as far as it goes. Against this review it omits:
host-reachable reset and CDC interfaces (AR-DG-06), permanent management
lockout by an unauthenticated host (AR-TO-03), availability under a
looping applet (AR-DD-17), the GCM default nonce (it appears only in
§9 F2), and the dependence of memory safety on native stack depth and
root completeness (AR-UA-02, AR-UA-03).

## 7. Cross-document consistency

Results: **consistent**, **complementary** (one adds detail, nothing
conflicts), **divergent** (statements differ and both could hold),
**contradictory**, **one-sided** (matters to both, appears in one).

### 7.1 Matrix

| ID | Check | Result | Detail |
|---|---|---|---|
| X01 | Baselines and pins | Divergent | Two `R` commits, a third for B1, a fourth image for SA's local binary (FA §2 L30–32, §19 L541; SA §2 L11–13). Each document says the source is unchanged between them. AR-UA-05 |
| X02 | Scope and exclusions | Consistent | Same target, profile, mode and excluded platforms (FA §6 L91–94; SA §2 L13–15) |
| X03 | Component model | One-sided | FA §7 L118 lists CCID, CDC and a reset interface. SA §3 diagram shows only "TinyUSB and CCID". AR-DG-06 |
| X04 | Boot sequence | One-sided | SA §3 L43 ends boot by invoking "the starting ROM method". FA §5 does not mention it. AR-DG-16 |
| X05 | Concurrency | **Contradictory** | FA §5 L67 "one context driving endpoint operations"; SA §3 L43 and §11 L302 "worker IRQ". AR-DG-04 |
| X06 | Routing and parsing | Consistent | Same status words `6E00`, `6881`, `6884`, same 1,022-byte limit and Le normalization (FA §7 L125, L130; SA §9 B1 L94) |
| X07 | Manager behaviour | Divergent | SA §9 B2 L98: SELECT of the ISD or a known applet ends the session. FA §8 L146 says a second client uses an applet "independently of the management session". AR-DG-17 |
| X08 | Status-word mapping | Complementary | FA §18 L531 maps stages 6 and 8 to `6581`; SA §11 L311 maps 5, 7 and 8. Neither lists the stages. AR-DG-10 |
| X09 | Load, install, delete sequences | Consistent | Same order and same commit point (FA §9 L153–171, L213; SA §9 C1 L116–129, C2 L141) |
| X10 | Execution model | Complementary | FA gives 64 frames and 256 words; SA gives 256 words. Both send unsupported opcodes to SecurityException |
| X11 | Isolation and shareable calls | Consistent | Same mechanisms and same stated gaps (FA §11 L306; SA §9 E) |
| X12 | Native bridge | Complementary | FA counts 449 native and 217 Java signatures on a `max_crypto` build (FA §19 L545). SA reports 449 dispatcher cases on a `baseline` build, with the same three line numbers (SA §13 L347; FA §20.1 L608). The dispatch surface therefore appears not to vary with profile. Neither document says so |
| X13 | Crypto structure | Consistent | Same profile contents and entropy paths (FA §14 L386–389; SA §9 F2 L233, L241) |
| X14 | Storage layout and limits | Consistent | Same regions, 8,192 entries, 96 KiB (FA §15.1; SA §3 L45, §9 G1 L265) |
| X15 | Atomicity semantics | Consistent | FA §15.3 L456–463 and SA §9 G1 L271–279 agree row by row. SA cites `utilArrayFill` under both the atomic and the non-atomic row without saying a parameter selects the mode |
| X16 | Lifecycle events | Complementary | Tables agree. SA adds that bus reset aborts LOAD and wipes buffers. Neither says whether bus reset clears transient arrays or PIN validation. AR-DD-04 |
| X17 | Resource controls | Divergent | FA §19 L558 "preserves 16 KiB for non-Java work"; SA §9 G2 L289 "16 KiB of Java allocation headroom". Opposite readings of one constant. Budget values appear only in FA, the `6400` exit only in SA. AR-DG-14 |
| X18 | Test evidence | Divergent | Shared wrappers report identical counts. FA names `journal_append_every_power_cut_is_atomic` (L594); SA names `journal_group_every_power_cut_is_atomic` (L342). Four wrappers appear only in SA, ten only in FA. AR-DG-18 |
| X19 | Historical evidence | Consistent | Same step IDs, chips, UF2 hash and exclusions (FA §20.2 L618–621; SA §13 L357, L360) |
| X20 | Requirement mapping | Divergent | FA rates INV-19 isolation "partial" (L650); the SA ledger rates the corresponding 001 and 002 "pass". AR-UA-01 |
| X21 | SA internal cross-index | **Contradictory** | 17 mismatches between §9 headings and the §14 mechanism column. AR-DG-11 |
| X22 | Open issues | Consistent | FA §22 and SA §16 list the same open items |
| X23 | Design rationale | Complementary | Both explain compact references and both label that explanation "Inferred" (FA §21 L670; SA §8 L86). AR-DG-13 |
| X24 | Mutual references | One-sided | FA cites SA sections throughout, and every such reference checked resolves. SA never cites FA; its §17 points to a different firmware overview. FA §23 L701 describes SA in two states (committed and "working corrections"). AR-DG-13 |
| X25 | Source anchors | Divergent | Line ranges for the same symbol differ in at least ten places. Appendix D |
| X26 | Terminology | Divergent | `R`, `B1`, `H`, `T`, `F`, `INV`, "snapshot", "journal", "slot", "owner" each carry two or more meanings. AR-DG-12 |
| X27 | Strength of claim | Divergent | FA says INV-05 "implemented" (L638) where SA describes an IRQ; FA says INV-13 "implemented" (L645) where the SA ledger fails 024 |

### 7.2 Internal consistency

**FA.** Arithmetic and cross-references are consistent (section 8.2). FA
notes its own discrepancy between the filesystem ABI tag length of 128
and the allocator's limit of 127 (FA §15.1 L413; AR-DD-13). "Snapshot"
means a filesystem image in §15.2 and a VM before-image in §15.3.

**SA.** The ledger tally in §1 L7 matches the §14 table (2 pass, 16
partial, 4 not-assessed, 2 fail). Wrapper counts in §13 are consistent
(eleven in the table, two more passing, one failing). The cross-index is
not consistent (AR-DG-11). Fault injection is both outside the threat
model and a failed invariant (AR-DG-15).

## 8. Scenario and quantitative results

### 8.1 Scenario walkthroughs

"Determined" means the two documents fix the outcome. "First gap" is the
first point where they do not.

| ID | Scenario | Determined outcome | First gap | Findings |
|---|---|---|---|---|
| W01 | Power loss during INSTALL | All-or-nothing. Before filesystem commit nothing persists; after it, journal replay publishes the instance | Whether a SELECT before the next power-on sees the instance; order of header and mirror writes | AR-DD-01, AR-DD-05 |
| W02 | LOAD refused after store, cleanup fails | Host receives `6A80`. Slot may still hold the package until reconciliation at a later power-on | Whether an immediate re-LOAD of the same AID succeeds | AR-DD-02 |
| W03 | DELETE interrupted | Before commit nothing changes. After commit, the next reconciliation removes the orphaned half by inference | What "recovery required" permits after a failed reopen on ARM | AR-DD-03, AR-UA-06 |
| W04 | Damaged snapshot, torn tail, rejected newer generation | Torn tail stops replay and forces a snapshot. A rejected newer generation falls back to a proven older one. No snapshot plus any CAP or magic stops boot | Whether falling back to an older generation can restore PIN tries or the SCP03 failure count | AR-DG-14 |
| W05 | `fs_init` fails at boot | Device prints and loops | What the host sees; how the user recovers | AR-DG-16 |
| W06 | Ten failed authentications | Management answers `6983` across resets; keyset erased | Any unblock path | AR-TO-03 |
| W07 | PUT KEY with marker failure | New keys active, success returned, marker absent | None. Documented | AR-DD-11 |
| W08 | Hostile CAP without Descriptor | Return-kind check yields Unknown, constructor assignability check unavailable, field declaration check skipped, shareable arguments use tagged fallback, method bounds inferred | Whether runtime tags alone still prevent reference forgery in fields and statics | AR-DG-01, AR-DG-02 |
| W09 | Shareable call that throws or nests | Exception ownership is checked before copying; return kind compared with a found signature | Bound on nesting depth; whether nesting recurses on the native stack | AR-UA-02 |
| W10 | Applet transaction failures | Sync failure restores and reports failure. Abort nulls tracked new references. Open transaction at return gives `6F00` | State of the card if rollback keeps failing | AR-DD-02 |
| W11 | Torn OwnerPIN check | Fails closed at every cut: the charge is durable before comparison and outside any transaction | None found | AR-ST-01 |
| W12 | Long operation interrupted | Bulk Abort does nothing. Queued messages wait for the main loop | Effect of bus reset or deinit callbacks that run inside the operation | AR-DG-05, AR-DD-17 |
| W13 | Sync fails after the applet succeeded | Response replaced by `6F00` | Whether the dirty overlay is kept, retried or discarded | AR-DG-14 |
| W14 | Memory exhaustion in a command | Guarded scopes release a reserve and throw; frame insertion maps to StackOverflowException | Which allocations are unguarded and reachable by an applet | AR-UA-09 |
| W15 | Re-select with failing deselect | Leftover transaction aborted, deselect status discarded, selection decided separately | None material | AR-DD-02 |
| W16 | Pending response, then other events | Deselect and power events clear the applet queue | Bus reset (closed only by the forced power-on) | AR-DD-04 |
| W17 | Two hosts on one slot | Second host's SELECT ends the first host's session. First host's next management command is delivered to the selected applet | Whether a partly staged LOAD survives the end of its session | AR-DG-10, AR-DG-17 |
| W18 | Reclamation with incomplete roots | A missing inventory blocks deletion | An inventory that is present but incomplete | AR-UA-03 |

### 8.2 Quantitative checks

| Check | Source figures | Recomputed | Result |
|---|---|---|---|
| CAP region | Eight slots of 0x11000 from 0x100000 (FA §15.1 L405) | 8 × 0x11000 = 0x88000, ending 0x188000 | Agrees |
| CAP slot against code limit | 0x11000 slot, header sector, 65,535-byte code limit (FA §9.1 L175, L405) | 69,632 − 4,096 = 65,536 ≥ 65,535 | Agrees |
| Filesystem slots | 0x188000–0x1B0000 and 0x1C8000–0x1F0000 (L406, L409) | 0x28000 = 163,840 each | Agrees with SA §3 L45 |
| Mirror region | 0x1B0000–0x1B8000 for eight sectors (L407) | 8 × 4,096 = 0x8000 | Agrees |
| Unused flash | Table lists no owner for 0x1B8000–0x1C0000 and 0x1F0000–0x200000 | 32 KiB + 64 KiB = 96 KiB unassigned, plus 32 KiB legacy region | FA says gaps "confer no application capacity". 128 KiB of 2 MiB serves no current function |
| Overlay limit | min(98,304, 163,840 − 4,096 − 1,024 − 8n) (FA §19 L551) | n = 8,192 gives 93,184. The 98,304 cap binds for n ≤ 7,552 | Agrees. The constants 4,096 and 1,024 are not explained |
| Average record at both limits | 93,184 bytes, 8,192 entries | 11.4 bytes per record including tag | Derived. A short field costs 3 data bytes plus tag (FA §15.2 L432), so both limits bind at similar occupancy |
| Journal capacity | Slot holds "snapshot … and its journal" (L406) | Not derivable | Cannot be derived. AR-DG-07 |
| RAM index | 8,192 × 8 (FA §19 L551) | 65,536 bytes | Agrees |
| SRAM use | BSS 353,584; `__bss_end__` 0x20058E10; heap limit 0x20080000 (FA §19 L543–544) | Gap 0x271F0 = 160,240 | Agrees. BSS is 66 % of the 532,480 bytes below the stack top |
| Named fixed reservations | Index 65,536; arena 98,304; LOAD staging 66,560; transfer buffers about 2,075 | About 232,500 bytes | Exceeds the 160,240-byte heap gap, so at least 72,000 bytes must be static. If all are static, about 121,000 bytes of BSS remain that the documents do not attribute |
| Native stack | 0x20081800–0x20082000 (L544) | 2,048 bytes | Agrees. Not a measured high-water mark |
| Flash image | End 0x10099A18; text 633,348 (L543) | Span 629,272, which is 4,076 less than text | FA says the two "answer different questions" but does not say why the section total exceeds the address span. Window use is 60 % of 1 MiB |
| Receive budget | 10 + 9 + 1,022 (FA §7 L118) | 1,041 | Agrees with 7-byte extended header plus 2-byte Le |
| APDU buffer | 260 or 7 + 1,022 (FA §11 L300, §17 L511) | 1,029 | Agrees |
| SCP03 data bound | 247 (SA §9 B2 L108) | 255 − 8-byte MAC | Agrees |
| LOAD staging | 64 KiB + 1,024 (FA §9.1 L175, §19 L554) | 66,560 | Agrees |
| Package IDs | 64 IDs, dynamic 56–63 (FA §9.2 L207, §19 L553) | Eight dynamic, 56 for ROM | Agrees |
| Time bounds | 5 s install, 3,600 s applet, 15 s watchdog, 1 s extension, sample every 256 instructions | Applet budget is 240 watchdog periods. 3,600 s is below the 4,295 s wrap of a 32-bit microsecond counter by 16 % | Relation between budget and watchdog is not stated. AR-DD-17 |
| SA ledger tally | §1 L7 against §14 | 2 + 16 + 4 + 2 = 24 | Agrees |
| Product invariant count | "All 27" (FA §20.3 L629) | INV-01 to 16 and 18 to 28 = 27 rows | Agrees |
| Profile flags | 183 entries, `max_crypto` 178 true, five false (FA §6 L88, §19 L541) | 183 − 178 = 5 | Agrees |
| Shared test counts | T1, T4, T5, T6, T7, T8, T9, T20 against SA V-keys | 45/0, 155, 99/0, 38/0, 290, 189, 20, 8/1 in both | Agrees |
| Parser check count | FA T14: 4,237 checks; SA L351: 4,215 | Different dates | Divergent, not contradictory |

## 9. Findings

Each record gives rating (severity, confidence, reach, disclosure), areas
and invariants, statement, evidence and reasoning, counter-evidence,
consequence, the documents' own position, what would settle it, and a
recommendation. "Disclosure" says whether FA or SA already acknowledges
the point. Invariant IDs are as paraphrased in FA §20.3 and SA §14.

### 9.1 Design deficiencies and trade-offs

#### AR-DD-01 The instance registry is split across two stores, so INSTALL cannot be one commit

- **Rating:** S2 · Medium · reach: power interruption, storage error, maintainer · disclosure: partly
- **Areas:** F6, F12, S10 · C3, C4, C8 · INV-14, SEC_INV_010, 019
- **Statement:** Instance records live in the CAP slot header and its owner-map tail, while the applet root, the package enable state and the install journal live in the filesystem. Installation and instance deletion therefore need a commit in one store, a write in the other and a recovery record between them.
- **Evidence and reasoning:** The slot header holds "up to 40 module/instance AID pairs" and a separate tail "maps instance AIDs to owner IDs" (FA §9.2 L207; FA-15). INSTALL "writes an install journal, syncs and commits before publishing the instance in the slot and clearing the journal", and "late publication failure can leave committed work for `recover_pending_install_journals`" (FA §9.2 L213; FA-17). SA §9 G1 L247 states "a filesystem transaction alone cannot make a later registry-sector write indivisible". FA §21 L673 justifies two stores because "package code can stay in XIP while individual objects change". That argument covers the code. It does not cover the instance list, which is small mutable metadata.
- **Counter-evidence:** Host tests cover missing-root recovery (SA §13 L342), and both documents say reconciliation is idempotent. The mechanism may well work. The finding is about what it costs.
- **Consequence:** A post-commit failure window, a third kind of recovery state, reconciliation rules that infer intent (AR-DD-03), status words that cannot report the outcome (AR-DD-05), and a header-plus-mirror rewrite for every install and delete.
- **Documents' position:** Both describe the mechanism and list late-failure coverage as open (FA §20.3 L643; SA §9 C2 L143).
- **What would settle it:** Confirm from source which records the slot header carries and whether anything other than instance metadata needs the second store at install time.
- **Recommendation:** AR-IM-07.

#### AR-DD-02 Failures on cleanup and recovery paths are discarded

- **Rating:** S2 · High · reach: storage error, power interruption · disclosure: partly (each site is disclosed, the pattern is not)
- **Areas:** F6, F13, F14, S4, S13 · C7, C8 · INV-14, SEC_INV_015
- **Statement:** At six documented sites a failure that may have changed durable or session state is dropped, so the caller reports a result that the state may not match.
- **Evidence and reasoning:** (1) LOAD cleanup: "a post-store refusal requests removal but discards the cleanup result" (FA §9.2 L209; SA §9 C2 L140). (2) Power-on recovery: `restoreInstalled` "returns void" and the ATR is sent "even if recovery returns early" (FA §16 L489; SA §11 L306). (3) Reconciliation: "failure stops this pass" (FA §16 L489). (4) Deselect: "the CCID SELECT handler discards the deselect status" (SA §11 L305). (5) Reset cleanup: "an abort error is traced" in a void path (FA §16 L495), and tracing is off in normal builds (FA §6 L91). (6) PUT KEY: marker failure "does not change the success status" (SA §9 B2 L112).
- **Counter-evidence:** INSTALL and DELETE reconcile pending lifecycle work before acting (FA §9.2 L213, §9.3 L217), so a later management command retries. The transaction state machine has a `RecoveryRequired` state (FA §15.3 L450). Neither is tied to the six sites.
- **Consequence:** The card can answer an ATR, a SELECT or a `9000` over unreconciled state, and nothing on the card records that this happened.
- **Documents' position:** Each site is mentioned as a caution to the reader.
- **What would settle it:** For each site, trace whether any flag survives the discarded result.
- **Recommendation:** AR-IM-04.

#### AR-DD-03 Reconciliation infers intent from absence and resolves it by deleting

- **Rating:** S3 · Medium · reach: storage corruption, power interruption · disclosure: not at all
- **Areas:** F6, F13, S10 · C7, C8 · INV-14, SEC_INV_019
- **Statement:** Power-on reconciliation removes whichever half of a package or instance lacks its partner. It cannot tell an interrupted operation from corruption, so a damaged code slot leads to automatic clearing of the package's state.
- **Evidence and reasoning:** `recover_lifecycle` "removes disabled staged CAPs, clears enabled packages lacking code and removes instances lacking roots" (FA §16 L489; SA §9 G1 L281). At store initialization "invalid code can cause a slot to be skipped" (SA §9 G1 L263; SA-24). Metadata is mirrored; code is not (FA §15.1 L405–407). A slot skipped for a code CRC error is, to reconciliation, an enabled package lacking code.
- **Counter-evidence:** Flash bit errors in a read-mostly region are rare. Only INSTALL writes an intent record; LOAD and DELETE rely on inference (section 8.1, W02, W03).
- **Consequence:** A recoverable condition (reload the same CAP) becomes loss of statics and instance data, with no operator decision.
- **Documents' position:** Described as designed behaviour. The corruption case is not discussed.
- **What would settle it:** Whether reconciliation distinguishes a slot skipped for CRC from an empty slot.
- **Recommendation:** AR-IM-08.

#### AR-DD-04 Session termination is implemented separately per event

- **Rating:** S3 · High · reach: unauthenticated host, maintainer · disclosure: partly
- **Areas:** F13, S13 · C4, C7, C10 · INV-13, SEC_INV_024
- **Statement:** Card power off, card power on, USB bus reset, driver deinit, VM reset cleanup and re-select each clear a different list of state. The system is safe after a bus reset only because a later handler completes the job.
- **Evidence and reasoning:** SA §11 L306–308 lists the per-event effects and states that "the explicit manager response queue clear in the power handlers is absent from `driver_reset`" (also FA §23 L706). Neither document says bus reset clears transient arrays or PIN validation (FA §16 L496; SA §11 L307). Bus reset "marks the slot inactive" (SA §11 L307), an inactive slot rejects transfers (SA §9 B1 L92), and power-on performs the full clear (FA §16 L494). So the property holds through three handlers in sequence.
- **Counter-evidence:** That chain does close the documented gap. No reachable stale-authority path was found in the text.
- **Consequence:** Any change to the slot-inactive rule, or a new termination event such as suspend handling, silently reopens the gap. This is the substance of the failed SEC_INV_024.
- **Documents' position:** Both flag the difference and leave suspend unresolved (SA §11 L315).
- **What would settle it:** The list of state each handler clears, compared field by field.
- **Recommendation:** AR-IM-03.

#### AR-DD-05 Status words cannot report which side of a commit a failure fell on

- **Rating:** S3 · High · reach: credential holder, operator · disclosure: partly
- **Areas:** F5, F6, F14 · C7 · INV-11
- **Statement:** `6581` is returned for failures both before and after the durable commit of INSTALL and DELETE, and `6F00` is returned for at least eight unrelated causes.
- **Evidence and reasoning:** "Stage 8 can indicate failed rollback, failed commit or a later publication or journal cleanup failure" (SA §9 C2 L141; SA-15). "Storage failure can yield 6581 even after logical deletion" (FA §9.3 L217). The `6F00` causes are listed in F14. FA §21 L673 concludes "a late failure cannot be diagnosed from a status word alone", and FA §18 L531 advises to "reconcile after late errors before assuming absence".
- **Counter-evidence:** GET STATUS after a power cycle reveals the registry state. Diagnostic builds return extended INSTALL diagnostics (SA §10 L295).
- **Consequence:** A host tool cannot decide whether to retry, and a retry after a committed install fails differently. In a normal build nothing distinguishes the causes.
- **Documents' position:** Acknowledged as a reading hazard.
- **What would settle it:** The stage enumeration and the status returned when publication fails after commit.
- **Recommendation:** After the filesystem commit, report success or a distinct warning, since recovery will roll forward. Reserve `6581` for pre-commit failure. Add a last-error cause to the health object (AR-IM-04).

#### AR-DD-06 `fs_sync` returns success without publishing while a transaction is active

- **Rating:** S3 · High · reach: maintainer · disclosure: fully
- **Areas:** F12 · C2, C4 · INV-14
- **Statement:** The durability call succeeds as a no-op depending on a global transaction flag. Whether a caller obtained durability depends on which function it chose and on state it does not own.
- **Evidence and reasoning:** `fs_sync` "returns success without publishing during an active persistent transaction" (FA §15.2 L434; FA-37). "A successful deferred sync is not the transaction's physical commit point" (SA §9 G1 L267). "At outer commit the active flag is cleared so `fs_sync` actually publishes" (FA §15.3 L454). FA §22 L684 lists the shared "transaction-active signal" as coupling. Code that must be durable regardless uses `fs_commit_tag` instead (FA §15.3 L463).
- **Counter-evidence:** The PIN path and the SCP03 counter are described as using durable writes correctly.
- **Consequence:** A new caller that needs durability and calls `fs_sync` inside INSTALL's VM-owned transaction gets a false success.
- **Documents' position:** Described as a mechanism.
- **What would settle it:** Not needed; the behaviour is stated.
- **Recommendation:** AR-IM-11.

#### AR-DD-07 Opcode width and opcode dispatch are separate tables, and jsr/ret handlers remain at run time

- **Rating:** S2 · Medium · reach: CAP author · disclosure: partly
- **Areas:** F7, S6 · C4, C12 · INV-18, SEC_INV_006, 007
- **Statement:** Admission decodes instruction widths from one table and execution consumes operands through another. Control-flow confinement assumes they agree for every opcode. Nothing described enforces that.
- **Evidence and reasoning:** Widths come from `S/cap_instruction_boundaries.hpp instruction_width` (SA §9 D1 L162); dispatch from `Bytecodes::decode` and per-handler operand reads (FA §10.1 L223; FA-19). FA §21 L669 says an opcode change "must agree with width decoding, admission, execution and operand kinds". If a handler consumes fewer or more bytes than the width table says, execution falls through into bytes that admission treated as operands. The runtime boundary check applies to branches (SA §9 D1 L160), not to sequential fall-through. "Decoder entries for jsr/ret do not make those forms admissible in uploads" (FA §10.1 L241), so the handlers exist and only admission refuses them.
- **Counter-evidence:** The bridge instruction is also checked at run time against the executing package (SA §9 F1 L218), so that route stays closed. Tagged operands still constrain what misdecoded code can do. FA §10.1 L245 says the table "describes reachable families, not proof for every opcode".
- **Consequence:** A single mismatched opcode would let a CAP hide instructions from admission, including the refused jsr/ret forms.
- **Documents' position:** Stated as a maintenance rule, not as a security dependency.
- **What would settle it:** Compare, for every opcode, the bytes its handler consumes with its entry in the width table.
- **Recommendation:** AR-IM-06.

#### AR-DD-08 API calls are implemented through three different paths

- **Rating:** S3 · High · reach: maintainer · disclosure: partly
- **Areas:** F10, S8 · C3, C4 · INV-03
- **Statement:** Besides generated native dispatch and Java-coded ROM methods, some API methods are intercepted by hand inside the static-invoke handler.
- **Evidence and reasoning:** `bc_invokestatic` "intercepts the external non-atomic copy" and "checks references, byte arrays and deselect access" itself (FA §15.3 L460; SA §9 G1 L276). FA §10.2 L266 places "compatibility remapping" there, and SA §9 C2 L139 mentions "static call remaps". The generated bridge already provides typed pops and array checks (FA §13 L362).
- **Counter-evidence:** The interception may exist for performance or to avoid a ROM regeneration. Neither document says.
- **Consequence:** Checks are duplicated by hand outside the generator, and a reader looking for an API's implementation has three places to search.
- **Documents' position:** Described without rationale.
- **What would settle it:** The list of intercepted methods and the reason for each.
- **Recommendation:** Move intercepted methods to the generated native table, which is also the direction INV-03 asks for. Cost: one ROM regeneration and retest of the affected calls.

#### AR-DD-09 AID uniqueness is enforced by four directional checks

- **Rating:** S3 · High · reach: credential holder · disclosure: fully
- **Areas:** S5 · C4, C10 · SEC_INV_018, 019
- **Statement:** Collisions between reserved, package, module and instance identifiers are checked at four sites, each covering some pairs.
- **Evidence and reasoning:** SA §9 C1 L133 lists `aid_is_reserved`, `module_aid_collides`, the package and instance check in `finishLoad` and the instance check in `installAndMakeSelectable`, attributes three of them to separate review items (C12-01, C12R2-01, C12R2-02), and warns "do not infer universal pairwise inequality between a module and its instance".
- **Counter-evidence:** A module and its instance commonly share an AID in GlobalPlatform practice (reviewer background), so some pairs are legitimately allowed.
- **Consequence:** The rule set is known only as the union of four functions. Each review so far found a missing pair.
- **Documents' position:** Stated openly.
- **What would settle it:** A table of AID kind against AID kind with the intended rule for each cell.
- **Recommendation:** AR-IM-12.

#### AR-DD-10 The default build profile is not the validated one

- **Rating:** S3 · High · reach: maintainer, user building firmware · disclosure: partly
- **Areas:** F3, F16 · C5, C14 · INV-23
- **Statement:** A build with no profile argument selects `baseline`. All hardware evidence is for `max_crypto`. Six further profiles have no binary evidence.
- **Evidence and reasoning:** The generator "chooses one named map, default baseline" (FA §6 L88; FA-05). H1 to H6 are `max_crypto` or unspecified (FA §20.2). FA §20.3 L654: "Other profile binaries unverified". SA's own local artifact is a `baseline` build that it declines to use as evidence (SA §2 L13).
- **Counter-evidence:** FA §6 L91 tells the reader to use `--profile max_crypto`. Host generator tests pass (T10).
- **Consequence:** The image a newcomer builds by default is one nobody has accepted on hardware.
- **Documents' position:** The facts are stated separately and not connected.
- **What would settle it:** Not needed.
- **Recommendation:** AR-IM-13.

#### AR-DD-11 PUT KEY and its personalization marker are separate commits

- **Rating:** S3 · High · reach: storage error, credential holder · disclosure: fully
- **Areas:** S4 · C7, C8 · INV-12, SEC_INV_020
- **Statement:** A key replacement can succeed, and report success, while the marker that prevents fallback to the factory key is not stored.
- **Evidence and reasoning:** "Marker write or commit failure leaves the key update in place and does not change the success status. A successful PUT KEY therefore confirms less than durable personalization" (SA §9 B2 L112; SA-12). The factory credential is used "only on a missing keyset and a missing personalization marker". The filesystem can commit dependent records as one group (FA §15.2 L436).
- **Counter-evidence:** Fallback needs the keyset to go missing as well. The documented route to that is erasure after ten failures, which also blocks authentication (SA §9 B2 L108), so no path to the factory key was found in the text.
- **Consequence:** The operator's belief that the card is personalized rests on a write that was allowed to fail. The safety of the result depends on the lockout ordering.
- **Documents' position:** Fully acknowledged.
- **What would settle it:** Not needed.
- **Recommendation:** AR-IM-09.

#### AR-DD-12 GCM initialized without a nonce uses twelve zero bytes

- **Rating:** S3 · Medium · reach: applet developer · disclosure: fully
- **Areas:** S9 · C10 · INV-04
- **Statement:** A GCM cipher accepts initialization with no nonce and substitutes a fixed one.
- **Evidence and reasoning:** "`initializeGcm` uses a 12-byte zero nonce when omitted. Nonce uniqueness under a reused key is an applet obligation" (SA §9 F2 L236; SA-22). *Reviewer background:* a repeated GCM nonce under one key exposes the authentication key and the XOR of plaintexts. A default that is safe exactly once per key invites that misuse.
- **Counter-evidence:** A zero default IV is the Java Card convention for CBC, and compatibility tools may probe the two-argument `init` (reviewer background, not confirmed for AEAD). SA §9 F2 L241 says legacy availability "conveys no recommendation".
- **Consequence:** An applet that omits the nonce works, passes functional tests and is broken on its second message.
- **Documents' position:** Stated as an applet obligation.
- **What would settle it:** What the pinned API specification requires for AEAD initialization without parameters.
- **Recommendation:** AR-IM-17.

#### AR-DD-13 The filesystem index can fill completely, and the tag limit differs from its ABI

- **Rating:** S4 · Medium · reach: running applet · disclosure: partly
- **Areas:** F12, F15 · C6 · INV-28
- **Statement:** The hash index has 8,192 slots for at most 8,192 entries with linear probing, and the allocator accepts tags of 127 bytes where the ABI allows 128.
- **Evidence and reasoning:** `find_overlay` "starts at hash modulo 8,192 and linearly probes, comparing actual tags" (FA §15.1 L413; FA-36); the RAM index is "8,192 × 8 bytes" (FA §19 L551). At a load factor near one, a probe sequence approaches the table size. FA §15.1 L413 notes the 128 against 127 difference itself.
- **Counter-evidence:** The byte limit usually binds first or together (section 8.2), and field values are cached in RAM objects (FA §12 L333), so lookups are less frequent than accesses.
- **Consequence:** Write and load latency degrade sharply as the store fills, with tombstones making it worse until compaction.
- **Documents' position:** The joint limit is analysed; probe cost is not.
- **What would settle it:** Lookup timing at 50 %, 90 % and 99 % entry occupancy.
- **Recommendation:** Cap entries at about 80 % of the table, or state the cost. Align the ABI and the allocator on one tag limit.

#### AR-DD-14 A text-matching check has stayed red through two reviews

- **Rating:** S3 · High · reach: maintainer · disclosure: fully
- **Areas:** F16, S15 · C14 · INV-03, SEC_INV_003, 021
- **Statement:** `test-native-index` fails because it matches generated source text that changed shape. Both documents explain the failure and leave it failing.
- **Evidence and reasoning:** "8 passed, 1 failed, exit 1"; the pattern "accepts only whitespace between call and conversion" (FA §20.1 L606–608; SA §13 L347; FA-49). FA §22 L683: "T20 remains red". SA §13 L362 says it "limits automated assurance for APDU buffer identity".
- **Counter-evidence:** Both documents refuse to count manual inspection as a pass, which is correct.
- **Consequence:** The property has no automated check, and a known-red test in the evidence base teaches readers to discount red.
- **Documents' position:** Tracked as an open task.
- **What would settle it:** Not needed.
- **Recommendation:** AR-IM-13.

#### AR-DD-15 Recovery and an instance restore run on every card power-on, before the ATR

- **Rating:** S3 · Medium · reach: host · disclosure: not at all
- **Areas:** F13, F15 · C3, C6 · INV-06
- **Statement:** Each CCID power-on replays install journals, runs reconciliation and restores the first restorable instance, although selection is lazy and nothing is selected by default.
- **Evidence and reasoning:** FA §16 L489: power-on "first replays installation journals, then invokes dynamic reconciliation", and "the search stops at the first successful instance restore". FA §16 L484: "Later SELECT resolves requested AID". The ATR is returned "after attempted restoration" (FA §16 L494). Reconciliation can write flash.
- **Counter-evidence:** The restore may serve as a consistency probe. Neither document gives a reason.
- **Consequence:** ATR latency depends on stored content. A reconciliation that keeps failing repeats, with its flash writes, on every connect. PC/SC stacks power-cycle cards often (reviewer background).
- **Documents' position:** Described without rationale.
- **What would settle it:** The purpose of the restore, and whether reconciliation is skipped when nothing is pending.
- **Recommendation:** AR-IM-15.

#### AR-DD-16 Legacy formats are handled in the boot path of a card that ships empty

- **Rating:** S4 · Medium · reach: maintainer · disclosure: partly
- **Areas:** F12, F17 · C3, C5 · INV-10
- **Statement:** Boot parses older filesystem layouts, an older CAP header layout and a reserved legacy region, although the shipped state is an empty card.
- **Evidence and reasoning:** "Older supported formats migrate via another slot" (FA §16 L487); the owner-map tail exists "while retaining the older header layout" (FA §9.2 L207); 32 KiB is a "preserved legacy CAP2 region" (FA §15.1 L408); INSTALL rechecks "packages from older firmware" (SA §8 L84). The shipped card is empty (FA §20.3 L642).
- **Counter-evidence:** Development tokens keep their content across firmware updates (FA §6 L92), and that may be a requirement the reviewer cannot see.
- **Consequence:** Extra parsers in the trusted boot path and 32 KiB of flash reserved for data no shipped card has.
- **Documents' position:** Described as compatibility.
- **What would settle it:** Whether in-place upgrade with preserved content is a product requirement.
- **Recommendation:** AR-IM-18.

#### AR-DD-17 A running command cannot be cancelled, and the applet budget is one hour

- **Rating:** S3 · High · reach: running applet, CAP author · disclosure: partly
- **Areas:** F4, F15, S12 · C6, C7 · SEC_INV_017
- **Statement:** The only bound on an applet command is a 3,600-second budget. No host action described stops a command in progress.
- **Evidence and reasoning:** The interpreter "selects 5,000,000 µs for install and 3,600,000,000 µs for ordinary applet entry" (FA §19 L556; FA-47). Bulk Abort "returns slot status. Do not infer cancellation" (FA §7 L120; SA §11 L315). Queued messages wait for the main loop (FA §19 L560). The watchdog is 15 s and is serviced by the native progress hook (FA §19 L560); whether the interpreter loop services it is not stated. If it does, an applet loop holds the card for an hour. If it does not, the watchdog resets the card after 15 s and the budget never applies to bytecode.
- **Counter-evidence:** Removing power recovers the card. Long benchmark operations may need a generous budget. FA §19 L556 says the budget "is not a host timeout or a latency guarantee".
- **Consequence:** Any installed applet can make the reader unresponsive for as long as the host keeps it powered. The three clocks (budget, watchdog, extension) have no stated relation.
- **Documents' position:** Values stated; SEC_INV_017 not assessed.
- **What would settle it:** Whether the interpreter loop services the watchdog and USB, and why 3,600 s was chosen.
- **Recommendation:** AR-IM-03 adds a cancellation flag to the existing budget check. Then set the budget from the longest measured legitimate operation plus margin.

#### AR-TO-01 The whole filesystem is mirrored in RAM

- **Rating:** S3 · Medium · reach: running applet · disclosure: partly
- **Areas:** F12, F15, S9 · C6, C13 · INV-28, SEC_INV_011
- **Statement:** A 64 KiB index and a 96 KiB arena hold the store in RAM, although committed records sit in memory-mapped flash.
- **Evidence and reasoning:** "8,192 × 8 bytes of RAM index plus a 96 KiB arena" (FA §19 L551); SA §9 G1 L251 draws writes going to a "RAM overlay". That is 163,840 bytes, about 31 % of SRAM, against 160,240 bytes left for the dynamic heap (FA §19 L544). Persistent capacity is capped at 96 KiB although each flash slot is 160 KiB. Persistent objects are also cached in heap objects (FA §12 L333), so a persistent secret has three live copies.
- **Counter-evidence:** A RAM image makes reads uniform and makes a snapshot a single linear write. That simplicity is part of why the publication protocol is easy to reason about.
- **Consequence:** RAM is the binding resource (heap pressure, staging, signature buffers), and a third of it mirrors data that is already addressable.
- **Documents' position:** The size is stated. The alternative is not discussed.
- **What would settle it:** Whether the arena is static, and how much of it is unchanged since the last snapshot in typical use.
- **Recommendation:** Keep for now. AR-IM-20 records the option of reading clean records from flash.

#### AR-TO-02 Fields are one record each while arrays are one record whole

- **Rating:** S3 · Low · reach: running applet · disclosure: not at all
- **Areas:** F12, F15 · C6, C13 · INV-14, INV-28
- **Statement:** The two record granularities sit at opposite extremes. A persistent short costs an index entry, a tag and three data bytes. A one-byte store into a persistent array appears to rewrite the array's record.
- **Evidence and reasoning:** The worked write passes "a three-byte record" under a tag formed from the instance identity plus a field index (FA §15.2 L432; FA-37). `writePersistentArrayRange` "replaces a record" (SA §9 G1 L274). Journal entries are "up to 2,048 bytes" (FA §15.2 L436). If an element store journals the whole array, a 1 KiB buffer updated per command fills the journal quickly and forces a 160 KiB snapshot.
- **Counter-evidence:** FA §15.3 L458 and SA §9 G1 L273 say byte and range updates are "distinguished", which may mean partial records exist. The only measurement is 256 and 512 journal bytes for LOAD steps (FA §19 L562).
- **Consequence:** Possible write amplification and latency spikes for the most common applet storage pattern, and high overhead for field-heavy applets.
- **Documents' position:** Not discussed.
- **What would settle it:** `journal_bytes` for a one-byte store into persistent arrays of 64, 512 and 2,048 bytes.
- **Recommendation:** Measure first. If amplification is confirmed, journal the changed range only.

#### AR-TO-03 Ten failed authentications block management permanently

- **Rating:** S3 · High · reach: unauthenticated host · disclosure: partly
- **Areas:** S1, S4 · C7, C13 · INV-12, SEC_INV_022
- **Statement:** Anyone who can send APDUs can end the card's manageability, and the documents name no way back.
- **Evidence and reasoning:** "A stored count of ten blocks further authentication across resets"; "reaching the limit invokes keyset erasure"; a corrupt counter read "returns UINT16_MAX" (SA §9 B2 L108; SA-10). The count returns to zero only on success. The initial key is public (SA §1 L7).
- **Counter-evidence:** Persistent blocking is conventional for a personalized card and is what makes SEC_INV_022 hold. Installed applets keep working. Reflashing the empty-card image presumably recovers (FA §6 L92), at the cost of all content.
- **Consequence:** On a teaching card, ten attempts with a wrong key by a student, or one corrupted counter record, ends management until reflash.
- **Documents' position:** Mechanism stated. Recovery and the availability cost are not.
- **What would settle it:** Whether any command or build option resets the block.
- **Recommendation:** Keep the mechanism. Document the recovery procedure beside it and add availability to the threat model (AR-IM-21). Owner decision: whether the block should apply while the factory key is still in use.

#### AR-TO-04 Eight fixed 68 KiB package slots, and 128 KiB of flash without a current use

- **Rating:** S4 · High · reach: credential holder · disclosure: partly
- **Areas:** F6, F15 · C6, C13 · INV-28
- **Statement:** Every package takes a full slot whatever its size, and the layout leaves 96 KiB unassigned plus 32 KiB for legacy data.
- **Evidence and reasoning:** FA §15.1 L402–409 and section 8.2. "Published dynamic slots are only the upper eight" (FA §19 L553).
- **Counter-evidence:** Fixed slots make allocation, erase and addressing trivial and need no compaction. FA §15.1 L400 treats the layout as a compatibility contract.
- **Consequence:** A card with eight small libraries is full.
- **Documents' position:** Stated as a limit.
- **What would settle it:** Not needed.
- **Recommendation:** Keep fixed slots. If the legacy region is retired (AR-IM-18), the freed space can hold one more slot.

#### AR-TO-05 The native-API invariant moves trusted logic from checked bytecode to unchecked C++

- **Rating:** S3 · Medium · reach: maintainer · disclosure: not at all
- **Areas:** F10, S2, S8 · C12, C13 · INV-03, SEC_INV_008, 009
- **Statement:** The 217 Java-coded ROM methods are counted as a gap against INV-03. From a security view they run under the interpreter's bounds, kind and owner checks, and moving them to native code enlarges the part of the TCB that has no such checks.
- **Evidence and reasoning:** "INV-03 requires native API behavior. The remaining migration work includes ROM orchestration" (FA §13 L372; FA-32). Native methods taking raw references "must perform [their] own resolution" (FA §13 L362; SA §9 F1 L222). SA §7 cites INV-01 to 05 as governing and does not weigh this.
- **Counter-evidence:** Native sequencing cannot be interrupted by the execution budget or by Java-level exceptions, which matters for `OwnerPIN.checkPIN` and atomic copy. Only the user may change an invariant.
- **Consequence:** Completing the migration as written trades interpreter-enforced safety for speed and atomic sequencing across the whole API, including methods that need neither.
- **Documents' position:** Treated purely as backlog.
- **What would settle it:** A classification of the 217 methods by whether they need uninterruptible sequencing.
- **Recommendation:** Record the trade-off in SA §8. Migrate first the methods whose sequencing is security-relevant. Ask the owner whether trivial accessors must be native.

#### AR-TO-06 Partial fault-injection measures without a stated property

- **Rating:** S4 · Medium · reach: maintainer · disclosure: fully
- **Areas:** S6, S12 · C3, C13 · INV-20, SEC_INV_023
- **Statement:** The runtime tracks "sensitive results" with a generated bitmap and return-path state, while the SA says no redundant decision exists and the invariant is failed.
- **Evidence and reasoning:** The bridge "resets prior result state before conversion can throw (FLT-02)" (SA §9 F1 L218); return handlers record "sensitive short or boolean results" (SA §9 D2 L176); the generator "emits separate membership bitmaps for dispatch and sensitive result producers" (SA §9 F1 L224). SA §10 L296: "None demonstrates that an independent second decision rejects a faulted first decision".
- **Counter-evidence:** INV-20 asks for best-effort measures, and this is one.
- **Consequence:** Machinery in the generator and the return path that no test can show to be effective.
- **Documents' position:** Honest about the limit.
- **What would settle it:** The exact property the mechanism is meant to give.
- **Recommendation:** State that property and test it, or remove the mechanism. See AR-DG-15.

#### AR-TO-07 General-purpose allocator under a container-backed Java heap

- **Rating:** S3 · Medium · reach: running applet · disclosure: partly
- **Areas:** F9, F11, F15 · C6 · INV-16
- **Statement:** Java objects are C++ containers on the platform allocator, and some crypto paths buffer their input by doubling. Fragmentation and peak use are uncontrolled.
- **Evidence and reasoning:** "This is a C++ container-backed heap" (FA §12 L327). Free memory "does not guarantee a single contiguous allocation" (FA §19 L558). Signature input "grows by doubling from at least 64 to at most 32,767 bytes … Old and new buffers coexist", with `NO_RESOURCE` observed during growth (FA §19 L555). FA §22 L682: "an applet can run out of memory within a command before post-command collection".
- **Counter-evidence:** A 16 KiB reserve and collection thresholds exist (FA §19 L558). RAM state is rebuilt at each power-up, which bounds fragmentation over time.
- **Consequence:** Failures that depend on allocation history, which are hard to reproduce.
- **Documents' position:** INV-16 "partial", "no universal plateau proof" (FA §20.3 L648).
- **What would settle it:** Which signature algorithms buffer the message, and the largest free block after a long campaign.
- **Recommendation:** AR-IM-19.

### 9.2 Documentation gaps

A gap says the documents do not determine a behaviour. It makes no claim
about the firmware. Where a gap hides a possible design deficiency, the
hypothesis is marked as such.

#### AR-DG-01 The isolation boundary is not identified, and tag preservation is not argued as closed

- **Rating:** S2 · High · reach: CAP author, running applet · disclosure: partly
- **Areas:** S5, S6, S7, S14 · C10, C11, C12, C15 · INV-18, INV-19, SEC_INV_004, 005, 008, 014, 018
- **Statement:** With no bytecode verifier, isolation against a hostile CAP can rest only on the runtime kind and owner tags. The SA never says so, and gives no argument that the tags are preserved for every place a value can be stored.
- **Evidence and reasoning:** SA §1 L7: "It does not establish a complete static typing proof." The Descriptor-dependent checks are optional for the attacker (SA §9 C2 L137 "Descriptor-dependent checks cannot certify missing metadata"; D2 L174 "this specific check is unavailable"; D2 L176 "can yield Unknown, for which this comparison does not reject"; E L212 "Descriptor unavailability permits the fallback"). What remains is SA §9 D1 L166–168: pops check kind and owner. SA §8 L86 states the obligation, "every copy, saved return and restore must move the corresponding authority metadata", as a burden. The SA covers the operand stack and locals in detail. For instance fields it says "typed" (FA §12 L318). For static slots it describes an owner check on reference stores only (SA §9 E L192). For array elements it describes type and owner checks on stores (SA §9 E L191). No passage states that a value written as a short to a field or static cannot be read back as a reference.
- **Counter-evidence:** Persistent records carry a type byte (FA §15.2 L432), which suggests fields are typed in storage. Host tests cover reference and short confusion on the stack (SA §13 L339). The SA's "partial" ratings are honest about incompleteness.
- **Consequence:** A reader cannot tell whether a hand-crafted CAP can forge a reference. The long list of review-item fixes in SA §9 (C12, C12R2, BCV, RTK3, CAPIN) shows the admission checks growing by repair. That does not converge unless a closed rule sits underneath.
- **Documents' position:** Gap acknowledged in general terms (SA §15 L399).
- **What would settle it:** For each storage location class and each instruction that reads or writes it, the kind and owner check performed.
- **Hypothesis:** If any location class lets a number be read as a reference, this is a design deficiency at S1.
- **Recommendation:** AR-IM-01.

#### AR-DG-02 Confinement of ROM-object internal state from crafted field access is not described

- **Rating:** S2 · Medium · reach: CAP author · disclosure: not at all
- **Areas:** S7, S8, S9 · C9, C10, C11 · SEC_INV_008, 013
- **Statement:** Applets own instances of ROM classes and extend ROM classes. Neither document says what stops uploaded bytecode from reading or writing the ROM-declared fields of such an instance with a crafted field reference.
- **Evidence and reasoning:** Field access "check[s] dynamic declarations when available" and "ROM and absent Descriptor take separate paths" (SA §9 E L189; SA-19). ROM objects hold native state in their fields: a digest instance "stores the algorithm and a reference to a CLEAR_ON_RESET byte array" holding "a backend state" (FA §14 L380; FA-33); keys store "component arrays and lengths" (FA §14 L378); instances have an "optional native-session vector" (FA §12 L331). Native code then uses that state. A converter would never emit an access to a superclass's private field, but a hand-built CAP can name any field token.
- **Counter-evidence:** Such an object belongs to the applet, so the firewall owner check passes by design and the data is the applet's own. Kind tags still stop number-to-reference forgery. Native session fields may be outside the Java field array.
- **Consequence:** If these fields are reachable, an applet could break consistency that native code relies on, such as a stored length against an array size, or read and alter a serialized backend context.
- **Documents' position:** Silent. SEC_INV_008 is "not-assessed".
- **What would settle it:** Whether `getfield` and `putfield` from a dynamic package are restricted to field tokens declared by dynamic classes.
- **Hypothesis:** If unrestricted and native code trusts those fields, this is a native memory-safety deficiency at S1.
- **Recommendation:** AR-IM-01 covers it. The specific rule to add is that uploaded code may access only fields declared at or below the first non-ROM class.

#### AR-DG-03 The filesystem tag namespace is not described as a boundary

- **Rating:** S2 · Medium · reach: running applet · disclosure: not at all
- **Areas:** S7, S9, S10 · C9, C11 · SEC_INV_013, 020
- **Statement:** Management keys, the authentication failure counter, the personalization marker, lifecycle records and all applet objects appear to share one flat tagged store. Nothing describes how tags are partitioned or who can form which tag.
- **Evidence and reasoning:** "A tag is a byte sequence, not a path string" (FA §15.1 L413). Reference records store "target length and tag bytes" (FA §15.1 L428). The manager writes to the same object store (FA §1 L24 `M --> O`; SA §3 L34 `M --> F`). SA §4 L58 lists "transaction records and identity indexes" as an asset under firmware authority without saying how applet-influenced data is kept from naming them.
- **Counter-evidence:** Tags are built by firmware from instance identity and field index (FA §15.2 L432), not from applet-supplied bytes. Records are typed.
- **Consequence:** Separation between applet data and management secrets inside the store carries as much weight as the firewall, and it is undocumented.
- **Documents' position:** Silent.
- **What would settle it:** The tag grammar, including any reserved prefix for firmware records, and whether alias resolution can target such a prefix.
- **Recommendation:** Document the grammar in FA §15 and SA §9 G1. Add a check in alias resolution that an applet-held alias cannot resolve into the firmware prefix.

#### AR-DG-04 The two documents contradict each other on the USB execution context

- **Rating:** S2 · High · reach: unauthenticated host · disclosure: not at all
- **Areas:** F2, S3 · C1, C15 · INV-05, SEC_INV_021
- **Statement:** FA says one context drives USB. SA says class callbacks can run in an interrupt.
- **Evidence and reasoning:** FA §5 L67: "The SDK's interrupt background USB task is disabled … That leaves one context driving endpoint operations" (FA-01). SA §3 L43: "USB class callbacks can also run in a worker IRQ (§11)"; SA §11 L302: "Complete frames defer VM work from the USB worker IRQ to the main loop" (SA-03, SA-28). FA §20.3 L638 rates INV-05 "implemented".
- **Counter-evidence:** Both agree that VM work is deferred to the main loop. The SA wording may be left over from an earlier configuration.
- **Consequence:** If callbacks run in an interrupt, the receive buffer, message queue and session flags are shared between two contexts and need a discipline that neither document describes. If they do not, the SA misdescribes the concurrency model on which SEC_INV_021 is assessed.
- **Documents' position:** Unnoticed. FA §23 L706 reports the two as agreeing on router and state.
- **What would settle it:** The effective value of the SDK background-task option in the normal build, and the calling context of the driver callbacks.
- **Recommendation:** Correct whichever document is wrong. If an interrupt is real, add a table of shared state and its protection.

#### AR-DG-05 The effect of bus reset or deinit during a running operation is not described

- **Rating:** S2 · Medium · reach: unauthenticated host · disclosure: partly
- **Areas:** F2, F13, S13 · C7, C10 · SEC_INV_012, 024
- **Statement:** USB is serviced from inside long native operations, so driver callbacks can run while an applet command is mid-execution. What a reset callback clears at that moment, and what the interrupted command then does, is not stated.
- **Evidence and reasoning:** Native work calls a progress hook that performs "USB work" (FA §19 L560). Queued CCID messages are safe because "`choupi_ccid_task` alone dispatches" them. `driver_reset` is a driver callback, not a queued message, and it "drops endpoints, selection, session and transfer state" (FA §16 L496; SA §11 L307). SA §11 L315: "Neither path establishes a reset or cancellation of an in-flight VM operation."
- **Counter-evidence:** The callback may only reset transport variables and leave VM state to the later power-on. The documents' wording ("drops … selection") does not say.
- **Consequence:** If the callback tears down selection, transient arrays or a transaction under the running interpreter, the command continues on state that no longer exists.
- **Documents' position:** Flagged as unverified, not analysed.
- **What would settle it:** What `driver_reset` and `driver_deinit` modify, and whether they can run inside the progress hook.
- **Hypothesis:** If VM state is cleared in the callback, this is a deficiency at S1.
- **Recommendation:** AR-IM-03.

#### AR-DG-06 The normal USB device has CDC and a reset interface that the SA does not mention

- **Rating:** S2 · Medium · reach: unauthenticated host · disclosure: not at all
- **Areas:** S1, S2, F4 · C9, C15 · INV-24, SEC_INV_021
- **Statement:** FA describes a composite device with CCID, CDC stdio and "a reset interface". The SA's architecture and threat model cover CCID only, and classify BOOTSEL as physical.
- **Evidence and reasoning:** FA §7 L118: "Interface 2 uses bulk OUT 03 and IN 83 hex alongside CDC and a reset interface" (FA-08); FA §5 L67: "retaining CDC stdio". SA §3 L25 shows "TinyUSB and CCID" only. SA §6 L75: "Physical control over BOOTSEL, SWD, OTP policy and replacement firmware lies outside this logical boundary." *Reviewer background:* in the Pico SDK the stdio USB reset interface, and a CDC baud-rate convention, let host software reboot the device into the BOOTSEL loader, from which flash can be read and rewritten. Whether these are active in the normal build is not stated.
- **Counter-evidence:** The product disclaims protection against firmware replacement (SA §15 L397), and keys are in ordinary storage by declared design. The interface may be compiled out or restricted.
- **Consequence:** If active, the "unauthenticated host" of SA §5 L64 can obtain the capability of the "firmware replacer" of L70 with no physical act, read management keys and applet secrets from a flash image, and so gain manager rights. The containment stated in L64 would not hold.
- **Documents' position:** Silent in SA. FA mentions the interface in passing.
- **What would settle it:** The effective stdio USB reset options and whether CDC output is present in a normal build.
- **Recommendation:** AR-IM-02.

#### AR-DG-07 Journal capacity, two capacity constants and any reserve for firmware records are undefined

- **Rating:** S2 · Medium · reach: running applet · disclosure: not at all
- **Areas:** F12, F15, S12 · C6, C15 · INV-28, SEC_INV_017
- **Statement:** The size of the journal region is not given, the constants 4,096 and 1,024 in the capacity formula are not explained, and nothing says whether firmware-critical records have reserved space.
- **Evidence and reasoning:** The formula is "min(98,304, 163,840 − 4,096 − 1,024 − 8 × file count)" (FA §19 L551). Each 163,840-byte slot holds "snapshot … and its journal" (FA §15.1 L406). The SCP03 failure charge is a store write, and "charge failure terminates the attempt" (SA §9 B2 L108). DELETE needs space too: "new records need an erase marker" (FA §19 L552).
- **Counter-evidence:** One of the constants may be a reserve. T8 tests "exact capacity after refusal" (FA §20.1 L594).
- **Consequence:** If an applet can fill the store to the last byte, authentication may fail at the charge step and DELETE may have no room, leaving reflash as the only way to free space. Separately, if the journal is small when the snapshot is large, every commit near capacity becomes a full-slot rewrite.
- **Documents' position:** Silent.
- **What would settle it:** The journal region size as a function of occupancy, and whether INITIALIZE UPDATE and DELETE succeed on a store an applet has filled.
- **Recommendation:** AR-IM-10.

#### AR-DG-08 The identity model has no single definition

- **Rating:** S3 · High · reach: reader, maintainer · disclosure: partly
- **Areas:** F8, F9, S7 · C15 · INV-19
- **Statement:** Isolation is defined over package, module, instance, owner, context and heap, and no passage gives what each is, how many exist and how they map to each other.
- **Evidence and reasoning:** FA §1 L9 lists four identities. SA §9 E L184 says "the owner carried with a reference, the package executing library code and the selected applet need not coincide". An owner is allocated per install (FA §9.2 L213), stack owners `FF` and `FE` mean current and global (FA §10.2 L259), a pop accepts "the specified package" (SA §9 D1 L166), and the reference word carries its own global bit (FA §12 L325). Whether the owner on a stack word is a package ID or an install owner ID cannot be determined.
- **Counter-evidence:** Each mechanism is described accurately where it is used.
- **Consequence:** A reader cannot state the firewall rule in one sentence, so cannot check a new code path against it.
- **Documents' position:** FA's closing glossary defines AID and root only (FA §23 L713).
- **What would settle it:** Not applicable. This is a writing task.
- **Recommendation:** AR-IM-21.

#### AR-DG-09 Persistence by promotion is not stated

- **Rating:** S3 · Medium · reach: maintainer · disclosure: not at all
- **Areas:** F9, F12 · C15 · INV-13, INV-15
- **Statement:** The documents imply that objects are created in RAM and become persistent when reached from a persistent root, with unreached objects collected automatically. This model is never stated.
- **Evidence and reasoning:** "Persistent tag if promoted" (FA §12 L322); "RAM fields are authoritative until persistent" (FA §12 L333); automatic collection after an APDU and persistent reclamation triggered by free RAM (FA §19 L558). *Reviewer background:* standard Java Card objects are persistent from creation and are reclaimed only on request.
- **Counter-evidence:** If promotion is correct, the difference is not observable by an applet.
- **Consequence:** A maintainer must infer the model that explains the tag, alias and reclamation design. The trigger for persistent reclamation is a RAM threshold, which makes sense only under this model.
- **Documents' position:** Implicit.
- **What would settle it:** The promotion rule and the moment a record is first written.
- **Recommendation:** AR-IM-21.

#### AR-DG-10 Install stages and the lifetime of LOAD staging are not defined

- **Rating:** S3 · High · reach: credential holder · disclosure: not at all
- **Areas:** F5, F6, S4 · C15 · INV-11
- **Statement:** Both documents map numbered install stages to status words and neither lists the stages. Which events discard a partly staged LOAD is given for power events and bus reset only.
- **Evidence and reasoning:** FA §18 L531: "storage stages 6/8 to 6581". SA §11 L311: "Stage 5 gives 6A80, 7 gives 6985 and 8 gives 6581". Power and bus-reset handlers abort LOAD (SA §11 L306–307). SELECT ends the SCP03 session (SA §9 B2 L98), and nothing says it discards staging.
- **Counter-evidence:** Continuing a LOAD needs a new authenticated session in any case.
- **Consequence:** A reader cannot map a status to a stage. Whether staged bytes from one session can be completed in another is undetermined.
- **Documents' position:** Silent.
- **What would settle it:** The stage enumeration and the staging reset conditions.
- **Recommendation:** AR-IM-21. Tie staging lifetime to the session that started it.

#### AR-DG-11 SA section headings and the traceability table disagree in 17 places

- **Rating:** S3 · High · reach: reader, assessor · disclosure: not at all
- **Areas:** S15 · C14, C15
- **Statement:** Each SA §9 heading lists the requirement numbers it enforces, and SA §14 lists the subsystems that enforce each requirement. The two indexes do not match.
- **Evidence and reasoning:** Twelve heading entries are missing from §14: B1 lists 015, C1 lists 019, C2 lists 020, D1 lists 003 and 009, F1 lists 005, 013 and 015, F2 lists 014 and 023, G1 lists 022, G2 lists 010. Five §14 entries are missing from headings: 023 names F1, 017 names G2, and 014 names C2, D1 and E (SA §9 headings L90–283; SA §14 L370–393). SA §14 L366 calls the mechanism column "a reverse index into §9 or §10".
- **Counter-evidence:** §14 may list only principal mechanisms. It does not say so.
- **Consequence:** An assessor following either index misses contributing or claimed mechanisms.
- **Documents' position:** Unnoticed.
- **What would settle it:** Not applicable.
- **Recommendation:** Generate one index from the other, or state that §14 lists principal mechanisms only.

#### AR-DG-12 Identifiers and terms are overloaded

- **Rating:** S4 · High · reach: reader · disclosure: not at all
- **Areas:** F17, S15 · C15
- **Statement:** Several short identifiers mean different things in the two documents or within one.
- **Evidence and reasoning:** `R` is two commits (FA §2 L30; SA §2 L11). `B1` is a build artifact in FA §19 and a subsystem in SA §9. `H` is a historical report (FA §20.2), a subsystem (SA §10) and an evidence class (SA §14). `T` and `F` are test IDs or subsystems in one place and evidence classes in another. `INV` has three namespaces (SA §2 L11). "Snapshot" is a filesystem image and a VM before-image (FA §15.2, §15.3). "Journal" is the commit journal and the install journal. "Slot" is a CCID slot, a CAP slot, a snapshot slot, a heap slot and a static slot.
- **Counter-evidence:** Each use is clear in its local context.
- **Consequence:** Cross-reading is slow and error-prone.
- **Documents' position:** SA §2 warns about the `INV` namespaces only.
- **What would settle it:** Not applicable.
- **Recommendation:** AR-IM-21.

#### AR-DG-13 Rationale is reconstructed, alternatives are absent, and the documents are linked one way

- **Rating:** S3 · High · reach: maintainer · disclosure: partly
- **Areas:** F17, S1 · C13, C15
- **Statement:** The authors infer the reasons for core decisions from the code. No decision lists an alternative. SA does not reference FA, and FA describes SA in two states.
- **Evidence and reasoning:** FA §21 labels three of eight rows "Inferred" (L669, L670, L675). SA §8 L86 does the same. SA §8 L83 calls the alternatives "design history" in another file. SA §17 L414 names a different firmware overview as background. FA §23 L701 compares against "the SA committed at R and the local … corrections", which "are working evidence, not part of R".
- **Counter-evidence:** Labelling an inference as such is honest and better than presenting it as intent.
- **Consequence:** A maintainer cannot tell which constraints were deliberate, and so which are safe to change.
- **Documents' position:** Labelled, not remedied.
- **What would settle it:** Not applicable.
- **Recommendation:** AR-IM-21.

#### AR-DG-14 Five smaller behaviours are undetermined

- **Rating:** S3 · Medium · reach: various · disclosure: not at all
- **Areas:** F1, F8, F12, F15, S10 · C7, C15
- **Statement and evidence:**
  1. After a post-command sync fails and the response becomes `6F00` (FA §7 L132), it is not said whether the changed overlay is kept for a later sync or discarded.
  2. The APDU buffer is allocated "on first use" at 260 or 1,029 bytes (FA §11 L300). What happens when applets of both kinds are used in one session is not said.
  3. The 16 KiB constant is "for non-Java work" in FA §19 L558 and "Java allocation headroom" in SA §9 G2 L289.
  4. The host build has its own session layer (FA §6 L94). Whether it runs the same management dispatch as the card is not said.
  5. Boot can fall back to "a proven older generation" (FA §16 L487). Whether that can restore an earlier PIN try count or SCP03 failure count is not discussed.
- **Counter-evidence:** None found for any item.
- **Consequence:** Items 1 and 5 bear on atomicity and on SEC_INV_020 and 022. Item 4 bears on how far host evidence transfers.
- **Documents' position:** Silent.
- **What would settle it:** One source reading per item.
- **Recommendation:** Answer each in the relevant section.

#### AR-DG-15 Fault injection is outside the threat model and is also a failed invariant

- **Rating:** S3 · High · reach: assessor · disclosure: partly
- **Areas:** S1, S12 · C13, C15 · SEC_INV_023
- **Statement:** The SA excludes fault resilience from demonstrated assurance and carries a security invariant for it that is marked failed, with partial countermeasures in the code.
- **Evidence and reasoning:** SA §5 L70: "single-fault resilience … remain outside demonstrated assurance". SA §14 L392: SEC_INV_023 "fail". SA §10 L296 and AR-TO-06.
- **Counter-evidence:** Recording a failed invariant is more honest than dropping it.
- **Consequence:** The ledger carries a failure that this architecture, with no redundant decisions and no hardware separation, cannot close. It weighs the same as SEC_INV_024, which can be closed.
- **Documents' position:** SA §16 L408 notes the negative review and changes nothing.
- **What would settle it:** An owner decision on applicability.
- **Recommendation:** Ask the owner either to mark the invariant not applicable to this product, or to define a short list of decisions that must be doubled (authentication compare, PIN compare, bridge package check, owner check).

#### AR-DG-16 Boot is described differently, and storage failure has no stated outcome for the host

- **Rating:** S3 · High · reach: operator · disclosure: partly
- **Areas:** F2, S10 · C7, C8, C15 · INV-10
- **Statement:** SA says boot "invokes the starting ROM method" and FA does not mention it. When `fs_init` fails, neither document says what the host sees or how the card is recovered.
- **Evidence and reasoning:** SA §3 L43 against FA §5 L69. "A nonzero `fs_init` prints TEST:FAIL and loops" (FA §5 L69); "a replay error stops startup" (FA §16 L487); duplicate owners "can fail initialization" (SA §9 G1 L263).
- **Counter-evidence:** Stopping is the right integrity response (AR-ST-03).
- **Consequence:** One bad journal entry or owner map makes the card permanently unusable to its user, with no in-band diagnosis. The health object (FA §8 L149) is served only by a running card.
- **Documents' position:** Mechanism stated.
- **What would settle it:** Whether CCID answers in the failure loop, and the documented recovery.
- **Recommendation:** Keep fail-stop. In the failure loop serve a minimal reader that answers the health object with the failure code and refuses everything else. Document reflash as the recovery.

#### AR-DG-17 "Independent of the management session" hides that SELECT ends that session

- **Rating:** S4 · High · reach: reader · disclosure: not at all
- **Areas:** F4, F5 · C15
- **Statement:** FA says a second client can use an applet independently of the management session. SA says selecting a known applet ends the session.
- **Evidence and reasoning:** FA §8 L146 against SA §9 B2 L98. After that SELECT, the first client's next management command is "ordinary" traffic for the selected applet (FA §7 L127).
- **Counter-evidence:** FA's sentence is true in the sense that the applet client needs no session.
- **Consequence:** A reader may expect two tools to interleave safely on one slot.
- **Documents' position:** Unnoticed.
- **What would settle it:** Not applicable.
- **Recommendation:** Reword FA §8 and say that interleaving needs PC/SC exclusive access.

#### AR-DG-18 Source anchors and one test name differ between the documents

- **Rating:** S4 · High · reach: maintainer · disclosure: not at all
- **Areas:** F16, S15 · C15
- **Statement:** For the same symbols the two documents give different line ranges in at least ten places, and one test is named differently.
- **Evidence and reasoning:** Appendix D. The test is `journal_append_every_power_cut_is_atomic` in FA §20.1 L594 and `journal_group_every_power_cut_is_atomic` in SA §13 L342.
- **Counter-evidence:** Most range differences are choices about where a cited span ends. The two names may be two tests.
- **Consequence:** Small, but both documents state that their commits differ only in documentation, so ranges should agree.
- **Documents' position:** Unnoticed.
- **What would settle it:** Not applicable.
- **Recommendation:** Regenerate anchors from one commit when either document is next revised.

#### AR-DG-19 The threat model has no availability objective

- **Rating:** S3 · High · reach: unauthenticated host, running applet · disclosure: not at all
- **Areas:** S1, S12, S16 · C9, C15 · SEC_INV_017
- **Statement:** No row of SA §5 states what a principal must not be able to deny.
- **Evidence and reasoning:** SA §5 L64–71 gives containment in terms of rights and confinement. Three documented behaviours deny service: lockout after ten failures (AR-TO-03), an applet holding the card for its budget (AR-DD-17), and a shared store with no described quota (AR-DG-07). SEC_INV_017 exists and is "not-assessed".
- **Counter-evidence:** SA §15 L399 disclaims a "universal availability bound".
- **Consequence:** Availability losses are neither accepted explicitly nor designed against.
- **Documents' position:** A general disclaimer.
- **What would settle it:** Not applicable.
- **Recommendation:** Add one row per principal stating which denials are accepted. For a teaching card, accepting most of them is reasonable if it is written down.

### 9.3 Unverified assumptions

An assumption here is a property the documents rely on while the evidence
they cite is absent, indirect, from another image or marked unverified by
the documents themselves.

#### AR-UA-01 The ledger "pass" for peer read and write isolation is stronger than the SA's text

- **Rating:** S2 · High · reach: assessor, reader · disclosure: partly
- **Areas:** S7, S15 · C14 · INV-19, SEC_INV_001, 002
- **Statement:** SEC_INV_001 and 002 are the only passes in the ledger. By the SA's own definitions they are partial.
- **Evidence and reasoning:** SA §14 L370–371 gives scope "Implemented on traced paths. Depends on correct owner labels" and "Alias and delegation coverage finite", with verification "S H V5", which means source reading and historical runs with no current test. SA §14 L366 defines partial as "an identified control with narrower coverage than the property". SA §15 L399: "all-context firewall semantics … remain unestablished". SA §13 L354 ties the verdict to candidate `36aa6d5a`. FA §20.3 L650 rates the matching product invariant "partial".
- **Counter-evidence:** The ledger is "the independent ledger status" (SA §14 L366), set outside the document, and SA says it does not change it. Physical runs showed foreign denial (SA §13 L354).
- **Consequence:** The headline "two pass decisions" (SA §1 L7) presents isolation between applets as established. It is the property AR-DG-01 and AR-DG-02 leave open.
- **Documents' position:** The SA reports the status and, separately, the limits.
- **What would settle it:** A hostile-bytecode test set for cross-context access (AR-IM-01).
- **Recommendation:** State in SA §1 and §14 that the reconstruction's own assessment of 001 and 002 is partial, and refer the ledger entries to whoever sets them.

#### AR-UA-02 The native stack is assumed sufficient, with no measurement and no guard

- **Rating:** S2 · Medium · reach: running applet, CAP author · disclosure: partly
- **Areas:** F15, S2, S6 · C6, C9 · SEC_INV_008, 009
- **Statement:** All trusted code runs on a native stack whose linked size is 2,048 bytes. Its depth under nested interpretation, exception unwinding and cryptography is unmeasured, and nothing detects an overflow.
- **Evidence and reasoning:** "The linked `__StackBottom` to `__StackTop` interval is 0x20081800–0x20082000 (2,048 bytes). Linker symbols are not stack high-water measurements" (FA §19 L544; FA-46). SA §3 L45: "exact stack high-water marks remain unverified", and no MPU policy was established. A cross-context shareable call can "prepare a separate interpreter" (FA §11 L306), which suggests native recursion whose depth an applet may influence. PQC code needed "an arena and private stack" and "rejects excessive measured stack use" (SA §9 F2 L243), which shows the main stack was already too small for one workload.
- **Counter-evidence:** The physical scratch region is larger than the linked interval (reviewer background), so some overflow may land in unused memory. The Java stack is separate and bounded (FA §10.2 L259). Campaigns of thousands of commands passed (FA §20.2).
- **Consequence:** An overflow would silently corrupt memory below the stack, inside the TCB, with no fault.
- **Documents' position:** Flagged as unverified in both.
- **What would settle it:** Stack high-water measurement over the acceptance campaign, and the bound on shareable nesting.
- **Hypothesis:** If an applet can drive native recursion past the stack, this is a deficiency at S1.
- **Recommendation:** AR-IM-05.

#### AR-UA-03 Reclamation is safe only if the root set is complete, and nothing detects a stale handle

- **Rating:** S2 · Medium · reach: running applet · disclosure: partly
- **Areas:** F9, S7, S11 · C10, C11 · INV-15, SEC_INV_005, 016
- **Statement:** Automatic collection frees slots that are later reused. A reference missed by root enumeration would then name a different object.
- **Evidence and reasoning:** "A free slot can be reused without renumbering surviving handles" (FA §12 L338; FA-30). Root sources named across the documents include frames, retained contexts, statics, applet roots, transient arrays, shareable proxies, native session bindings and the pinned APDU array (FA §11 L281, §12 L338, §14 L378; SA §9 G2 L289). No passage lists them as a closed set. The 15-bit reference (FA §12 L325) has no room for a generation count. FA §20.3 L647: "Mixed-owner coverage incomplete". Evidence is host tests of thresholds and enumeration (T17, T18).
- **Counter-evidence:** "A missing root inventory blocks persistent deletion" (FA §12 L338), and incomplete enumeration "prevents proceeding on an assumed empty root set" (SA §9 G2 L289). Physical memory campaigns passed historically (FA §20.3 L647).
- **Consequence:** A single unlisted root category is a use-after-free at the Java level, which crosses the firewall if the reused slot belongs to another owner's allocation.
- **Documents' position:** Coverage stated as incomplete.
- **What would settle it:** A closed list of root categories with the code that enumerates each.
- **Recommendation:** Put the closed list in SA §9 G2. In diagnostic builds, after each collection, re-trace and assert that no live reference names a freed slot.

#### AR-UA-04 The random source behind keys, nonces and challenges is not identified

- **Rating:** S2 · Medium · reach: any party observing outputs · disclosure: partly
- **Areas:** S9 · C10, C14 · INV-04, SEC_INV_013
- **Statement:** The documents name two target sources and do not say which one each consumer uses, or whether either is suitable for key material.
- **Evidence and reasoning:** `platformWord` "uses `get_rand_32` on target" (SA §9 F2 L233; FA §14 L386). A separate conditioned TRNG path exists "when enabled", and only `max_crypto` selects `random_trng` (SA §9 F2 L233, L241). "No entropy estimate follows from these checks." SA §16 L407: "Match generated support and actual backend before claiming a single source." Consumers include RSA and EC key generation, signature nonces, blinding, PQC and SCP03 card challenges. *Reviewer background:* the SDK random function is a seeded general-purpose generator and its suitability for cryptographic keys needs to be established, not assumed.
- **Counter-evidence:** RNG readiness is gated by a self-test (SA §9 F2 L232). Algorithm outputs match independent vectors (SA §13 L355), which says nothing about randomness quality.
- **Consequence:** A weak source would compromise every generated key and every ECDSA signature.
- **Documents' position:** Listed as an open question.
- **What would settle it:** The source for each consumer, per profile.
- **Recommendation:** AR-IM-14.

#### AR-UA-05 Evidence does not converge on one binary, and the described commit has no hardware result

- **Rating:** S3 · High · reach: assessor · disclosure: fully
- **Areas:** F16, S15 · C14 · INV-27
- **Statement:** Source description, artifact analysis, host tests, hardware campaigns and power-cut results belong to four or more different images. They are joined by the statement that the source did not change.
- **Evidence and reasoning:** Section 2 baselines. Power-removal evidence is for `6efec0c0` and is waived for `36aa6d5a` (FA §20.2 L621). H3 used "different images". "No R acceptance claimed" (FA §20.3 L658). "No fresh R firmware was built" (SA §2 L17). "That comparison does not establish binary identity" (SA §13 L357).
- **Counter-evidence:** Both documents state every one of these limits. This is exemplary scoping.
- **Consequence:** The architecture as described has no end-to-end hardware evidence. Each transfer of a result is an assumption.
- **Documents' position:** Fully acknowledged.
- **What would settle it:** One build of the described commit taken through the campaign.
- **Recommendation:** When the next candidate is cut, regenerate both documents' evidence sections against that single image.

#### AR-UA-06 Host evidence is assumed to transfer in the areas where host and target differ most

- **Rating:** S3 · Medium · reach: maintainer · disclosure: partly
- **Areas:** F3, F12 · C5, C14 · INV-14
- **Statement:** DELETE rollback on the target uses a mechanism the PC build does not have, and storage, session, randomness and timing all differ between the two.
- **Evidence and reasoning:** On ARM, DELETE "omits per-record snapshots. Rollback reopens the committed store with `fs_init`. Reload failure marks recovery required. The PC branch retains copies" (FA §15.3 L465; FA-41). Plain VPCD storage "skewed an earlier support comparison" (FA §20.2 L625). T12 `gp-delete` is a host test.
- **Counter-evidence:** T8 runs the target filesystem code on simulated media with exhaustive cuts (FA §20.1 L594). FA warns "do not extrapolate transaction memory cost from one backend to the other".
- **Consequence:** The ARM-only rollback path may have no automated test.
- **Documents' position:** Difference stated; coverage not.
- **What would settle it:** Which test exercises the reopen path, and a physical DELETE with an injected failure.
- **Recommendation:** Add a host test that builds the unsnapshotted path against the simulated flash.

#### AR-UA-07 Wear and latency have no requirement, no budget and no measurement

- **Rating:** S3 · High · reach: user over product life · disclosure: fully
- **Areas:** F12, F15 · C6, C14 · INV-14, INV-28
- **Statement:** The storage design decides flash wear and command latency, and neither is owned.
- **Evidence and reasoning:** "INV-17 (wear) and INV-29 (latency) are deliberately unassigned" (FA §20.3 L629; FA-50). "No new performance or wear measurements were made" (FA §19 L562). Bounded replay tests "cannot establish wear endurance" (SA §15 L399). Every handled command ends in `fs_sync` (FA §7 L132). A PIN check makes separate durable commits (FA §15.3 L463). A snapshot rewrites up to a 160 KiB slot. Whether the watchdog and CCID time extension are serviced during a snapshot is not stated.
- **Counter-evidence:** Net-zero writes are skipped and small commits append (FA §15.2 L434), which is the right direction.
- **Consequence:** Worst-case command latency and card lifetime are unknown.
- **Documents' position:** Acknowledged.
- **What would settle it:** Snapshot duration on hardware, erase counts over a campaign, and the progress behaviour during sync.
- **Recommendation:** Measure both on the next candidate using the existing flash counters, and record a budget even if informal.

#### AR-UA-08 Evidence for the runtime tag discipline is thin compared with its weight

- **Rating:** S2 · Medium · reach: CAP author · disclosure: partly
- **Areas:** S6, S15 · C14 · INV-18, SEC_INV_004
- **Statement:** The mechanism that carries isolation is supported by one small host unit suite and by applet-level campaigns written with well-typed applets.
- **Evidence and reasoning:** `stack-frame-guards` reports 38 checks (FA §20.1 L592; SA §13 L339). Parser evidence is much larger: 4,237 checks and 100,000 generated inputs (FA §20.1 L600). Hostile-input tests named are malformed CAP, dead branch and jsr rejection, on VPCD (SA §13 L352). SA §13 L354: "Independent test sensitivity for every layer remains unproven."
- **Counter-evidence:** Shareable and sibling tests on hardware exercise owner checks through legitimate calls (SA §13 L354).
- **Consequence:** The layer most likely to be attacked is the least tested.
- **Documents' position:** Limits stated per evidence key.
- **What would settle it:** A corpus of ill-typed methods, one per storage location class, executed on VPCD and once on hardware.
- **Recommendation:** AR-IM-01.

#### AR-UA-09 Allocation outside guarded scopes is assumed unreachable by applets

- **Rating:** S3 · Medium · reach: running applet · disclosure: fully
- **Areas:** F14, F15, S12 · C6, C7 · INV-22, SEC_INV_017
- **Statement:** Allocation failure throws in guarded scopes and can panic elsewhere. Which paths are unguarded is not listed.
- **Evidence and reasoning:** "Outside a recovery scope allocation uses the platform malloc path, which the source describes as panic-capable" (SA §10 L294; SA-27). "Do not promise graceful handling for every unguarded platform allocation" (FA §18 L534).
- **Counter-evidence:** Admission validation and frame insertion are guarded. A panic ends in a watchdog reset and loses only RAM.
- **Consequence:** An applet that reaches an unguarded allocation under pressure can reset the card.
- **Documents' position:** Acknowledged.
- **What would settle it:** A list of allocation sites reachable from an applet command that are outside a recovery scope.
- **Recommendation:** Make throwing the default and let the main loop catch at the top, answer `6F00` and run reset cleanup.

#### AR-UA-10 Non-exported members of public ROM packages are assumed unreachable

- **Rating:** S2 · Low · reach: CAP author · disclosure: not at all
- **Areas:** S5, S8 · C9, C10 · SEC_INV_003, 008
- **Statement:** With 217 Java-coded ROM methods, internal helpers exist inside packages that applets may import. The documents show that private packages are refused, and do not show that non-exported members of public packages cannot be named by a crafted token.
- **Evidence and reasoning:** "Private ROM imports 6982" (SA §9 C2 L139). The inventory counts "27 in javacard/framework" (FA §19 L545). Import validation resolves "Export class and member tokens" (SA §9 C2 L139), which implies a check against the export table, but virtual dispatch "uses public or package virtual tables" (FA §10.2 L261) and the rule that keeps package-visible tokens to the same package is not stated.
- **Counter-evidence:** Resolution through Export tables is the natural place for the check and is probably there. This finding rests on silence.
- **Consequence:** If reachable, an applet could call an internal step of a sequence such as PIN checking out of order.
- **Documents' position:** Silent.
- **What would settle it:** Whether an `invokevirtual` from a dynamic package with a package-visible token on a ROM class is refused.
- **Recommendation:** Add the rule to SA §9 C2 or F1 and a test to the hostile corpus (AR-IM-01).

## 10. Strengths

These are design decisions that held up under the same scrutiny as the
findings and should be preserved through later change.

| ID | Strength | Evidence | Why it holds | Limit found |
|---|---|---|---|---|
| AR-ST-01 | State is durable before it is observable. The response waits for `fs_sync`, and both the PIN and the SCP03 failure count are charged before comparison, outside any transaction | FA §7 L132, §15.3 L463; SA §9 B2 L108, G2 L285–287 | A power cut cannot refund an attempt or reveal a result whose cost was not paid. Every cut in W11 fails closed | Physical ordering unmeasured (SA §14 L391) |
| AR-ST-02 | Publication through alternating snapshots with the header last, and journal groups validated to the end before any member is applied | FA §15.2 L434–436; SA §9 G1 L265 | An incomplete write is never selected, and dependent records recover together. Host tests cut at every point (FA §20.1 L594) | Simulated media only |
| AR-ST-03 | Startup stops when no snapshot restores but any package or filesystem magic is present | FA §16 L487; SA §9 G1 L267 | A damaged store cannot become an empty card, so it cannot bring back the factory key or a zero failure count | No host-visible diagnosis (AR-DG-16) |
| AR-ST-04 | The native bridge is closed to uploaded code twice, by an admission table that excludes the instruction and a runtime check of the executing package. Private ROM imports are refused | SA §9 D1 L162, F1 L218, C2 L139 | The two checks use different data. It is the one property with independent layers | AR-DD-07, AR-UA-10 |
| AR-ST-05 | One execution context. USB callbacks queue; only the main loop dispatches; no second APDU can start inside a native operation | FA §5 L67, §19 L560 | Removes re-entrancy from the VM by construction | Contradicted by SA wording (AR-DG-04) |
| AR-ST-06 | Capability reporting is honest. Factories refuse with `NO_SUCH_ALGORITHM` when a family self-test failed or its hook is absent | FA §14 L376; SA §9 F2 L232 | A client learns of a missing capability at the factory, not from a wrong result | Family gating, not per-mode |
| AR-ST-07 | Claims are tied to images. Build provenance file, build identity object, CPLC source digits, and a refusal in both documents to move a result between images without matching hashes | FA §6 L91, §8 L149; SA §2 L13 | Makes every statement in the documents checkable | AR-UA-05 follows from it |
| AR-ST-08 | Manager authority fails uniformly and closed. Same status with or without a session, session reset on MAC failure, SELECT ends the session, factory key only when both keyset and marker are missing | SA §9 B2 L98, L110, L112 | No oracle distinguishes "no session" from "bad MAC", and key erasure alone cannot restore the public key | AR-DD-11 |
| AR-ST-09 | Residue is cleared at boundaries. Retired frames are wiped, unused APDU buffer bytes are cleared per command, guarded buffers are wiped on unwind | SA §9 D1 L168, F2 L239; FA §11 L300 | Limits what a later reader of reused memory can see | Selected buffers only, as SA says |
| AR-ST-10 | Reclamation refuses to act on an incomplete root inventory | FA §12 L338; SA §9 G2 L289 | Fails toward leaking memory, not toward freeing live objects | AR-UA-03 |
| AR-ST-11 | The change guide follows each producer to its consumers and names first regression checks, and FA opens with three orienting questions | FA §23 L690–697, §1 L9 | Directly reduces the cost of the coupling the rest of the document reveals | None |
| AR-ST-12 | Packages stay in execute-in-place flash and are interpreted by token. Nothing persisted holds a machine address or a RAM handle | FA §21 L669, §12 L325, §15.1 L428 | Stored state survives firmware relinking and RAM renumbering | Runtime table walks |

## 11. Simplification and improvement

Priority: **P1** do before the next candidate, **P2** plan next, **P3**
when the area is next touched, **P4** option to record. Cost is relative
effort on this codebase as far as the documents allow it to be judged.
Proposals that could touch a product invariant are marked **owner**.

| ID | Proposal | Addresses | Benefit | Cost and risk | Pri |
|---|---|---|---|---|---|
| AR-IM-01 | Declare the runtime tag discipline to be the isolation boundary. Write a closure table: for stack, locals, instance fields, static fields, array elements, return values, exceptions and native results, list each instruction that reads or writes it and the kind and owner check applied. Add the rule that uploaded code may touch only fields declared by non-ROM classes. Build a small corpus of ill-typed methods, one per table cell, and run it on VPCD and once on hardware. Treat Descriptor-based checks as robustness | AR-DG-01, AR-DG-02, AR-UA-01, AR-UA-08, AR-UA-10 | Turns "partial" isolation into a stated, testable rule. Gives SEC_INV_004, 005 and 008 a basis | Mostly analysis and tests. Any hole found needs a handler fix. No redesign | P1 |
| AR-IM-02 | In normal builds, compile out the stdio USB reset interface and baud-rate reset, and either drop CDC or state what it emits. Keep them in diagnostic builds. Add the USB interface list to SA §3 and reword SA §5–§6 so BOOTSEL is physical only when no software path reaches it | AR-DG-06 | Restores the threat-model line between host and firmware replacer | A few build definitions. Development flashing of normal builds then needs the button | P1 |
| AR-IM-03 | One `terminate_card_session(reason)` routine called by power off, power on, bus reset, deinit and suspend handling, clearing the union of today's lists. Callbacks that can run inside an operation only set a flag. Extend the existing execution-budget check to return expired when that flag is set, and apply the termination at the main-loop safe point | AR-DD-04, AR-DD-17, AR-DG-05, SEC_INV_024 | One place to audit. Gives real cancellation for Abort and power-off. Removes the dependency chain | Small. Budget sampling already exists every 256 instructions and in the native progress hook. Risk: an event that today keeps state would lose it, which is the safe direction | P1 |
| AR-IM-04 | A recovery-required latch set by every discarded failure in AR-DD-02, reported in the existing health object together with a last-error cause code. While set, refuse INSTALL, LOAD and DELETE until reconciliation succeeds | AR-DD-02, AR-DD-05 | The card stops answering cleanly over unreconciled state, and operators can diagnose `6F00` and `6581` in normal builds | One byte of state and a few call sites. The cause code is readable without authentication, so keep it coarse | P1 |
| AR-IM-05 | Program an MPU guard region below the native stack and mark data RAM execute-never, leaving the SDK's RAM-resident flash routines executable. Measure stack high-water over the acceptance campaign and bound shareable nesting depth | AR-UA-02, SEC_INV_008, 009 | A stack overflow faults instead of corrupting the heap. Injected data cannot run | Boot-time setup, no runtime cost. Risk: a mis-sized region faults a legitimate path, which the campaign would show | P1 |
| AR-IM-06 | One opcode descriptor table giving width, category, handler and admissible-in-upload, used by both the admission decoder and the dispatcher. A host test that executes each opcode and asserts the bytes consumed equal the table width. Refuse jsr and ret at run time in dynamic packages, as the bridge instruction is refused | AR-DD-07 | Removes an unenforced agreement under SEC_INV_006 and 007 and adds an independent layer | Moderate, mechanical. The dispatcher is hot code, so retest timing | P2 |
| AR-IM-07 | Move instance records (instance AID, owner, package, class index) into the filesystem and commit them in the same journal group as the applet root. Leave only immutable package bytes and a package header in the CAP store | AR-DD-01, AR-DD-03, AR-DD-05 | INSTALL and instance DELETE become single-store atomic commits. Removes the install journal, the owner-map tail, post-commit publication and the "instance lacking root" rule | The largest proposal: a format change with migration or a reflash requirement. Uses about 40 of 8,192 entries. Do only with AR-IM-18 decided | P2 |
| AR-IM-08 | Make package LOAD and DELETE write an intent record before touching the CAP store, and let reconciliation act only on recorded intents. A slot that fails its CRC with no intent sets the latch and is left for the operator | AR-DD-03 | Corruption no longer triggers automatic deletion | Small once AR-IM-04 exists | P2 |
| AR-IM-09 | Write the PUT KEY key records and the personalization marker in one journal group, and return an error if the group does not commit | AR-DD-11 | A `9000` then means durable personalization | Small. The grouping primitive exists | P2 |
| AR-IM-10 | Reserve a small number of entries and bytes that only firmware tags may use, sized for one failure-count update and one DELETE. Document the journal size and the two formula constants | AR-DG-07 | An applet cannot fill the store so far that management stops | Small. Costs a little applet capacity | P2 |
| AR-IM-11 | Change the `fs_sync` contract: return a distinct "deferred" result while a transaction is active, or split it into a request and a publish call | AR-DD-06 | Callers that need durability cannot mistake a no-op for success | Small. Touches every caller's result handling | P2 |
| AR-IM-12 | One AID rule function over a single view of reserved, ROM package, ROM module, dynamic package, module and instance identifiers, driven by a kind-against-kind table | AR-DD-09 | Replaces four partial checks with one stated policy | Small. Risk of changing an accepted corner case; the table makes that visible | P3 |
| AR-IM-13 | Make the profile argument mandatory or default to the validated profile. Reduce the supported profile list to those with a hardware result, or add a build-and-smoke run for each. Repair the native-index check by having the generator emit a marker the test can match | AR-DD-10, AR-DD-14 | The default build is the tested build. The evidence base has no standing red | Small | P2 |
| AR-IM-14 | Route every random consumer through one deterministic generator seeded from the conditioned TRNG, in every profile that generates keys. State the source per consumer in SA §9 F2 | AR-UA-04 | One path to assess | Moderate. Adds a dependency for smaller profiles. **Owner** if it changes profile contents | P2 |
| AR-IM-15 | Remove the instance restore from card power-on, and skip reconciliation when no intent or journal is pending | AR-DD-15 | Shorter and constant ATR path, fewer flash writes | Small if the restore has no hidden purpose. Confirm that first | P3 |
| AR-IM-16 | Move GP command dispatch and SELECT handling out of the CCID driver file behind a function that takes an APDU and returns a response, and have the host session layer call the same function | F1, AR-DG-14 item 4 | Management flows become host-testable without USB, and host evidence transfers | Moderate, mechanical. The routing header already isolates the decision | P3 |
| AR-IM-17 | Refuse GCM initialization without an explicit nonce | AR-DD-12 | Removes a misuse that works once | Trivial. **Owner**: may change a compatibility-tool result | P3 |
| AR-IM-18 | Decide whether in-place upgrade with preserved content is required. If not, remove legacy format migration and the legacy region for release, and delete the dead artefacts the documents list (legacy `main_arm.cpp`, undefined stack macro, unused heap-size constant) | AR-DD-16, AR-TO-04 | Fewer parsers at boot, 32 KiB of flash, less confusion | Small. Development tokens need one reflash. **Owner** | P3 |
| AR-IM-19 | Feed digest-based signature updates into the existing streaming digest instead of a growing buffer. Keep buffering only where the algorithm needs the whole message | AR-TO-07 | Removes a peak of up to about 49 KiB and an observed failure | Moderate. Depends on which algorithms buffer today | P3 |
| AR-IM-20 | Option only: read unchanged records from memory-mapped flash and keep RAM for changed records, and write LOAD blocks to a disabled slot instead of a 66,560-byte RAM stage | AR-TO-01 | Could return well over 100 KiB of RAM | Large. Touches the best-tested code. Not recommended now | P4 |
| AR-IM-21 | Documentation: an identity model with cardinalities; the persistence model; the install stage table; a recovery procedure for lockout and boot failure; an availability row per principal; one glossary across both documents; a link from SA to FA; a regenerated SA cross-index | AR-DG-08 to 13, AR-DG-17 to 19, AR-TO-03 | Readers can state the rules the mechanisms implement | Small | P2 |

## 12. Open questions

### 12.1 For the owner

1. Is fault injection in scope? If not, should SEC_INV_023 be marked not
   applicable (AR-DG-15)?
2. Is in-place firmware upgrade with preserved card content a requirement
   (AR-IM-18)?
3. Must every API method be native, or only those whose sequencing must
   be uninterruptible (AR-TO-05)?
4. Should the ten-failure block apply while the factory key is still in
   use (AR-TO-03)?
5. Which denials of service are accepted for a teaching card
   (AR-DG-19)?
6. May GCM without a nonce be refused (AR-IM-17)?

### 12.2 Checks for a follow-up review with source access

In priority order. Each is a single bounded reading or measurement.

1. Effective USB reset and CDC options in the normal build (AR-DG-06).
2. Calling context of driver callbacks, and what `driver_reset` and
   `driver_deinit` modify (AR-DG-04, AR-DG-05).
3. Whether `getfield` and `putfield` from a dynamic package can reach
   ROM-declared fields (AR-DG-02).
4. Kind enforcement on instance fields, static slots and array elements
   (AR-DG-01).
5. Native stack high-water, and the bound on shareable nesting
   (AR-UA-02).
6. The closed list of reclamation roots (AR-UA-03).
7. The tag grammar and any firmware prefix (AR-DG-03).
8. The random source per consumer and profile (AR-UA-04).
9. Per-opcode comparison of handler operand consumption with the width
   table (AR-DD-07).
10. Behaviour of INITIALIZE UPDATE and DELETE on a full store
    (AR-DG-07).
11. Whether the interpreter loop services the watchdog and USB
    (AR-DD-17).
12. Token-range enforcement for package-visible ROM members (AR-UA-10).
13. Journal bytes for a one-byte store into arrays of several sizes
    (AR-TO-02).
14. Which test exercises the ARM DELETE reopen path (AR-UA-06).

## 13. Coverage

| Plan item | Covered in |
|---|---|
| FA §§1–23 | F1–F17 (section 5), section 7, Appendix A |
| SA §§1–17 | S1–S16 (section 6), section 7, Appendix A |
| Areas F1–F17, S1–S16 | Sections 4, 5 and 6 |
| Checks X01–X27 | Section 7.1 |
| Scenarios W01–W18 | Section 8.1 |
| Quantitative checks | Section 8.2 |
| 24 security invariants | Section 6, S15 |
| 27 product invariants | Appendix B |
| Strengths | Section 10 |
| Weaknesses, brittleness, complexity, coupling | Sections 5, 9.1 |
| Maintainability | F3, F17, AR-DD-08 to 10, AR-DG-13 |
| Resource constraints | F15, section 8.2, AR-TO-01, AR-TO-07, AR-UA-02, AR-UA-07 |
| Failure handling and recovery | F6, F12 to F14, AR-DD-01 to 06 |
| Trust boundaries, invariants, isolation | Section 6, AR-DG-01 to 06 |
| Trade-offs | AR-TO-01 to 07 |
| Simplification and improvement | Section 11 |

FA §3 (compatibility contract) and SA §17 (reference index) were reviewed
with nothing to report beyond AR-DG-13.

## Appendix A. Claim register

Kinds: S structure, B behaviour, N bound, G guarantee, D disclaimer,
E evidence, R rationale. Label is the document's own: src (source
observation), meas, test, hist, B1, inf (inferred), unv (unverified), or
a dash when unlabelled.

| ID | Location | Claim | Kind | Label | Used by |
|---|---|---|---|---|---|
| FA-01 | §5 L67 | SDK background USB task disabled; one context drives endpoints | S | src | DG-04, ST-05 |
| FA-02 | §5 L69 | Nonzero `fs_init` prints TEST:FAIL and loops | B | src | DG-16, ST-03 |
| FA-03 | §5 L69 | Watchdog 15,000 ms; loop services USB, CCID, LED, watchdog | N | src | DD-17 |
| FA-04 | §5 L69 | No shutdown drains Java state; durability needs explicit boundaries | D | src | F12 |
| FA-05 | §6 L88 | Eight profiles, 183 flags, default `baseline` | S | src | DD-10 |
| FA-06 | §6 L91–92 | Normal mode definition; development cycle keeps storage; empty-card package replaces it | B | src | DD-16, TO-03 |
| FA-07 | §6 L94 | Host build uses a different session layer and cannot show USB or flash behaviour | D | src | UA-06, DG-14 |
| FA-08 | §7 L118 | Composite device with CCID, CDC and a reset interface; 10 + 9 + 1,022 receive budget | S, N | src | DG-06 |
| FA-09 | §7 L120 | Bulk Abort returns slot status; no cancellation | B | src | DD-17 |
| FA-10 | §7 L127 | Selected applet receives all commands except pending manager GET RESPONSE | B | src | DG-17 |
| FA-11 | §7 L132 | `fs_sync` after each handled command; failure gives `6F00` | B | src | ST-01, DG-14 |
| FA-12 | §8 L146 | Second client uses an applet independently of the management session | B | src | DG-17 |
| FA-13 | §9.1 L175 | Staging 64 KiB + 1,024; code limit 65,535 | N | src | §8.2 |
| FA-14 | §9.1 L188 | Descriptor optional; absence limits checks | D | src | DG-01 |
| FA-15 | §9.2 L207 | Slot header holds instance pairs; separate owner-map tail | S | src | DD-01 |
| FA-16 | §9.2 L209 | Post-store cleanup result discarded | B | src | DD-02 |
| FA-17 | §9.2 L213 | Install commits, then publishes, then clears journal; late failure left to recovery | B | src | DD-01 |
| FA-18 | §9.3 L217 | DELETE commits before metadata removal; `6581` after logical deletion | B | src | DD-05 |
| FA-19 | §10.1 L223, L241, L245 | Table and switch dispatch; jsr/ret decoder entries exist; separate width decoder | S | src | DD-07 |
| FA-20 | §10.2 L249 | Method bounds from Descriptor or inferred | B | src | DG-01 |
| FA-21 | §10.2 L259 | 64 frames, 256 words, kind and owner per word | N | src | F7 |
| FA-22 | §10.2 L266 | Compatibility remapping in `bc_invokestatic` | S | src | DD-08 |
| FA-23 | §11 L298 | SELECT failure gives `6999`; abort failure `6F00` | B | src | DD-05 |
| FA-24 | §11 L300 | APDU buffer 260 or 1,029 bytes on first use; unused bytes cleared | B, N | src | DG-14, ST-09 |
| FA-25 | §11 L304 | Open transaction at return is aborted; collection before response | B | src | F8 |
| FA-26 | §11 L306 | Shareable call binds a sibling or prepares a separate interpreter | B | src | UA-02 |
| FA-27 | §12 L325 | 15-bit reference with global bit; not a flash identity | S | src | DG-08, UA-03 |
| FA-28 | §12 L327 | Container-backed heap; vacant slot reused | S | src | TO-07 |
| FA-29 | §12 L322, L333 | Persistent tag if promoted; RAM authoritative until persistent | B | src | DG-09 |
| FA-30 | §12 L338 | Missing inventory blocks deletion; freed slot reused without renumbering | G, B | src | UA-03, ST-10 |
| FA-31 | §13 L362 | Bridge only on trusted path; raw-reference methods resolve themselves | G | src | ST-04, TO-05 |
| FA-32 | §13 L372 | INV-03 gap includes PIN and array-copy sequencing in Java | D | src, B1 | TO-05 |
| FA-33 | §14 L380 | Digest state in a byte array referenced from a ROM instance | S | src | DG-02 |
| FA-34 | §14 L386 | Two target random paths | S | src | UA-04 |
| FA-35 | §15.1 L402–411 | Flash layout | N | src | §8.2, TO-04 |
| FA-36 | §15.1 L413 | 8-byte index entry; hash mod 8,192 with linear probing; tag 128 against 127 | S, N | src | DD-13 |
| FA-37 | §15.2 L432–434 | One tagged record per field; `fs_sync` succeeds without publishing in a transaction | B | src | DD-06, TO-02 |
| FA-38 | §15.2 L436 | Three kinds of recovery state; header-last snapshot; grouped journal | S, G | src | ST-02, F12 |
| FA-39 | §15.3 L454 | VM-owned and applet-owned transactions; failed sync restores | B | src | F12 |
| FA-40 | §15.3 L460–463 | Non-atomic writes survive abort; PIN record committed separately; allocation-origin coverage open | B, D | src | ST-01, DD-08 |
| FA-41 | §15.3 L465 | ARM DELETE without snapshots, rollback by reopening; PC differs | B | src | UA-06 |
| FA-42 | §16 L487 | No snapshot plus any CAP or magic blocks empty initialization; replay error stops startup | G | src | ST-03, DG-16 |
| FA-43 | §16 L489 | Power-on replays, reconciles, restores first instance; returns void | B | src | DD-02, DD-03, DD-15 |
| FA-44 | §16 L493–497 | Event table | B | src | DD-04 |
| FA-45 | §18 L531–535 | Status mapping; unguarded allocation not graceful | B, D | src | DD-05, UA-09 |
| FA-46 | §19 L543–545 | B1 sizes; 2,048-byte stack; 449 native and 217 Java signatures | N, E | B1 | UA-02, TO-05 |
| FA-47 | §19 L551–556 | Budget table including 5 s and 3,600 s | N | src | DD-17, DG-07 |
| FA-48 | §19 L558–562 | Reclamation thresholds; progress hook; no wear or performance measurement | N, D | src, meas | UA-07, DG-05 |
| FA-49 | §20.1 L606–608 | Native-index check fails 8/1 | E | test | DD-14 |
| FA-50 | §20.3 L629 | 27 invariants; INV-17 and INV-29 unassigned | D | — | UA-07 |
| FA-51 | §20.3 L633–659 | Per-invariant status | E | mixed | App. B |
| FA-52 | §21 L668–675 | Decision table with Required, Documented, Inferred labels | R | inf | DG-13 |
| FA-53 | §22 L684 | Coupling in three named places | D | src | F1, DD-06 |
| FA-54 | §23 L701–711 | Comparison with SA, including working corrections | E | — | DG-13 |
| FA-55 | §2 L30–32 | Baseline commit; SA pin; diff is documentation only | E | — | §2, UA-05 |
| FA-56 | §20.2 L618–623 | Historical results on other images | E | hist | UA-05 |
| SA-01 | §1 L7 | No complete static typing proof; ledger tally; do not rely | D | — | DG-01, UA-01 |
| SA-02 | §2 L11–17 | Baseline commit; local binary is a `baseline` build; no fresh build | E | — | §2, DD-10 |
| SA-03 | §3 L43 | USB callbacks can run in a worker IRQ; starting ROM method | S | src | DG-04, DG-16 |
| SA-04 | §3 L45 | No MPU domain, execute-never or privilege transition; stack marks unverified | D | unv | UA-02 |
| SA-05 | §5 L64–71 | Principals and containment | G | — | DG-06, DG-19 |
| SA-06 | §6 L75 | TCB extent; BOOTSEL and SWD outside | D | — | DG-06 |
| SA-07 | §8 L83–86 | Four decisions, one inferred | R | inf | DG-13 |
| SA-08 | §9 B1 L92–94 | Framing and routing checks | G | src | S3 |
| SA-09 | §9 B2 L98 | Uniform `6982`; SELECT ends session | G | src | ST-08, DG-17 |
| SA-10 | §9 B2 L108 | Ten failures block across resets; charge before compare; keyset erasure | G | src | TO-03, ST-01 |
| SA-11 | §9 B2 L110 | Early malformed-length returns do not reset the session | B | src | S4 |
| SA-12 | §9 B2 L112 | Factory key only without keyset and marker; marker failure keeps success | G, B | src | DD-11, ST-08 |
| SA-13 | §9 C1 L133 | Four directional identity checks | B | src | DD-09 |
| SA-14 | §9 C2 L137–138 | Descriptor-dependent checks; jsr/ret refused at upload | G, D | src | DG-01, DD-07 |
| SA-15 | §9 C2 L140–141 | Cleanup result discarded; stage 8 has three meanings | B | src | DD-02, DD-05 |
| SA-16 | §9 D1 L160–162 | Runtime PC bounds; boundary check for dynamic packages; width table excludes bridge opcodes | G | src | ST-04, DD-07 |
| SA-17 | §9 D1 L164–168 | Frame checks, kind and owner checks, frame wipe | G | src | DG-01, ST-09 |
| SA-18 | §9 D2 L174–176 | Constructor check unavailable and return kind Unknown without Descriptor | D | src | DG-01 |
| SA-19 | §9 E L184–193 | Identity statement and six-operation table | G | src | DG-02, DG-08 |
| SA-20 | §9 E L212–214 | Shareable call checks and fallback | G | src | DG-01 |
| SA-21 | §9 F1 L218–226 | Bridge package check; raw references defer checks | G, D | src | ST-04, TO-06 |
| SA-22 | §9 F2 L232–239 | Entropy paths; GCM zero nonce; limits of destruction | B, D | src | UA-04, DD-12 |
| SA-23 | §9 F2 L243 | PQC private stack with measured-use rejection | B | src | UA-02 |
| SA-24 | §9 G1 L263–267 | CRC is not authentication; invalid slot skipped; deferred sync is not the commit point | D, B | src | DD-03, DD-06 |
| SA-25 | §9 G1 L281 | Deletion and reconciliation rules | B | src | DD-03 |
| SA-26 | §9 G2 L285–289 | PIN charging; reclamation conditions | G | src | ST-01, UA-03 |
| SA-27 | §10 L293–296 | Budget sampled every 256 instructions, exit `6400`; panic-capable allocation; no redundant decision | N, D | src | DD-17, UA-09, TO-06 |
| SA-28 | §11 L302–315 | Event table; Abort and control requests cancel nothing | B, D | src | DD-04, DG-05 |
| SA-29 | §12 L320 | Repeating the same parser is not independent verification | D | — | S14 |
| SA-30 | §13 L327–362 | Host runs, failed check, historical evidence | E | test, hist | UA-05, UA-08, DD-14 |
| SA-31 | §14 L366–393 | Traceability table and definitions | E | mixed | UA-01, DG-11 |
| SA-32 | §15 L397–399 | Residual risk | D | — | S16 |
| SA-33 | §16 L405–410 | Open questions | D | — | UA-04 |
| SA-34 | §17 L414 | Reference index without FA | S | — | DG-13 |

## Appendix B. Product invariants

Status is FA §20.3's own wording. The reviewer's view is formed from the
two documents only and does not rule on invariant text it has not read.

| ID | FA status | Reviewer's view | Findings |
|---|---|---|---|
| INV-01 | Implemented | Agree | None |
| INV-02 | Implemented | Agree | AR-ST-12 |
| INV-03 | Partial | Agree. The direction has a security cost | AR-DD-08, AR-TO-05 |
| INV-04 | Configuration-dependent | Agree. Random source open | AR-UA-04, AR-DD-12 |
| INV-05 | Implemented | Cannot confirm | AR-DG-04 |
| INV-06 | Implemented | Agree for CCID. Other interfaces undescribed | AR-DG-05, AR-DG-06 |
| INV-07 | Partial | Agree | None |
| INV-08 | Implemented for mapped paths | Agree | AR-ST-06 |
| INV-09 | Implemented | Agree | None |
| INV-10 | Implemented | Agree. Recovery from lockout and boot failure also relies on it | AR-TO-03, AR-DG-16 |
| INV-11 | Subset implemented | Agree. Status reporting weak | AR-DD-05 |
| INV-12 | Implemented | Partial: replacement is not durably confirmed | AR-DD-11 |
| INV-13 | Implemented | Partial: clearing depends on a handler chain | AR-DD-04 |
| INV-14 | Implemented with cross-store limits | Partial: strong in one store, weak across two | AR-DD-01 to 03, AR-DD-06, AR-UA-06 |
| INV-15 | Enabled | Unverified | AR-UA-03 |
| INV-16 | Partial | Agree | AR-TO-07 |
| INV-18 | Partial | Agree. Boundary unstated | AR-DG-01, AR-DD-07 |
| INV-19 | Partial | Agree | AR-DG-01, AR-DG-02, AR-DG-08 |
| INV-20 | Limited scope | Agree | AR-TO-06 |
| INV-21 | Implemented (ordinary storage) | Agree. Three live copies | AR-TO-01 |
| INV-22 | Partial | Agree | AR-UA-09 |
| INV-23 | Implemented | Weak: default is untested | AR-DD-10 |
| INV-24 | Implemented | Partial: CDC and reset interface in normal builds are unexplained | AR-DG-06 |
| INV-25 | Implemented | Agree | AR-ST-07 |
| INV-26 | Implemented | Agree | None |
| INV-27 | Defined, scoped | Agree. No result for the described commit | AR-UA-05 |
| INV-28 | Implemented | Agree. Journal and reserve undefined | AR-DG-07, AR-DD-13 |
| INV-17, INV-29 | Unassigned | Wear and latency are unowned | AR-UA-07 |

## Appendix C. Scenario traces that changed a finding

**W01 INSTALL.** State after each step, taken from FA §9.2 L213 and SA §9
C2 L141.

| Step | RAM | Filesystem (durable) | CAP store (durable) | Cut here gives |
|---|---|---|---|---|
| Reconcile, capacity, owner allocated | Owner reserved | Unchanged | Unchanged | Nothing installed |
| Statics initialized, `install()` runs in a transaction | New objects, before-images | Unchanged (sync deferred) | Unchanged | Nothing installed |
| Install journal written, sync and commit | Clean | Root, statics, journal present | Unchanged | Replay publishes at next power-on |
| Instance published in slot header and mirror | Clean | Journal present | Instance present | Replay must be idempotent |
| Journal cleared | Clean | Final | Final | Installed |

Rows three and four are the window that AR-DD-01 removes. A failure there
without a power cut returns `6581` although the install will complete
(AR-DD-05).

**W06 and W07 lockout and marker.** Keys replaced, marker lost: keyset
present, marker absent. Ten failures follow: count stored as ten, then
keyset erased. Result: keyset absent and marker absent, which is the
condition for the factory key (SA §9 B2 L112), but the stored count
blocks authentication (L108). The factory key does not return only
because the count is written before the erasure and is never reset
without a success. AR-DD-11 and AR-TO-03 both rest on this ordering.

**W16 pending response and bus reset.** Bus reset leaves the manager
response queue (SA §11 L307). The slot is inactive, so GET RESPONSE is
rejected at the reader level (SA §9 B1 L92). The host must power on,
which clears the queue (FA §16 L494). Safe through three handlers
(AR-DD-04).

## Appendix D. Anchor differences

Ranges given for the same symbol. No judgment is made on which is right.

| Symbol | FA | SA |
|---|---|---|
| `main_arm` | 327–460 (§5 L69) | 327–429 (§3 L43) |
| `parse_short_apdu`, `parse_applet_apdu` | 10–86 (§7 L130) | 10–85 (§9 B1 L94) |
| IccPowerOn handling in `process_message` | 775–804 (§16 L489) | 775–799 (§11 L306) |
| `driver_reset` | 1554–1585 (§16 L496) | 1535–1585 with `driver_deinit` (§11 L307) |
| `choupi_vm_clear_selected_applet` | 2163–2202 (§16 L495) | 2163–2199 (§11 L308) |
| select and deselect | 2586–2660 (§11 L298) | 2586–2627 and 2628–2657 (§11 L304–305) |
| `restoreInstalled` | 1991–2013 (§16 L489) | 1991–2012 (§11 L306) |
| `Bytecodes::decode` | 35–861 (§10.1 L223) | 35–848, default 855–861 (§9 D2 L172) |
| `bc_invokevirtual` | 481–694 (§10.2 L261) | 481–614 (§9 D2 L172) |
| `doThrow` | 345–525 (§10.3 L274) | 345–483 (§9 D2 L178) |
| Transaction functions, fourth name | `rollbackPersistentWriteTransaction` (§15.3 L454) | `abortAppletWriteTransaction` (§9 G1 L277) |

## Appendix E. Glossary of collisions

| Term | Meanings found |
|---|---|
| R | FA baseline `f93a9485`; SA baseline `c4f12bcf` |
| B1 | FA measured build artifact; SA subsystem "from bytes to a recipient" |
| H | FA historical report H1–H6; SA cross-cutting subsystem; SA evidence class "historical" |
| T | FA host test T1–T20; SA evidence class "host test executed here" |
| F | SA subsystems F1 and F2; SA evidence class "failure" |
| V | SA evidence keys V1–V10; the VM node in FA diagrams |
| INV | Product invariants; security invariants `SEC_INV_0xx`; requirement numbers of the security requirements document |
| Snapshot | Filesystem image in a flash slot; VM before-image for rollback |
| Journal | Filesystem commit journal; install journal |
| Slot | CCID slot; CAP package slot; filesystem snapshot slot; heap slot; static slot |
| Owner | Install-time owner ID; per-word reference owner; mapped owner in the slot tail |
