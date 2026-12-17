# Pico JCVM architecture review plan (2026-12-16)

Status: plan only. No review has been performed and this file contains no findings.

## 1. Purpose and deliverable

Plan an independent, critical review of the Pico JCVM functional and security
architectures as they are described in two documents. The review judges the
architecture and the quality of its description. It does not re-verify the
implementation.

The review will produce one report, `docs/architecture_review_mythos52_20261216.md`,
structured as in §11. This plan defines how that report is produced, what it
must contain and how its conclusions are rated.

## 2. Inputs and hard constraints

### 2.1 Permitted inputs

| Key | File | Lines | SHA-256 when this plan was written |
|---|---|---|---|
| FA | `docs/FUNCTIONAL_ARCHITECTURE.md` | 713 | `bd4a93afc44c6ae61d7a7a9cb045c0b3e2eb404ba8a5c740301916c5f9f790e8` |
| SA | `docs/SECURITY_ARCHITECTURE.md` | 416 | `cf7eef2c097c6883931cbcf4a1c4a8d65ae1e494bdce2e4ed4c2c32f7bd33966` |

Repository HEAD was `a5346cd5`. The review starts by recomputing both hashes.
If either differs, the reviewer records the new hash and reviews the file as
found, and states that in the report.

### 2.2 Prohibited inputs

The review must not open source code, tests, build output, logs, the Git
history of other files, or any other document. This includes every file the
two inputs link to: SPEC.md, SEC_SPEC.md, AGENTS.md, TODO.md, progress.md,
RELEASE_PLAN.md, the requirements ledger, the supported profile, the
filesystem ABI, the CAP trust model, and both architecture plan and progress
registers.

Consequences the report must state openly:

- A link or a source range in FA or SA is a **pointer the reviewer did not
  follow**. It shows that the authors cite something. It does not show that
  the cited material says what the document claims.
- Product invariants (`INV-xx`) and security invariants (`SEC_INV_0xx`) are
  known only through the paraphrases in FA §20.3, SA §7 and SA §14. The
  review identifies concerns by those IDs but cannot rule on a violation of
  invariant text it has not read. It reports "apparent conflict with INV-xx
  as paraphrased in FA/SA".
- General knowledge of Java Card, GlobalPlatform, ISO 7816, USB CCID and
  embedded storage design may be used as a yardstick. Each such use is
  labelled as reviewer background, never as a fact about this product.

### 2.3 What this plan itself used

This plan was written after reading FA and SA in full and nothing else. The
"leads" listed in §§6–8 are places where the text invites scrutiny. They are
questions for the review, not conclusions, and the review may dismiss any of
them.

## 3. Independence and evidence rules

1. **The documents' self-assessments are claims, not results.** Words such as
   "implemented", "partial", "pass" and "fail", the ledger column in SA §14
   and the status column in FA §20.3 are reviewed like any other statement.
   The reviewer forms a judgment first and compares it with the document's
   own afterwards.
2. **Every conclusion cites its basis.** A finding names the document,
   section and, where useful, the line or table row, and quotes or closely
   paraphrases the text relied on. A conclusion with no citation is not
   reported.
3. **Reasoning is shown.** Where a conclusion follows from combining
   statements, the report lists the statements and the step between them.
4. **Three kinds of support are kept apart** (see §9.1): what a document
   states, what the reviewer infers from it, and what the reviewer supposes
   from its silence.
5. **The documents' own evidence labels are preserved.** FA marks statements
   as source observation, measured, tested (T), historical (H), artifact
   analysis (B1) or inference. SA uses S, T, H, F and U. A finding built on a
   statement carries that label forward and is never upgraded.
6. **Counter-evidence is sought.** Before a finding is rated, the reviewer
   searches both documents for text that weakens or contradicts it and
   records the result, including "none found".
7. **No softening and no inflation.** The product is described as an
   educational card with a public management key and no certification claim.
   The review does not fault it for lacking properties it disclaims, but it
   does assess whether each disclaimer is clear, placed where a reader needs
   it, and consistent with the rest of the text. It also assesses whether a
   disclaimed property is nonetheless relied on elsewhere.
8. **Strengths get the same standard.** A strength needs a cited mechanism
   and a stated reason it holds up, not a general impression.

## 4. Method

The work runs in eight phases. Phases 1 and 2 are done for one document at a
time, FA first and then SA, without consulting the other, so that the
cross-document phase compares two independently built pictures.

| Phase | Activity | Output |
|---|---|---|
| 0. Freeze | Recompute hashes. Record the three baselines the documents use: FA `R` = `f93a9485`, SA `R` = `c4f12bcf`, artifact B1 = `36aa6d5a`. Record each document's stated scope and exclusions. | Baseline note |
| 1. Claim extraction | Walk each document section by section and record every architectural claim: component, responsibility, bound, state, transition, failure result, guarantee, disclaimer and evidence statement. | Claim register (§4.1) |
| 2. Model reconstruction | From the register alone, rebuild five models per document: components and dependencies, identities and lifetimes, state machines, durable-state layout and update protocols, and trust boundaries with the data crossing them. Mark every place the model cannot be completed from the text. | Models and a gap list |
| 3. Area analysis | Apply the questions in §§6–7 to the models and the register. | Candidate findings |
| 4. Scenario walkthroughs | Trace the scenarios in §4.2 step by step through the documented mechanisms and record where the text stops determining the outcome. | Scenario traces and candidate findings |
| 5. Quantitative checks | Recompute every figure that can be derived from other figures in the documents (§4.3). | Arithmetic table |
| 6. Cross-document comparison | Run the checks in §8. | Consistency matrix |
| 7. Challenge | For each candidate finding apply rule 3.6, try the most charitable reading of the text, and try to reclassify it (§9.1). Drop, merge or downgrade as the result requires. | Final finding set with ratings |
| 8. Report | Write the report (§11) and run the completion checks (§12). | `docs/architecture_review_mythos52_20261216.md` |

### 4.1 Claim register

One row per claim, kept as an appendix of the report.

| Field | Content |
|---|---|
| ID | `FA-nnn` or `SA-nnn` |
| Location | Section and line or table row |
| Claim | One sentence, close to the original wording |
| Kind | Structure, behaviour, bound, guarantee, disclaimer, evidence or rationale |
| Document's own label | Source, measured, T, H, B1, inferred, S, F, U or unlabelled |
| Baseline | FA-R, SA-R, B1, another candidate or unstated |
| Used by | Finding IDs that rely on it |

Not every sentence needs a row. Every claim a finding relies on does, and so
does every guarantee, bound and disclaimer.

### 4.2 Scenario walkthroughs

Each trace lists the steps, the state held in RAM, in the CAP store and in
the filesystem after each step, the documented result of a failure at that
step, and the first point at which the documents do not say what happens.

| ID | Scenario | Main anchors |
|---|---|---|
| W01 | Power loss at each step of INSTALL, from owner allocation to journal clear | FA §9.2, §15, §16; SA C2, G1 |
| W02 | LOAD refused after the package was stored, followed by a failing cleanup | FA §9.2; SA C2 |
| W03 | DELETE interrupted between logical commit and slot or metadata removal, including the unsnapshotted ARM path and its `fs_init` rollback | FA §9.3, §15.3; SA G1 |
| W04 | Boot with a damaged snapshot, a torn journal tail, a rejected newer generation and a failed republish | FA §15.2, §16; SA G1 |
| W05 | `fs_init` failure at boot: what the device does, what the host sees and how a user recovers | FA §5, §16, §18; SA §3 |
| W06 | Unauthenticated host repeatedly fails EXTERNAL AUTHENTICATE up to the limit, then the state after keyset erasure with and without the personalization marker | SA B2, §5 |
| W07 | PUT KEY succeeds while the marker write or commit fails, then a reset | SA B2 |
| W08 | Hostile CAP that omits the Descriptor component, followed through admission, call, return, field access, shareable call and static initialization | FA §9, §10; SA C2, D1, D2, E |
| W09 | Shareable call across contexts that throws, returns a server object or aborts a transaction, including a nested call back to the client | FA §11; SA E, §12 |
| W10 | Applet transaction: commit with sync failure, abort with objects created inside, abort failure, and a normal return with the transaction open | FA §11, §15.3; SA G1 |
| W11 | OwnerPIN check torn before, during and after the durable decrement, inside and outside an applet transaction | FA §13, §15.3; SA G2 |
| W12 | Long native operation interrupted by bulk Abort, USB bus reset, CCID power off, suspend and watchdog expiry | FA §7, §14, §16, §19; SA §10, §11 |
| W13 | Command succeeds in the applet and the following `fs_sync` fails | FA §7, §18 |
| W14 | Memory exhaustion inside a command: guarded and unguarded allocation, reserve release, collection timing | FA §12, §18, §19; SA §10 |
| W15 | Re-select of the same applet where deselect fails or leaves a transaction open | FA §11, §16; SA §11 |
| W16 | Response longer than Le with pending GET RESPONSE, then a SELECT, a power cycle or a manager command | FA §7, §8, §11 |
| W17 | Two hosts: a GP session and an applet client interleaving on the single slot | FA §8; SA B1, B2 |
| W18 | Persistent reclamation running while contexts are retained and roots are incomplete | FA §12, §19; SA G2 |

### 4.3 Quantitative checks

Recompute from figures in the documents and report each as agrees, disagrees
or cannot be derived.

- Flash layout: region sizes, slot count times slot size, gaps, total against
  the reported 2 MiB, and CAP slot size against the 65,535-byte code limit
  and the 64 KiB + 1,024 staging allowance (FA §9.1, §15.1; SA §3).
- Filesystem bound: the `overlay_byte_limit` formula and the 93,184-byte
  result at 8,192 entries (FA §19).
- RAM budget: BSS, the gap to the heap limit, and the sum of the fixed
  reservations the documents name (RAM index, arena, LOAD staging, receive
  and response buffers, 16 KiB reserve, VM stack) against that gap. State
  which items the documents place in BSS and which they leave unplaced.
- Transport sizes: 10 + 9 + 1,022 receive, response capacity, 260 and
  7 + 1,022 APDU buffers, 247-byte SCP03 data bound (FA §7, §11; SA B1, B2).
- Capacity limits: 40 applets, 64 package IDs, eight dynamic slots, slot IDs
  56–63, 40 AID pairs per slot, 64 frames, 256 words (FA §9.2, §10.2, §19).
- Time bounds: 5 s install budget, 3,600 s applet budget, 15 s watchdog, 1 s
  extension interval, 256-instruction sampling, and how they relate
  (FA §5, §19; SA §10).
- Tallies: SA §1 ledger summary against the SA §14 table, the 27 identifiers
  claimed in FA §20.3 against its rows, profile flag counts, test counts
  quoted in both documents.

## 5. Assessment criteria

Each review area is judged against the criteria that apply to it. The
reviewer records a short verdict per criterion per area in the report's
scorecard (§11, part 4) using: sound, adequate with reservations, weak, or
cannot be assessed from the documents.

| Criterion | The architecture is sound when |
|---|---|
| C1 Clarity of responsibility | Each behaviour has one owning component and each component has a statable purpose |
| C2 Coupling | Components interact through narrow, named interfaces, and shared mutable state or shared signals are few and justified |
| C3 Complexity | The number of states, modes, special cases and parallel mechanisms is proportionate to the requirement they serve |
| C4 Brittleness | A local change does not need coordinated edits in many places, and no correctness property depends on an unenforced convention |
| C5 Maintainability | A new maintainer can find, change and test a behaviour from the description, and build variants do not diverge silently |
| C6 Resource fit | Stated budgets are mutually compatible, bounded, and have a defined behaviour at exhaustion |
| C7 Failure handling | Every documented failure has a defined, observable result, and no failure is silently discarded where state may have changed |
| C8 Recovery | After any interruption the system reaches a defined state by an idempotent procedure, and the user-visible result matches the durable state |
| C9 Trust boundaries | Each boundary is named, the data crossing it is validated at the boundary, and authority is never derived from attacker-controlled values |
| C10 Invariant enforcement | Each security invariant has an identified mechanism, a single place of enforcement or a justified set, and evidence proportionate to the claim |
| C11 Isolation | Separation between applets, between applets and the runtime, and between sessions rests on mechanisms that fail closed |
| C12 Defence in depth | The failure of one check does not defeat a property, and repeated checks are independent rather than the same logic run twice |
| C13 Trade-off quality | Each significant decision states its alternatives, its cost and the conditions under which it should be revisited |
| C14 Evidence quality | Claims are tied to evidence of the right kind, on the right baseline, and limits of the evidence are stated |
| C15 Documentation quality | The text is complete, unambiguous, internally consistent and usable without the linked material for its stated purpose |

## 6. Functional architecture review areas

Each area lists what to examine and the leads noted while planning. Criteria
in brackets are the primary ones.

**F1. System decomposition and component boundaries** (FA §§1, 4; SA §3)
[C1, C2, C3]. Whether the layers in FA §1 are real boundaries or labels over
one image. The roles concentrated in `ccid_device.cpp` and `J/main.cpp`
(FA §22 "Coupling"). The C interfaces crossing the board and runtime
boundary. Lead: FA states that flash participates in lifecycle completion,
so a Java return cannot establish installation.

**F2. Boot, main loop and concurrency model** (FA §5; SA §3, §11)
[C1, C4, C7]. Single execution context, cooperative progress, deferral of
work from USB callbacks. Behaviour when storage fails at boot. Lead: FA says
the interrupt background USB task is disabled and one context drives
endpoints, while SA mentions callbacks running in a "worker IRQ".

**F3. Build, generation and profiles** (FA §6, §19 B1, §21) [C4, C5, C14].
The generator chain from profile JSON to ROM, JNI and linked image. The
number of things that must stay synchronized. Normal against diagnostic
modes. Divergence between the PC and ARM builds and what host results can
and cannot show.

**F4. Transport, routing and APDU parsing** (FA §§7, 18; SA B1)
[C1, C7, C9]. Framing, the routing order table, the selected-applet rule,
pending-response handling, Abort semantics and the post-command sync.

**F5. Card management and registry** (FA §8; SA B2) [C1, C3, C7]. The GP
subset, the registry projections, paging against byte continuation, and the
relation between session state and selection.

**F6. CAP loading, linking, publication and removal** (FA §9; SA C1, C2)
[C3, C7, C8]. The sequence across the CAP store and the filesystem, repeated
checks at LOAD and INSTALL, cleanup whose result is discarded, late
publication failure and the status words that report each stage.

**F7. Interpreter, frames, calls and exceptions** (FA §10; SA D1, D2)
[C3, C4, C10]. Parallel kind and owner metadata, the dependence of checks on
an optional Descriptor, double resolution in virtual calls, and the
consistency required between width decoding, admission and execution.

**F8. Runtime contexts, selection and APDU ownership** (FA §11; SA E, §11)
[C1, C3, C7]. Context retention, the conceptual state machine against the
flags that implement it, the APDU buffer lifetime, and shareable calls.

**F9. Object model and reclamation** (FA §12, §19; SA E, G2) [C3, C6, C8].
Reference encoding, local and global heaps, slot reuse, constructor-pending
state, the three separate notions of removal (collection, GP deletion,
physical erase) and the trigger thresholds.

**F10. ROM and native bridge** (FA §13, §14; SA F1) [C4, C5, C10]. Generated
dispatch, raw-reference methods that validate for themselves, and the
remaining Java-coded ROM methods. Lead: OwnerPIN and `Util.arrayCopy`
sequencing is expressed in interpreted ROM code (FA §13; SA G1, G2).

**F11. Cryptographic service structure** (FA §14; SA F2) [C3, C6, C7]. The
four layers from generated surface to active operation, key binding and
replacement, streaming against buffering, backend selection and self-test
gating.

**F12. Persistent storage and transactions** (FA §15; SA G1)
[C3, C6, C7, C8]. Two durable stores and a RAM index, three kinds of
recovery state, the journal and snapshot protocol, nested ownership of
transactions, the shared transaction-active signal, the DELETE exception to
snapshotting, and the alignment of all this with the stated aim of keeping
flash writes to what atomicity requires.

**F13. Lifecycle and reset semantics** (FA §16; SA §11) [C7, C8, C15]. The
event table: which events clear which state, where the tables say semantics
differ or are unknown, and whether an ATR can be returned over unrestored
state.

**F14. Error model** (FA §18; SA §11) [C7, C15]. Whether error domains
compose predictably, whether one status word can mean several durable
states, and what a host must do to learn the true state after an error.

**F15. Resource and performance architecture** (FA §19) [C6]. Joint limits,
contiguity, peak usage during growth, the size of the native stack against
the work run on it, the long applet time budget against the watchdog, and
the amount of measurement behind each figure.

**F16. Verification strategy and traceability** (FA §20; SA §13, §14)
[C14]. The evidence tiers, what each tier can establish, evidence gathered
on a baseline other than the one described, the failing check, and
requirements with no assigned verification.

**F17. Design rationale and evolvability** (FA §21, §23; SA §8)
[C5, C13]. Whether decisions are marked required, documented or inferred
with justification, whether alternatives appear, and whether the change
guide matches the coupling the rest of the text reveals.

## 7. Security architecture review areas

**S1. Scope, assets and threat model** (SA §§2, 4, 5, 15)
[C9, C13, C15]. Completeness of principals and assets, whether each
principal's capabilities are bounded, whether excluded threats are excluded
consistently, and whether the public default key is carried through every
place that depends on manager authority. Lead: availability and denial of
management by an unauthenticated host is not a named objective.

**S2. Trusted computing base** (SA §§3, 6) [C9, C12]. Its extent, the
absence of hardware separation, shared address space, the build operator's
role, and whether any part could be removed from the TCB at reasonable cost.

**S3. Transport and routing boundary** (SA B1; FA §7) [C9, C10]. Validation
order, the single-channel rule, and what a malformed or hostile host can
reach before authentication.

**S4. Manager authority and SCP03** (SA B2; FA §8) [C7, C9, C10]. Session
establishment and termination, uniform failure status, failure counting and
lockout, keyset erasure, the personalization marker, PUT KEY durability and
response protection by level. Leads: early malformed-length returns that do
not reset the session, and success reported when the marker write fails.

**S5. CAP admission and identity** (SA C1, C2; FA §9) [C9, C10, C12]. The
identity namespaces and "directional" collision checks, what is verified at
LOAD, at INSTALL and at restore, and what is left to runtime. Lead: checks
that apply only when the Descriptor is present, where the CAP producer
controls its presence.

**S6. Execution confinement** (SA D1, D2; FA §10) [C10, C11, C12]. Control
flow, operand kinds, frame bounds, return-kind checks that yield "Unknown",
constructor rules, exception ownership, and the absence of a complete type
proof weighed against the runtime checks offered in its place.

**S7. Applet isolation and delegation** (SA E; FA §§11, 12) [C10, C11]. The
owner-tag model, the conditions under which a foreign reference is accepted,
static fields shared by sibling instances, global arrays, proxies and
retained contexts, and correctness under nesting and unwind.

**S8. Native boundary** (SA F1; FA §13) [C9, C10]. How the bridge is closed
to uploaded code, receiver resolution, methods taking raw references, and
reliance on generated tables. Lead: the trust decision rests on package
classification.

**S9. Cryptographic authority and secret lifetime** (SA F2; FA §14)
[C10, C11]. Key storage in the ordinary store, key and workspace
zeroization and its stated limits, entropy sources, self-test gating, AEAD
release of unverified plaintext and the default GCM nonce.

**S10. Integrity of durable state and recovery** (SA G1; FA §§15, 16)
[C8, C10]. What CRCs do and do not protect, whether recovery can raise
privilege or resurrect deleted identity, reliance on stored bytes at restore
without whole-body rechecking, and identity reuse across both stores.

**S11. Authentication state and reclamation** (SA G2; FA §§12, 13)
[C8, C10]. Durable charging before comparison, the transaction exemption,
recovery-required states, and reachability safety of deletion.

**S12. Cross-cutting controls** (SA §10) [C6, C12]. Execution budget,
allocation recovery, diagnostic separation and fault tolerance. Lead: the
time budget and the panic-capable allocation path as resource-exhaustion
channels.

**S13. Reset and termination** (SA §11; FA §16) [C7, C10]. Stale authority
after each kind of termination, and events whose effect is stated as
unknown.

**S14. Layering claims** (SA §12) [C12]. Whether the described cooperation
of layers gives independent protection or shared-fate checks. SA itself
notes that repeating the same parser is not independent verification. The
review tests how far that applies.

**S15. Assurance and traceability** (SA §§13, 14, 16) [C14]. For each of the
24 security invariants: is the mechanism named, is the stated scope narrower
than the property, does the cited evidence bear on the property, and is the
ledger status consistent with the text. The reviewer forms a view per
invariant before reading the ledger column.

**S16. Residual risk statement** (SA §15) [C13, C15]. Whether the residual
risks are complete against what the review found, and whether a reader
deciding how to use the card would be correctly informed.

## 8. Cross-document consistency checks

Every check ends in one of: consistent, complementary (one document adds
detail and nothing conflicts), divergent (statements differ and both could
hold on different baselines), contradictory, or one-sided (a topic that
matters to both appears in only one). Divergent and contradictory results
become findings. One-sided results become documentation gaps where the
omission could mislead.

| ID | Check | Leads noted while planning |
|---|---|---|
| X01 | Baselines and pins | FA and SA use different `R` commits and describe different local artifacts. FA asserts the difference is documentation only. Test whether every comparison in the report is affected |
| X02 | Scope and exclusions | Target, profile, mode, excluded platforms, excluded protocol features |
| X03 | Component model | FA §1 and SA §3 diagrams: same components, same edges, same names |
| X04 | Boot sequence | Order of USB start, storage open, self-tests, watchdog. SA mentions invoking a starting ROM method |
| X05 | Concurrency | USB servicing context (see F2 lead) and deferral of VM work |
| X06 | Routing and parsing rules | Status words for CLA, channel and chaining errors, the selected-applet rule, extended-length limits |
| X07 | Manager behaviour | Protected command set, effect of SELECT on a session, GET DATA conditions, FA's statement that a second client is independent of the management session |
| X08 | Status-word mapping | Install stages to status words in FA §18, FA §9.2 and SA §11, C2. Unknown AID, no-applet fallback, selection failure |
| X09 | Load, install and delete sequences | Step order, which steps are transactional, where cleanup can fail |
| X10 | Execution model | Frame limits, word kinds, owner markers, handling of unsupported opcodes |
| X11 | Isolation and shareable calls | Same mechanisms, same stated gaps |
| X12 | Native bridge and remaining Java ROM methods | Counts, and the security weight SA gives to what FA calls a migration gap |
| X13 | Crypto structure | Profile contents, entropy paths, key binding, PQC scope |
| X14 | Storage layout and limits | Region sizes, entry and arena limits, journal behaviour |
| X15 | Transaction and atomicity semantics | The two operation tables (FA §15.3, SA G1) row by row |
| X16 | Lifecycle events | The two event tables (FA §16, SA §11) row by row, including what each leaves unknown |
| X17 | Resource controls | Time budget values and exit status, reclamation thresholds, allocation failure behaviour |
| X18 | Test evidence | Same wrapper, same counts, same date. Wrappers listed in only one document. The failing native-index check |
| X19 | Historical evidence | Same step IDs, chips, candidates and hashes. Same statement of what does not transfer |
| X20 | Requirement mapping | FA §20.3 product invariants against SA §7 and §14. Product invariants with security weight (INV-12, 18, 19, 20, 21, 22) are described compatibly in both |
| X21 | Internal cross-index of SA | Requirement numbers in each §9 heading against the mechanism column of §14. Evidence keys in §14 against what §13 says each key covers |
| X22 | Open issues | FA §22 against SA §16. Items one document treats as open and the other as settled |
| X23 | Design rationale | FA §21 against SA §8 |
| X24 | Mutual references | Every statement in one document about the other, including FA §23's comparison table, checked against the other's text |
| X25 | Source anchors | Where both cite the same symbol, compare the line ranges. Differences are recorded as anchor drift, with no judgment on which is right |
| X26 | Terminology | Same term with different meaning, or different terms for one thing. Note identifier collisions such as B1 (FA build artifact, SA subsystem key) and R |
| X27 | Tone and strength of claim | A property stated cautiously in one document and firmly in the other |

Internal consistency of each document is checked the same way during phase 2
and reported with the same result categories.

## 9. Classification and ratings

### 9.1 Finding classes

Each finding has exactly one class. One observation may yield several linked
findings of different classes.

| Class | Meaning | Test |
|---|---|---|
| **DD** Design deficiency | The architecture as described has a weakness | The documents affirmatively describe the behaviour, and it falls short of a criterion in §5 or of an invariant as paraphrased |
| **DG** Documentation gap | The description is missing, ambiguous, inconsistent or misleading | The reviewer cannot determine the behaviour, or two passages disagree. No statement is made about the product itself |
| **UA** Unverified assumption | A property is asserted or relied on without adequate support | The documents rely on the property, and the evidence they cite is absent, indirect, on another baseline or labelled unverified |
| **TO** Trade-off | A deliberate decision with a real cost | The documents state the decision and its motive. The review assesses whether the cost is fully stated |
| **ST** Strength | A design choice that holds up under scrutiny | Meets rule 3.8 |
| **IM** Improvement opportunity | A simplification or change worth considering | Linked to at least one DD, TO or DG, with its expected benefit, cost and risk |

Rules for choosing between classes:

- If the text is silent, the class is DG, never DD. The finding may add
  "would be a DD if the behaviour is X" as a clearly marked hypothesis.
- If the text describes a weakness and also discloses it as a limit, the
  class is still DD or TO. Disclosure affects severity and the recommended
  action, not the class.
- If the text states a property and cites evidence the reviewer may not
  open, the class is UA only when the document itself marks the evidence as
  partial, indirect, historical or from another baseline. Otherwise the
  claim is recorded in the register as "cited, not followed" and no finding
  is raised on that ground alone.
- A cross-document contradiction is DG until resolved. The finding says
  which reading would amount to a DD.

### 9.2 Severity

Severity applies to DD, DG, UA and TO findings and is judged against the
product's stated purpose and threat model. Where the reviewer believes the
threat model itself is too narrow, that is a separate finding.

| Level | Design deficiency or trade-off | Documentation gap or unverified assumption |
|---|---|---|
| **S1 Critical** | Defeats a stated security invariant or product invariant for an in-scope attacker or an ordinary fault, or can leave the card permanently unusable or its state unknowable | Would lead a competent reader to a wrong decision about safety, isolation or data integrity |
| **S2 High** | Substantially weakens an invariant, depends on a single unenforced convention, or makes a failure unrecoverable without reflashing | Leaves a security-relevant or recovery-relevant behaviour undetermined |
| **S3 Medium** | Raises the cost or risk of change, or fails in a defined but unhelpful way under plausible conditions | Slows or misdirects a maintainer, or leaves a material claim without proportionate evidence |
| **S4 Low** | Local inelegance or limited inefficiency | Imprecision with little chance of misleading |

Two modifiers are recorded beside the level:

- **Reach**: who can trigger it. Unauthenticated host, credential holder,
  CAP author, running applet, peer applet, power interruption, or maintainer
  error.
- **Disclosure**: whether the documents already acknowledge it. Fully,
  partly, or not at all.

### 9.3 Confidence

Confidence states how sure the reviewer is that the finding is correct as
written, given only the two documents.

| Level | Basis |
|---|---|
| **High** | Explicit statements, quoted, with no plausible alternative reading, and no counter-evidence found. For a contradiction: both passages quoted |
| **Medium** | Inference from explicit statements through a stated chain, or an explicit statement that has a second plausible reading |
| **Low** | Inference from omission, from a diagram alone, or resting on reviewer background about how such systems usually behave |

Each finding also records **what would settle it**: the specific source
range, test or measurement that would confirm or refute it. This is the
hand-off to later work that is allowed to read the code.

### 9.4 Priority

The report orders findings by severity, then confidence. A Low-confidence S1
or S2 finding is reported as a priority question to resolve, not as an
established defect.

## 10. Finding record

Every finding uses this form.

| Field | Content |
|---|---|
| ID | `AR-DD-nn`, `AR-DG-nn`, `AR-UA-nn`, `AR-TO-nn`, `AR-ST-nn`, `AR-IM-nn` |
| Title | One line stating the point |
| Class, severity, confidence | Per §9, with reach and disclosure |
| Areas and criteria | From §§5–8 |
| Invariants | `INV-xx` and `SEC_INV_0xx` touched, as paraphrased in FA or SA |
| Statement | What is wrong, missing or assumed, in two or three sentences |
| Evidence | Citations with quotations, and the claim register IDs |
| Reasoning | The steps from evidence to statement |
| Counter-evidence | What was searched for and what was found |
| Consequence | What can go wrong and for whom |
| Document's own position | What FA or SA says about this, if anything |
| What would settle it | Per §9.3 |
| Recommendation | Action on the design, on the documents, or on evidence. Linked IM findings |

## 11. Final report structure

1. **Summary.** Overall judgment of each architecture in a few paragraphs,
   the five to ten findings that matter most, and a count of findings by
   class, severity and confidence.
2. **Scope, inputs and limits.** Input hashes, the constraints in §2, the
   baselines, and a plain statement of what a document-only review cannot
   establish.
3. **Method as executed.** Deviations from this plan and their reasons.
4. **Scorecard.** Areas F1–F17 and S1–S16 against the applicable criteria
   C1–C15, with one-line justifications.
5. **Functional architecture assessment.** For each area: strengths,
   weaknesses, brittleness and coupling, resource and failure behaviour,
   trade-offs, with finding IDs.
6. **Security architecture assessment.** For each area: trust boundaries,
   invariant enforcement, isolation, layering, trade-offs, with finding IDs.
   Includes the reviewer's own table of the 24 security invariants set
   beside the documents' stated status.
7. **Cross-document consistency.** The matrix from §8 with results, and the
   internal consistency results for each document.
8. **Scenario results.** A summary of each walkthrough W01–W18: determined
   outcome, undetermined points, findings raised.
9. **Findings.** Three separate sections, never mixed:
   1. Design deficiencies and trade-offs.
   2. Documentation gaps.
   3. Unverified assumptions.
10. **Strengths.** ST findings.
11. **Simplification and improvement.** IM findings grouped by theme, each
    with benefit, cost, risk and the findings it addresses. Proposals that
    would touch a product invariant are marked as needing a user decision.
12. **Open questions.** Items for the owner, and the ordered list of "what
    would settle it" checks for a follow-up review with source access.
13. **Appendices.** Claim register, quantitative check table, scenario
    traces, anchor-drift list, glossary of terms and identifier collisions.

## 12. Completion checks

The report is finished when all of the following hold.

- Every section of FA (§§1–23) and SA (§§1–17) is covered by at least one
  area verdict or is recorded as reviewed with nothing to report.
- Every area in §§6–7, every check in §8, every scenario in §4.2 and every
  computation in §4.3 has a recorded result, including "cannot be assessed".
- Every one of the 27 product invariants in FA §20.3 and the 24 security
  invariants in SA §14 appears in the report with the reviewer's view.
- Every finding has all fields of §10, one class, and citations that resolve
  to the hashed input files.
- No finding cites or depends on material outside FA and SA. A text search
  of the report for paths other than the two inputs turns up only quoted
  pointers.
- The three finding sections in part 9 contain only their own class.
- Each topic the request named is addressed explicitly: strengths,
  weaknesses, brittleness, complexity, coupling, maintainability, resource
  constraints, failure handling, recovery, trust boundaries, security
  invariants, isolation, trade-offs, simplification and improvement.
- Low-confidence findings are worded as questions, and no statement in the
  summary is stronger than the finding behind it.

## 13. Limits of this review design

- A document-only review can show that a description is weak, inconsistent
  or unsupported. It cannot show that the firmware is wrong, or that it is
  right.
- Both documents were written against overlapping source and partly cite
  each other, so agreement between them is weaker evidence than it looks.
  The report treats it that way.
- Both documents are dense with source anchors the reviewer may not follow.
  Precision of citation is not counted as evidence of correctness.
- The reviewer has no access to the invariant texts, so the report's
  invariant mapping is at one remove (§2.2).
- The review makes no change to requirement status, security verdicts,
  release decisions or acceptance waivers, and proposes none except as
  clearly marked recommendations.
