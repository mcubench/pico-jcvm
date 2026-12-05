# Java Card Virtual Machine – Security Requirements, Invariants and Verification Strategy

**Reference baseline:** Java Card Classic Platform 3.2 (current Classic release; includes Java Card 3.1 features such as the extended CAP format, static resources and array views); GlobalPlatform Card Specification; Open Configuration (post-issuance loading); hostile multi-tenant deployment.

**Document version:** 3.0. **Status:** Requirements baseline — not an audit result. Appendix A lists the changes made in versions 2.0 and 3.0.

## 1. Purpose and scope

Define security expectations for a Java Card Virtual Machine (JCVM) operating in a hostile, multi-tenant cryptographic smart card environment. An attacker may be authorized to install an applet without being trusted to execute safe or correctly formed code. Protect confidentiality, integrity and, within defined limits, availability even when the attacker controls CAP files, bytecode, APDUs, selection and invocation, resets, power interruptions, resource consumption and physical operating conditions.

The trusted computing base (TCB) includes card management, authentication, authorization, CAP parsing, verification, linking, installation, JCRE, firewall, interpreter, memory manager, transaction manager, native APIs, cryptographic services, native OS and hardware security, and every communication layer below the APDU: ISO/IEC 7816-3 (T=0/T=1), ISO/IEC 14443-4 and, for USB form factors, the USB device stack and CCID class implementation. A defect in any of these layers is reachable by an external attacker without any applet being installed, so they are in scope with the same rigour as the JCVM.

In scope:

| Layer | Components |
|---|---|
| Application management | GlobalPlatform card manager, Security Domains, DAP/token verification, installer, registry |
| Load-time | CAP parser, on-card verifier, linker/relocator, export/import resolution |
| Run-time | Interpreter, firewall/context manager, object manager, allocator, GC, transaction manager |
| System libraries | Java Card API natives, cryptographic library and accelerator drivers, RNG, NVM driver, HAL |
| Communication | APDU dispatcher, logical channels, secure messaging, T=0/T=1, ISO 14443-4, USB device stack, CCID class, other USB interfaces sharing the secure element |
| Platform | Boot, firmware update, debug/test interfaces, hardware protection units, sensors |

```mermaid
flowchart TD
  A[Untrusted host and CAP provider] --> B[Management, parser, verifier and linker]
  B --> C[JCRE and isolated applet contexts]
  C --> D[Firewall and context management]
  D --> E[JCVM interpreter and runtime checks]
  E --> F[Memory, transactions and native crypto APIs]
  F --> G[Native OS and hardware protection]
```

### 1.1 Requirement classes

Every requirement row carries exactly one **class** and, where applicable, qualifiers. The class states *why* the requirement is binding; it is shown in the `Class` column of every requirement table.

| Class | Meaning | Deviation |
|---|---|---|
| SPEC | Mandated by a normative specification (Oracle Java Card, GlobalPlatform, ISO/IEC, USB CCID). The `Source` column cites the clause. | Non-conformance to the specification |
| MAND | Mandatory product hardening required by this document's threat model; not required by any specification. | Not permitted without an approved residual-risk record |
| REC | Recommended architectural measure; an equivalent alternative is acceptable. | Permitted with documented rationale and equivalent evidence |
| PROC | Development-process or assurance requirement. | Release gate decision |

| Qualifier | Meaning |
|---|---|
| +HW | Can be satisfied only with suitable hardware support; if absent, record residual risk |
| +POL | A product policy must supply a value or decision (e.g. thresholds, which event clears what) |
| +COND | Applies only if the feature is implemented (e.g. logical channels, contactless, extended CAP) |
| +APP | The obligation falls on applet developers; the platform must make it achievable |

A row can combine SPEC with MAND hardening (written `SPEC+MAND`): the specification defines the behavior and this document additionally requires it to hold against malicious bytecode or faults.

### 1.2 Normative source abbreviations

| Abbreviation | Document | Citation style |
|---|---|---|
| JCRE | Runtime Environment Specification, Java Card Platform, Classic Edition | `JCRE §n.n` — section numbers follow JCRE v3.1 (Feb 2021); confirm against v3.2 before formal use |
| JCVM | Virtual Machine Specification, Java Card Platform, Classic Edition 3.2 | `JCVM ch. n` (chapter level; clause to be confirmed) |
| JCAPI | Application Programming Interface, Java Card Platform 3.2, Classic Edition | `JCAPI Class.method` |
| GPCS | GlobalPlatform Card Specification (and SCP02/SCP03 amendments) | `GPCS <topic>` (clause to be confirmed) |
| ISO3 / ISO4 / ISO14443 | ISO/IEC 7816-3, ISO/IEC 7816-4, ISO/IEC 14443-3/-4 | Topic level |
| CCID | USB Device Class Specification for ICCDs (CCID), Rev 1.1 | Message or request name |

Where a clause is marked "TBC" the mapping is to be confirmed by the specification owner before the requirement is used for certification (Section 22.3).

Specification compliance alone does not establish robustness against deliberately malformed bytecode. Off-card verification is permitted by the standard deployment model; trusting the malicious CAP provider's verification alone is insufficient for this threat model.

**Requirement language.** Every statement in a "Required behavior" column is normative for its class (Section 1.1): SPEC, MAND and PROC rows are MUST; REC rows are SHOULD. Rows qualified +COND apply only when the feature exists, and every conditional or not-applicable decision needs a documented applicability record for the target.

**Specification versus hardening.** The Java Card specifications define the *format* of CAP files and the *semantics* of bytecode, but in the standard deployment model they do not oblige the card to defend itself against a CAP file that violates them. On-card rejection of malformed or ill-typed code is therefore classified MAND, not SPEC, even where the property being checked is defined by the specification.

## 2. Threat model

### 2.1 Assets

Each asset should have an owner, permitted access paths, persistence requirements and confidentiality/integrity objectives.

| ID | Asset | Objective |
|---|---|---|
| A-01 | Applet private cryptographic keys | Confidentiality, integrity |
| A-02 | Issuer and Security Domain keys | Confidentiality, integrity |
| A-03 | PINs, passwords and credentials | Confidentiality, integrity |
| A-04 | PIN retry and authentication counters | Integrity, anti-rollback |
| A-05 | Persistent applet data | Confidentiality, integrity |
| A-06 | Transient applet data | Confidentiality, isolation |
| A-07 | Installed applet bytecode | Integrity, authenticity |
| A-08 | JCVM and native OS code | Integrity |
| A-09 | Operand stacks and local variables | Confidentiality, integrity |
| A-10 | Return addresses and execution state | Integrity |
| A-11 | Object headers, references and ownership metadata | Integrity |
| A-12 | Firewall context and privilege information | Integrity |
| A-13 | Transaction journals and recovery metadata | Confidentiality, integrity |
| A-14 | RNG internal state | Confidentiality, integrity |
| A-15 | Cryptographic intermediate values | Confidentiality |
| A-16 | APDU and communication buffers | Confidentiality, integrity |
| A-17 | Installation and registry metadata | Integrity |
| A-18 | Lifecycle and security configuration | Integrity |
| A-19 | Available RAM, NVM and CPU time | Availability |
| A-20 | Firmware versions and update credentials | Integrity, anti-rollback |
| A-21 | Allocation and garbage collection metadata | Integrity |
| A-22 | Hardware security configuration and registers | Confidentiality, integrity |
| A-23 | Residual data from deleted applications | Confidentiality |
| A-24 | Secure channel session keys, counters and security level | Confidentiality, integrity |
| A-25 | DAP / token-verification keys and verification-authority trust anchors | Integrity |
| A-26 | Monotonic counters and anti-replay state | Integrity, anti-rollback |
| A-27 | Transport-layer state and buffers (CCID slot/sequence state, T=1 block state, chained-APDU reassembly buffers) | Integrity, confidentiality |
| A-28 | Device identity and privacy data (serial numbers, contactless UID, ATR/ATS, USB descriptors) | Confidentiality (privacy), integrity |
| A-29 | Card and application lifecycle states (GlobalPlatform OP_READY…TERMINATED; applet states) | Integrity |

### 2.2 Attackers

| ID | Attacker | Capabilities |
|---|---|---|
| T-01 | External logical attacker | Arbitrary APDUs, malformed messages and protocol sequences |
| T-02 | Malicious developer | Hostile structurally valid applications |
| T-03 | Malicious CAP provider | Malformed or manipulated CAP components and bytecode |
| T-04 | Authorized malicious installer | Legitimate installation authorization |
| T-05 | Co-resident malicious applet | Attempts to access other applications' data and state |
| T-06 | Power interruption attacker | Repeated resets and power interruptions |
| T-07 | Resource exhaustion attacker | Memory, CPU, transaction capacity and endurance consumption |
| T-08 | Fault injection attacker | Physical disturbances affecting execution |
| T-09 | Side-channel attacker | Timing, power, EM and other leakage observations |
| T-10 | Compromised deployment infrastructure | Manipulates verification, signing, packaging or delivery |
| T-11 | Malicious administrator | Unauthorized deletion, replacement, upgrade or reassignment |
| T-12 | Combined attacker | Malicious applets, physical access, resets and observation |
| T-13 | Malicious host / transport attacker | Controls the reader, USB host driver or contactless field; sends malformed T=0/T=1 blocks, ISO 14443 frames, CCID messages, USB control requests and descriptors requests |
| T-14 | Contactless proximity attacker | Eavesdropping, relay, skimming, field manipulation and abrupt field removal |

The four attacker types named in the original assignment map as follows: attacker outside the card → T-01, T-13, T-14; attacker uploading malicious or manipulated bytecode → T-02, T-03, T-04; attacker interrupting execution of an existing applet → T-06, T-08; attacker extracting memory of another applet or user → T-05 (logical) and T-09, T-12 (physical). The other rows are needed for completeness of the threat model.

### 2.3 Trust assumptions

Do not assume authenticated CAP files are safe; the host, reader or USB driver is honest; signed bytecode is valid; verified code is benign; applets respect resource limits or transactions; installation parameters are trustworthy; power remains available; metadata cannot be corrupted; firewall and native APIs are defect-free; or attackers can defeat only one mechanism at a time. Installation authorization must not grant OS or other-tenant privileges. Compromise of root administrative keys or trusted firmware signing infrastructure is a separate threat class requiring additional architecture.

### 2.4 Attack surface and entry points

| Entry point | Reachable by | Pre-authentication? | Primary requirement families |
|---|---|---|---|
| USB control endpoint (descriptors, class requests) | T-13 | Yes | CCID, MIF |
| CCID bulk-OUT messages | T-13, T-01 | Yes | CCID, APDU |
| T=0 / T=1 blocks, PPS, ATR exchange | T-13, T-01 | Yes | T1 |
| ISO 14443-3/-4 frames, RATS, anticollision | T-13, T-14 | Yes | CL |
| APDU dispatcher, SELECT, MANAGE CHANNEL | T-01 | Yes | APDU, FW |
| Card manager commands (INSTALL, LOAD, DELETE, PUT KEY, SET STATUS) | T-04, T-11 | Secure channel required | GP, LOAD, LIFE |
| CAP file content | T-02, T-03, T-10 | After authorization | CAP, BCV, LOAD |
| Applet bytecode at run time | T-02, T-05 | After installation | RT, FW, MEM, API |
| Shareable interfaces | T-05 | After installation | SHR |
| Native API and crypto library parameters | T-05 | After installation | API, CRY, CLIB |
| Power, reset, field and USB VBUS | T-06 | Yes | TX, TRM, NVM |
| Physical (EM, laser, glitch, probing) | T-08, T-09, T-12 | Yes | HW, CRY, CLIB |
| Debug / test / firmware-update interfaces | T-11, T-12 | Must not be reachable in production | HW, LIFE |

Every pre-authentication entry point is a parser of hostile input and requires fuzzing (Section 17) regardless of the security of the layers above it.

### 2.5 Combined attack model

Real attacks combine capabilities. The product must declare which combination level it claims; acceptance tests (AT-52) and residual-risk records follow from that claim.

| Level | Attacker combination | Required outcome | Applicability |
|---|---|---|---|
| CMB-0 | Malicious host (T-01, T-13) + malicious or verified-but-hostile bytecode (T-02…T-05) + power interruption at any instant (T-06), unlimited repetitions | No invariant (Section 3) is violated | Mandatory for every product |
| CMB-1 | CMB-0 + one latent software defect in any **single** protection mechanism (unknown to the vendor, e.g. a missing bounds check in one opcode handler) | INV-01…INV-05, INV-11, INV-13 still hold through an independent mechanism (Section 9) | Mandatory where independent isolation is claimed |
| CMB-2 | CMB-0 + one transient physical fault per execution of a security-critical sequence, using the fault model of Section 25.1 | The fault is detected, or has no security effect (INV-23) | Mandatory where physical attacks are in scope |
| CMB-3 | CMB-0 + multiple coordinated faults, or a fault combined with a software defect | Out of scope unless explicitly claimed; documented residual risk | Optional claim |
| CMB-4 | Side-channel observation combined with a co-resident applet that triggers or shapes victim operations | Leakage within the thresholds of Section 25.1; shared-resource channels per Section 13.2 | Mandatory where side channels are in scope |

Permanent faults (stuck-at bits, destroyed sensors), invasive probing and compromise of root signing keys are outside CMB-0…CMB-4 and are covered only by the hardware security target and Section 14.3.

## 3. Fundamental security invariants

| ID | Required behavior |
|---|---|
| INV-01 | No unauthorized cross-context private data read. |
| INV-02 | No unauthorized cross-context private data modification. |
| INV-03 | No arbitrary native code execution by applets. |
| INV-04 | No forged object reference or ownership identity. |
| INV-05 | Every access targets a valid, live, authorized object or region. |
| INV-06 | Every instruction belongs to an authorized executable region. |
| INV-07 | Every control-flow transfer targets a valid destination. |
| INV-08 | Applet execution cannot modify trusted VM metadata. |
| INV-09 | Malformed input cannot cause native memory corruption. |
| INV-10 | Power interruption cannot leave security-critical persistent data in an unauthorized intermediate state. |
| INV-11 | Transient secrets cannot become accessible through memory reuse. |
| INV-12 | Privileges cannot increase through exceptions, resets or context transitions. |
| INV-13 | Cryptographic secrets are accessible only through authorized interfaces. |
| INV-14 | Failure of one defensive check must not automatically compromise the platform. |
| INV-15 | Security failures fail closed. |
| INV-16 | Deletion cannot expose former private data. |
| INV-17 | Resource exhaustion cannot violate security boundaries. |
| INV-18 | Executable content becomes executable only after passing the admission validation defined for the selected verification architecture (Section 6). |
| INV-19 | Security decisions remain valid across installation, execution, recovery and deletion. |
| INV-20 | Recovery cannot grant additional privileges. |
| INV-21 | Transport-layer input (USB, CCID, T=0/T=1, ISO 14443) cannot corrupt memory, alter routing to a different applet or channel, or bypass APDU-level authorization. |
| INV-22 | Every authentication attempt is charged durably against its retry counter before the comparison result can influence behavior or be observed (anti-tearing). |
| INV-23 | A security decision cannot be reversed by a single fault: critical decisions are redundantly computed or verified and inconsistency fails closed. |
| INV-24 | Every reset, power-loss and interface-deactivation event has a documented security effect (Section 8.6) that is at least the specification-defined effect; no host-triggerable event leaves authentication, secure-channel or CLEAR_ON_DESELECT state usable by a session the event was meant to terminate. |

## 4. Applet firewall and execution context isolation

Priority: Critical. Java Card firewall isolation is context-based, not necessarily per applet instance. Mutually untrusted tenants must use distinct contexts.

### 4.1 Object ownership and access control

| ID | Required behavior | Class | Source |
|---|---|---|---|
| FW-01 | Every allocated object has an unambiguous owning context. | SPEC | JCRE §6.1.3 |
| FW-02 | Reject unauthorized cross-context instance field reads. | SPEC+MAND | JCRE §6.1.4, §6.2.8.3 |
| FW-03 | Reject unauthorized cross-context instance field writes. | SPEC+MAND | JCRE §6.1.4, §6.2.8.3 |
| FW-04 | Reject unauthorized cross-context array reads and writes. | SPEC+MAND | JCRE §6.1.4, §6.2.8.2 |
| FW-05 | Application bytecode cannot modify ownership. | MAND | — |
| FW-06 | Application bytecode cannot directly access object headers. | MAND | — |
| FW-07 | References cannot become arbitrary native addresses. | MAND | — |
| FW-08 | Reject invalid, fabricated or stale references before use. | MAND | — |
| FW-09 | Ownership checks apply to persistent and transient objects. | SPEC | JCRE §6.1.5 |
| FW-10 | Native APIs independently enforce firewall restrictions. | MAND | — |
| FW-11 | Authorization cannot rely solely on attacker-controlled metadata. | MAND | — |
| FW-12 | New allocations cannot inherit stale ownership. | MAND | — |
| FW-13 | Mutually untrusted tenants must not share contexts. | MAND+POL | JCRE §6.1.2 (one context per CAP file) |
| FW-14 | Ownership identifiers cannot be reused unsafely. | MAND | — |

### 4.2 Context switching

| ID | Required behavior | Class | Source |
|---|---|---|---|
| FW-15 | Context switches originate only from authorized operations. | SPEC | JCRE §6.1.2.2 |
| FW-16 | Restore previous context on normal return. | SPEC | JCRE §6.1.2.2 |
| FW-17 | Restore context on exceptions. | SPEC | JCRE §6.1.2.2 |
| FW-18 | Preserve nested context history. | SPEC | JCRE §6.1.2.2 |
| FW-19 | Application code cannot manipulate context stack. | MAND | — |
| FW-20 | Context switches cannot accidentally grant JCRE privileges. | MAND | — |
| FW-21 | Logical channels cannot confuse selected applet and active context. | SPEC+COND | JCRE §4 |
| FW-22 | Reset and deselection cannot preserve stale privileged state. | SPEC | JCRE §3.6 |
| FW-23 | Native callbacks and exceptional paths preserve context integrity. | MAND | — |
| FW-24 | Reentrant or recursive calls cannot bypass ownership checks. | MAND | — |
| FW-25 | Access to a CLEAR_ON_DESELECT transient object is permitted only when the currently active context is the context of the currently selected applet (SecurityException otherwise). | SPEC | JCRE §6.1.5 |
| FW-26 | Array views inherit the owner of the parent array, cannot widen the parent's bounds or the access attributes (readable/writable) they were created with, and become unusable when the parent is no longer accessible. | SPEC+COND | JCRE §5.3, §6.2.2.2 |
| FW-27 | Static resources (COMPONENT_Static_Resources) are readable only from code of the CAP file that contains them. | SPEC+COND | JCVM static resources; JCAPI `Resources` (TBC) |
| FW-28 | JCRE-owned exception instances and other temporary entry-point objects cannot be stored in fields or used to carry data between contexts. | SPEC | JCRE §5.2, §6.2.1 |
| FW-29 | The caller identity reported by the JCRE (e.g. `getPreviousContextAID`, the `clientAID` passed to `getShareableInterfaceObject`) is derived from the trusted context stack, never from applet-supplied data. | SPEC+MAND | JCRE §6.2.5 |

### 4.3 Explicit object sharing

| ID | Required behavior | Class | Source |
|---|---|---|---|
| SHR-01 | Cross-context access only through specification-defined mechanisms. | SPEC | JCRE §6.2 |
| SHR-02 | Shareable interface acquisition is authorized by the provider. | SPEC | JCRE §6.2.4, §6.2.7 |
| SHR-03 | Shareable reference does not grant arbitrary object access. | SPEC | JCRE §6.2.8.6 |
| SHR-04 | Invocation limited to authorized sharing interfaces and operations. | SPEC | JCRE §6.2.8.6 |
| SHR-05 | Returned references do not bypass subsequent checks. | MAND | — |
| SHR-06 | Shareable methods validate arguments and caller permissions. | MAND+APP | — |
| SHR-07 | JCRE entry-point objects follow defined access rules. | SPEC | JCRE §6.2.1 |
| SHR-08 | Temporary JCRE references and restricted global arrays cannot escape permitted lifetime. | SPEC | JCRE §5.2, §6.2.2.1 |
| SHR-09 | Deleted application references cannot redirect to new applications. | MAND | — |
| SHR-10 | Review static members and exported APIs separately from object firewall. | SPEC | JCRE §6.1.6 |
| SHR-11 | Cross-context calls cannot become confused-deputy operations. | MAND | — |
| SHR-12 | Sharing permissions are revocable according to lifecycle policy. | MAND+POL | — |

### 4.4 Firewall verification

Use three isolated test applications: a victim with synthetic persistent/transient secrets, an adversarial test applet, and a cooperating applet with restricted shareable interfaces. Verify rejection, unchanged victim state, correct context restoration and absence of unauthorized side effects. An exception alone is insufficient.

Minimum adversarial scenarios (each in a verified-bytecode variant and an unverified/malformed variant):

| Scenario | Expected result |
|---|---|
| Cast a received Shareable Interface Object to its implementation class and read/write its fields | SecurityException; no field data observed |
| Forge a reference from a short/int value (type confusion via malformed CAP or fault) | Rejected before dereference; no other-context data observed |
| Store the APDU buffer, install-parameter array or a JCRE exception object in a field or static | SecurityException at store time |
| Access a victim CLEAR_ON_DESELECT array from a different context or channel | SecurityException |
| Access a victim array through an array view created by an attacker or with widened bounds/attributes | Rejected |
| Nested cross-context calls A→B→A with exceptions thrown at each level | Correct context restored at every level |
| Call a victim shareable method with attacker-owned, victim-owned, JCRE-owned and transient arguments | Victim validates; no confused-deputy write |
| Delete the victim and install an attacker applet reusing memory/AID; replay cached references | Old references unusable; no residual data |
| Exhaust RAM/NVM/commit capacity before the cross-context call | Security checks still applied |

## 5. CAP file parsing and application installation

Priority: Critical. All binary inputs are hostile, even over authenticated channels.

### 5.1 Binary format validation

| ID | Required behavior | Class | Source |
|---|---|---|---|
| CAP-01 | Validate CAP format identifier and supported version. | MAND | JCVM ch. 6 (format) |
| CAP-02 | Validate component identifiers and lengths. | MAND | JCVM ch. 6 (format) |
| CAP-03 | Reject truncated mandatory components. | MAND | JCVM ch. 6 (format) |
| CAP-04 | Reject prohibited duplicate components. | MAND | JCVM ch. 6 (format) |
| CAP-05 | Enforce specified component presence and organization. | MAND | JCVM ch. 6 (format) |
| CAP-06 | Validate offsets before pointer arithmetic or access. | MAND | JCVM ch. 6 (format) |
| CAP-07 | Validate counts against component boundaries. | MAND | JCVM ch. 6 (format) |
| CAP-08 | Detect integer overflow and underflow in size calculations. | MAND | JCVM ch. 6 (format) |
| CAP-09 | Reject inconsistent directory information. | MAND | JCVM ch. 6 (format) |
| CAP-10 | Validate package and application AIDs. | MAND | JCVM ch. 6 (format) |
| CAP-11 | Validate class, interface, method and field descriptors. | MAND | JCVM ch. 6 (format) |
| CAP-12 | Validate constant pool entries and referenced types. | MAND | JCVM ch. 6 (format) |
| CAP-13 | Validate reference locations and relocation information. | MAND | JCVM ch. 6 (format) |
| CAP-14 | Validate static initialization data. | MAND | JCVM ch. 6 (format) |
| CAP-15 | Validate exception handler tables. | MAND | JCVM ch. 6 (format) |
| CAP-16 | Reject prohibited or unsupported bytecode features. | MAND | JCVM ch. 6 (format) |
| CAP-17 | Validate imports and exports. | MAND | JCVM ch. 6 (format) |
| CAP-18 | Validate package versions and dependencies. | MAND | JCVM ch. 6 (format) |
| CAP-19 | Bound allocation sizes and parser complexity. | MAND | JCVM ch. 6 (format) |
| CAP-20 | Reject inconsistent or ambiguous structures according to format and policy. | MAND | JCVM ch. 6 (format) |
| CAP-21 | Prevent reads beyond received data. | MAND | JCVM ch. 6 (format) |
| CAP-22 | Prevent writes beyond destination buffers. | MAND | JCVM ch. 6 (format) |
| CAP-23 | Apply equivalent validation to upgrade formats. | MAND | JCVM ch. 6 (format) |
| CAP-24 | Validate optional components before processing. | MAND | JCVM ch. 6 (format) |
| CAP-25 | Malformed input cannot cause unrecoverable device failure. | MAND | JCVM ch. 6 (format) |
| CAP-26 | Every Reference Location entry points exactly at an operand of a decoded instruction whose operand type matches the relocation kind (1-byte vs 2-byte constant-pool index); offsets into the middle of an operand, into an opcode or outside the Method component are rejected. Linker writes cannot be steered to arbitrary locations. | MAND | JCVM ch. 6 (format) |
| CAP-27 | Custom components (tags outside the specified range) are either rejected by policy or ignored without being parsed by security-relevant code; they can never influence linking or execution. | MAND | JCVM ch. 6 (format) |
| CAP-28 | The Debug component is never required for, nor used during, execution. | MAND | JCVM ch. 6 (format) |
| CAP-29 | Static Resources component: resource identifiers are unique, lengths and offsets are bounded, and resources are stored as non-executable read-only data. | MAND+COND | JCVM ch. 6 (static resources) |
| CAP-30 | Extended CAP format (multiple packages, > 64 KB): per-package boundaries, private/public library visibility and inter-package references are validated as strictly as separate CAP files. | MAND+COND | JCVM ch. 6 (extended format) |
| CAP-31 | Virtual method tables and the Virtual Method Mapping Table are consistent with class hierarchy and descriptors; dispatch indices cannot reach outside the table. | MAND | JCVM ch. 6 (format) |
| CAP-32 | Method header `max_stack` and `max_locals`/`nargs` values are consistent with the verifier's computation and with the frame actually allocated by the interpreter. | MAND | JCVM ch. 6 (format) |
| CAP-33 | Imported package versions and tokens are resolved against the export information of the package actually installed on the card, not against the export file the developer used. | MAND | JCVM ch. 6 (format) |

Components that must be validated (tag in brackets): Header (1), Directory (2), Applet (3), Import (4), Constant Pool (5), Class (6), Method (7), Static Field (8), Reference Location (9), Export (10), Descriptor (11), Debug (12, not loaded on card), Static Resources (13, CAP format 2.3+). Validate the mandatory load order and cross-component consistency (e.g. Directory sizes vs actual sizes, Descriptor vs Method vs Class).

### 5.2 Secure application loading

| ID | Required behavior | Class | Source |
|---|---|---|---|
| LOAD-01 | Check installation authorization independently of CAP validity. | SPEC | GPCS (TBC) |
| LOAD-02 | Enforce Security Domain ownership and privileges. | SPEC | GPCS Security Domains (TBC) |
| LOAD-03 | Loading cannot overwrite existing applications or platform code. | MAND | — |
| LOAD-04 | Store untrusted input in non-executable staging. | MAND | — |
| LOAD-05 | Partially received applications cannot be selected or executed. | SPEC+MAND | JCRE §3.1, §11.1.5 |
| LOAD-06 | Admission validation (Tier S, and Tier T for Options A and C) completes before any application code executes, including `install()`. | MAND | — |
| LOAD-07 | Bind verified content to installed content. | MAND | — |
| LOAD-08 | No alternative loading interface bypasses verification. | MAND | — |
| LOAD-09 | Recover or roll back interrupted installations. | MAND | — |
| LOAD-10 | Release resources on failure without corrupting existing allocations. | MAND | — |
| LOAD-11 | Register applications only after successful installation. | SPEC | JCRE §3.1 |
| LOAD-12 | Failed installation cannot leave unauthorized registry entries. | SPEC | JCRE §3.1 |
| LOAD-13 | Validate installation parameters as untrusted input. | MAND | — |
| LOAD-14 | Installed bytecode is immutable to ordinary application execution. | MAND | — |
| LOAD-15 | CAP declarations alone cannot grant privileges. | MAND | — |
| LOAD-16 | Management commands cannot modify objects outside authorization scope. | MAND | — |
| LOAD-17 | Upgrades preserve ownership and version policy. | MAND+POL | — |
| LOAD-18 | Reject unsupported formats and dependencies safely. | MAND | — |

### 5.3 Installation security state machines

Three objects have separate lifecycles and must be recovered independently: the **load file** (CAP file / package set, GPCS Executable Load File), the **applet instance** (GPCS Application) and the **registry entry** that makes an instance selectable. A failure or tear affecting one of them must never corrupt another that is already committed.

**Load file (package) states**

```mermaid
stateDiagram-v2
  [*] --> Receiving: INSTALL [for load] authorised
  Receiving --> Staged: all LOAD blocks received, hash/DAP verified
  Staged --> Admitted: admission validation passed (Section 6)
  Admitted --> Loaded: linked, relocations re-checked, committed (GPCS LOADED)
  Receiving --> Absent: malformed block / auth failure / tear
  Staged --> Absent: validation failure / tear
  Admitted --> Absent: link failure / tear before commit
  Loaded --> Deleting: DELETE authorised, no instances or dependent packages
  Deleting --> Absent: deletion committed, memory reclaimed
  Absent --> [*]
```

**Applet instance states**

```mermaid
stateDiagram-v2
  [*] --> Constructing: INSTALL [for install] on a Loaded load file
  Constructing --> Installed: install() returned, register() succeeded (GPCS INSTALLED)
  Constructing --> Discarded: exception, no register(), tear (JCRE §3.1 cleanup)
  Installed --> Selectable: INSTALL [for make selectable] or combined install (GPCS SELECTABLE)
  Selectable --> AppSpecific: application-defined states
  Selectable --> Locked: SET STATUS lock (GPCS LOCKED)
  AppSpecific --> Locked
  Locked --> Selectable: SET STATUS unlock (authorised)
  Installed --> Deleting
  Selectable --> Deleting
  Locked --> Deleting
  Deleting --> Discarded: uninstall() called, references checked, deletion committed
  Discarded --> [*]
```

| ID | Required behavior | Class | Source |
|---|---|---|---|
| INST-01 | A load file becomes `Loaded` only after admission validation and linking complete; no instance can be created from a load file in any earlier state. | MAND | — |
| INST-02 | Creating an instance never modifies the committed load file; a tear during `Constructing` discards the instance and all its conditional updates (JCRE §3.1) without affecting the load file or other instances. | SPEC+MAND | JCRE §3.1 |
| INST-03 | An instance becomes selectable only through a committed registry update; registry entry and instance data are committed atomically, or recovery removes an entry whose instance is incomplete. | MAND | — |
| INST-04 | Recovery after a tear determines the state of each load file, instance and registry entry independently and resolves them in dependency order: registry entries → instances → load files. | MAND | — |
| INST-05 | Deletion of a load file is refused while instances of it or dependent packages exist, unless the combined deletion of the load file and its instances is requested (JCRE §11.3.4). | SPEC | JCRE §11.3.4 |
| INST-06 | An interrupted deletion completes or is rolled back on recovery; it never leaves a selectable registry entry pointing to deleted code or data. | MAND | — |
| INST-07 | Lifecycle state transitions (`Installed`, `Selectable`, `Locked`) are authorised per GPCS and are themselves tear-safe. | SPEC+MAND | GPCS lifecycle (TBC) |

No application-controlled instruction executes before the load file is `Loaded`. The first application code to execute is `install()`, which runs with the new instance's context and is subject to every runtime check.

## 6. Load-time bytecode verification

### 6.0 Admission validation and verification architecture

**Admission validation** is the set of checks that must succeed before a load file becomes `Loaded` (Section 5.3). It has two tiers:

| Tier | Content | Where it must be enforced |
|---|---|---|
| Tier S — structural and linkage | CAP-01…CAP-33; method boundaries, complete operands and instruction boundaries (BCV-01…BCV-09); declared `max_stack`/`max_locals` sanity; import/export resolution (BCV-25, BCV-34); relocation consistency | **On card, at load time, in every architecture.** These checks are cheap and are prerequisites for safe execution of any runtime check |
| Tier T — type and data-flow safety | BCV-10…BCV-24, BCV-31…BCV-33: stack depth and types along all paths, initialisation, type compatibility, subroutines | Either at load time (Options A and C) **or** per instruction at run time (Option B), as declared in the product's verification mapping |

The verifier is itself a hostile-input parser; bound its resources, ensure memory safety and bind its result to the executable representation, including linking and relocation.

| Option | Tier T enforced by | Description | Residual risk to document |
|---|---|---|---|
| A. On-card verifier + defensive VM | Load-time verification, plus runtime checks of Section 7 as second layer | Type-inference or proof-carrying verification on card (e.g. stack-normalisation approaches suited to small RAM) | Verifier and VM defects must coincide |
| B. Defensive VM | Runtime checks only (typed/tagged stack and locals, per-access type, bounds and ownership checks) | Tier S at load time; every Tier T property re-established before each instruction's side effect | Completeness of runtime checks; performance; fault attacks on checks (no second layer for Tier T) |
| C. Verification Authority token + defensive VM | Off-card verification of the exact CAP, attested by a signed token checked on card; runtime checks as second layer | Card relies on an authority that verified the exact CAP | Compromise or error of the authority; mismatch between verified and loaded CAP |
| D. Off-card verification only | Nothing on card | Not acceptable for an Open Configuration with mutually untrusted tenants | — |

The product must publish a **verification mapping** listing, for each BCV requirement, whether it is enforced at load time or by which RT/Section 7.1 check at run time. Under Option B, a BCV requirement is satisfied when its runtime counterpart is implemented and tested; "rejection before execution" in BCV-28/BCV-30 then means "rejection before the offending instruction has any side effect".

### 6.1 Structural and semantic verification

| ID | Required behavior | Class | Source |
|---|---|---|---|
| BCV-01 | Every opcode is valid for supported JCVM version. | MAND | JCVM ch. 7 (constraints) |
| BCV-02 | Every instruction has complete operands. | MAND | JCVM ch. 7 (constraints) |
| BCV-03 | Methods lie within allocated executable regions. | MAND | JCVM ch. 7 (constraints) |
| BCV-04 | Decoding cannot exceed method boundaries. | MAND | JCVM ch. 7 (constraints) |
| BCV-05 | Branches target instruction boundaries. | MAND | JCVM ch. 7 (constraints) |
| BCV-06 | Branches cannot escape permitted method scope. | MAND | JCVM ch. 7 (constraints) |
| BCV-07 | Switch tables are valid. | MAND | JCVM ch. 7 (constraints) |
| BCV-08 | Exception handlers target valid instructions. | MAND | JCVM ch. 7 (constraints) |
| BCV-09 | Exception ranges are valid. | MAND | JCVM ch. 7 (constraints) |
| BCV-10 | Operand stack depth is valid along reachable paths. | MAND | JCVM ch. 7 (constraints) |
| BCV-11 | Reject stack underflow and overflow. | MAND | JCVM ch. 7 (constraints) |
| BCV-12 | Local indexes are within declared limits. | MAND | JCVM ch. 7 (constraints) |
| BCV-13 | Locals are initialized before use. | MAND | JCVM ch. 7 (constraints) |
| BCV-14 | Primitive and reference types cannot be interchanged illegally. | MAND | JCVM ch. 7 (constraints) |
| BCV-15 | Array operations use compatible types. | MAND | JCVM ch. 7 (constraints) |
| BCV-16 | Field operations reference valid compatible fields. | MAND | JCVM ch. 7 (constraints) |
| BCV-17 | Invocation arguments match signatures. | MAND | JCVM ch. 7 (constraints) |
| BCV-18 | Return instructions match method return type. | MAND | JCVM ch. 7 (constraints) |
| BCV-19 | Object initialization follows construction rules. | MAND | JCVM ch. 7 (constraints) |
| BCV-20 | Class hierarchies are valid. | MAND | JCVM ch. 7 (constraints) |
| BCV-21 | Interface implementations satisfy type constraints. | MAND | JCVM ch. 7 (constraints) |
| BCV-22 | Enforce access modifiers and visibility. | MAND | JCVM ch. 7 (constraints) |
| BCV-23 | Overrides are compatible. | MAND | JCVM ch. 7 (constraints) |
| BCV-24 | Control-flow merges have consistent type and stack state. | MAND | JCVM ch. 7 (constraints) |
| BCV-25 | External references match installed definitions. | MAND | JCVM ch. 7 (constraints) |
| BCV-26 | Link-time transformations preserve verified properties. | MAND | JCVM ch. 7 (constraints) |
| BCV-27 | Use trusted type and dependency information. | MAND | — |
| BCV-28 | Ordinary installation authorization cannot override verification failure. | MAND | — |
| BCV-29 | Verifier resource use is bounded. | MAND | — |
| BCV-30 | Reject unsupported or unverifiable instructions before execution. | MAND | JCVM ch. 7 (constraints) |
| BCV-31 | `jsr`/`ret` subroutines: return-address values are a distinct type that cannot be created, modified or stored except by the specified instructions. | MAND | JCVM ch. 7 (constraints) |
| BCV-32 | `dup_x` and `swap_x` encode m/n parameters within specified ranges and cannot reach below the current frame's operand stack (frame underflow attacks). | MAND | JCVM ch. 7 (constraints) |
| BCV-33 | `int` instructions are rejected when the platform does not support `int`; mixed short/int stack words are tracked precisely. | MAND+COND | JCVM ch. 7 (int support) |
| BCV-34 | Accepted code never relies on the presence of the off-card export files used at conversion time; only on-card export information is trusted. | MAND | — |
| BCV-35 | Where a load-time verification result is relied upon (Options A and C), the result is bound to a hash of the exact component bytes executed after linking; any later modification invalidates it. Under Option B, linking and relocation must not create any state that the runtime checks assume to be impossible. | MAND | — |

## 7. Runtime instruction validation

Priority: Critical. Keep security-critical runtime checks active in production. Validate instruction fetch/decode, stack operations, locals, fields, arrays, method invocation and return, branches, allocations, casts, exceptions and native calls for applicable type, bounds, ownership, linkage and execution constraints. These are defensive requirements beyond merely executing verified bytecode correctly.

### 7.1 Per-instruction runtime checks

| Instruction group (examples) | Checks the defensive interpreter performs before any side effect |
|---|---|
| Stack and local access (`sload`, `astore`, `dup_x`, `swap_x`, `pop2`) | Index < `max_locals`; stack pointer within the current frame's [base, base+`max_stack`]; operand type tag matches (reference vs primitive) |
| Array access (`baload`, `sastore`, `aaload`, `aastore`, `arraylength`) | Non-null; reference valid and live; header type equals the opcode's element type; index within length; owner/context check; array-view attributes; `aastore` element type compatibility |
| Field access (`getfield_*`, `putfield_*`, `*_this` variants) | Object valid and live; **object's class is the field's declaring class or a subclass of it** (field token resolved against the object's actual class hierarchy, not only its size); field offset within instance size; field type matches opcode; firewall ownership check |
| Static access (`getstatic_*`, `putstatic_*`) | Resolved address inside the declaring package's static area; **accessing code is permitted to reference the member** (same package, or public member of an imported, exported package); type matches opcode; static-access rules of JCRE §6.1.6 |
| Invocation (`invokevirtual`, `invokeinterface`, `invokespecial`, `invokestatic`) | **Receiver non-null and an instance of the method's declaring class or interface** (not only "has a vtable slot at this index"); `invokespecial` only on the current class, its superclass or a constructor of an uninitialised object; target method entry inside an executable region; argument count/types; vtable/interface index in range; firewall rules for cross-context invocation and Shareable interfaces (JCRE §6.2.8.4–6.2.8.6); frame allocation within stack limits |
| Return and exceptions (`*return`, `athrow`) | Return type matches; frame restored exactly; context restored; handler PC inside method and at instruction boundary |
| Control flow (`goto`, `if*`, `tableswitch`, `lookupswitch`, `jsr`, `ret`) | Target inside method at instruction boundary; switch tables within method; **`ret` operand holds a return address produced by a `jsr` of the same method invocation (trusted provenance: tagged, never derived from arithmetic, loaded from a field or carried across frames)**, and the address is a valid instruction boundary following that `jsr` |
| Object creation (`new`, `newarray`, `anewarray`) | Class token valid; size arithmetic overflow-checked; allocation inside owner's quota; memory zeroed before reference becomes visible |
| Type tests (`checkcast`, `instanceof`) | Evaluated on trusted header metadata; result redundantly checked where fault-sensitive |
| Arithmetic (`sdiv`, `srem`, `idiv`) | Division by zero raises ArithmeticException; never maps to native trap without handler |

### 7.2 Execution integrity

| ID | Required behavior | Class | Source |
|---|---|---|---|
| RT-01 | Bytecode cannot directly modify native PC. | MAND | — |
| RT-02 | Bytecode cannot modify native return addresses. | MAND | — |
| RT-03 | Operand stacks cannot overwrite execution metadata. | MAND | — |
| RT-04 | Stack overflow cannot overwrite another applet's memory. | MAND | — |
| RT-05 | Local accesses cannot escape current frame. | MAND | — |
| RT-06 | Detect invalid references before dereference. | MAND | — |
| RT-07 | Protect reference type metadata. | MAND | — |
| RT-08 | Execution cannot transfer into data memory. | MAND | — |
| RT-09 | Exceptions cannot bypass checks. | MAND | — |
| RT-10 | Invalid dispatch entries cannot cause uncontrolled native execution. | MAND | — |
| RT-11 | Native entry points must be explicitly permitted. | MAND | — |
| RT-12 | Internal address arithmetic is overflow-checked. | MAND | — |
| RT-13 | Distinguish applet arithmetic from internal address arithmetic. | MAND | — |
| RT-14 | Reject invalid operations before unauthorized side effects. | MAND | — |
| RT-15 | Validation failure leaves platform secure. | MAND | — |
| RT-16 | Security-critical runtime checks (ownership, bounds, type) are protected against single-fault skipping: duplicated or complementary evaluation, or hardware-assisted checking. | MAND | — |
| RT-17 | Detection of an impossible state (e.g. invalid type tag, corrupted header checksum, context stack inconsistency) triggers a defined security reaction per Section 13.3, not continued execution. | MAND | — |
| RT-18 | The interpreter's own dispatch table and handler addresses reside in non-writable memory. | MAND | — |
| RT-19 | Each operand-stack and local slot carries type information (tag bit, parallel type stack or equivalent) where the architecture does not rely exclusively on full on-card verification. | REC | — |
| RT-20 | Attack-indicative events are counted as defined in Section 13.3 (scope, classification, NVM wear limits) so that repeated attempts lead to the reactions set by policy. | MAND+POL | — |

## 8. Memory architecture and security requirements

Java Card specifies logical persistence and transient semantics, not universal physical placement. Document actual target placement, including accelerator memory and caches.

### 8.1 Memory classes

| Class | Typical technology | Properties relevant to security |
|---|---|---|
| ROM / OTP | Mask ROM, one-time programmable | Immutable; cannot be patched — defects persist for the product lifetime |
| Code NVM | Flash, protected pages | Executable; writable only by trusted loader/updater; MPU-enforced |
| Data NVM | EEPROM or flash with emulation layer | Persistent heap, keys, counters, journal; finite endurance; write/erase granularity larger than a field; tear-sensitive |
| Persistent volatile RAM | SRAM | Contents may survive warm reset or short power glitch; must be cleared explicitly |
| Transient RAM (COR / COD) | SRAM partition | Backing store for CLEAR_ON_RESET and CLEAR_ON_DESELECT arrays |
| Protected RAM | SRAM regions accessible only in privileged mode | Native stack, context stack, crypto working buffers |
| Peripheral memory | Crypto accelerator RAM, USB/ISO UART FIFOs, DMA buffers | Outside the Java heap; must follow equivalent isolation and clearing rules |

Error-detection codes (parity, ECC, CRC), scrambling and cryptographic protection provide different guarantees against different threats; Section 8.7 defines which is required where.

### 8.2 Recommended memory placement

| Structure | Placement | Survives reset |
|---|---|---|
| JCVM interpreter, native OS and APIs | ROM/protected flash | Yes |
| Installed applet bytecode | Protected flash/EEPROM | Yes |
| Ordinary object contents and static fields | Persistent heap/NVM | Yes |
| Transient array contents | Volatile RAM | No |
| Transient array identity and metadata | Persistent/reconstructed metadata | Logically yes |
| Operand stack, local variables | RAM | No |
| Native stack, active context | Protected RAM | No |
| APDU buffer | RAM | No |
| Persistent keys | Protected NVM/key storage | Yes |
| Session keys | Protected RAM/transient storage | No |
| Crypto intermediates | Protected RAM | No |
| Registry, PIN retry counters | Protected NVM | Yes |
| Authentication session flags | Transient memory | No |
| Transaction working state | Protected RAM | No |
| Durable recovery information | Protected NVM or equivalent | Yes |
| Allocator metadata | Protected RAM/NVM | As required |
| Incoming CAP staging | RAM or non-executable NVM | Implementation-dependent |
| CLEAR_ON_RESET array contents | Transient RAM (COR) | No — cleared at every reset |
| CLEAR_ON_DESELECT array contents | Transient RAM (COD) | No — cleared at qualifying deselection and reset |
| Applet instance objects, `OwnerPIN` objects | Persistent heap | Yes |
| PIN value | Protected persistent memory | Yes |
| PIN try counter and blocking state | Protected NVM; updates during PIN presentation (`check`, `reset`, `resetAndUnblock`) never participate in transactions; administrative updates participate (see TX-25, TX-30) | Yes |
| PIN validated flag | CLEAR_ON_RESET semantics: reset on every card reset (JCAPI `PIN`). **Not** cleared automatically on deselection — an applet that requires per-selection authentication calls `reset()` in `deselect()` | No |
| Selected applet per logical channel, context stack | Protected RAM | No |
| Secure channel session keys, MAC chaining value, security level | Protected transient RAM | No |
| Secure channel sequence counter (SCP02) / key version data | Protected NVM | Yes |
| Monotonic counters | Protected NVM | Yes |
| DRBG working state | Protected RAM, reseeded after reset | No |
| Persistent seed/entropy pool (if used) | Protected NVM, updated before use | Yes |
| Static resources | Read-only, non-executable NVM | Yes |
| Interpreter dispatch tables | ROM / write-protected code NVM | Yes |
| Exception objects owned by JCRE | Pre-allocated, JCRE-owned | Yes (contents transient) |
| T=1 / ISO 14443 block buffers, chained-APDU reassembly buffer | Protected RAM | No — cleared after each APDU |
| USB endpoint buffers, CCID message buffer | Protected RAM / peripheral RAM | No — cleared after each message |
| Security-reaction / attack counters | Protected NVM | Yes |

### 8.3 General memory safety

| ID | Required behavior | Class | Source |
|---|---|---|---|
| MEM-01 | Every region has a defined purpose and owner. | MAND | — |
| MEM-02 | Allocated regions do not illegally overlap. | MAND | — |
| MEM-03 | Access cannot cross allocation boundaries. | MAND | — |
| MEM-04 | Address calculations are overflow-safe. | MAND | — |
| MEM-05 | References identify live valid objects. | MAND | — |
| MEM-06 | Freed objects cannot be accessed through stale references. | MAND | — |
| MEM-07 | New memory does not expose prior contents. | MAND | — |
| MEM-08 | Applet code cannot modify object size metadata. | MAND | — |
| MEM-09 | Protect array length metadata. | MAND | — |
| MEM-10 | Allocation cannot overwrite VM control structures. | MAND | — |
| MEM-11 | Persistent objects cannot overlap executable code. | MAND | — |
| MEM-12 | Applet memory cannot overlap native stacks. | MAND | — |
| MEM-13 | Isolate VM and native execution frames. | MAND | — |
| MEM-14 | Validate sensitive metadata before use. | MAND | — |
| MEM-15 | Allocation failure preserves allocator consistency. | MAND | — |
| MEM-16 | Deallocation cannot release another context's memory. | MAND | — |
| MEM-17 | Garbage collection preserves ownership and references. | MAND | — |
| MEM-18 | Relocation cannot expose another object or region. | MAND | — |
| MEM-19 | Production debug cannot expose protected memory. | MAND | — |
| MEM-20 | Wear management does not expose obsolete secret copies. | MAND | — |
| MEM-21 | DMA and accelerators obey equivalent isolation. | MAND+HW | — |
| MEM-22 | Native APIs cannot use unchecked applet addresses. | MAND | — |
| MEM-23 | Allocation, deletion and recovery cannot overlap live objects. | MAND | — |
| MEM-24 | Corrupted metadata causes secure failure. | MAND | — |

### 8.4 Transient memory semantics

| Event | Persistent data | CLEAR_ON_RESET | CLEAR_ON_DESELECT |
|---|---|---|---|
| APDU completion | Retained | Retained | Retained |
| Commit | Committed updates | Retained | Retained |
| Abort | Transactional changes restored | Not rolled back | Not rolled back |
| Qualifying context deselection | Retained | Retained | Cleared |
| Reset | Recovered state | Cleared | Cleared |
| Power removal | Retained subject to recovery | Previous contents unavailable | Previous contents unavailable |

Clearing follows specification context and logical-channel rules, not every individual applet deselection. Transient object identity and contents have different lifetimes; element updates do not participate in persistent transactions.

### 8.5 Transient memory requirements

| ID | Required behavior | Class | Source |
|---|---|---|---|
| TRM-01 | Transient contents cannot be recovered through ordinary persistent access. | SPEC | JCRE §5.1.1 |
| TRM-02 | Reset clears applicable transient contents before execution. | SPEC | JCRE §3.6, §5.1.2 |
| TRM-03 | Qualifying deselection clears corresponding CLEAR_ON_DESELECT contents. | SPEC | JCRE §5.1.2, §4.7 |
| TRM-04 | Transient reference arrays clear to null. | SPEC | JCRE §5.1.1 |
| TRM-05 | Primitive transient arrays clear to specified defaults. | SPEC | JCRE §5.1.1 |
| TRM-06 | Clear entire relevant allocation. | SPEC | JCRE §5.1.1 |
| TRM-07 | Enforce owning context and clearing policy access restrictions. | SPEC | JCRE §6.1.5 |
| TRM-08 | RAM reuse cannot expose prior secrets. | MAND | — |
| TRM-09 | Transient data cannot accidentally enter persistent journals. | SPEC | JCRE §5.1.1, §7.7 |
| TRM-10 | Clear crypto scratch buffers after use. | MAND | — |
| TRM-11 | Exceptional paths perform equivalent cleanup. | MAND | — |
| TRM-12 | Warm resets provide clearing even if RAM retains contents. | MAND | — |
| TRM-13 | Recovery and diagnostics cannot expose residual data. | MAND | — |
| TRM-14 | Hardware crypto working memory follows equivalent clearing rules. | MAND | — |
| TRM-15 | Do not rely only on power loss for RAM erasure. | SPEC+MAND | JCRE §5.1.2 (note) |
| TRM-16 | Each event in Section 8.6 clears exactly the transient categories and session state that the table requires for it, including events where physical RAM is retained (warm reset, interface reset, virtual power cycle); clearing is performed explicitly, never assumed from power loss. | SPEC+POL | JCRE §3.6, §3.6.1; Section 8.6 |
| TRM-17 | Allocation failures of transient memory (`SystemException.NO_TRANSIENT_SPACE`) leave the allocator consistent and never return partially initialized arrays. | SPEC+MAND | JCAPI `JCSystem.makeTransient*`; JCRE §10.1 |

### 8.6 Reset, power-loss and deactivation events

The specification does not give every event the same effect. Cold and warm card resets carry the same Java Card RE obligations, but differ physically (RAM may be retained across a warm reset); interface-level resets on multi-interface cards have narrower, specification-defined effects; and some events (USB/CCID virtual power cycles) are not defined by the Java Card specification at all and require a product decision.

| Event | Normative effect | COR transient | COD transient | Open transaction | Selection | Product requirement beyond the specification |
|---|---|---|---|---|---|---|
| Cold reset / power-on, card withdrawal | JCRE §3.6 | Cleared | Cleared | Aborted | All instances implicitly deselected (no `deselect()` call); default applet re-selected if defined | Recovery sequence of Section 10.4 |
| Warm reset (RST) on a single-interface card | JCRE §3.6 (same as cold reset) | Cleared | Cleared | Aborted | As cold reset | RAM is physically retained: clearing must be explicit (TRM-12) |
| ISO 14443 field loss or S(DESELECT), contactless-only operation | JCRE §3.6 (treated as power loss) | Cleared | Cleared | Aborted | As cold reset | — |
| Contactless interface reset while a contact session continues (dual interface) | JCRE §3.6.1 | Not cleared | Cleared for contexts not active on the other interface | Aborted on the reset interface | Instances on that interface deselected; its channels closed | Authentication obtained over the reset interface invalidated (MIF-01) |
| Contacted / USB interface reset while contactless continues with full power (dual interface) | JCRE §3.6.1 | Not cleared | Cleared for contexts not active on the other interface | Aborted on the reset interface | Explicitly deselected (`deselect()` called) | As above |
| Applet deselection (SELECT, MANAGE CHANNEL CLOSE) | JCRE §4.7, §5.1.2 | Not cleared | Cleared when no instance of the same context remains active | Not affected (none can be open between APDUs) | Per §4.7 | PIN validated flags are **not** reset by the platform (applet responsibility) |
| CCID `PC_to_RDR_IccPowerOff` / `IccPowerOn` with power retained | Not defined by JCRE; CCID defines it as ICC power-off | Policy | Policy | Policy | Policy | **Required:** authentication and secure-channel state invalidated. **Recommended:** implement as a cold reset (JCRE §3.6 effects), because hosts use it as a power cycle |
| USB bus reset, suspend, VBUS loss | Not defined by JCRE | Policy (VBUS loss: as cold reset) | Policy | Policy (VBUS loss: aborted) | Policy | Documented per event (CCID-12) |
| Watchdog, brown-out or fault-handler reset | Equivalent to card reset (JCRE §3.6) | Cleared | Cleared | Aborted | As cold reset | Counted by the security-reaction policy where attack-indicative (Section 13.3) |

### 8.7 Memory integrity and confidentiality mechanisms

These mechanisms are not interchangeable. Each memory region must state which property it provides and against which threat.

| Mechanism | Protects against | Does **not** protect against |
|---|---|---|
| Parity, ECC, CRC/checksum | Accidental bit errors, wear-out, some single faults | Any attacker able to write memory — they can recompute the code |
| Redundancy / complemented copies, checked on use | Single transient faults during reads or decisions | Attacker with arbitrary write capability; correlated faults |
| Scrambling (address/data permutation, non-cryptographic) | Casual probing and simple imaging | Analytical attack on the scrambling; it is obfuscation, not encryption |
| Cryptographic encryption with device-unique key | Disclosure of memory contents to an attacker who can read the medium | Modification, replay of old contents |
| Cryptographic integrity (MAC / AEAD) with device-unique key | Modification by an attacker who can write the medium | Replay of an older, validly authenticated image unless bound to a monotonic counter |

| ID | Required behavior | Class | Source |
|---|---|---|---|
| MIE-01 | For every memory region holding assets A-01…A-06 or A-11…A-14, the product documents which mechanism from the table is applied and the threat it addresses. | MAND | — |
| MIE-02 | ECC, CRC, checksums and scrambling are never claimed as protection against an adversary who can write the memory. | MAND | — |
| MIE-03 | Persistent memory outside the chip's security boundary (e.g. external flash) holding secrets or integrity-critical metadata is protected by authenticated encryption with a device-unique key, and replay is prevented by binding to a monotonic counter in on-chip storage. | MAND+COND | — |
| MIE-04 | Memory-protection keys are held in hardware-protected storage, never in the memory they protect. | MAND+HW | — |
| MIE-05 | Integrity-check failures trigger a defined reaction (Section 13.3); data is never "repaired" from attacker-controllable copies. | MAND | — |
| MIE-06 | Data and its integrity tag or redundant copy are updated atomically with respect to tears. | MAND | — |
| MIE-07 | Redundant copies used for fault detection are stored or encoded so that a single fault cannot alter both consistently (e.g. complemented value, different location). | MAND | — |

## 9. Defense in depth and independent memory isolation

### 9.1 Layered access decision

Layer secure deployment, CAP validation, bytecode verification, runtime reference/type/bounds checks, firewall, independent allocation/region authorization, native privilege separation, hardware protection and physical countermeasures. Checks relying on the same corrupted metadata are not necessarily independent. A memory access is allowed only if its reference is live, type compatible, bounds valid, context authorized and region permitted:

```
allow(access) = Live(ref) ∧ TypeOK(ref, opcode) ∧ InBounds(ref, index)
              ∧ ContextAuthorized(ref, activeContext)      -- firewall (logical)
              ∧ RegionPermitted(physAddr, activeContext)   -- independent tenant segment check / MPU
```

The first four terms may share object-header metadata; the last term must be evaluated from data the applet cannot influence (allocation table or hardware region registers). An MPU covering the entire Java heap does not necessarily isolate tenants within it. Document residual risk if independent tenant isolation is unavailable.

### 9.2 Single-failure containment

| Failed mechanism | Independent protection |
|---|---|
| Deployment authorization | Parser, verifier, runtime isolation |
| CAP structural check | Semantic verification and native bounds |
| Verifier type check | Runtime reference/type checks |
| Runtime array check | Independent allocation/region bounds |
| Firewall ownership | Independent tenant-region authorization (contains cross-tenant access only; see limits in 9.3) |
| Object header integrity | Protected allocation records/metadata integrity |
| VM stack check | Stack guard and native memory protection |
| Control flow validation | Bytecode-level target and return-address checks; native CFI (e.g. pointer authentication / branch target identification where the core supports them); non-executable data. NX alone contains only injected-code execution, not code reuse or bytecode-level redirection within executable regions |
| Native API arguments | Restricted native service permissions |
| Transaction metadata | Independent journal integrity and recovery validation |
| Buffer cleanup | Clearing before reallocation or exposure |
| Primary fault detection | Independent integrity and execution-state checks |

### 9.3 Recommended independent mechanisms

| Mechanism | What it contains if another check fails | What it does **not** contain |
|---|---|---|
| Handle/object table instead of raw pointers; references are indices with owner and generation fields | Forged or stale references cannot point to arbitrary addresses (MEM-05, MEM-06) | A forged index that happens to name another valid object of the same owner |
| Per-context heap segments (each context allocates from its own region) with bounds checked on every heap access | Firewall bypass or type confusion still cannot reach another tenant's segment | Overflow between objects of the **same** context; corruption of JCRE structures or shared objects inside shared regions; per-object bounds still require their own check |
| MPU/MMU region reprogrammed on each context switch to expose only the active context's segment, the JCRE-shared areas and the APDU buffer | Interpreter bug cannot reach other tenants' segments in hardware | Anything inside the exposed regions: region granularity and count cannot enforce individual object boundaries; the interpreter itself usually runs privileged and must drop privilege or re-check |
| Object header integrity: redundant/complemented copy of owner, type and length (fault detection) or keyed MAC (adversarial integrity) | Header corruption by a single fault or by an overflow that does not also rewrite the redundant copy | An attacker who can write both copies; CRC-style checks against deliberate writes (Section 8.7) |
| Typed operand stack and locals (tag bits or parallel type array) | Verifier failure does not lead to reference forging | Type confusion between two reference types; corrupted tags written by a native bug |
| Stack canaries/guard regions and separate native and Java stacks | Underflow/overflow of the Java stack cannot reach native frames or context stack | Targeted writes that skip the guard; overflows within the same frame |
| Non-executable data memory; code NVM writable only by loader | Execution of injected native code | Code-reuse attacks, bytecode-level redirection to existing bytecode, corrupted dispatch data |
| Redundant evaluation of security decisions and control-flow counters | Single-fault skips of checks are detected | Multiple coordinated faults (CMB-3); logical defects present in both evaluations |
| Clearing on allocation and on release | Failure of one clearing path does not expose residual secrets | Copies made elsewhere (journals, caches, accelerator buffers) |
| Key and secret encryption in NVM with device-unique keys | Raw memory disclosure does not directly disclose keys | Use of keys through the API by code that bypassed the firewall |

Research on hardware-assisted defensive VMs (e.g. type and bound protection in hardware) and type-confusion mitigations (Section 15) provides implementation patterns.

### 9.4 Hardware isolation

| ID | Required behavior | Class | Source |
|---|---|---|---|
| HW-01 | Trusted firmware not writable by ordinary applets. | MAND+HW | — |
| HW-02 | Data memory non-executable. | MAND+HW | — |
| HW-03 | Native privilege levels separate sensitive services. | MAND+HW | — |
| HW-04 | Configure MPU/MMU before untrusted execution. | MAND+HW | — |
| HW-05 | Applets cannot alter protection registers. | MAND+HW | — |
| HW-06 | Protect native stack boundaries or guards. | MAND+HW | — |
| HW-07 | Crypto registers accessible only to authorized services. | MAND+HW | — |
| HW-08 | DMA and peripherals cannot bypass permissions. | MAND+HW | — |
| HW-09 | Disable or restrict production debug and manufacturing interfaces. | MAND | — |
| HW-10 | Establish boot integrity before execution. | MAND+HW | — |
| HW-11 | Enforce update authenticity and applicable rollback policies. | MAND+HW | — |
| HW-12 | Validate protection configuration after reset. | MAND+HW | — |
| HW-13 | Isolation remains active during exceptions and interrupts. | MAND+HW | — |
| HW-14 | Hardware faults trigger defined secure recovery. | MAND+HW | — |

### 9.5 Interrupts, DMA and asynchronous events

| ID | Required behavior | Class | Source |
|---|---|---|---|
| ASY-01 | Interrupt handlers never access applet objects or the Java heap, or are part of the TCB and apply the same validation as native APIs. | MAND | — |
| ASY-02 | Context switches, MPU reconfiguration and privilege changes are atomic with respect to interrupts: no handler executes with a partially switched context, and an interrupt cannot return into applet code with JCRE privileges. | MAND | — |
| ASY-03 | A DMA buffer is owned by the peripheral until completion is confirmed; it is not freed, reused, exposed to an applet or cleared-and-reallocated before then. DMA descriptors cannot target memory outside the assigned buffer. | MAND | — |
| ASY-04 | Hardware completion callbacks (crypto accelerator, USB, flash controller) are matched to the pending operation (operation identifier); stale or unexpected completions are discarded. | MAND | — |
| ASY-05 | Transport interrupts arriving while an APDU is being processed cannot modify the in-flight APDU buffer or response (separate receive buffer, or reception blocked). | MAND | — |
| ASY-06 | Reset and brown-out handlers do not persist partially updated security state and clear sensitive RAM before enabling other interrupts. | MAND | — |
| ASY-07 | Fault handlers (hard fault, memory-management fault, bus fault) fail closed: they never resume the faulting applet code with modified state. | MAND | — |
| ASY-08 | On multi-core devices, any core not running the TCB is disabled, or is isolated from all security-relevant memory, and shared-memory access between cores is synchronised. | MAND+COND | — |
| ASY-09 | Exceptions thrown inside native code invoked from bytecode (including during cross-context calls) unwind native resources and restore context exactly as the bytecode-level exception path does. | MAND | — |

## 10. Transaction security and persistent memory consistency

Priority: Critical. Power may disappear during any persistent operation.

### 10.1 Transaction semantics

| ID | Required behavior | Class | Source |
|---|---|---|---|
| TX-01 | Specification-defined atomic updates are all-or-nothing. | SPEC | JCRE §7.1 |
| TX-02 | Commit preserves participating updates. | SPEC | JCRE §7.2 |
| TX-03 | Abort restores participating persistent values. | SPEC | JCRE §7.6.1 |
| TX-04 | Interrupted transactions recover according to atomicity semantics. | SPEC | JCRE §7.5 |
| TX-05 | Transient element updates do not roll back. | SPEC | JCRE §5.1.1, §7.7 |
| TX-06 | Reject unsupported nested transactions. | SPEC | JCRE §7.4 |
| TX-07 | Enforce commit capacity limits. | SPEC | JCRE §7.8 |
| TX-08 | Buffer exhaustion cannot corrupt unrelated data. | MAND | — |
| TX-09 | Application code cannot modify recovery metadata. | MAND | — |
| TX-10 | Transaction records cannot address unauthorized memory. | MAND | — |
| TX-11 | Protect journal and commit marker integrity. | MAND | — |
| TX-12 | Recovery is safe under repeated interruption. | MAND | — |
| TX-13 | Recovery cannot restore stale privileges. | MAND | — |
| TX-14 | Transactions cannot violate other-context isolation. | MAND | — |
| TX-15 | Preserve object identity and ownership. | MAND | — |
| TX-16 | Rolled-back allocations cannot leave usable dangling references. | MAND | — |
| TX-17 | Freed allocations inaccessible through obsolete references. | MAND | — |
| TX-18 | Recovery cannot overlap allocations. | MAND | — |
| TX-19 | Recovery cannot expose sensitive journal data. | MAND | — |
| TX-20 | Cleanup cannot destroy needed recovery information prematurely. | MAND | — |
| TX-21 | Non-atomic APIs follow documented semantics. | SPEC | JCAPI `Util` |
| TX-22 | PIN retry and monotonic security state resist unauthorized rollback. | SPEC+POL | JCAPI `PIN`, `OwnerPIN` |
| TX-23 | Handle abandoned transactions at JCRE lifecycle boundaries (a transaction still open when `process()`, `select()`, `deselect()` or `install()` returns is aborted by the JCRE). | SPEC | JCRE §3.3, §7.6.2 |
| TX-24 | Every single persistent field or array-element update is atomic even outside a transaction; `Util.arrayCopy` is atomic for the destination; `arrayCopyNonAtomic`/`arrayFillNonAtomic` are not and are documented as such. | SPEC | JCRE §7.1; JCAPI `Util.arrayCopy` |
| TX-25 | During PIN **presentation** (`check`, and `reset`/`resetAndUnblock`), updates of the try counter, validated flag and blocking state do not participate in a transaction in progress; aborting a transaction never restores a try counter. | SPEC | JCAPI `PIN.check`, `OwnerPIN.reset`, `resetAndUnblock` |
| TX-26 | References to objects created inside an aborted transaction behave as null; the memory is reclaimed without exposing contents. | SPEC+MAND | JCRE §7.6.3 |
| TX-27 | Commit capacity exhaustion (`TransactionException.BUFFER_FULL`) leaves already-journalled updates recoverable and the transaction abortable. | SPEC+MAND | JCRE §7.8 |
| TX-28 | Persistent writes are verified (read-back or ECC status) and a failed write is treated as a fault, not ignored. | MAND | — |
| TX-29 | Journal entries are bound to the owning context; recovery cannot apply an entry to an object of another context. | MAND | — |
| TX-30 | PIN **administrative** operations (`OwnerPIN.update` and the `OwnerPINx` setters such as `setTriesRemaining`, `setTryLimit`) participate in a transaction in progress: the new PIN value and try-counter update are conditional and roll back on abort. Mixing presentation and administrative operations in one transaction is documented as unsafe for applets. | SPEC | JCAPI `OwnerPIN.update`, `OwnerPINx` |

### 10.2 Power interruption and recovery model

For initial state S0 and committed state S1, recovered transactional state must be S0 or S1. Before durable commit, restore old values; after durable commit, preserve new values. This applies only to participating persistent data, not transient data, external effects or explicitly non-atomic operations.

| Interrupted operation | Expected recovery |
|---|---|
| Atomic field update | Complete old or new value |
| Uncommitted transaction | Restore participating old values |
| Commit | Consistent old or new state |
| Abort | Complete rollback safely |
| Non-atomic array write | Documented potentially partial result |
| Allocation | Consistent allocator |
| CAP loading | Incomplete application remains non-executable |
| Registration | Consistent registry |
| Deletion | Secure consistent lifecycle state |
| Crypto operation | Discard incomplete volatile state |
| Authentication | Clear session authorization |
| PIN verification | Preserve retry-counter security |
| Garbage collection | Preserve valid object graph |
| Recovery | Safe repeated recovery |
| Firmware update | Trusted valid firmware or secure recovery |

Review allocations and references across rollback, cross-context transactions, exceptions, commit buffer exhaustion, non-atomic array operations, physical erase/write granularity, interrupted GC and journal wear. Host may lose response after successful commit: use authenticated operation identifiers, sequence numbers or reconciliation as appropriate.

### 10.3 Card removal timeline (expected behavior)

The card may lose power at any instant: contact card pulled from the reader, contactless card leaving the field, USB token unplugged or VBUS glitch.

| Moment of removal | Expected state at next power-up |
|---|---|
| Before the complete APDU is received | No effect; partial command discarded |
| During `process()`, before any persistent write | Persistent state unchanged; transient state cleared |
| During a single persistent field/array write outside a transaction | Old or new value of that field/element, never a mix (TX-24); for non-atomic array operations, documented partial result |
| Inside an open transaction | All participating persistent updates rolled back to S0 |
| During commit | Either S0 or S1, never a mix |
| During PIN/authentication check | Try counter already decremented (INV-22); validated flag cleared |
| During key generation or key import | Key object uninitialized or completely written; never a partially written usable key |
| During CAP load / install / delete | Recovered to "not present" or "fully present" per Section 5.3 / 14 |
| After commit, before response transmitted | S1 retained; host cannot know — rely on reconciliation |
| During recovery itself | Recovery restarts idempotently (TX-12) |
| During firmware update | Previous trusted firmware or authenticated new firmware; never a mixed image |

### 10.4 Power-up and recovery sequence

1. Hardware reset; sensors and protection units initialised; boot integrity check (HW-10).
2. MPU/MMU configured before any persistent or applet data is touched (HW-04).
3. NVM consistency check: journal and commit markers validated (TX-11); incomplete transactions rolled back or completed; incomplete installation/deletion recovered.
4. Allocator and object-table consistency check; incomplete allocations reclaimed.
5. All transient memory (COR, COD, crypto buffers, transport buffers) cleared regardless of RAM retention (TRM-12, TRM-15).
6. Logical channels reset; only the default-selected applet (if any) becomes selected.
7. Security-reaction counters checked; card or applet locked if thresholds exceeded.
8. Only then: ATR/ATS sent or CCID slot reported present.

Steps 3–5 must complete before the first APDU is processed and must themselves be tear-safe.

## 11. Native API and cryptographic service security

### 11.1 Native API requirements

| ID | Required behavior | Class | Source |
|---|---|---|---|
| API-01 | Validate applet-supplied references. | MAND | — |
| API-02 | Independently validate security-critical types. | MAND | — |
| API-03 | Validate source and destination offsets. | MAND | — |
| API-04 | Validate lengths and combined arithmetic. | MAND | — |
| API-05 | Enforce applicable firewall authorization before access. | MAND | — |
| API-06 | Handle null references according to specification. | SPEC | JCAPI (method contracts) |
| API-07 | Handle overlapping buffers correctly. | MAND | — |
| API-08 | Reject unsupported crypto algorithms and parameters. | SPEC+MAND | JCAPI `CryptoException` |
| API-09 | Validate crypto initialization state. | MAND | — |
| API-10 | Prevent raw native pointer access. | MAND | — |
| API-11 | Prevent confused-deputy services. | MAND | — |
| API-12 | Errors cannot expose uninitialized memory. | MAND | — |
| API-13 | Callbacks cannot bypass contexts. | MAND | — |
| API-14 | Validate output capacity before producing results. | MAND | — |
| API-15 | Complete accelerator operations securely before releasing buffers. | MAND | — |
| API-16 | Preserve safety after exceptions and hardware failures. | MAND | — |
| API-17 | Proprietary extensions enforce equivalent boundaries. | MAND | — |

### 11.2 Cryptographic key management

| ID | Required behavior | Class | Source |
|---|---|---|---|
| CRY-01 | Associate key objects with authorized owner. | SPEC | JCRE §6.1.3 |
| CRY-02 | Reject unauthorized cross-context private key reads. | SPEC+MAND | JCRE §6.1.4 |
| CRY-03 | Export follows explicit policy. | MAND+POL | — |
| CRY-04 | Non-exportable keys cannot leak through alternative APIs. | MAND | — |
| CRY-05 | Use appropriately seeded cryptographic RNG. | MAND | — |
| CRY-06 | Track key initialization correctly. | MAND | — |
| CRY-07 | Reject uninitialized or invalidated keys. | SPEC | JCAPI `CryptoException.UNINITIALIZED_KEY` |
| CRY-08 | Deletion invalidates access and protects residual data. | MAND | — |
| CRY-09 | Transient keys obey clearing events. | SPEC | JCAPI `KeyBuilder` transient key types |
| CRY-10 | Untrusted metadata cannot control key permissions. | MAND | — |
| CRY-11 | Clear intermediates after use. | MAND | — |
| CRY-12 | Prevent leakage through journals, diagnostics or stale memory. | MAND | — |
| CRY-13 | Algorithms and sizes conform to policy. | MAND+POL | — |
| CRY-14 | No silent insecure fallback. | MAND | — |
| CRY-15 | `AEADCipher` decryption: the Java Card API returns plaintext from `update()`/`doFinal()` before `verifyTag()` is called. The platform implements `verifyTag()` with a constant-time, fault-resistant comparison and records its result for `SensitiveResult` where supported; applets must not use or emit plaintext until `verifyTag()` has succeeded and must clear it on failure. | SPEC+MAND+APP | JCAPI `AEADCipher` |
| CRY-25 | Platform services that consume authenticated encryption internally (secure messaging, protected updates, provisioning) withhold plaintext until the tag is verified; offering an applet-facing variant that withholds plaintext is recommended. | MAND | — |
| CRY-16 | Failed signature verification cannot authorize operations. | MAND | — |
| CRY-17 | Nonce restrictions survive resets where required. | MAND | — |
| CRY-18 | Apply appropriate side-channel countermeasures. | MAND+HW | — |
| CRY-19 | Apply appropriate fault countermeasures. | MAND+HW | — |
| CRY-20 | RNG failures fail securely. | MAND | — |
| CRY-21 | Isolate accelerator state between apps. | MAND | — |
| CRY-22 | Validate key import formats, lengths and constraints. | MAND | — |
| CRY-23 | Avoid secret-dependent comparison timing where required. | MAND | — |
| CRY-24 | Crypto operations cannot exceed authorized buffers. | MAND | — |

Not every Java Card key is non-exportable by definition; establish non-exportability through API, key type, platform extension and policy.

### 11.3 Physical attack resistance

| Attack category | Expected countermeasures |
|---|---|
| Timing | Secret-independent processing where applicable |
| Simple power analysis | Protected sensitive operations |
| Differential power analysis | Masking, hiding, leakage resistance |
| EM analysis | Hardware and software leakage protections |
| Voltage and clock disturbances | Detection and secure failure |
| EM and optical fault injection | Execution integrity, fault detection, hardware shielding as applicable |
| Memory corruption | Integrity validation |
| Physical probing | Secret storage and bus protections |
| Combined logical/physical attacks | Independent barriers |

Tie physical requirements to defined attack potential and hardware security target; absolute physical resistance is not verifiable.

### 11.4 Cryptographic library implementation requirements

These apply to the native cryptographic library and accelerator drivers that implement `javacard.security` and `javacardx.crypto`. Failures in this layer (Section 15) have affected millions of deployed cards independently of the JCVM.

| ID | Required behavior | Class | Source |
|---|---|---|---|
| CLIB-01 | Power-up and on-demand known-answer self-tests for every enabled algorithm; failure disables the algorithm or the card. | MAND | — |
| CLIB-02 | RNG: physical entropy source with online health tests and total-failure detection; DRBG per a recognised standard (e.g. NIST SP 800-90A, AIS 20/31 class); reseeding policy documented. | MAND | NIST SP 800-90A/B, BSI AIS 20/31 (as applicable) |
| CLIB-03 | RSA and ECC key generation follow recognised generation methods without structural bias; generated keys are checked (e.g. primality, key-pair consistency); generator independently reviewed against known flaws such as ROCA-type structured primes. | MAND | — |
| CLIB-04 | RSA-CRT signing and decryption verify the result (or use equivalent infective countermeasures) before output to resist fault-based factorisation. | MAND | — |
| CLIB-05 | ECC: imported and received public points are validated (on curve, not at infinity, correct subgroup/cofactor handling) before scalar multiplication; reject invalid-curve and small-subgroup inputs. | MAND | — |
| CLIB-06 | Scalar multiplication, modular exponentiation and modular inversion are constant-time with respect to secrets and protected by blinding/masking; no secret-dependent branches in inversion algorithms (cf. EUCLEAK). | MAND | — |
| CLIB-07 | ECDSA/DSA nonces are uniformly random and full length or deterministically derived (RFC 6979 or hedged); nonce length and bit patterns are not observable through timing (cf. Minerva). | MAND | RFC 6979 (deterministic option) |
| CLIB-08 | Decryption padding errors (PKCS#1 v1.5, OAEP, CBC padding) produce behaviour and timing indistinguishable from other failures; no padding oracle across APDU status words. | MAND | — |
| CLIB-09 | Symmetric primitives (AES, 3DES where still permitted) use masked/hidden implementations or accelerators with DPA/DFA countermeasures; DFA protection by redundancy or verification for signing/MAC keys. | MAND+HW | — |
| CLIB-10 | AEAD primitives compute and compare tags in constant time; internal library consumers obtain plaintext only after successful verification; nonce reuse is prevented by API design or counters that survive reset. | MAND | — |
| CLIB-11 | All library working buffers, accelerator registers and intermediate results are zeroised after use and on error/exception paths. | MAND | — |
| CLIB-12 | Weak or legacy algorithms and key sizes (single DES, RSA < 2048 where policy requires, SHA-1 for signatures) are disabled or restricted by policy; no silent downgrade. | MAND+POL | — |
| CLIB-13 | Library functions validate all lengths/offsets independently of the Java API layer (defence in depth with API-03/API-04). | MAND | — |
| CLIB-14 | Algorithm agility: the library architecture allows adding post-quantum algorithms (e.g. ML-KEM, ML-DSA) and retiring algorithms through authenticated update, where the product lifetime requires it. | REC | — |
| CLIB-15 | The library is tested against public negative test-vector suites (e.g. Project Wycheproof) and differential implementations. | MAND | — |

### 11.5 NVM driver and native platform libraries

| ID | Required behavior | Class | Source |
|---|---|---|---|
| NVM-01 | Page/sector write and erase routines report failure reliably; callers handle every failure. | MAND | — |
| NVM-02 | Write granularity, erase granularity and atomicity guarantees of the physical memory are documented and used by the transaction manager design. | MAND | — |
| NVM-03 | Wear levelling and remapping do not leave readable stale copies of secrets (MEM-20, LIFE-11). | MAND | — |
| NVM-04 | NVM driver addresses are range-checked against the caller's authorised region (independent of the Java layer). | MAND | — |
| NVM-05 | Voltage/temperature sensor alarms during a write abort the write safely and trigger recovery. | MAND | — |
| NVM-06 | HAL and driver entry points accessible to the JCRE validate parameters; no applet-reachable path passes raw addresses. | MAND | — |

### 11.6 Fault-resistance APIs (sensitive results, PIN pre-decrement, sensitive arrays)

Java Card 3.0.5 and later define optional API mechanisms that let applets detect faults on security-relevant results. When the platform supports them they are part of the TCB.

| ID | Required behavior | Class | Source |
|---|---|---|---|
| FLT-01 | If `SensitiveResult` is supported, every API method that the specification lists as sensitive stores its result; the stored result is kept independently of the returned value so that a single fault on either is detected by the assertion methods. | SPEC+COND | JCRE §9.7; JCAPI `SensitiveResult` |
| FLT-02 | The stored result is tagged *Unassigned* when an applet entry point is entered and when a sensitive method returns abnormally; any assertion on an unassigned result fails. | SPEC+COND | JCAPI `SensitiveResult` |
| FLT-03 | The stored result is not reset by context switches (as specified); platform-provided Shareable Interface Objects reset it before returning to a caller in another context. | SPEC+COND | JCAPI `SensitiveResult` |
| FLT-04 | `OwnerPINxWithPredecrement`: `decrementTriesRemaining()` durably decrements the counter before returning; a subsequent `check()` does not decrement again; a tear between the two leaves the counter decremented. | SPEC+COND | JCAPI `OwnerPINxWithPredecrement` |
| FLT-05 | If integrity-sensitive arrays are supported (`SensitiveArrays`), their integrity is verified on every access, failures raise the specified exception and count as attack-indicative events (Section 13.3), and `clearArray` clears all copies. | SPEC+COND | JCAPI `SensitiveArrays` |
| FLT-06 | The platform reports support accurately (`isIntegritySensitiveArraysSupported` and documentation); it never claims support while providing no additional protection. | SPEC | JCAPI `SensitiveArrays.isIntegritySensitiveArraysSupported` |
| FLT-07 | Platform-internal security decisions (firewall, PIN, signature and MAC verification in system components) use protection at least equivalent to these mechanisms. | MAND | — |
| FLT-08 | Applets in security-critical products use these APIs where supported (Section 16.1). | REC+APP | — |

## 12. APDU communication, transport layers and external interfaces

All layers below the APDU are reachable before any authentication and must be treated as hostile-input parsers (Section 2.4).

```mermaid
flowchart LR
  H[Host / reader / USB driver] --> U[USB device stack + CCID class]
  H --> I[ISO 7816-3 UART: ATR, PPS, T=0/T=1]
  H --> C[ISO 14443-3/-4 RF front end]
  U --> D[APDU reassembly + dispatcher]
  I --> D
  C --> D
  D --> S[Secure messaging / GP secure channel]
  S --> A[Selected applet on logical channel]
```

### 12.1 APDU handling

| ID | Required behavior | Class | Source |
|---|---|---|---|
| APDU-01 | Validate command structure and actual length. | SPEC+MAND | JCRE §9.4.5; ISO/IEC 7816-4 |
| APDU-02 | Validate declared input and expected output lengths. | SPEC+MAND | JCRE §9.4.5 |
| APDU-03 | Handle short and supported extended APDUs. | SPEC+COND | JCRE §9.4.4 |
| APDU-04 | Handle partial reception and chaining. | SPEC | JCRE §9.4.3 |
| APDU-05 | Reject malformed channel information. | SPEC | JCRE §4.4, §4.8 |
| APDU-06 | Route only to appropriate selected application. | SPEC | JCRE §4.8 |
| APDU-07 | Prevent cross-channel authentication confusion. | MAND | — |
| APDU-08 | Buffers cannot disclose previous application data. | MAND | — |
| APDU-09 | Restricted APDU references cannot be retained illegally. | SPEC | JCRE §5.2, §6.2.2.1 |
| APDU-10 | Validate output boundaries. | MAND | — |
| APDU-11 | Never return stale or uninitialized memory. | MAND | — |
| APDU-12 | Enforce command-specific authorization. | MAND | — |
| APDU-13 | Authenticate secure messaging before command processing. | SPEC | GPCS SCP03 (TBC) |
| APDU-14 | Enforce replay and sequencing rules. | SPEC | GPCS SCP03 (TBC) |
| APDU-15 | Clear session state at applicable reset and termination. | SPEC | JCRE §3.6 |
| APDU-16 | Interrupted commands cannot leave unauthorized persistent state. | MAND | — |
| APDU-17 | Errors do not unnecessarily expose internal security information. | MAND | — |
| APDU-18 | Unsupported sequences fail safely. | MAND | — |
| APDU-19 | Contact and contactless interfaces enforce consistent policies. | MAND+POL | — |
| APDU-20 | Transport failures cannot bypass authentication. | MAND | — |
| APDU-21 | Response data pending for GET RESPONSE (`61xx`) or re-issue (`6Cxx`) is bound to the channel and command that produced it and discarded on any other command, channel change, selection change or reset. | SPEC+MAND | ISO/IEC 7816-4; JCRE §9.4.1 |
| APDU-22 | Lc, Le and the actual number of received bytes are checked for consistency for every ISO case (1, 2, 3, 4; short and extended); inconsistent commands fail with a defined status word before applet code receives them. | SPEC+MAND | JCRE §9.4.5 |
| APDU-23 | The APDU buffer is cleared (or fully overwritten) between commands and before control passes to a different applet. | MAND | — |
| APDU-24 | `setIncomingAndReceive`/`receiveBytes`/`setOutgoingLength` enforce the specified state machine; calling them out of order raises `APDUException` without exposing buffer contents. | SPEC | JCAPI `APDU` |
| APDU-25 | Extended-length support is advertised consistently in ATR/historical bytes, CCID descriptor and applet capability, and its maximum length is enforced at every layer. | MAND | — |

Use applicable GlobalPlatform secure channels for management and protected communications. SCP03 provides AES authentication and secure messaging; S16 provides stronger challenge, cryptogram and MAC lengths than legacy S8. Secure transport does not establish CAP safety.

### 12.2 ISO/IEC 7816-3 contact interface (ATR, PPS, T=0, T=1)

| ID | Required behavior | Class | Source |
|---|---|---|---|
| T1-01 | ATR is constant or follows documented policy and does not disclose secrets; historical bytes do not reveal more version detail than policy allows. | MAND+POL | ISO/IEC 7816-3 |
| T1-02 | PPS requests are validated; unsupported parameters are rejected without entering an undefined protocol state. | MAND | ISO/IEC 7816-3 |
| T1-03 | T=1 prologue fields (NAD, PCB, LEN) are validated; LEN > IFSC or the reserved value is rejected; EDC (LRC/CRC) is checked before the block is processed. | MAND | ISO/IEC 7816-3 |
| T1-04 | I-block chaining (M-bit) reassembly is bounded by the maximum supported APDU length; overflow discards the chain and returns an error block. | MAND | ISO/IEC 7816-3 |
| T1-05 | Sequence numbers (N(S), N(R)) and R-block retransmission logic cannot cause retransmission of a different response or of stale buffer contents. | MAND | ISO/IEC 7816-3 |
| T1-06 | S-blocks (RESYNCH, IFS, ABORT, WTX) only change protocol state; RESYNCH and ABORT discard pending data and never change application or authentication state. | MAND | ISO/IEC 7816-3 |
| T1-07 | IFSD/IFSC negotiation values are range-checked and cannot enlarge buffers beyond allocated sizes. | MAND | ISO/IEC 7816-3 |
| T1-08 | T=0 procedure-byte handling and case-4 GET RESPONSE follow APDU-21. | MAND | ISO/IEC 7816-3 |
| T1-09 | Waiting-time extensions are bounded; a host cannot keep the card in an intermediate security state indefinitely. | MAND | ISO/IEC 7816-3 |
| T1-10 | Warm reset (RST) mid-command has the JCRE §3.6 effect (same obligations as cold reset) on single-interface cards, or the JCRE §3.6.1 interface-reset effect on cards whose RST resets only the contact interface (Section 8.6); clearing is explicit because RAM is retained. | SPEC | JCRE §3.6, §3.6.1 |

### 12.3 ISO/IEC 14443 contactless interface

| ID | Required behavior | Class | Source |
|---|---|---|---|
| CL-01 | Anticollision and activation (REQA/WUPA, SELECT, RATS/ATS, ATTRIB) parse inputs with bounds checks; malformed frames are ignored without state corruption. | MAND+COND | ISO/IEC 14443-3/-4 |
| CL-02 | FSD/FSC negotiation and block chaining are bounded as in T1-03/T1-04. | MAND+COND | ISO/IEC 14443-3/-4 |
| CL-03 | CID/NAD handling cannot route a block to a different logical card instance or channel. | MAND+COND | ISO/IEC 14443-3/-4 |
| CL-04 | In contactless-only operation, S(DESELECT) and field loss are treated as power loss (JCRE §3.6); in concurrent dual-interface operation they reset only the contactless interface (JCRE §3.6.1). See Section 8.6. | SPEC+COND | JCRE §3.6, §3.6.1 |
| CL-05 | Random UID or other privacy mechanism is used where policy requires unlinkability; no persistent identifier is exposed before authentication. | MAND+POL+COND | — |
| CL-06 | Field-strength drops and brown-out during contactless operation are handled as power interruption (Section 10); contactless operation is expected to experience far more tears than contact operation. | MAND+COND | ISO/IEC 14443-3/-4 |
| CL-07 | Relay attacks are out of the card's technical control unless distance bounding is implemented; this residual risk is documented for each application. | MAND+POL+COND | — |
| CL-08 | Contactless and contact interfaces apply the same access control, or interface-specific restrictions are explicit policy (APDU-19). | MAND+POL+COND | — |

### 12.4 USB device stack and CCID class (USB tokens and USB-attached secure elements)

The CCID class specification defines a 10-byte bulk message header (`bMessageType`, `dwLength`, `bSlot`, `bSeq`, message-specific bytes) followed by the payload. Every field is attacker-controlled.

| ID | Required behavior | Class | Source |
|---|---|---|---|
| CCID-01 | `dwLength` is checked against the number of bytes actually received and against `dwMaxCCIDMessageLength` before any copy; arithmetic on it is overflow-checked. | MAND+COND | CCID Rev 1.1 |
| CCID-02 | Unknown `bMessageType` values, invalid `bSlot` indexes and reserved field values are rejected with the specified slot-error response; no default case falls through to another handler. | MAND+COND | CCID Rev 1.1 |
| CCID-03 | `bSeq` is echoed exactly; responses cannot be associated with a different command. | MAND+COND | CCID Rev 1.1 |
| CCID-04 | Only one command per slot is processed at a time; commands arriving while busy receive `CMD_SLOT_BUSY` (except the ABORT sequence) without corrupting the active command's buffers. | MAND+COND | CCID Rev 1.1 |
| CCID-05 | The ABORT sequence (class request on the control pipe plus `PC_to_RDR_Abort` on the bulk pipe) terminates the current command safely; it never leaves partial responses, open transactions or elevated authentication state. | MAND+COND | CCID Rev 1.1 |
| CCID-06 | The effect of `PC_to_RDR_IccPowerOff`/`IccPowerOn` is defined by product policy (Section 8.6). At minimum, authentication and secure-channel state are invalidated; implementing it as a cold reset with JCRE §3.6 effects is recommended because hosts use it as a power cycle. | MAND+POL+COND | Section 8.6 |
| CCID-07 | `PC_to_RDR_XfrBlock` at the declared exchange level (TPDU, short APDU or extended APDU) validates `wLevelParameter` chaining states; chained APDU reassembly is bounded and reset on error. | MAND+COND | CCID Rev 1.1 |
| CCID-08 | `PC_to_RDR_Escape` and any vendor-specific commands are disabled in production or require strong authentication; they never provide memory read/write, debug, or firmware access to unauthenticated hosts. | MAND+COND | CCID Rev 1.1 |
| CCID-09 | `PC_to_RDR_SetParameters`, `ResetParameters`, `SetDataRateAndClockFrequency` and `IccClock` reject out-of-range values and cannot desynchronise the internal protocol state machine from security state. | MAND+COND | CCID Rev 1.1 |
| CCID-10 | Time-extension responses are bounded (T1-09); a stalled host cannot hold an authenticated session indefinitely beyond policy. | MAND+COND | CCID Rev 1.1 |
| CCID-11 | USB control requests (`GET_DESCRIPTOR`, `SET_CONFIGURATION`, class requests) validate `wValue`, `wIndex` and `wLength`; descriptor responses never read beyond the descriptor; `wLength` larger than the descriptor returns only the descriptor. | MAND+COND | CCID Rev 1.1 |
| CCID-12 | USB bus reset, suspend/resume and VBUS loss are handled as power interruption or reset according to documented policy, including transient clearing. | MAND+COND | CCID Rev 1.1 |
| CCID-13 | Endpoint and message buffers are cleared after each message and are not shared with Java heap memory. | MAND+COND | CCID Rev 1.1 |
| CCID-14 | USB string descriptors (e.g. serial number) follow the privacy policy for device identity (A-28). | MAND+POL+COND | — |
| CCID-15 | Firmware-update (e.g. DFU) or bootloader interfaces are absent in production or require authenticated, rollback-protected images (HW-11). | MAND+COND | CCID Rev 1.1 |
| CCID-16 | If the CCID function runs on a separate bridge microcontroller, the bridge is part of the TCB or the link between bridge and secure element is protected; the bridge cannot inject APDUs bypassing host-side authentication assumptions. | MAND+COND | CCID Rev 1.1 |

### 12.5 Multi-interface devices

Tokens often expose the same secure element through several USB interfaces (CCID, HID-based protocols such as CTAP, keyboard OTP) and/or contactless.

| ID | Required behavior | Class | Source |
|---|---|---|---|
| MIF-01 | Each interface has its own session and authentication state; authentication obtained on one interface is not usable from another unless explicitly designed and documented. | MAND+COND | — |
| MIF-02 | Concurrent commands from different interfaces are serialised; an interleaved command cannot observe or modify the APDU buffer, transaction or context of another interface's command. | SPEC+COND | JCRE §4.1 |
| MIF-03 | Interface-specific parsers (HID report framing, CTAP channel IDs) meet requirements equivalent to CCID-01…CCID-04. | MAND+COND | — |
| MIF-04 | Disabling an interface by configuration is enforced by the secure element, not only by the host-facing microcontroller. | MAND+COND | — |

### 12.6 GlobalPlatform card management

| ID | Required behavior | Class | Source |
|---|---|---|---|
| GP-01 | Test keys may be present and used only in KTV. Devices ship with the factory-default SCP03 provisioning key `40 41 … 4F`. Customers are expected to replace it with diversified per-card issuer keys using GlobalPlatform `PUT_KEY`. | MAND | — |
| GP-02 | Card management commands require a secure channel with the security level mandated by policy (at minimum C-MAC; C-DECRYPTION for key loading). | SPEC+POL | GPCS SCP03 (TBC) |
| GP-03 | Secure channel counters/challenges cannot be rolled back by tear or reset; failed authentication attempts are limited and counted. | MAND | — |
| GP-04 | Card lifecycle transitions (OP_READY → INITIALIZED → SECURED → CARD_LOCKED → TERMINATED) follow the specification; TERMINATED is irreversible. | SPEC | GPCS card lifecycle (TBC) |
| GP-05 | Mandated DAP / token verification (where used) is checked against the exact load file; Delegated Management tokens are bound to the operation and target. | SPEC+COND | GPCS DAP / Delegated Management (TBC) |
| GP-06 | A Security Domain cannot manage applications or keys outside its hierarchy. | SPEC | GPCS Security Domains (TBC) |
| GP-07 | PUT KEY validates key type, length, key-check value and version; key replacement is atomic. | SPEC+MAND | GPCS PUT KEY (TBC) |
| GP-08 | Error responses during secure channel initiation do not provide cryptographic oracles (e.g. distinguishable MAC failure versus unknown key version, or responses computed with the attacked key). | MAND | — |

## 13. Resource exhaustion and availability

### 13.1 Resource limits

| ID | Required behavior | Class | Source |
|---|---|---|---|
| RES-01 | Bound persistent memory by policy. | MAND+POL | — |
| RES-02 | Bound transient RAM consumption. | MAND+POL | — |
| RES-03 | Bound applet execution stack. | MAND | — |
| RES-04 | Recursion cannot corrupt native stack. | MAND | — |
| RES-05 | Bound transaction buffer use. | MAND | — |
| RES-06 | Enforce installation size limits. | MAND | — |
| RES-07 | Bound parser and verifier complexity. | MAND | — |
| RES-08 | Release reservations after failed installation. | MAND | — |
| RES-09 | Safely reclaim deleted resources where supported. | MAND | — |
| RES-10 | Reserve resources for critical platform services. | MAND | — |
| RES-11 | Malicious apps cannot indefinitely prevent recovery. | MAND | — |
| RES-12 | Watchdog terminates or recovers unbounded execution where supported. | REC | — |
| RES-13 | Bound cross-context invocation depth. | MAND | — |
| RES-14 | Apply endurance-aware persistent write policy. | MAND+POL | — |
| RES-15 | Exhaustion cannot disable security checks. | MAND | — |
| RES-16 | Bound registry and channel resources. | MAND | — |
| RES-17 | Repeated lifecycle operations cannot cause uncontrolled resource leaks. | MAND | — |
| RES-18 | Document availability guarantees. | MAND+POL | — |
| RES-19 | Transport-layer floods (CCID busy loops, T=1 retransmission storms, WTX loops, RF re-activation loops) cannot exhaust NVM endurance or lock security counters of legitimate users. | MAND | — |
| RES-20 | Security-reaction lockouts cannot be abused for denial of service beyond documented policy (Section 13.3). | MAND | — |

Quotas, execution budgets and endurance controls are hardening, not universal specification guarantees. Continuous power removal makes availability impossible; require bounded damage and secure recovery. Numeric quotas are defined in Section 25.1.

### 13.2 Shared-resource side and covert channels between applets

Tenants share CPU time, memory, allocators, transaction capacity, cryptographic hardware and the I/O path. These can carry information between contexts even when every access check is correct.

| Shared resource | Example observation by another context or a colluding host |
|---|---|
| Execution time | Host measures APDU latency of its own applet after triggering, or interleaved with, victim operations |
| Memory availability | `JCSystem.getAvailableMemory`, allocation success/failure, GC behaviour |
| Transaction capacity | `getUnusedCommitCapacity`, `BUFFER_FULL` behaviour |
| Cryptographic hardware | Accelerator busy state, residual register contents, performance effects |
| NVM | Write latency changes due to wear levelling or erase scheduling |
| RNG | Shared DRBG state or throughput |

| ID | Required behavior | Class | Source |
|---|---|---|---|
| COV-01 | The product maintains an inventory of shared resources observable by applets or the host, with the information each can carry. | MAND | — |
| COV-02 | Secret data of one context, including platform secrets, does not influence resources observable by another context (memory availability, allocation results, transaction capacity) beyond documented, coarse granularity. | MAND | — |
| COV-03 | Memory-availability queries return per-context quota-based values or coarse values where policy requires. | MAND | — |
| COV-04 | Shared cryptographic hardware is cleared and released between operations of different contexts; its state is not readable and its timing does not depend on another context's secrets. | MAND | — |
| COV-05 | Platform services shared by all tenants (PIN, crypto, secure channel, GC) have secret-independent timing observable at APDU level. | MAND | — |
| COV-06 | Side channels toward a **non-colluding** victim are in scope and must meet Section 25.1 thresholds. Covert channels between **colluding** applets are accepted residual risk unless policy states otherwise; this is documented explicitly. | MAND | — |

### 13.3 Security reactions and their abuse

Reactions to attacks (muting, applet locking, card termination) must not themselves become a denial-of-service or wear-out tool.

| ID | Required behavior | Class | Source |
|---|---|---|---|
| SRX-01 | Events are classified as **attack-indicative** (sensor alarm, impossible internal state, integrity-check failure, fault-detection trigger) or **ordinary errors** (malformed input, wrong PIN or MAC, unsupported command). Only attack-indicative events count towards permanent reactions. | MAND+POL | — |
| SRX-02 | Reactions are scoped: an event caused by bytecode of one context counts against that applet/context, not against the card, unless platform integrity is implicated. A malicious tenant cannot deliberately trigger a card-level kill that harms other tenants. | MAND+POL | — |
| SRX-03 | Unauthenticated external input alone (APDU, CCID, T=1, RF frames) triggers at most temporary reactions (e.g. mute until reset), never permanent lock or termination. | MAND+POL | — |
| SRX-04 | Counter updates are durable before the reaction completes (a tear cannot avoid counting), but bounded in NVM writes per power session so that repeated triggering cannot wear out NVM. | MAND+POL | — |
| SRX-05 | Thresholds, scopes, reactions and their reversibility are documented policy; irreversible reactions are used only where the policy explicitly accepts the resulting denial of service. | MAND+POL | — |
| SRX-06 | Reactions are fail-safe and tear-safe: sensitive volatile data is cleared before muting, and an interrupted reaction completes at next power-up. | MAND+POL | — |
| SRX-07 | Reaction logs contain no secrets and cannot be used as an oracle about which check fired by an unauthenticated party. | MAND+POL | — |

## 14. Application lifecycle, provisioning and update

### 14.1 Application lifecycle and deletion

| ID | Required behavior | Class | Source |
|---|---|---|---|
| LIFE-01 | Installation explicitly authorized. | SPEC | GPCS (TBC) |
| LIFE-02 | Selection respects lifecycle restrictions. | MAND | — |
| LIFE-03 | Deletion respects ownership and authorization. | SPEC | JCRE §11.3; GPCS (TBC) |
| LIFE-04 | Deletion cannot invalidate unrelated apps. | MAND | — |
| LIFE-05 | Handle dependent packages consistently. | SPEC | JCRE §11.3.4.3 |
| LIFE-06 | Replacement cannot silently break verified linkage. | MAND | — |
| LIFE-07 | Upgrade preserves security policy. | MAND | — |
| LIFE-08 | Deleted references cannot resolve to new apps. | MAND | — |
| LIFE-09 | Deleted keys become inaccessible. | MAND | — |
| LIFE-10 | Reused memory does not expose deleted data. | MAND | — |
| LIFE-11 | Protect obsolete persistent copies. | MAND | — |
| LIFE-12 | Lifecycle transitions cannot grant unauthorized privileges. | MAND | — |
| LIFE-13 | Interrupted deletion or upgrade leaves secure recoverable state. | MAND | — |
| LIFE-14 | Identifiers cannot be ambiguously reassigned. | MAND | — |
| LIFE-15 | Production restricts test and manufacturing functions. | MAND | — |
| LIFE-16 | Enforce downgrade restrictions where older versions violate policy. | MAND+POL | — |

Deletion is not secure erasure: consider wear levelling, journals, remapped sectors and backups.

### 14.2 Manufacturing, provisioning and personalisation

| ID | Required behavior | Class | Source |
|---|---|---|---|
| PRV-01 | The RNG is seeded from health-tested hardware entropy before the first key generation; production firmware contains no fixed seeds; any persistent seed is updated before it is used. | MAND | — |
| PRV-02 | Device-unique keys are generated on the device, or injected over an authenticated and confidential channel in a controlled environment; no key is shared across devices or derived from public identifiers alone. | MAND | — |
| PRV-03 | Manufacturing and test credentials, test applets and test commands are removed or disabled before issuance; the transition to the production lifecycle (e.g. GPCS SECURED, OTP fuses, debug lock) is irreversible. | MAND | — |
| PRV-04 | Personalisation uses a secure channel with per-device diversified keys, verifies the integrity of personalisation data and disables personalisation commands afterwards. | MAND | — |
| PRV-05 | Device identity and attestation keys are generated on the device; only the public part and its certificate leave it. | REC | — |
| PRV-06 | Provisioning steps are tear-safe and idempotent: an interrupted step can be resumed or restarted without creating duplicate, partial or reusable credentials. | MAND | — |
| PRV-07 | Provisioning produces an auditable record per device without secret values. | MAND | — |

### 14.3 Secure update and recovery trust

| ID | Required behavior | Class | Source |
|---|---|---|---|
| UPD-01 | Firmware and library images are signed; the signature is verified before installation and at every boot (HW-10, HW-11). | MAND | — |
| UPD-02 | Signing keys can be rotated: the device trusts a set of key slots or key hashes, a rotation is authorised by a currently trusted key, and compromised keys can be revoked irreversibly (e.g. OTP revocation bits). Revocation is tear-safe. | MAND | — |
| UPD-03 | A monotonic security version counter, stored in on-chip OTP or an equivalent tamper-resistant counter, prevents rollback. The update order is defined so that a tear during any step, including the counter increment, leaves a bootable trusted image and never permits rollback below the committed version. | MAND | — |
| UPD-04 | Recovery or bootloader firmware is minimal and immutable or separately signed; entering recovery mode requires authorisation, does not bypass signature checks, and does not expose secrets (keys stay locked or are zeroised according to policy). | MAND | — |
| UPD-05 | Image installation is power-fail safe (A/B images or equivalent); a failed or interrupted update falls back to the previous trusted image. | MAND | — |
| UPD-06 | Persistent applet data is preserved or migrated according to policy; migration code is part of the signed image and a failed migration rolls back. | MAND | — |
| UPD-07 | Development, test and debug images are signed with keys that production devices do not accept. | MAND | — |
| UPD-08 | The cryptographic library is updatable through this mechanism where the product lifetime requires it (CLIB-14). | MAND+COND | — |

## 15. Lessons learned from previous Java Card implementation failures

Published research demonstrates that verified bytecode, signed CAP files and the presence of a firewall are not sufficient evidence of secure implementation.

- [Malicious Code on Java Card Smartcards: Attacks and Countermeasures (2008)](https://doi.org/10.1007/978-3-540-85893-5_1), Wojciech Mostowski and Erik Poll: ill-typed code and defensive runtime mechanisms; require independent memory, type and reference safety.
- [Java Card Virtual Machine Compromising from a Bytecode Verified Applet (2015/2016)](https://doi.org/10.1007/978-3-319-31271-2_5): verifier/linkage-related weaknesses; validate resolved dependencies, executable representations and native execution boundaries.
- [Fuzzing and Overflows in Java Card Smart Cards (2016)](https://www.sstic.org/2016/presentation/fuzzing_and_overflows_in_java_card_smart_cards/): continuous binary-input fuzzing and independent hardware evaluation.

Additional published failures and the lesson each one imposes:

| Publication / incident | Failure | Lesson → requirements |
|---|---|---|
| Barbu, Thiebeauld, Guerin — *Attacks on Java Card 3.0 Combining Fault and Logical Attacks* (CARDIS 2010) | A laser fault turns a rejected `checkcast` into success in verified code | Verified code plus a single fault can produce type confusion → RT-16, INV-23 |
| Bouffard, Iguchi-Cartigny, Lanet — *Combined Software and Hardware Attacks on the Java Card Control Flow* (CARDIS 2011) | Fault redirects control flow into attacker-controlled data | Non-executable data, control-flow integrity → RT-08, HW-02 |
| Hamadouche et al. — *Subverting Byte Code Linker Service to Characterize Java Card API* (SAR-SSI 2012) | Malicious Reference Location entries make the linker write resolved addresses into attacker-chosen places | Relocation entries bound to operand types → CAP-26 |
| Faugeron — *Manipulating the Frame Information with an Underflow Attack* (CARDIS 2013) | `dup_x`-based stack underflow and library-version abuse pass the off-card verifier and expose frame data | Frame-local stack bounds at run time; on-card export resolution → BCV-32, BCV-34, CAP-33 |
| Bouffard et al. — *Accessing Secure Information using Export File Fraudulence* (CRiSIS 2013) | Manipulated export files make verified code link against unexpected tokens | Trust only on-card export information → BCV-34 |
| Laugier, Razafindralambo — *Misuse of Frame Creation to Exploit Stack Underflow Attacks on Java Card* (CARDIS 2015) | Missing countermeasure during frame allocation | Frame-creation checks; CAP-32 |
| Hubbers, Poll — *Transactions and non-atomic API calls in Java Card* | Specification ambiguity and divergent implementation behaviour for non-atomic APIs inside transactions | Documented, tested semantics → TX-21, TX-24 |
| Nohl — *Rooting SIM Cards* (Black Hat USA 2013) | Error responses carrying cryptograms computed with weak DES OTA keys enabled key recovery; then VM weaknesses allowed applet escape | No crypto oracles in error responses, no legacy crypto, defensive VM → GP-08, CLIB-12 |
| Security Explorations — SE-2019-01 Java Card vulnerabilities (2019) | Many memory-safety flaws in the Oracle Java Card 3.1 reference implementation; malformed applets break memory safety and the firewall; reproduced on commercial SIM cards | Reference implementations are not hardened; memory safety must hold even without type safety → Sections 7, 9 |
| Nemec et al. — *The Return of Coppersmith's Attack* (ROCA, ACM CCS 2017) | Structured RSA prime generation in a widely certified library allowed factorisation from the public key | Independent review of key generation; certification is not sufficient → CLIB-03 |
| Jancar et al. — *Minerva: The Curse of ECDSA Nonces* (TCHES 2020) | Nonce-length timing leakage in certified smart-card ECDSA | Constant-time scalar multiplication independent of nonce length → CLIB-06, CLIB-07 |
| Roche — *EUCLEAK* (IACR ePrint 2024/1380, CVE-2024-45678) | Non-constant-time modular inversion in a secure-element crypto library leaked ECDSA keys through EM; present for many years in certified products | Side-channel review of every secret-dependent primitive, including inversion; crypto library updatability → CLIB-06, CLIB-14 |

| Failure class | Required regression coverage |
|---|---|
| Insufficient verification | Malformed bytecode rejection |
| Type confusion | Type and reference integrity |
| Linkage inconsistency | Dependency and ABI validation |
| Transaction rollback errors | Rollback reference integrity |
| Native buffer overflows | Parser and native API bounds |
| Context switching errors | Nested calls and exceptions |
| Static access errors | Export and static visibility |
| Stale references | Deletion and allocation |
| Incomplete clearing | Residual data testing |
| Incomplete recovery | Automated card-tear testing |
| Resource exhaustion | Quota and exhaustion testing |
| Fault-sensitive authorization | Fault-resistance evaluation |
| Secret-dependent computation | Side-channel evaluation |
| Linker / relocation abuse | Malicious Reference Location and export-file tests |
| Stack underflow / frame manipulation | `dup_x`/`swap_x`/invocation boundary tests |
| Fault-induced type confusion | Fault simulation on `checkcast`, firewall and bounds checks |
| Weak key generation | Statistical analysis of generated keys, key-structure fingerprinting |
| Crypto oracles in error responses | Uniform error behaviour tests across status words and timing |
| Transport-layer parsing defects | CCID, T=1 and ISO 14443 fuzzing |

Convert underlying historical failure classes into permanent invariants and regression families. Patching an individual vulnerability does not establish protection against its entire class.

## 16. Java Card application development best practices

### 16.1 Applet development practices

| Area | Recommended practice |
|---|---|
| Packaging | Separate mutually untrusted applications into firewall contexts |
| Object creation | Preallocate commonly used objects at installation where practical |
| Memory | Use transient arrays for temporary sensitive values and working buffers |
| Persistent writes | Minimize writes and account for endurance |
| Transactions | Protect related persistent updates within explicit atomic transactions |
| Transaction scope | Keep short; avoid unnecessary allocations |
| Authentication | Authorize each security-sensitive operation |
| PIN | Use platform facilities with appropriate retry/reset semantics |
| Session state | Store in appropriately transient memory |
| APDU parsing | Validate actual lengths, offsets, flags and sequence |
| Integers | Account for signed types and arithmetic truncation |
| Arrays | Validate boundaries and distinguish atomic/non-atomic operations |
| Keys | Prefer platform key objects over raw key arrays |
| Crypto | Use supported, reviewed implementations |
| Randomness | Use cryptographically suitable platform RNG |
| Cleanup | Explicitly clear temporary key material |
| Sharing | Minimize exposed methods and validate caller |
| Static fields | Avoid exposing sensitive data through exported static state |
| Exceptions | Restore invariants and clear sensitive temporary state |
| Logging | Never expose secrets or raw internal security state |
| Errors | Avoid distinctions that create security oracles |
| Replay | Use authenticated counters or operation IDs where required |
| Power interruption | Make every persistent sensitive operation tear-safe |
| Side channels | Avoid secret-dependent branches/access where relevant |
| Faults | Protect critical security decisions with appropriate countermeasures |
| Lifecycle | Securely invalidate keys and authorization during deletion/update |
| Testing | Test converted CAP, not only Java source |
| Dependencies | Pin and validate API and export-file versions |
| Deployment | Verify final binaries and authenticate application management |
| Portability | Test actual target cards, not only simulators |
| Object allocation timing | Never allocate in `process()`; all `new` and `makeTransient*` calls in the constructor/`install()` |
| APDU length | Use `setIncomingAndReceive()` return value and `getIncomingLength()`; never trust Lc alone; check offset+length before `Util.arrayCopy` |
| Global arrays | Never store references to the APDU buffer or install parameters |
| Selection | Reset session/authentication state in `select()` and `deselect()`; call `pin.reset()` in `deselect()` when authentication must not survive deselection (the platform clears the PIN validated flag only on card reset); consider `MultiSelectable` semantics |
| Fault-resistance APIs | Where supported, assert results of sensitive calls with `SensitiveResult`, use `OwnerPINxWithPredecrement` for PIN checks and integrity-sensitive arrays for critical state |
| Authenticated decryption | With `AEADCipher`, decrypt into a scratch buffer, call `verifyTag()`, and only then use the plaintext; clear the buffer on failure |
| Shareable interfaces | Check `JCSystem.getPreviousContextAID()` on every call, not only in `getShareableInterfaceObject` |
| PIN usage | Use `OwnerPIN` (or platform PIN) — it decrements before comparing; never implement a counter in a persistent field updated after comparison |
| Fault-sensitive flags | Use non-trivial constants (e.g. `0x5AA5` / `0xA55A`) instead of booleans for security states; re-check before critical operations |
| Sensitive comparisons | Use constant-time comparison for MACs and secrets; `Util.arrayCompare` returns early and is not designed for secrets |
| Deletion | Implement `AppletEvent.uninstall()` to clear keys and release shared resources |
| Status words | Use ISO 7816-4 status words consistently; do not leak which check failed where it creates an oracle |
| Array views | Share array views with minimal attributes instead of whole arrays |

### 16.2 Commonly expected behavior of cryptographic smart-card security functions

These are behaviors that relying parties, evaluators and certification schemes usually expect from a cryptographic smart card. Products should state explicitly where they deviate.

| Function | Expected behavior |
|---|---|
| Private keys | Generated on card where possible; never exported in plaintext; usage restricted by key attributes (sign/decrypt/derive) |
| Key attestation | On-card generated keys can be attested by a device or issuer key where the application needs proof of origin |
| PIN verification | Try counter decremented durably before comparison; counter reset only after success; blocked at zero; `63Cx` reports remaining tries where the application protocol requires it; `6983` when blocked |
| PIN unblock | Separate PUK or administrative key with its own try limit; PUK exhaustion is permanent |
| Access conditions | Operations with insufficient security status fail with `6982`; authentication state is cleared on reset, deselect and channel close |
| Signature with user consent | Where required (e.g. qualified signatures), PIN verification is valid for one signature only |
| Secure messaging | Command authenticity checked before execution; response MAC/encryption applied after; sequence counters prevent replay |
| Unknown commands | `6D00` (INS) / `6E00` (CLA) without side effects |
| Error behavior | Identical timing and status for equivalent failures; no internal state disclosed |
| Randomness | `GET CHALLENGE` and internal nonces from the certified DRBG; never repeating after reset |
| Physical attack | Sensors trigger mute or kill; repeated anomalies lead to permanent lock according to policy |
| Lifecycle | Terminated card or application cannot be revived; deleted keys unrecoverable |
| Logging | No secret or PIN value ever appears in any response, log or debug output |

## 17. Security verification and testing strategy

Combine specification-based testing, static analysis, dynamic analysis, fuzzing, formal methods, physical testing and manual review. Pipeline: source verification → binary verification → instrumented execution → on-card verification → physical evaluation → independent review.

### 17.1 Fuzzing strategy

| Target | Approach | Expected outcome |
|---|---|---|
| CAP parser | Coverage-guided and grammar-aware fuzzing | No memory errors |
| Component parser | Structured mutation | Safe validation |
| Verifier | Valid and invalid semantic input generation | Correct decisions |
| Linker | Dependency and compatibility variation | Safe resolution/rejection |
| Interpreter | Instruction and execution-state variation | No unauthorized operations |
| Native APIs | Boundary and type-oriented fuzzing | Safe parameter handling |
| APDU parser | Protocol and length fuzzing | No transport-induced corruption |
| Lifecycle | Stateful sequence fuzzing | Consistent registry |
| Transactions | Stateful operation sequences | Atomicity and recovery |
| Allocator | Allocation/deletion sequences | Memory integrity |
| Firewall | Cross-context sequences | Tenant isolation |
| Crypto API | Parameter and state variation | Correct error handling |
| Reset recovery | Interrupted workflow testing | Secure recovered state |
| USB control endpoint | Malformed setup packets, oversized `wLength`, unexpected request sequences | No overread, no state corruption |
| CCID bulk messages | Header-field mutation (`dwLength`, `bSlot`, `bSeq`, type), truncated and oversized messages, ABORT races, power-off mid-command | Correct slot errors, no buffer overflow, reset semantics hold |
| T=1 / ISO 14443-4 | Block-level grammar fuzzing (PCB, LEN, EDC, chaining, S-blocks, WTX) | Bounded reassembly, no stale retransmission |
| Secure channel | Malformed INITIALIZE UPDATE / EXTERNAL AUTHENTICATE, MAC/encryption mutation, replay | No oracle, counters not rolled back |
| Crypto library | Negative test vectors (e.g. Wycheproof), invalid points, malformed keys and padding | Correct rejection, uniform errors |

Maintain valid seed corpora, structured generators, native coverage feedback, memory safety instrumentation, state/ownership assertions, minimization, deterministic replay, failure deduplication, permanent regression tests, time and memory limits, isolated test devices and synthetic secrets. Crash-free fuzzing is insufficient: detect silent confidentiality, integrity and atomicity violations.

### 17.2 Security oracles

| Oracle | Detection objective |
|---|---|
| Native memory safety | Out-of-bounds access and invalid reference use |
| Victim confidentiality | Unexpected disclosure of synthetic victim data |
| Victim integrity | Unauthorized changes to victim objects |
| Object graph | Dangling, invalid or incorrectly typed references |
| Firewall | Incorrect context or ownership |
| Execution | Unauthorized executable region access |
| Transactions | Invalid intermediate persistent state |
| Resource accounting | Unreleased or incorrectly assigned allocations |
| Lifecycle | Inconsistent or unauthorized registry |
| Crypto state | Incorrect initialization or authorization |
| Recovery | Unsafe state following reset |
| Differential semantics | Unexpected divergence between implementations |

Expose these properties through privileged test instrumentation absent from production firmware.

### 17.3 Static analysis

Review memory safety, pointer lifetime, integer/address arithmetic, untrusted dataflow, indirect calls and dispatch tables, ownership, initialization, error paths, interrupt-related inconsistencies, persistent writes/recovery, secret-dependent crypto operations and build configuration. Tools: Clang Static Analyzer, CodeQL, Coverity, Frama-C, CBMC. Analyze production-equivalent settings as well as development builds.

### 17.4 Dynamic analysis

Use AddressSanitizer, UndefinedBehaviorSanitizer, MemorySanitizer, Valgrind (where supported), coverage instrumentation, runtime security assertions, protected allocation instrumentation and persistent-memory emulation. Host tests do not establish hardware equivalence.

### 17.5 Differential testing

Compare the target against Oracle Java Card Development Kit Simulator, jCardSim, reference cards implementing the same version and previous target firmware. Compare verification, APIs, exceptions, persistent state, lifecycle, transactions and firewall decisions. Differences are investigation triggers, not automatically vulnerabilities; optional features and implementation-defined behavior differ.

### 17.6 Card-tear and power interruption testing

Use authorized lab hardware, synthetic assets, programmable reader/power interruption, automated APDU harness and state validation.

1. Establish a known valid initial state.
2. Execute a defined security-sensitive operation.
3. Interrupt execution at a controlled or randomized point.
4. Restore power.
5. Validate persistent state and transient clearing.
6. Verify authorization and memory ownership.
7. Repeat with interruptions during recovery.
8. Compare against formally permitted recovered states.

Cover installation, deletion, allocation, transactions, PINs, key management and recovery. Simulate interruption at every abstract write boundary in an instrumented persistent-memory backend, then test actual devices.

### 17.7 Single-failure containment testing

In isolated instrumented builds, simulate failure of one mechanism and verify independent containment. Never introduce disableable production security mechanisms.

| Simulated failure | Required result |
|---|---|
| Verification check ineffective | Runtime safety remains intact |
| Primary type validation ineffective | Independent memory safety remains intact |
| Firewall decision incorrect | Independent tenant isolation contains violation |
| Object metadata corrupted | Allocation integrity rejects access |
| Primary execution boundary check ineffective | Native execution remains protected |
| Transaction record corrupted | Recovery rejects unsafe state |
| Primary sensitive-buffer clearing ineffective | Subsequent exposure prevented |
| Resource accounting failure | Physical allocation boundaries remain enforced |

### 17.8 Fault-injection simulation

Before laboratory fault injection, simulate instruction skips, register/memory bit flips and corrupted branch conditions on the firmware in an emulator (e.g. QEMU- or Unicorn-based harness) at every security check, firewall decision, PIN comparison, signature verification and bounds check. Every simulated single fault must either have no security effect or be detected (INV-23). Confirm results on hardware with EM, laser and voltage/clock glitching under an authorised lab programme.

### 17.9 Mutation testing of security checks

Remove or invert each security-relevant check in an instrumented build, one at a time, and run the acceptance suite. Every surviving mutant must be classified:

| Classification | Meaning | Action |
|---|---|---|
| Test gap | No test exercises the condition the check guards | Add a test that fails on the mutant |
| Contained by an independent layer | The attack is still stopped, by another mechanism | Expected when defence in depth works. Record the containing mechanism in the inventory (Section 22.4) and add a **layer-attribution oracle** (instrumentation reporting which layer rejected) so the primary check is still tested directly |
| Equivalent or dead check | The mutant cannot change behaviour | Remove the check or document why it is kept (e.g. fault redundancy) |

The release metric is the share of mutants that are killed or attributed with evidence (Section 25.1), not the raw kill rate: a low raw kill rate can indicate successful defence in depth rather than weak testing.

### 17.10 Side-channel test strategy

Use leakage assessment (e.g. TVLA-style fixed-vs-random t-tests per ISO/IEC 17825) for every secret-dependent primitive and for PIN/MAC comparison, followed by attack-based evaluation by an accredited lab for the claimed attack potential. Include timing measurement at APDU level for remote timing channels.

## 18. Formal verification

| Component | Property to prove |
|---|---|
| Firewall | Unauthorized cross-context access impossible |
| Object manager | References identify live authorized objects |
| Allocator | Live allocations do not overlap |
| Verifier | Accepted code satisfies modeled type/execution constraints |
| Interpreter | Instructions preserve VM invariants |
| Context stack | Switches and returns preserve authorization |
| Transaction manager | Recovery yields authorized consistent state |
| Installer | Only validated applications become executable |
| Registry | Lifecycle transitions preserve ownership |
| Crypto API | Secret access follows authorization |

Example properties:

- Ownership: `Access(c,o) => Owner(o)=c OR AuthorizedShare(c,o)`; authorization must include specification-defined exceptions and privileged JCRE operations.
- Allocation non-overlap: distinct live allocations must not overlap unless intentionally shared/aliased.
- Executable integrity: `Executable(p) => Validated(p) AND Authorized(p)`.
- Reference integrity: `Dereference(r) => Live(r) AND ValidBounds(r)`.
- Confidentiality: states differing only in another tenant's private data should produce indistinguishable unauthorized-app observations, except explicitly permitted flows and documented shared-resource leakage.
- Recovery integrity: `Recover(Recover(S)) = Recover(S)` at the completed security-relevant logical state level.

Tools: TLA+/TLC for state machines; Alloy for ownership/access relationships; CBMC for bounded native verification; Frama-C/ACSL for contracts; KeY for supported Java/Java Card-style application logic; Why3 for deductive proofs; Rocq/Coq or Isabelle for mathematical proofs; SMT solvers for arithmetic, bounds and state constraints. Proofs establish properties only within their models and assumptions; hardware, compiler and physical behavior require additional evidence.

## 19. Large language model-assisted security analysis

### 19.1 Use cases

LLMs supplement review; they are not verification authorities. Use for requirements traceability, trust boundaries, security check inventory, missing checks, native API consistency, exceptional cleanup, transactions, ownership, vulnerability variants, test design, patch review and specification/implementation discrepancies.

### 19.2 Inputs, validation and confidentiality

Provide the relevant specification excerpt, requirement IDs, source, call graph and memory ownership model. Require every finding to cite file and line ranges, and reject findings that cannot be located in the supplied code. Independently validate findings by review, static/dynamic analysis or formal reasoning. Use approved environments; do not upload production secrets or proprietary firmware to unauthorized services.

### 19.3 Example review prompt

> Review the supplied JCVM implementation against INV-01–24, MEM-01–24 and applicable runtime validation requirements. Treat CAP contents, bytecode, installation parameters and application-controlled references as untrusted. For each sensitive access identify address/offset/length origins, reference validity and type checks, allocation bounds, ownership/context checks, independent memory protection, whether validation precedes access, exceptional paths and integer conversion. For each potential finding provide requirement ID, file/function/location, preconditions, potentially violated invariant, CIA impact, proposed defensive remediation and regression test, confidence and missing evidence. Do not assume verified or authenticated CAP files are safe; do not classify findings as confirmed without evidence.

### 19.4 Additional review prompts

> **Transport layers.** Review the supplied USB/CCID (or T=1 / ISO 14443) handler against CCID-01…CCID-16 (T1-xx, CL-xx). Trace every attacker-controlled header field (`dwLength`, `bSlot`, `bSeq`, `wLevelParameter`, LEN, PCB, `wLength`) to every memory copy, index and state transition. Report any copy whose length is not bounded by both the received byte count and the destination size, any state not reset by IccPowerOff/ABORT/RESYNCH, and any vendor or escape command reachable without authentication.

> **Cryptographic library.** Review the supplied implementation of <algorithm> against CLIB-01…CLIB-15 and CRY-xx. Identify secret-dependent branches, memory indexes and loop bounds (including in modular inversion and nonce handling), missing input validation (point validation, key length, padding), error paths that differ observably, and buffers not zeroised on every exit path.

> **Variant analysis.** Given the confirmed defect <description and patch>, find all other locations in the code base with the same root cause pattern, and propose a regression test for each.

> **Malicious CAP design.** Given requirement <ID> and the verifier and interpreter source, propose malformed or verified-but-hostile CAP constructions that would violate it if the corresponding check were missing; output them as test specifications for TOOL-01/TOOL-02.

## 20. Recommended testing tools and infrastructure

### 20.1 Existing tools

| Tool | Purpose | Resource |
|---|---|---|
| Oracle Java Card Development Kit | CAP conversion, verification | [Oracle](https://www.oracle.com/java/technologies/javacard-downloads.html) |
| Oracle Simulator | Reference execution | [Documentation](https://docs.oracle.com/en/java/javacard/3.2/) |
| jCardSim | Independent simulator | [GitHub](https://github.com/licel/jcardsim) |
| GlobalPlatformPro | Card management | [GitHub](https://github.com/martinpaljak/GlobalPlatformPro) |
| JCAlgTest | Crypto API capability/performance | [GitHub](https://github.com/crocs-muni/JCAlgTest) |
| SCRUTINY | Secure hardware profiling | [GitHub](https://github.com/crocs-muni/scrutiny) |
| AFL++ | Native fuzzing | [GitHub](https://github.com/AFLplusplus/AFLplusplus) |
| libFuzzer | In-process fuzzing | [LLVM](https://llvm.org/docs/LibFuzzer.html) |
| Hypothesis | Property-based tests | [Website](https://hypothesis.works/) |
| pyscard | Card communications | [GitHub](https://github.com/LudovicRousseau/pyscard) |
| CodeQL | Static analysis | [Documentation](https://codeql.github.com/) |
| CBMC | Bounded model checking | [GitHub](https://github.com/diffblue/cbmc) |
| Frama-C | Native verification | [Website](https://frama-c.com/) |
| KeY | Deductive verification | [Website](https://www.key-project.org/) |
| TLA+ | State-machine verification | [Website](https://lamport.azurewebsites.net/tla/tla.html) |
| ChipWhisperer | Laboratory physical evaluation | [Documentation](https://chipwhisperer.readthedocs.io/) |
| Ghidra | Authorized firmware analysis | [GitHub](https://github.com/NationalSecurityAgency/ghidra) |
| Project Wycheproof | Negative and edge-case crypto test vectors | [GitHub](https://github.com/C2SP/wycheproof) |
| pyusb / libusb | Raw USB control and bulk transfers for CCID fuzzing harnesses | [GitHub](https://github.com/pyusb/pyusb) |
| Wireshark (usbmon / USBPcap) | Capture and decode of USB and CCID traffic | [Website](https://www.wireshark.org/) |
| Proxmark3 | ISO 14443 frame-level testing and fuzzing | [GitHub](https://github.com/RfidResearchGroup/proxmark3) |
| Unicorn / QEMU | Firmware emulation for fuzzing and fault simulation | [Unicorn](https://www.unicorn-engine.org/) |

JCAlgTest and SCRUTINY characterize cryptographic capabilities; neither replaces dedicated VM isolation or verification tests.

### 20.2 Custom tools

| ID | Tool | Priority |
|---|---|---|
| TOOL-01 | Structured CAP generator and mutator | Critical |
| TOOL-02 | Bytecode verification test generator | Critical |
| TOOL-03 | CAP dependency and linkage consistency tester | Critical |
| TOOL-04 | Instrumented JCVM | Critical |
| TOOL-05 | Multi-context firewall test applications | Critical |
| TOOL-06 | Memory ownership and object graph validator | Critical |
| TOOL-07 | Persistent-memory interruption simulator | Critical |
| TOOL-08 | Automated physical card-tear bench | Critical |
| TOOL-09 | Transaction consistency oracle | Critical |
| TOOL-10 | Stateful APDU fuzzer | High |
| TOOL-11 | Resource exhaustion suite | High |
| TOOL-12 | Secure deletion and residual-data tester | High |
| TOOL-13 | Single-failure containment framework | High |
| TOOL-14 | Differential execution framework | High |
| TOOL-15 | Specification-to-source traceability analyzer | High |
| TOOL-16 | Security regression dashboard | High |
| TOOL-17 | LLM-assisted source review pipeline | Medium |
| TOOL-18 | Firmware capability and behavior fingerprinting | Medium |
| TOOL-19 | USB/CCID transport fuzzer (control + bulk, ABORT and power-off races) | Critical |
| TOOL-20 | T=1 and ISO 14443-4 block-level fuzzer | High |
| TOOL-21 | Fault-injection simulator on emulated firmware | High |
| TOOL-22 | Security-check mutation testing harness | High |
| TOOL-23 | Crypto library negative-vector and differential harness | High |

## 21. Security acceptance test catalogue

Expand each family into positive, negative, boundary, stateful and regression cases.

| ID | Test family | Priority | Status |
|---|---|---|---|
| AT-01 | CAP structural validation | Critical | Not tested |
| AT-02 | Bytecode verification correctness | Critical | Not tested |
| AT-03 | Linkage and dependency integrity | Critical | Not tested |
| AT-04 | Runtime type safety | Critical | Not tested |
| AT-05 | Runtime array and object bounds | Critical | Not tested |
| AT-06 | Reference validity and lifetime | Critical | Not tested |
| AT-07 | Cross-context confidentiality | Critical | Not tested |
| AT-08 | Cross-context integrity | Critical | Not tested |
| AT-09 | Context switching and exception handling | Critical | Not tested |
| AT-10 | Shareable interface authorization | Critical | Not tested |
| AT-11 | Native API memory safety | Critical | Not tested |
| AT-12 | Executable memory protection | Critical | Not tested |
| AT-13 | Transient clearing on reset | Critical | Not tested |
| AT-14 | Transient clearing on deselection | Critical | Not tested |
| AT-15 | Memory reuse confidentiality | Critical | Not tested |
| AT-16 | Transaction commit and rollback | Critical | Not tested |
| AT-17 | Object lifetime during rollback | Critical | Not tested |
| AT-18 | Power interruption and recovery | Critical | Not tested |
| AT-19 | Interrupted installation and deletion | Critical | Not tested |
| AT-20 | Cryptographic key isolation | Critical | Not tested |
| AT-21 | Authentication and PIN counter integrity | Critical | Not tested |
| AT-22 | Secure channel and APDU isolation | Critical | Not tested |
| AT-23 | Hardware memory isolation | Critical | Not tested |
| AT-24 | Independent single-failure containment | Critical | Not tested |
| AT-25 | Application upgrade and dependency safety | High | Not tested |
| AT-26 | Persistent storage exhaustion | High | Not tested |
| AT-27 | Transient storage exhaustion | High | Not tested |
| AT-28 | Stack exhaustion and execution limits | High | Not tested |
| AT-29 | Transaction capacity exhaustion | High | Not tested |
| AT-30 | Persistent storage endurance | High | Not tested |
| AT-31 | Garbage collection and reclamation | High | Not tested |
| AT-32 | Logical channel isolation | High | Not tested |
| AT-33 | Secure deletion | High | Not tested |
| AT-34 | Side-channel resistance | Critical | Not tested |
| AT-35 | Physical fault resistance | Critical | Not tested |
| AT-36 | Production debug interface protection | Critical | Not tested |
| AT-37 | Secure boot and firmware update | Critical | Not tested |
| AT-38 | Repeated reset and recovery | High | Not tested |
| AT-39 | Historical vulnerability regression | Critical | Not tested |
| AT-40 | Production build security equivalence | Critical | Not tested |
| AT-41 | USB control endpoint and descriptor robustness | Critical | Not tested |
| AT-42 | CCID message parsing, ABORT and IccPowerOff reset semantics | Critical | Not tested |
| AT-43 | T=1 / PPS / ATR protocol robustness | Critical | Not tested |
| AT-44 | ISO 14443 activation, chaining and field-loss behavior | Critical | Not tested |
| AT-45 | Multi-interface session isolation | High | Not tested |
| AT-46 | PIN anti-tearing (decrement before compare under tear) | Critical | Not tested |
| AT-47 | GlobalPlatform card management and secure channel robustness | Critical | Not tested |
| AT-48 | Crypto library negative vectors, point validation and padding-oracle resistance | Critical | Not tested |
| AT-49 | Key generation quality and structure analysis | Critical | Not tested |
| AT-50 | Linker relocation and export-file manipulation | Critical | Not tested |
| AT-51 | Single-fault simulation on security checks | High | Not tested |
| AT-52 | Combined attack level CMB-0…CMB-2 as claimed (Section 2.5) | Critical | Not tested |
| AT-53 | Shared-resource leakage between contexts (Section 13.2) | High | Not tested |
| AT-54 | Interrupt, DMA and asynchronous-event safety (Section 9.5) | High | Not tested |
| AT-55 | SensitiveResult, PIN pre-decrement and sensitive arrays (Section 11.6) | High | Not tested |
| AT-56 | Memory integrity and encryption claims (Section 8.7) | Critical | Not tested |
| AT-57 | Security-reaction abuse and wear (Section 13.3) | High | Not tested |
| AT-58 | Provisioning and production lifecycle transition (Section 14.2) | Critical | Not tested |
| AT-59 | Update, rollback, key rotation and recovery under tear (Section 14.3) | Critical | Not tested |
| AT-60 | Reset, power-loss and deactivation event semantics (Section 8.6) | Critical | Not tested |
| AT-61 | Load file / instance / registry independent recovery (Section 5.3) | Critical | Not tested |
| AT-62 | AEAD plaintext release and PIN administrative transaction semantics (CRY-15, TX-25, TX-30) | High | Not tested |

## 22. Security requirements traceability

### 22.1 Requirement record

Every requirement needs implementation evidence and verification methods. Example record:

| Attribute | Example |
|---|---|
| Requirement | MEM-06: prevention of stale reference access |
| Classification | MAND |
| Priority | Critical |
| Assets | A-01, A-05, A-06, A-11 |
| Threats | T-02, T-03, T-05, T-06 |
| Invariants | INV-04, INV-05 |
| Components | Object manager, allocator, transaction manager |
| Implementation evidence | Source functions and architecture description |
| Verification | Static, formal and dynamic analysis |
| Acceptance tests | AT-06, AT-17 |
| Pass criterion | No obsolete reference resolves to unauthorized live object |
| Status | Not assessed |
| Owner | Assigned implementation team |
| Residual risk | To evaluate |

### 22.2 Threat → invariant → requirement → test map

| Threat | Invariant | Requirements | Tests |
|---|---|---|---|
| Malicious CAP provider | INV-09, INV-18 | CAP, LOAD, BCV | AT-01–03 |
| Malicious co-resident applet | INV-01, INV-02 | FW, SHR, MEM | AT-07–10 |
| Invalid references | INV-04, INV-05 | MEM, RT, API | AT-04–06 |
| Native execution | INV-03, INV-06 | RT, HW | AT-11–12 |
| Power interruption | INV-10 | TX, TRM, LIFE | AT-13–19 |
| Secret extraction | INV-01, INV-11, INV-13 | MEM, CRY | AT-15, AT-20 |
| Exhaustion | INV-17 | RES | AT-26–30 |
| Failed security mechanism | INV-14, INV-15 | HW, MEM, RT | AT-23–24 |
| Physical attacker | INV-12, INV-13 | HW, CRY | AT-34–35 |
| Unsafe deletion | INV-16 | LIFE, MEM | AT-19, AT-33 |
| Malicious host / transport | INV-09, INV-21, INV-24 | CCID, T1, CL, MIF, APDU | AT-22, AT-41–45 |
| PIN tearing | INV-10, INV-22 | TX, CRY | AT-21, AT-46 |
| Card management abuse | INV-12, INV-18 | GP, LOAD, LIFE | AT-47 |
| Crypto implementation weakness | INV-13 | CLIB, CRY | AT-34, AT-48–49 |
| Linker abuse | INV-06, INV-18 | CAP, BCV | AT-03, AT-50 |
| Single physical fault | INV-14, INV-23 | RT, HW, FLT | AT-35, AT-51, AT-55 |
| Combined attacks | INV-14, INV-23 | all (per claimed CMB level) | AT-52 |
| Cross-tenant inference | INV-01, INV-13 | COV, CLIB | AT-53 |
| Asynchronous events | INV-05, INV-12 | ASY, HW | AT-54 |
| External memory tampering | INV-08, INV-10 | MIE, NVM | AT-56 |
| Reaction abuse | INV-17 | SRX, RES | AT-57 |
| Supply chain and provisioning | INV-13, INV-19 | PRV, GP | AT-58 |
| Firmware rollback / malicious update | INV-03, INV-19 | UPD, HW | AT-59 |
| Session-boundary confusion | INV-24 | TRM, CCID, CL, T1 | AT-60 |

### 22.3 Normative source map

Every requirement classified SPEC carries a source in its `Source` column. The table below summarises the main sources; section numbers refer to JCRE v3.1 and must be confirmed against the 3.2 edition before certification use. Entries marked TBC need a clause-level citation from the specification owner.

| Topic | Normative source | Requirements |
|---|---|---|
| Power loss and card reset | JCRE §3.6 | FW-22, TX-04, TRM-02, Section 8.6 |
| Concurrent interfaces | JCRE §3.6.1, §4.1 | CL-04, MIF-02, Section 8.6 |
| Applet install, select, process, deselect | JCRE §3.1–§3.5 | LOAD-05, LOAD-11, LOAD-12, TX-23, INST-02 |
| Logical channels and selection | JCRE §4 | FW-21, APDU-05, APDU-06 |
| Transient objects and clearing events | JCRE §5.1.1, §5.1.2 | TRM-01…TRM-07, TX-05 |
| Temporary objects, global arrays | JCRE §5.2, §6.2.2.1 | FW-28, SHR-08, APDU-09 |
| Array views | JCRE §5.3, §6.2.2.2 | FW-26 |
| Firewall, contexts, ownership, access | JCRE §6.1–§6.1.5 | FW-01…FW-04, FW-09, FW-15…FW-18, FW-25 |
| Static fields | JCRE §6.1.6 | SHR-10, Section 7.1 |
| Entry points, shareable interfaces, previous context | JCRE §6.2.1, §6.2.4–§6.2.7 | SHR-01…SHR-04, SHR-07, FW-29 |
| Class and object access behaviour | JCRE §6.2.8 | FW-02…FW-04, SHR-03, Section 7.1 |
| Atomicity, transactions, abort, commit capacity | JCRE §7.1–§7.9 | TX-01…TX-07, TX-24, TX-26, TX-27 |
| APDU handling and consistency | JCRE §9.4, §9.4.5; JCAPI `APDU` | APDU-01…APDU-04, APDU-22, APDU-24 |
| SensitiveResult | JCRE §9.7; JCAPI `SensitiveResult` | FLT-01…FLT-03 |
| Resource failures, security violations | JCRE §10.1, §10.2 | TRM-17, RT-15 |
| Installer and deletion manager | JCRE §11.1–§11.3 | LOAD-*, LIFE-03, LIFE-05, INST-05 |
| PIN semantics | JCAPI `PIN`, `OwnerPIN`, `OwnerPINx`, `OwnerPINxWithPredecrement` | TX-22, TX-25, TX-30, FLT-04, Section 8.2 |
| Authenticated encryption | JCAPI `AEADCipher` | CRY-15 |
| Atomic and non-atomic array utilities | JCAPI `Util` | TX-21, TX-24 |
| CAP file format | JCVM ch. 6 (TBC clause) | CAP-* (format definitions; on-card checks are MAND) |
| Instruction set and verification constraints | JCVM ch. 7 (TBC clause) | BCV-*, Section 7.1 (constraints; on-card enforcement is MAND) |
| Card and application lifecycle, Security Domains, DAP, PUT KEY | GPCS (TBC clause) | GP-*, LOAD-01, LOAD-02, LIFE-01, INST-07 |
| Secure channels | GPCS SCP03 amendment (TBC clause) | APDU-13, APDU-14, GP-02 |
| Transmission protocols | ISO/IEC 7816-3, ISO/IEC 14443-4 | T1-*, CL-* |
| USB CCID messages | CCID Rev 1.1 | CCID-* |

### 22.4 Security mechanism inventory

Maintain an inventory of every security mechanism — not just requirements — so that independence claims (Section 9) and mutation-testing results (Section 17.9) can be checked. Each entry records what the mechanism depends on, so that two mechanisms sharing the same corrupted input are not counted as independent.

| Field | Content |
|---|---|
| MECH-ID | Unique identifier |
| Mechanism | Short description and code location |
| Protects | Invariants and requirements |
| Depends on | Data and other mechanisms it trusts (e.g. object header, context register, MPU configuration) |
| Independent fallback | MECH-ID(s) that contain a failure of this mechanism, with the shared dependencies listed explicitly |
| Fault hardening | Redundancy or detection against single faults (CMB-2) |
| Tests | AT/unit tests that exercise it directly, plus layer-attribution oracle |
| Mutation result | Killed / attributed to MECH-x / equivalent |
| Status | Implemented / partial / planned |

Initial entries (to be completed for the target):

| MECH-ID | Mechanism | Protects | Depends on | Independent fallback |
|---|---|---|---|---|
| MECH-01 | CAP structural validation (Tier S) | INV-09, INV-18 | Received CAP bytes only | MECH-03, MECH-05 |
| MECH-02 | Load-time type verification (Tier T, Options A/C) | INV-04, INV-05 | Validated CAP, on-card export data | MECH-03 |
| MECH-03 | Typed operand stack and locals | INV-04 | Interpreter type tags | MECH-05, MECH-06 |
| MECH-04 | Firewall ownership check | INV-01, INV-02 | Object header owner field, active context | MECH-06 |
| MECH-05 | Per-object bounds check | INV-05 | Object header length field | MECH-06 (cross-tenant only) |
| MECH-06 | Per-context heap segment / MPU region check | INV-01, INV-02 | Allocation table or MPU registers — not object headers | None for intra-context overflow (documented) |
| MECH-07 | Object header redundancy | INV-04, INV-08 | Redundant copy | MECH-06 |
| MECH-08 | Context stack protection and restoration | INV-12 | Protected RAM | MECH-06 |
| MECH-09 | Bytecode control-flow and `ret` provenance checks | INV-07 | Method bounds, return-address tags | MECH-10 |
| MECH-10 | Non-executable data, native CFI | INV-03, INV-06 | Hardware | None for code reuse (documented) |
| MECH-11 | Transaction journal integrity | INV-10 | Journal checksums/markers | MECH-12 |
| MECH-12 | Recovery validation | INV-10, INV-20 | Allocation table, journal | — |
| MECH-13 | Clearing on allocation and release | INV-11 | Allocator | MECH-14 |
| MECH-14 | Reset-time transient clearing | INV-11, INV-24 | Reset sequence | — |
| MECH-15 | Redundant evaluation of critical decisions | INV-23 | Duplicated computation | MECH-16 |
| MECH-16 | Security-reaction counters | INV-17 | NVM counters | — |
| MECH-17 | Native API argument validation | INV-05, INV-09 | Caller-supplied parameters only | MECH-06 |
| MECH-18 | Transport parser bounds (CCID, T=1, APDU) | INV-21 | Received bytes only | MECH-06 (if transport buffers are in a separate region) |

## 23. Secure implementation development practices

| ID | Requirement | Class | Source |
|---|---|---|---|
| DEV-01 | Maintain explicit architecture and trust boundaries. | PROC | — |
| DEV-02 | Minimize TCB. | PROC | — |
| DEV-03 | Use memory-safe implementation techniques where feasible. | REC | — |
| DEV-04 | Adopt applicable MISRA C, CERT C or equivalent rules. | PROC | MISRA C / CERT C |
| DEV-05 | Require independent review of security-critical changes. | PROC | — |
| DEV-06 | Document preconditions and postconditions. | PROC | — |
| DEV-07 | Centralize policy while retaining independent enforcement. | PROC | — |
| DEV-08 | Avoid unsafe implicit assumptions about verified input. | PROC | — |
| DEV-09 | Maintain reproducible builds. | PROC | — |
| DEV-10 | Pin and validate dependencies and toolchain. | PROC | — |
| DEV-11 | Protect firmware signing and release credentials. | PROC | — |
| DEV-12 | Review compiler optimization effects on security code. | PROC | — |
| DEV-13 | Verify production builds retain security checks. | PROC | — |
| DEV-14 | Separate production and diagnostic builds. | PROC | — |
| DEV-15 | Maintain continuous fuzzing and regression testing. | PROC | — |
| DEV-16 | Investigate every invariant violation. | PROC | — |
| DEV-17 | Maintain vulnerability reporting/remediation process. | PROC | — |
| DEV-18 | Perform variant analysis after confirmed defects. | PROC | — |
| DEV-19 | Maintain firmware and update traceability. | PROC | — |
| DEV-20 | Require independent security approval for release. | PROC | — |
| DEV-21 | Document unsupported features and environmental assumptions. | PROC | — |
| DEV-22 | Treat security coverage gaps as explicit residual risks. | PROC | — |

## 24. Implementation and evaluation roadmap

| Phase | Work | Deliverable |
|---|---|---|
| 1 | Assets, attackers, invariants, specifications, hardware assumptions | Security architecture and threat model |
| 2 | Parser, verifier, interpreter, firewall, memory, APIs, crypto library, transport (USB/CCID, T=1, ISO 14443) and transaction review | Traceability and initial findings |
| 3 | Instrumented VM, CAP/APDU/CCID/T=1 fuzzers, victim applets, NVM emulator and fault simulator | Automated test environment |
| 4 | Malformed inputs, runtime checks, isolation, lifetime and quotas | Logical attack-resistance report |
| 5 | Transactions, tear, allocation and lifecycle recovery | Recovery report |
| 6 | Physical isolation, side channels, fault resistance, independent barriers | Hardware and defense-in-depth assessment |
| 7 | Residual risks, proof evidence, coverage, production equivalence | Independent acceptance report |
| 8 | Regression, vulnerability monitoring, fuzzing and release assessment | Continuous assurance process |

## 25. Release security acceptance criteria

### 25.1 Quantitative acceptance criteria

The values below are the baseline for this document. A product may tighten them; loosening any value requires an approved residual-risk record. Values marked *(POL)* are set per product and must be filled in before the first release gate.

| Area | Criterion | Baseline value |
|---|---|---|
| Parser coverage | Line / branch coverage of CAP, CCID, APDU, T=1, ISO 14443 and secure-channel parsers by the fuzzing corpus plus tests | ≥ 95 % lines and ≥ 90 % branches; every uncovered branch justified |
| Security-check coverage | Each check in the mechanism inventory exercised by at least one positive and one negative test | 100 % |
| Interpreter negative tests | Each opcode × each applicable failure condition of Section 7.1 | 100 % |
| Mutation testing | Security-check mutants killed or attributed to a documented independent mechanism (Section 17.9) | 100 % for Critical mechanisms; ≥ 95 % overall; 0 unexplained survivors |
| Fuzzing budget | Per pre-authentication parser, per release | ≥ 500 CPU-hours, and no new coverage in the final 24 hours |
| Fuzzing budget | Per other target (interpreter, native APIs, crypto, lifecycle) | ≥ 200 CPU-hours |
| Fuzzing findings | Open crashes, sanitizer reports or invariant-oracle violations | 0 |
| Emulated tears | Interruption at every persistent write/erase boundary of every operation in Section 10.3, plus a second interruption at every boundary of recovery | 100 % of boundaries; 0 violations |
| Physical tears | Randomised power cuts per critical operation class (transaction, PIN, install, delete, key generation, GP key update) | ≥ 10,000 per class; 0 violations |
| Fault model (CMB-2) | Single fault = one instruction skip, or one register/word set to 0x00…0, 0xFF…F or a random value, or one bit flip, once per execution of a security-critical sequence | 100 % of simulated single faults at security-critical sites detected or without security effect |
| Leakage assessment | Fixed-vs-random Welch t-test (ISO/IEC 17825 style), first order, for each secret-dependent primitive and PIN/MAC comparison | \|t\| < 4.5 with the trace count defined by the claimed attack potential *(POL; e.g. ≥ 100,000 traces for a basic claim)* |
| Remote timing | APDU-level timing for PIN, MAC, signature, decryption and key-agreement operations across secret classes | No statistically significant difference (\|t\| < 4.5) with ≥ 10,000 measurements per class |
| Crypto vectors | Applicable Project Wycheproof and known-answer vectors | 100 % pass |
| Static analysis | High-severity findings | 0 open; every suppression reviewed |
| Persistent memory quota | Maximum NVM per context | *(POL)* |
| Transient memory quota | Maximum CLEAR_ON_RESET and CLEAR_ON_DESELECT RAM per context | *(POL)* |
| Execution limits | Maximum operand-stack depth, frame depth, cross-context call depth | *(POL)*; exceeding them raises the specified exception without corrupting state |
| Commit capacity | Guaranteed commit capacity per transaction | *(POL)*; exhaustion handled per TX-27 |
| Execution time | Maximum APDU processing time before watchdog/time-extension policy applies | *(POL)* |
| NVM endurance | Maximum persistent writes per APDU and per power session caused by platform code (including security counters) | *(POL)*; must keep the device within rated endurance over its declared lifetime |

### 25.2 Release checklist

- [ ] All critical requirements have implementation evidence.
- [ ] All critical acceptance test families pass.
- [ ] No unresolved critical/high-severity vulnerabilities remain.
- [ ] No unauthorized cross-context read or write demonstrated.
- [ ] Malformed CAP cannot cause unauthorized execution.
- [ ] No unresolved native memory safety defects remain.
- [ ] Transaction and power interruption invariants pass.
- [ ] Reference lifetime and allocation integrity verified.
- [ ] Required transient clearing verified.
- [ ] Defense-in-depth claims independently supported.
- [ ] Production builds retain required mechanisms.
- [ ] Cryptographic and physical security objectives evaluated.
- [ ] Historical vulnerability regression tests pass.
- [ ] All pre-authentication parsers (USB, CCID, T=1, ISO 14443, APDU) fuzzed for the agreed campaign duration with no open findings.
- [ ] Every event in Section 8.6 verified to have its documented effect on transient, transaction, selection and authentication state.
- [ ] All quantitative criteria of Section 25.1 met, and every *(POL)* value filled in.
- [ ] Claimed combined-attack level (Section 2.5) declared and supported by AT-52.
- [ ] Mechanism inventory (Section 22.4) complete, with independence claims checked against shared dependencies.
- [ ] Every SPEC requirement has a confirmed clause-level source (no open TBC).
- [ ] No vendor/escape/debug command reachable in production without authentication.
- [ ] No default or test keys in production configuration.
- [ ] Crypto library passes negative test vectors and side-channel leakage assessment.
- [ ] Residual risks documented and explicitly approved.
- [ ] Independent security review completed.

Passing the gates establishes a minimum evidence-supported assurance level, not proof of absence of all vulnerabilities.

## 26. Primary references

### Oracle specifications

- [Java Card Runtime Environment Specification 3.2](https://docs.oracle.com/en/java/javacard/3.2/jc-re-spec/F74157_03.pdf): firewall, lifecycle, persistence and transactions.
- [Java Card Virtual Machine Specification and documentation](https://docs.oracle.com/en/java/javacard/3.2/): CAP format, instructions, linking and verification.
- [Java Card API Specification](https://docs.oracle.com/en/java/javacard/3.2/jcapi/api_classic/index.html).
- [JCSystem API](https://docs.oracle.com/en/java/javacard/3.2/jcapi/api_classic/javacard/framework/JCSystem.html).
- [Java Card verification and deployment model](https://blogs.oracle.com/java/unique-java-card-verification-and-deployment-model).
- [Java Card Development Kit](https://www.oracle.com/java/technologies/javacard-downloads.html).

### Security evaluation standards

- [Java Card Open Configuration Protection Profile 3.2 — BSI-CC-PP-0099-V3-2024](https://www.commoncriteriaportal.org/nfs/ccpfiles/files/ppfiles/pp0099V3a_pdf.pdf): post-issuance application loading; EAL4 augmented with AVA_VAN.5, among other augmentations.
- Java Card Protection Profile Module for Firewall ADV_SPM 3.2M and Java Card System Multi-Assurance PP-Configuration 3.2M (available from the [Oracle Java Card downloads page](https://www.oracle.com/java/technologies/javacard-downloads.html)): adds a security policy model requirement for the firewall.
- USB Device Class Specification for Integrated Circuit(s) Cards Interface Devices (CCID), USB-IF, Revision 1.1.
- ISO/IEC 7816-3 (electrical interface, ATR, PPS, T=0, T=1) and ISO/IEC 7816-4 (APDU, status words, logical channels, secure messaging).
- NIST SP 800-90A/B (DRBG and entropy sources); RFC 6979 (deterministic DSA/ECDSA nonces).
- [Common Criteria](https://www.commoncriteriaportal.org/): security targets, functional and assurance requirements.
- [GlobalPlatform Card Specification](https://globalplatform.org/specs-library/card-specification/): management and Security Domains.
- [GlobalPlatform SCP03](https://globalplatform.org/specs-library/secure-channel-protocol-03-amendment-d-v1-2/): AES-based secure channels.
- ISO/IEC 7816: smart card communication.
- ISO/IEC 14443: contactless interfaces.
- ISO/IEC 17825: testing mitigation of non-invasive attacks.
- ISO/IEC 19790 / FIPS 140-3: cryptographic module security.
- JIL attack potential guidance: vulnerability assessment.
- BSI AIS 20/31: RNG evaluation.

### Research and incident references (Section 15)

- Mostowski, Poll — Malicious Code on Java Card Smartcards (CARDIS 2008).
- Barbu, Thiebeauld, Guerin — Attacks on Java Card 3.0 Combining Fault and Logical Attacks (CARDIS 2010, LNCS 6035).
- Bouffard, Iguchi-Cartigny, Lanet — Combined Software and Hardware Attacks on the Java Card Control Flow (CARDIS 2011, LNCS 7079).
- Hamadouche et al. — Subverting Byte Code Linker Service to Characterize Java Card API (SAR-SSI 2012).
- Lackner et al. — Towards the Hardware Accelerated Defensive Virtual Machine: Type and Bound Protection (CARDIS 2012, LNCS 7771).
- Faugeron — [Manipulating the Frame Information with an Underflow Attack](https://doi.org/10.1007/978-3-319-08302-5_10) (CARDIS 2013, LNCS 8419).
- Bouffard et al. — Accessing Secure Information using Export File Fraudulence (CRiSIS 2013).
- Dubreuil, Bouffard, Thampi, Lanet — Mitigating Type Confusion on Java Card (IJSSE 2013).
- Lancia, Bouffard — Java Card Virtual Machine Compromising from a Bytecode Verified Applet (CARDIS 2015).
- Laugier, Razafindralambo — [Misuse of Frame Creation to Exploit Stack Underflow Attacks on Java Card](https://doi.org/10.1007/978-3-319-31271-2_6) (CARDIS 2015).
- Hubbers, Poll — Transactions and Non-Atomic API Calls in Java Card: Specification Ambiguity and Strange Implementation Behaviours.
- Nohl — Rooting SIM Cards (Black Hat USA 2013).
- Security Explorations — [SE-2019-01 Java Card vulnerabilities](https://seclists.org/fulldisclosure/2019/Mar/35) (2019).
- Nemec, Sys, Svenda, Klinec, Matyas — The Return of Coppersmith's Attack: Practical Factorization of Widely Used RSA Moduli (ACM CCS 2017).
- Jancar, Sedlacek, Svenda, Sys — Minerva: The Curse of ECDSA Nonces (IACR TCHES 2020).
- Roche — [EUCLEAK](https://eprint.iacr.org/2024/1380) (IACR ePrint 2024/1380; CVE-2024-45678).

Use the Open Configuration Protection Profile as a foundation for a formal Security Target, supplemented by stronger malicious-installer and independent memory isolation requirements.

## 27. Recommended project deliverables

| ID | Document | Content |
|---|---|---|
| D1 | Security Target and Threat Model | Assets, attackers, objectives, assumptions |
| D2 | JCVM Security Requirements Specification | Normative requirements and invariants |
| D3 | Security Architecture | Memory layout, TCB, privilege separation, defense in depth |
| D4 | Secure Coding Guidelines | Native firmware and applets |
| D5 | Security Verification Plan | Fuzzing, formal methods, analysis and tests |
| D6 | Security Test Catalogue | Executable cases and criteria |
| D7 | Historical Vulnerability Knowledge Base | Failures, causes and regression tests |
| D8 | Security Assurance Report | Evidence, findings, risks and release decision |
| D9 | Interface and Protocol Security Specification | USB/CCID, T=0/T=1, ISO 14443, APDU and secure channel state machines with error and reset behavior |
| D10 | Memory Map and Placement Specification | Actual physical placement of every structure in Section 8.2 for the target chip |

## 28. Highest-priority objectives

Critical: applet isolation; runtime memory and reference safety; CAP parsing, verification and linking; transaction atomicity and recovery; native APIs; independent memory protection; cryptographic key isolation and crypto library correctness; pre-authentication transport parsers (USB/CCID, T=1, ISO 14443); physical fault and leakage resistance.

High: resource isolation and availability; application lifecycle and secure deletion; continuous automated testing.

Supporting: LLM-assisted analysis. These are engineering priorities, not measured risk scores or certification classifications.

## 29. Assumptions and limitations

Java Card 3.2 Classic Edition and Open Configuration were selected. The attacker may possess installation authorization, but not unrestricted root administration. Physical attacks are included. Independent on-card verification and defensive execution are stronger objectives than baseline interoperability. Memory layout is proposed, not derived from a specific microcontroller. Hardware isolation, secure boot, limits and quotas depend on actual platform capabilities. The document is a requirements baseline, not a completed security audit or exhaustive clause-by-clause extraction. Normative references, applicability and implementation evidence still need establishing for the target. JCRE section numbers are taken from JCRE v3.1 and GlobalPlatform/JCVM clauses are partly marked TBC; both must be confirmed against the editions used for evaluation. Quantitative criteria in Section 25.1 are baseline proposals to be tailored to the claimed attack potential. No tests have been executed. USB/CCID requirements apply only to products in which the CCID function is implemented by the evaluated device or a bridge inside the product; for plain contact cards used through an external reader, the reader is part of T-13 and only Sections 12.1–12.3 apply.

## 30. Final architectural recommendation

Treat bytecode as untrusted executable input regardless of origin, signature or verification status. Do not rely exclusively on developer correctness, off-card verification, secure loading, verifier correctness, firewall correctness, native API correctness or hardware alone. Combine a defensive VM, protected object and allocation metadata, independent memory authorization, strict native service boundaries, tear-resistant persistent storage and hardware protection where supported.

**An authenticated attacker permitted to install and execute a malicious applet must not thereby obtain unauthorized access to other applications, cryptographic secrets, native execution privileges or security-critical platform state, including under explicitly defined failure and power-interruption conditions.**

## Appendix A. Revision history

### A.2 Version 2.0 → 3.0

Version 3.0 incorporates an external technical review. It corrects inaccuracies and makes requirements and acceptance criteria more precise; no topic was removed.

| Area | Change |
|---|---|
| Classification | Replaced section-level default tags with per-requirement `Class` (SPEC / MAND / REC / PROC with +HW, +POL, +COND, +APP qualifiers) and `Source` columns in every requirement table (Sections 1.1–1.2). On-card enforcement of CAP-format and bytecode constraints is now classified MAND, not SPEC. |
| Normative traceability | Added clause-level sources for SPEC requirements (JCRE sections, JCAPI classes) and a normative source map (22.3); GlobalPlatform and JCVM clauses marked TBC where not yet confirmed. |
| Reset semantics | INV-24 and TRM-16 no longer equate all events with a cold reset. New Section 8.6 distinguishes cold/warm reset (JCRE §3.6), contactless deselection and field loss, interface-only resets on dual-interface cards (JCRE §3.6.1), applet deselection, CCID virtual power cycles and USB events; T1-10, CL-04 and CCID-06 aligned. |
| PIN semantics | Corrected Section 8.2: the PIN validated flag is reset on card reset, not automatically on deselection. TX-25 now covers PIN presentation only; new TX-30 covers administrative updates, which do participate in transactions. Applet guidance updated. |
| Authenticated encryption | CRY-15 now reflects that `AEADCipher` returns plaintext before `verifyTag()`; obligations split between platform and applet; new CRY-25 for platform-internal consumers; CLIB-10 refined. |
| Installation | Section 5.3 now has separate state machines for load files and applet instances, plus INST-01…INST-07 for independent recovery of load files, instances and registry entries. |
| Verification architecture | New Section 6.0 resolves the conflict between "defensive VM only" and "verify before execution": Tier S (structural/linkage) checks are mandatory on card in every architecture; Tier T (type safety) may be enforced at load time or at run time, declared in a verification mapping. INV-18, LOAD-06 and BCV-35 reworded. |
| Runtime checks | Section 7.1 now requires field declaring-class compatibility, static member visibility, receiver compatibility and trusted `ret` return-address provenance. |
| Defense in depth | Sections 9.2–9.3 state what each mechanism does **not** contain (NX vs code reuse and bytecode redirection; region checks vs individual object bounds and intra-context overflow). |
| Mutation testing | Section 17.9 classifies surviving mutants (test gap / contained by independent layer / equivalent) and adds layer-attribution oracles. |
| Combined attacks | New Section 2.5 defines claimable combination levels CMB-0…CMB-4. |
| Shared-resource channels | New Section 13.2 (COV-01…COV-06). |
| Asynchronous execution | New Section 9.5 (ASY-01…ASY-09): interrupts, DMA, callbacks, fault handlers, multi-core. |
| Fault-resistance APIs | New Section 11.6 (FLT-01…FLT-08): `SensitiveResult`, `OwnerPINxWithPredecrement`, `SensitiveArrays`. |
| Memory integrity | New Section 8.7 (MIE-01…MIE-07) separates error detection, fault detection, scrambling, encryption and cryptographic integrity. |
| Security reactions | New Section 13.3 (SRX-01…SRX-07) against reaction abuse and NVM wear; RT-17, RT-20, RES-20 now refer to it. |
| Provisioning and update | New Sections 14.2 (PRV-01…PRV-07) and 14.3 (UPD-01…UPD-08): entropy initialisation, device-unique keys, irreversible production transition, key rotation and revocation, anti-rollback counters, recovery firmware. |
| Acceptance criteria | New Section 25.1 with quantitative targets (coverage, mutation score, fuzzing budget, tear counts, fault model, leakage thresholds, resource quotas); new AT-52…AT-62; extended traceability and release checklist. |
| Mechanism inventory | New Section 22.4 with schema and initial MECH-01…MECH-18 entries, including shared dependencies. |

### A.1 Version 1.0 → 2.0

| Area | Change |
|---|---|
| Scope | Added communication layers below the APDU (USB device stack, CCID, T=0/T=1, ISO 14443) and system libraries (crypto library, NVM driver, HAL) explicitly to the TCB; added requirement-language and default-classification conventions. |
| Threat model | Added assets A-24…A-29, attackers T-13 (malicious host/transport) and T-14 (contactless), mapping to the four attacker types of the assignment, and an attack-surface/entry-point table (2.4). |
| Invariants | Added INV-21…INV-24 (transport isolation, PIN anti-tearing, single-fault resistance, virtual reset equivalence). |
| Firewall | Added FW-25…FW-29 (CLEAR_ON_DESELECT access rule, array views, static resources, JCRE exception objects, trusted caller identity) and a concrete adversarial scenario list. |
| CAP / verifier | Added CAP-26…CAP-33 (relocation-to-operand binding, custom/debug/static-resource components, extended CAP, VMMT, frame sizes, on-card export resolution), component list, installation state diagram, verifier architecture options and BCV-31…BCV-35. |
| Runtime | Added missing 7.1 per-instruction check table and RT-16…RT-20 (fault-hardened checks, security reactions, typed stack). |
| Memory | Added memory classes (8.1), extended placement table (PIN state, secure channel state, counters, DRBG, transport buffers), TRM-16/17. |
| Defense in depth | Formalised the access decision (9.1) and added concrete independent mechanisms (9.3). |
| Transactions / card removal | Added TX-24…TX-29 from the Java Card specification (atomic `arrayCopy`, PIN state outside transactions, aborted-object semantics, buffer-full), card-removal timeline (10.3) and power-up recovery sequence (10.4). |
| Crypto and system libraries | Added CLIB-01…CLIB-15 (self-tests, RNG, key generation, RSA-CRT, point validation, constant-time inversion, nonces, padding oracles, PQC agility) and NVM-01…NVM-06. |
| Communication | Restructured Section 12; added APDU-21…25, T1-01…10, CL-01…08, CCID-01…16, MIF-01…04, GP-01…08. |
| Lessons learned | Added twelve published Java Card and secure-element failures (2010–2024) with the requirements each one motivates. |
| Best practices | Extended applet practices; added 16.2 on commonly expected cryptographic smart-card behavior. |
| Testing | Added transport and crypto fuzz targets, fault simulation (17.8), mutation testing of security checks (17.9), side-channel strategy (17.10), extra LLM prompts (19.4), tools, TOOL-19…23 and AT-41…51; extended traceability, roadmap, release criteria and deliverables. |
| Editorial | Fixed missing/merged subsection numbers (7.1, 8.1/8.2, 9.1/9.3, 10.2–10.4, 16.1, 19.1/19.2, 20.1) and a heading formatting error in Section 3. |


