# Security specification — invariants

Created on 2026-11-28 at the user's request. The invariants below are §3
("Fundamental security invariants") of
[the JCVM security requirements v3](docs/security/Java_Card_VM_Security_Requirements_v3.md),
copied word for word. `SEC_INV_0NN` is the document's `INV-NN`. Wherever the
document or `security/requirements.yaml` refers to `INV-NN`, it means `SEC_INV_0NN`.

These are separate from the product invariants in [SPEC.md](SPEC.md) (`INV-xx`),
which this file neither replaces nor changes. When the two appear to conflict,
`SPEC.md` decides. The agent records the conflict as residual risk in
`security/requirements.yaml` and asks the user through `.agent/EXT_REQUESTS.md`.

- Only the user may change a security invariant. Agents must not weaken,
  reinterpret or remove one.
- Every security review checks these invariants and reports violations as
  `SEC_INV_xxx` findings.
- Status, applicability and evidence for each invariant are tracked in
  `security/requirements.yaml` (`tools/security-requirements`).

| ID | Required behavior |
|---|---|
| SEC_INV_001 | No unauthorized cross-context private data read. |
| SEC_INV_002 | No unauthorized cross-context private data modification. |
| SEC_INV_003 | No arbitrary native code execution by applets. |
| SEC_INV_004 | No forged object reference or ownership identity. |
| SEC_INV_005 | Every access targets a valid, live, authorized object or region. |
| SEC_INV_006 | Every instruction belongs to an authorized executable region. |
| SEC_INV_007 | Every control-flow transfer targets a valid destination. |
| SEC_INV_008 | Applet execution cannot modify trusted VM metadata. |
| SEC_INV_009 | Malformed input cannot cause native memory corruption. |
| SEC_INV_010 | Power interruption cannot leave security-critical persistent data in an unauthorized intermediate state. |
| SEC_INV_011 | Transient secrets cannot become accessible through memory reuse. |
| SEC_INV_012 | Privileges cannot increase through exceptions, resets or context transitions. |
| SEC_INV_013 | Cryptographic secrets are accessible only through authorized interfaces. |
| SEC_INV_014 | Failure of one defensive check must not automatically compromise the platform. |
| SEC_INV_015 | Security failures fail closed. |
| SEC_INV_016 | Deletion cannot expose former private data. |
| SEC_INV_017 | Resource exhaustion cannot violate security boundaries. |
| SEC_INV_018 | Executable content becomes executable only after passing the admission validation defined for the selected verification architecture (Section 6). |
| SEC_INV_019 | Security decisions remain valid across installation, execution, recovery and deletion. |
| SEC_INV_020 | Recovery cannot grant additional privileges. |
| SEC_INV_021 | Transport-layer input (USB, CCID, T=0/T=1, ISO 14443) cannot corrupt memory, alter routing to a different applet or channel, or bypass APDU-level authorization. |
| SEC_INV_022 | Every authentication attempt is charged durably against its retry counter before the comparison result can influence behavior or be observed (anti-tearing). |
| SEC_INV_023 | A security decision cannot be reversed by a single fault: critical decisions are redundantly computed or verified and inconsistency fails closed. |
| SEC_INV_024 | Every reset, power-loss and interface-deactivation event has a documented security effect (Section 8.6) that is at least the specification-defined effect; no host-triggerable event leaves authentication, secure-channel or CLEAR_ON_DESELECT state usable by a session the event was meant to terminate. |

## GlobalPlatform requirements

**GP-01 Test keys and factory provisioning.** The standard codebase must
contain and use no test keys outside KTV.
Devices ship with the factory-default SCP03 key `40 41 … 4F` under SPEC INV-12.
This key is a factory provisioning credential. Customers are expected to replace
it with diversified per-card issuer keys using the GlobalPlatform `PUT_KEY` command.
