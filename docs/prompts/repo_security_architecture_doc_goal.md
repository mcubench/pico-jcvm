/goal

# Reconstruct and document the complete security architecture of Pico JCVM

Execute the analysis plan defined in:

`security/SECURITY_ARCHITECTURE_PLAN.md`

Produce the comprehensive, implementation-backed security architecture document:

`docs/SECURITY_ARCHITECTURE.md`

Follow the repository's agent instructions, established security requirements and evidence conventions.

## 1. Primary objective

Produce a document that enables a technically competent reader who is unfamiliar with this implementation to understand:

- What security guarantees Pico JCVM intends to provide.
- What threats and attacker capabilities the architecture considers.
- What assumptions those guarantees depend on.
- Why the security architecture was designed as it was.
- How its individual security mechanisms interact.
- How each mechanism is concretely implemented.
- What checks are performed and what security properties they enforce.
- What verification evidence supports the resulting claims.
- Where the actual security guarantees remain incomplete.

The document must describe the architecture as implemented at the analyzed repository revision, not merely the intended architecture.

Do not produce a generic security checklist, vulnerability report, specification restatement or collection of historical security findings.

## 2. Execute the prepared plan

Read the complete analysis plan before starting.

Establish the repository and submodule revisions and the applicable build configurations.

Create or resume a durable execution record, preferably:

`security/SECURITY_ARCHITECTURE_PROGRESS.md`

Execute the individual work packages in the planned order, respecting dependencies.

For every work package:

1. Review relevant requirements and existing documentation.
2. Inspect the current implementation.
3. Identify the architectural design and enforcement mechanisms.
4. Collect supporting source references.
5. Review relevant historical findings and remediation records.
6. Identify existing verification evidence.
7. Write or update the corresponding architecture sections.
8. Record completion status, uncertainties and remaining limitations.

Persist useful analysis results incrementally.

Do not postpone all document writing until the entire repository has been analyzed.

When resuming after a context compaction or interrupted session, read the plan, progress record and partially completed document before continuing.

## 3. Reconstruct rather than reproduce existing documentation

Treat existing documents, including `CAP_EXECUTION_TRUST_MODEL.md` and `FIRMWARE_JCVM_ARCHITECTURE.md`, as potentially incomplete or outdated.

Verify significant implementation claims against current source code.

Where sources disagree:

- Identify the discrepancy.
- Determine which statement describes the current implementation.
- Preserve the distinction between intended and implemented behavior.
- Document unresolved uncertainty.
- Respect normative security and product requirements.

Do not mechanically concatenate existing documents.

Do not silently promote proposed, planned or partially implemented mechanisms into established security guarantees.

## 4. Required depth of architectural explanation

For each major security mechanism, explain the following causal relationship:

Threat › Protected asset › Security requirement › Design decision › Enforcement mechanism › Concrete implementation checks › Failure behavior › Verification evidence › Residual limitations.

Where appropriate, explain why the selected mechanism is necessary even when another defensive layer exists.

For example, the fact that a CAP passed admission validation does not, by itself, establish that every runtime memory access is safe.

Explain the actual division of security responsibilities between:

- Administrative authorization.
- Executable content admission.
- Interpreter execution constraints.
- Object and context isolation.
- Native API validation.
- Persistent state integrity.
- Hardware and firmware trust assumptions.

Determine these responsibilities from the implementation.

Do not assume that the architecture implements all protections normally associated with a commercial Java Card platform.

## 5. Concrete implementation requirements

For every significant security mechanism, identify:

- The security property being enforced.
- The subsystem responsible for enforcement.
- Relevant source files and functions.
- When enforcement occurs.
- The conditions checked.
- The relevant trust assumptions.
- Rejection or failure semantics.
- Cleanup and security-state preservation.
- Applicable security invariant IDs.
- Relevant existing finding IDs and commits.
- Existing verification evidence.
- Known limitations.

Explain related checks as coherent security mechanisms, while retaining individual check-level detail.

Avoid vague statements such as:

- "The interpreter ensures memory safety."
- "Objects are protected by the firewall."
- "Cryptographic keys are stored securely."
- "Malformed CAPs are rejected."
- "Transactions protect persistent data."

Replace such statements with precise, source-backed explanations of what is enforced, how it is enforced and what the enforcement does not guarantee.

Distinguish checks executed unconditionally from checks dependent on configuration, operation type, object type, lifecycle phase or execution context.

## 6. Expected writing style and granularity

Use concise but technically dense architectural prose, supported by detailed lists of implementation checks.

The following illustrates the expected granularity, using historical CAP admission findings as an example. Independently validate all statements and references against the current repository before incorporating them.

**Stricter CAP admission.** Malformed or inconsistent CAPs are refused at LOAD or INSTALL instead of being admitted. Checks include:

- AIDs of packages, instances and executable modules must not collide with each other, the ISD or any ROM package (`4f197594`, C12R2-01, C12R2-02).
- Static array initializer types are checked against the Descriptor, using the Descriptor's own type-offset base (C12-02, C12R2-03).
- Descriptor class references must map one-to-one to Class records (C12-05).
- Export must cover every visible static field, and an external-kind field cannot hide an omission (C12-06, C12R2-04).
- Import cycles, oversized CAPs, invalid exception catch types, method bodies that fall through and invalid extended-header return types are refused.
- An INSTALL whose registered applet belongs to another package, or whose install method violates the required argument contract, is refused (C12-03, C12R2-05).
- A LOAD that fails after its CAP record is stored removes that record (C12-04).

The final document must go beyond this example by adding current source-code references, architectural rationale, applicable invariants, failure behavior and verification evidence.

Apply equivalent granularity throughout the document, not only to CAP admission.

For interpreter security, for example, explain how the implemented operand-stack protections contribute to preventing unauthorized access to sensitive VM data, including cryptographic material. Identify the actual defensive controls, their responsibilities and the evidence supporting them.

Focus on documenting protective behavior rather than constructing exploit or bypass procedures.

## 7. Explain design rationale and architectural trade-offs

Identify the significant security design decisions reflected in the code and project history.

For each major decision, explain where supported by evidence:

- The architectural problem.
- The selected approach.
- The reasons for selecting it.
- Relevant alternatives considered.
- Dependencies and assumptions.
- Security benefits.
- Performance, memory, complexity or compatibility trade-offs.
- Remaining limitations.
- Implementation locations.

Pay particular attention to decisions concerning:

- The trust assigned to externally supplied CAP files.
- Admission validation versus runtime enforcement.
- Representation and protection of VM metadata.
- Object identity and ownership.
- Java Card firewall and context boundaries.
- The interpreted/native boundary.
- Persistent state and transaction guarantees.
- Cryptographic secret handling.
- Reset and recovery semantics.
- Defense in depth.

Distinguish explicitly documented rationale from rationale inferred from implementation.

Do not invent historical design deliberations or rejected alternatives.

## 8. Document the threat model

Produce a coherent, system-specific threat model.

Identify protected assets, including where applicable:

- Cryptographic keys.
- PINs and authentication state.
- Secure-channel credentials and session state.
- Applet-private objects and persistent data.
- Transient sensitive data.
- VM execution and security metadata.
- Package and applet identities.
- Card management state.
- Firmware and trusted native code.

Describe the relevant security principals, trust boundaries, attacker capabilities and assumptions.

Explain which security properties are expected to hold against each attacker class.

Distinguish logical security guarantees from physical security guarantees.

Clearly identify threats outside the architecture's intended protection model and properties for which assurance is incomplete.

Do not claim resistance to physical access, fault injection, side-channel observation, firmware replacement or privileged native execution unless the scope and evidence support that claim.

## 9. Explain defense in depth

For each major security objective, identify the cooperating defensive layers.

Explain the respective roles of:

- Input validation.
- Authentication.
- Authorization.
- Admission validation.
- Runtime enforcement.
- Object access control.
- Native boundary validation.
- Memory protection, where implemented.
- Persistent state integrity.
- Error handling.
- Reset and recovery.
- Verification and regression testing.

Distinguish genuinely independent protections from multiple checks that depend on the same underlying trusted state or assumption.

Explain how the architecture is intended to preserve security properties across lifecycle transitions.

Do not describe a single mechanism as comprehensive protection where its guarantee depends on other mechanisms.

## 10. Document failure semantics and lifecycle behavior

Security architecture includes behavior during failure, not only successful operations.

Document the implemented security effects of relevant events, including:

- Rejected input.
- Failed authentication.
- Failed CAP admission.
- Failed installation.
- Interpreter exceptions.
- Native API errors.
- Context transitions.
- Applet selection and deselection.
- Logical-channel closure.
- Secure-channel termination.
- Transaction abort.
- Reset.
- Power interruption and recovery.
- Package and object deletion.
- Resource exhaustion.

Explain what state is retained, discarded, cleared or rolled back.

Identify which of these guarantees are implemented, tested, conditional or unresolved.

## 11. Verification and assurance

Separate the following two concepts throughout the document:

1. Security enforcement checks performed by the firmware.
2. Verification activities performed to establish confidence in those checks.

For significant security claims, identify relevant existing evidence:

- Unit tests.
- Integration tests.
- Security regression tests.
- Hardware tests.
- Recorded fuzzing and differential-testing results.
- Static analysis results.
- Security reviews.
- Known-answer cryptographic tests.
- Historical remediation verification.
- Other applicable assurance activities.

When available, record the test name, tested behavior, repository revision, execution environment, configuration and observed result.

Distinguish the existence of a test from evidence that the test passed.

Distinguish functional compatibility testing from security verification.

Do not imply that Java Card API compatibility or cryptographic known-answer testing demonstrates application isolation, memory safety or physical attack resistance.

Review existing defensive tests and execute appropriate existing non-destructive tests only where supported by the environment and repository instructions.

Record tests that could not be executed and why.

Do not create exploit payloads or modify implementation code as part of this task.

## 12. Maintain security requirement traceability

Map the complete set of applicable security invariants defined in `SEC_SPEC.md` and tracked in `security/requirements.yaml`.

Produce a traceability matrix containing at least:

- Security invariant ID.
- Required security property.
- Relevant threat category.
- Enforcing architectural mechanisms.
- Current implementation references.
- Verification evidence.
- Implementation status.
- Verification status.
- Residual limitations.
- Reference to the detailed architecture section.

Every applicable invariant must receive an explicit disposition.

Do not use the matrix as a substitute for detailed architectural explanations.

Conversely, do not introduce significant security claims in the narrative without connecting them to requirements or explicitly identified architectural assumptions.

## 13. Source references

All significant implementation claims must be supported by concrete references.

Use a consistent format containing:

- Repository-relative source path.
- Function, class or symbol name.
- Relevant line range.
- Analyzed repository revision where necessary.

Where available, supplement these references with:

- Historical commit hashes.
- Security finding IDs.
- Test identifiers.
- Recorded execution evidence.

Prefer references that remain understandable after source-code line numbers change.

Never invent references.

Historical finding closure is supplementary evidence, not a substitute for identifying the current enforcement mechanism.

## 14. Architecture diagrams

Include diagrams where they materially improve understanding.

At minimum, consider:

- Overall system architecture and trust boundaries.
- Trusted computing base.
- CAP admission and executable-content lifecycle.
- VM execution and native API boundary.
- Object ownership and context isolation.
- Persistent state and recovery architecture.
- Security-relevant lifecycle transitions.
- Cooperating defense-in-depth layers.

Use repository-compatible Mermaid diagrams where practical.

Ensure every diagram agrees with the actual implementation and accompanying prose.

Clearly distinguish implemented architecture from planned or proposed architecture.

## 15. Residual risks and limitations

Provide a dedicated section describing:

- Explicitly accepted trust assumptions.
- Out-of-scope threats.
- Unsupported security properties.
- Partially implemented mechanisms.
- Configuration-dependent guarantees.
- Verification gaps.
- Known architectural limitations.
- Unresolved inconsistencies between requirements, documentation and implementation.

Do not suppress limitations merely because the corresponding historical finding was marked resolved.

Do not claim production readiness, certification, full specification conformance or comprehensive security assurance without evidence.

Record security concerns in terms of affected properties, defensive coverage and required follow-up, without developing exploitation procedures.

## 16. Document quality requirements

The resulting document must:

- Be self-contained and understandable without reading every historical security review.
- Use consistent terminology.
- Explain architectural rationale rather than only listing implementation details.
- Include concrete implementation details rather than only high-level design descriptions.
- Group related security checks into coherent mechanisms.
- Reference existing findings without becoming a chronological changelog.
- Distinguish intended, implemented and verified security properties.
- Clearly identify assumptions and uncertainties.
- Avoid unnecessary duplication.
- Remain maintainable as the implementation evolves.

Do not impose an arbitrary document-length limit. Completeness, technical precision and traceability take precedence over brevity.

Use the planned document structure, adapting it where the discovered architecture warrants a different organization.

Record significant deviations from the plan and their rationale.

## 17. Final acceptance gate

Before declaring completion, perform a consistency and coverage review of the document.

Verify that:

- All applicable work packages have been completed.
- All applicable security invariants have explicit dispositions.
- All significant security subsystems have been documented.
- Security-relevant trust boundaries have been identified.
- Major design decisions and trade-offs have been explained.
- Important defensive checks have concrete source references.
- Significant security claims are traceable to evidence.
- Historical claims have been reconciled with current implementation.
- Runtime enforcement and verification activities are distinguished.
- Diagrams agree with the documented architecture.
- Configuration-dependent behavior is identified.
- Residual risks and verification gaps are visible.
- Unresolved issues are not presented as established guarantees.
- References point to actual repository content.
- No firmware behavior or normative requirements were changed.

Resolve documentation inconsistencies within the permitted scope.

Record remaining blockers and incomplete evidence explicitly.

## 18. Definition of done

The goal is complete when:

- `docs/SECURITY_ARCHITECTURE.md` contains the complete security architecture reconstruction.
- `security/SECURITY_ARCHITECTURE_PROGRESS.md` records work-package completion and remaining uncertainties.
- The security invariant traceability matrix is complete.
- The final acceptance review has been performed.
- The document accurately represents the analyzed repository revision.
- All significant unsupported security claims have been removed or qualified.

Provide a final execution summary containing:

- Analyzed repository revision and configurations.
- Created or modified documentation files.
- Completed work packages.
- Security invariant coverage.
- Verification evidence reviewed.
- Tests executed, if any, and their actual results.
- Outstanding limitations.
- Unresolved architectural questions.
- Deviations from the original plan.

Do not declare completion solely because a document exists. Completion requires architectural coverage, implementation-level evidence and internal consistency.