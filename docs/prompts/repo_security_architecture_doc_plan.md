/plan

# Plan a comprehensive security architecture reconstruction of Pico JCVM

## 1. Objective

Prepare a detailed, executable plan for reconstructing, validating and documenting the security architecture of the Pico JCVM project.

Repository: https://github.com/mcubench/pico-jcvm/

The eventual deliverable will be `docs/SECURITY_ARCHITECTURE.md`, a comprehensive, technically precise and implementation-backed document explaining:

- What assets and security properties the platform protects.
- What threat model and attacker capabilities are assumed.
- What trust boundaries exist.
- What security design decisions were made and why.
- What security architecture results from these decisions.
- What individual security mechanisms enforce the architecture.
- What concrete checks are implemented, where, when and under what conditions.
- How the implementation behaves when security checks fail.
- What verification has been performed.
- What assumptions, limitations and residual risks remain.

The objective is NOT to produce another generic security assessment, vulnerability inventory, Java Card specification summary or chronological account of security fixes.

The objective is to explain the security architecture of the actual implemented system, at sufficient depth that a technically competent reader can understand how and why it provides its claimed security properties.

## 2. Establish the source of truth

Read the repository's agent instructions and identify all relevant sources of architectural and security information.

Include, at minimum, where present:

- `AGENTS.md`
- `SEC_SPEC.md`
- `SPEC.md`
- `CAP_EXECUTION_TRUST_MODEL.md`
- `FIRMWARE_JCVM_ARCHITECTURE.md`
- `security/requirements.yaml`
- Security requirements documents referenced by `SEC_SPEC.md`.
- Existing security reviews, findings, remediation records and closure evidence.
- Architecture and design documents under `docs/`.
- Relevant source code under `src/`, `choupi/` and other implementation directories.
- Configuration files and build profiles.
- Relevant third-party dependencies and submodules.
- Unit, integration, regression and hardware tests.
- Test execution records and generated evidence.
- Relevant Git history.
- Outstanding TODOs and known limitations.

Discover additional relevant files rather than limiting the analysis to this initial list.

Record the repository revision, submodule revisions and relevant configuration baseline.

Treat existing architecture documents as potentially incomplete or outdated. They are useful starting points, not proof of implementation.

Distinguish between:

- Normative requirements.
- Documented design intentions.
- Actual implementation.
- Historical implementation.
- Verification evidence.
- Architectural interpretations inferred from implementation.

Respect the repository's established precedence rules for security and product requirements. Do not silently reinterpret or weaken existing invariants.

## 3. Plan the architectural decomposition

Identify the security-relevant subsystems, their responsibilities, interactions, protected assets and trust boundaries.

The analysis plan must consider at least the following areas, adjusting their applicability according to the actual repository:

### A. Platform and foundational trust

- RP2350 hardware security assumptions.
- Firmware integrity and boot process.
- CPU privilege and memory protection.
- Native firmware trust assumptions.
- Debugging, firmware replacement and physical access.
- Build profiles and security-relevant configuration differences.
- Trusted computing base and third-party dependencies.

### B. External communication and card management

- USB and CCID input processing.
- APDU parsing, validation and routing.
- Logical channels and session state.
- GlobalPlatform card management.
- SCP03 authentication and secure messaging.
- Key provisioning and administrative authorization.
- Application and package lifecycle management.

### C. Executable content admission

- CAP execution trust model.
- LOAD and INSTALL security responsibilities.
- CAP structural and semantic validation.
- Component consistency.
- AID and identity uniqueness.
- Descriptor, Class, Method, Export and Import consistency.
- Dependency resolution and linking.
- Executable content validation requirements.
- Admission failure handling and rollback.
- Relationship between off-card verification, on-card validation and runtime enforcement.

### D. JCVM execution security

- Operand stack and local-variable integrity.
- Method frames, invocation and return.
- Instruction decoding.
- Executable-region and control-flow integrity.
- Type and reference integrity.
- Arithmetic and memory safety.
- Exception handling and unwinding.
- Native method dispatch.
- Resource limits.

### E. Object and application isolation

- Object references and ownership.
- Object and array access rules.
- Applet and package contexts.
- Java Card firewall.
- Context transitions.
- Shareable interfaces and authorized cross-context access.
- JCRE privileges and exceptions to ordinary access restrictions.
- Object lifetime and reference validity.

### F. Native APIs and cryptographic security

- Validation at the interpreted/native boundary.
- Native API argument and object validation.
- Cryptographic object authorization.
- Key generation, storage, use and destruction.
- Cryptographic randomness.
- Protection and clearing of intermediate sensitive data.
- Cryptographic backend assumptions.
- Security-relevant limitations of supported algorithms and API subsets.

### G. Persistent and transient state

- Persistent memory architecture.
- Flash storage integrity.
- Transactions and atomicity.
- Power-loss and recovery guarantees.
- Object deletion and memory reuse.
- Authentication retry counters.
- Transient memory clearing.
- Reset and deselection semantics.
- Application installation and deletion consistency.

### H. Cross-cutting security properties

- Fail-closed behavior.
- Defense in depth.
- Security state transitions.
- Resource exhaustion containment.
- Fault resistance assumptions.
- Physical and side-channel threat assumptions.
- Error handling and security-relevant diagnostics.
- Test-only functionality and production-profile separation.
- Security maintenance and regression prevention.

Do not assume that any mechanism listed above is actually implemented. Determine its applicability and implementation status during execution.

## 4. Plan the threat-model reconstruction

Define an analysis procedure for identifying:

- Protected assets.
- Security principals.
- Trusted and untrusted components.
- Attacker classes and capabilities.
- Privilege levels.
- Trust assumptions.
- Security boundaries.
- Security properties that must hold across each boundary.
- Threats explicitly outside the intended protection model.

Distinguish, where applicable, between:

- An untrusted external host.
- An authenticated card administrator.
- An untrusted externally supplied CAP.
- An installed but untrusted applet.
- An applet executing in another security context.
- An actor with physical access to the device.
- An actor with control over firmware or the build environment.

For each threat category, plan to identify the relevant security invariants and documented defensive mechanisms.

Do not conflate an authenticated entity with a universally trusted entity.

In particular, determine whether authorization to load executable content implies trust in that content's behavior, and document the intended distinction.

## 5. Establish the analysis methodology

For each subsystem, define a repeatable work package that will:

1. Identify assets, responsibilities and trust boundaries.
2. Identify applicable requirements and security invariants.
3. Reconstruct the intended security design.
4. Identify actual enforcement mechanisms in current source code.
5. Explain the protected conditions and authorization decisions.
6. Enumerate concrete validation checks.
7. Document rejection, exception, cleanup and rollback behavior.
8. Explain interactions with other defensive layers.
9. Identify relevant existing verification evidence.
10. Record inconsistencies, unsupported claims and residual limitations.

The methodology must cover both directions of traceability:

- Requirement to implementation: where and how is each requirement enforced?
- Implementation to requirement: what security purpose does each significant defensive mechanism serve?

Plan to review both current implementation and relevant historical design decisions. Use historical findings and commits to explain rationale, but verify whether the resulting protection remains present in the current revision.

Do not treat a historical finding marked closed as sufficient proof of current enforcement.

## 6. Define the required level of detail

The final document must describe individual security mechanisms at implementation level, not merely architectural labels.

An insufficient description would be:

"CAP files are validated before execution."

A suitable description would explain:

- Which admission stage performs the validation.
- What individual properties are validated.
- Which component or function implements each check.
- Why each property matters to the security architecture.
- What happens on rejection.
- Which security invariant the check supports.
- Which historical findings or design decisions motivated the check, when known.
- Which existing tests verify the intended behavior.

For example, the CAP admission section should distinguish identity uniqueness, component consistency, method validation, dependency validation, INSTALL contract validation and rollback rather than grouping everything under a single generic validation claim.

Apply this level of granularity consistently across all security-relevant subsystems.

## 7. Plan evidence and citation conventions

Define a consistent repository-local citation format that supports:

- Source file paths.
- Function, class or symbol names.
- Relevant line ranges at the analyzed revision.
- Commit hashes.
- Existing finding IDs.
- Existing security invariant IDs.
- Test files and test-case names.
- Recorded test execution results.

Prefer references to current source code for implementation claims.

Use historical commits and finding IDs as supplementary evidence explaining design evolution.

Never invent references, test results or design rationale.

Define separate classifications for implementation status and verification status.

Suggested implementation statuses:

- Implemented.
- Partially implemented.
- Not implemented.
- Configuration-dependent.
- Not applicable.
- Unresolved.

Suggested verification statuses:

- Confirmed by source inspection.
- Existing test identified.
- Historical passing evidence available.
- Test executed and passed during analysis.
- Test executed and failed during analysis.
- Not independently verified.

## 8. Define the final document structure

Prepare a proposed table of contents covering:

1. Executive summary.
2. Scope, baseline and applicability.
3. System architecture overview.
4. Protected assets and security objectives.
5. Threat model.
6. Trust boundaries and trusted computing base.
7. Security invariants and architectural principles.
8. Major security design decisions and rationale.
9. Detailed security architecture by subsystem.
10. Cross-cutting security mechanisms.
11. Security lifecycle and state transitions.
12. Defense-in-depth architecture.
13. Security verification and assurance evidence.
14. Security invariant traceability matrix.
15. Residual risks, limitations and assumptions.
16. Documentation discrepancies and unresolved questions.
17. References.

Include appropriate diagrams for the system architecture, trust boundaries, executable content lifecycle, context transitions and other security-relevant relationships.

Diagrams must describe actual architecture rather than an idealized target architecture.

## 9. Define work packages and execution tracking

Divide the work into independently executable, bounded work packages suitable for multiple agent sessions.

For each work package specify:

- Scope.
- Required input documents.
- Relevant implementation areas.
- Analysis questions.
- Expected evidence.
- Expected document sections.
- Dependencies.
- Completion criteria.
- Estimated relative complexity.
- Required progress and handoff records.

Define a durable mechanism for tracking completed work, unresolved questions and collected evidence across context compactions.

Include a coverage matrix ensuring that every applicable security invariant and security-relevant subsystem receives explicit analysis.

## 10. Scope restrictions

This is a documentation and defensive assurance task.

Do not modify firmware behavior, security requirements, existing tests or build configuration.

Do not develop exploit payloads, security bypass procedures or secret-extraction demonstrations.

Existing defensive tests may be reviewed and, where authorized and non-destructive, executed in an isolated development environment.

Do not perform destructive hardware operations or modify deployed devices.

Record implementation concerns and documentation discrepancies without silently fixing them.

## 11. Deliverable

Create:

`security/SECURITY_ARCHITECTURE_PLAN.md`

The plan must be repository-specific, actionable, comprehensive and sufficiently detailed that another agent can execute it without reconstructing the methodology from this prompt.

Include an explicit definition of done and acceptance checklist.

Do not write the actual security architecture document during this planning phase.

Complete this task when the plan has been created and its coverage, feasibility and consistency have been checked against the repository.