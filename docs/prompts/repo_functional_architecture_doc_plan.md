/plan

# Plan a comprehensive functional architecture reconstruction of Pico JCVM

## 1. Objective

Prepare a detailed, executable plan for reconstructing, validating and documenting the functional architecture of the Pico JCVM project.

Repository: https://github.com/mcubench/pico-jcvm/

The eventual deliverable will be:

`docs/FUNCTIONAL_ARCHITECTURE.md`

The document shall explain:

- What functionality the system provides.
- How the system is decomposed into components and subsystems.
- What responsibilities individual components have.
- How components interact and depend on each other.
- How external interfaces are mapped to internal functionality.
- How data and execution flow through the system.
- How important internal data structures and representations are organized.
- What major design decisions were made and why.
- How functionality is concretely implemented in current source code.
- How system state and lifecycle transitions are managed.
- How functional correctness, interoperability and specification compliance are verified.
- What limitations, architectural trade-offs and unsupported functionality remain.

The objective is NOT to produce a generic Java Card architecture description, an API reference, a source-code inventory, a specification restatement or another security architecture document.

The objective is to reconstruct the architecture of the actual implemented system at sufficient depth that a technically competent developer unfamiliar with Pico JCVM can understand its design, navigate its implementation and reason about modifications.

## 2. Relationship to the existing security architecture

A detailed security architecture mapping has already been performed.

Locate and review the resulting security architecture document, analysis plan, implementation references, requirement mappings and supporting evidence.

Reuse this existing work wherever applicable.

The functional and security architecture documents must be complementary and internally consistent.

The functional architecture should describe:

- Component responsibilities.
- Normal execution behavior.
- Interfaces and contracts.
- Data representations.
- State transitions.
- Implementation mechanisms.
- Functional error handling.
- Resource management.
- Functional verification.

The security architecture remains the authoritative source for:

- Threat models and attacker capabilities.
- Protected assets.
- Security invariants.
- Security-specific design rationale.
- Detailed security enforcement analysis.
- Security verification.
- Residual security risks.

Where a mechanism serves both functional and security purposes, explain its functional role and reference the corresponding security architecture section for security-specific details.

For example, describe CAP parsing, linking and installation as part of the executable-content lifecycle. Reference the security architecture for the complete analysis of admission restrictions and defensive checks.

Do not repeat the completed security mapping.

Do not assume that the existing security architecture describes the current implementation revision. Establish its baseline and identify relevant differences.

Record architectural inconsistencies rather than silently modifying security conclusions.

## 3. Establish the source of truth

Read the repository's agent instructions and identify all authoritative sources of functional and architectural information.

Include, at minimum, where present:

- `AGENTS.md`
- `SPEC.md`
- `SEC_SPEC.md`
- `FIRMWARE_JCVM_ARCHITECTURE.md`
- `CAP_EXECUTION_TRUST_MODEL.md`
- The completed security architecture mapping.
- Existing functional requirements and requirement-tracking files.
- Architecture and design documents.
- Java Card and GlobalPlatform compatibility documentation.
- Source code and public headers.
- Internal interfaces and data structures.
- Build configuration and supported build profiles.
- Board and hardware configuration.
- Third-party dependencies and submodules.
- Host-side tools and development utilities.
- Unit, integration, interoperability and hardware tests.
- Functional test reports and compatibility matrices.
- Relevant Git history and architectural decision records.
- Known limitations, TODOs and outstanding functional issues.

Discover additional relevant sources rather than limiting the analysis to this initial list.

Record:

- Repository revision.
- Submodule revisions.
- Applicable hardware targets.
- Build configurations.
- Supported specification versions.
- Relevant third-party library versions.
- Existing documentation baselines.

Treat existing architecture documents as potentially incomplete or outdated.

Distinguish between:

- Normative functional requirements.
- External specification requirements.
- Documented design intentions.
- Actual current implementation.
- Historical implementation.
- Planned functionality.
- Functional verification evidence.
- Architectural interpretations inferred from source code.

Source code establishes what is implemented; it does not automatically establish that the implementation satisfies its requirements.

Respect the repository's established precedence rules for security and product requirements.

## 4. Plan the architectural decomposition

Identify the actual functional subsystems, their responsibilities, interfaces, dependencies and internal organization.

Consider at least the following areas, adjusting their applicability according to the repository.

### A. Platform and firmware foundation

- RP2350 hardware integration.
- Board support and hardware abstraction.
- Firmware startup and initialization.
- Main execution loop and scheduling model.
- Interrupt handling.
- Clock and peripheral configuration.
- Memory layout.
- Flash and RAM organization.
- Platform services exposed to higher layers.
- Hardware-dependent and portable implementation components.
- Boot, reset and recovery behavior.

### B. Build and deployment architecture

- Build-system organization.
- Source-tree decomposition.
- Firmware targets.
- Build profiles and configuration options.
- Compile-time feature selection.
- Generated source code and resources.
- Third-party libraries and submodules.
- Firmware image construction.
- Deployment and development workflows.
- Differences between production, development and test builds.

### C. External communication

- USB device architecture.
- CCID transport.
- APDU reception and transmission.
- APDU parsing and representation.
- Command dispatch.
- Logical-channel handling.
- Request and response buffering.
- Protocol state machines.
- Status-word generation.
- Extended-length APDU and chaining support, where applicable.
- Transport-specific versus transport-independent processing.

### D. GlobalPlatform and card management

- Card manager responsibilities.
- Issuer Security Domain representation.
- Registry and application metadata.
- Card, package and application lifecycle.
- Command routing.
- Secure-channel functional integration.
- LOAD, INSTALL, SELECT, DELETE and other supported operations.
- Package and applet registration.
- Administrative data representation.
- Interaction with the JCVM and persistent storage.

Reference the existing security architecture for authentication, authorization and security enforcement details.

### E. CAP representation and executable-content lifecycle

- CAP file format and supported versions.
- Supported CAP components.
- Internal representation of loaded packages.
- CAP parsing.
- Component processing.
- Package and application identification.
- Import and Export handling.
- Class, Method and Descriptor processing.
- Symbol and token resolution.
- Linking and dependency management.
- ROM package integration.
- Static field initialization.
- Applet installation.
- Package persistence and restoration.
- Executable-content lifecycle and deletion.

Explain functional processing stages and intermediate representations.

Reuse the security architecture for detailed CAP admission security checks.

### F. Java Card Virtual Machine

- Interpreter architecture.
- Execution loop.
- Opcode decoding and dispatch.
- Supported instruction families.
- Operand stack.
- Local variables.
- Method frames.
- Method invocation and return.
- Static, virtual, interface and special invocation.
- Primitive value representation.
- Reference representation.
- Object and array instructions.
- Arithmetic and conversion operations.
- Control-flow instructions.
- Exception generation, handling and unwinding.
- Native method invocation.
- VM initialization and execution termination.
- Resource limits and execution constraints.

Determine the actual interpreter organization rather than assuming a conventional JVM implementation.

### G. Java Card Runtime Environment

- JCRE responsibilities.
- Applet lifecycle.
- Applet registration.
- Selection and deselection.
- APDU delivery to applets.
- Application and execution contexts.
- Context switching.
- Logical-channel integration.
- Multiselectable application behavior, where applicable.
- Shareable interface functionality.
- System services exposed to applets.
- Reset and application lifecycle event processing.
- Interaction between interpreted and native components.

Reference the security architecture for context isolation and firewall enforcement.

### H. Object and memory architecture

- Object representation.
- Class and type metadata.
- Object references and handles.
- Object allocation.
- Instance and static fields.
- Array representation.
- Persistent and transient objects.
- Object ownership metadata.
- Object lifetime.
- Memory reclamation.
- Package-associated allocations.
- Initialization and restoration.
- Allocation failure handling.
- RAM and flash resource management.
- Memory fragmentation and capacity constraints.

Explain actual data structures, indexing schemes, storage formats and ownership responsibilities.

### I. Native methods and Java Card APIs

- Native API implementation architecture.
- ROM package representation.
- Native method registration and dispatch.
- Mapping between Java Card API methods and native implementations.
- Interpreter-to-native calling conventions.
- Parameter and return-value representation.
- Native access to VM objects.
- Java Card framework services.
- Utility and array operations.
- PIN functionality.
- APDU API.
- System and runtime services.
- Exception mapping.
- Supported API packages, classes and methods.
- Unsupported or partially implemented API behavior.

Avoid reproducing the entire Java Card API specification.

Explain how the supported APIs are integrated and implemented.

### J. Cryptographic functionality

- Cryptographic API architecture.
- Key object representation.
- Key construction and initialization.
- Supported key types.
- Supported algorithms and modes.
- Signature operations.
- Encryption and decryption.
- Message digests.
- Random-number generation.
- Key agreement.
- Cryptographic object state.
- Algorithm selection and backend dispatch.
- Software versus hardware implementation.
- Third-party cryptographic library integration.
- Buffer handling and operation lifecycle.
- Supported and unsupported functionality.

Describe functional architecture and interoperability.

Reference the security architecture for secret protection, key authorization and security assumptions.

### K. Persistent storage and transactions

- Persistent storage organization.
- Flash layout and storage records.
- Serialization and deserialization.
- Persistent object representation.
- Package and application persistence.
- State reconstruction during startup.
- Storage update mechanisms.
- Transaction architecture.
- Transaction begin, commit and abort.
- Recovery after reset or interrupted operations.
- Allocation and reclamation.
- Storage capacity and endurance considerations.
- Interaction between persistent storage and VM execution.
- Error handling and consistency restoration.

### L. Transient state and runtime lifecycle

- Transient memory allocation.
- Reset-sensitive state.
- Deselection-sensitive state.
- Session and channel state.
- VM execution state.
- Initialization and cleanup.
- Application selection transitions.
- Firmware reset.
- Power-loss recovery.
- Resource lifetime and release.
- Persistent versus transient state boundaries.

### M. Host-side tools and supporting infrastructure

- CAP generation and conversion workflows.
- Applet compilation.
- Card installation and management tools.
- Host-side communication.
- Test applets.
- Hardware integration tooling.
- Firmware flashing.
- Debugging and diagnostic tools.
- Automated test infrastructure.
- Continuous integration.
- Generated compatibility and verification reports.

Clearly distinguish deployed runtime architecture from development and verification infrastructure.

### N. Cross-cutting architectural concerns

- Error propagation and exception conventions.
- Status-word mapping.
- Logging and diagnostics.
- Configuration management.
- Resource ownership.
- Initialization ordering.
- Component coupling.
- Portability.
- Performance-sensitive execution paths.
- Memory consumption.
- Specification compatibility.
- Extensibility.
- Maintainability.
- Architectural trade-offs.

Do not assume that every mechanism listed above exists. Determine its actual applicability, implementation and functional completeness.

## 5. Plan end-to-end execution-flow reconstruction

Component descriptions alone are insufficient.

Define analysis work packages for tracing representative operations through the complete system.

At minimum, consider:

1. Firmware startup and initialization.
2. Receipt and processing of a host APDU.
3. GlobalPlatform command dispatch.
4. CAP loading and package registration.
5. Applet installation.
6. Applet selection and APDU execution.
7. Interpreted method invocation and return.
8. Invocation of a native Java Card API.
9. Object and array allocation.
10. Persistent object modification.
11. Transaction commit and abort.
12. Cryptographic operation.
13. Exception generation and propagation.
14. Applet deselection and channel closure.
15. Applet or package deletion.
16. Firmware reset and persistent-state restoration.

For every applicable flow, plan to identify:

- Entry point.
- Participating components.
- Function calls and interfaces.
- Important branches.
- Data transformations.
- State transitions.
- Resource allocation and release.
- Result propagation.
- Error handling.
- Relevant source references.
- Functional verification evidence.

Use sequence diagrams, activity diagrams and state machines where they materially improve understanding.

## 6. Plan internal data-model reconstruction

Identify the central internal data structures and representations that are necessary to understand the implementation.

For each important structure, plan to document:

- Purpose.
- Definition and source location.
- Logical representation.
- Important fields.
- Relationships to other structures.
- Creation and initialization.
- Ownership.
- Lifetime.
- Mutation and access patterns.
- Persistent or transient nature.
- Serialization and restoration, where applicable.
- Resource and capacity constraints.

Pay particular attention to:

- Package metadata.
- Applet registry entries.
- Class and method metadata.
- VM execution frames.
- Operand stacks.
- Object references.
- Object and array metadata.
- Persistent storage records.
- Logical-channel state.
- Transaction state.
- Native API objects.
- Cryptographic operation state.

Do not turn this section into an exhaustive listing of every C structure or variable.

Select structures according to their architectural significance.

## 7. Establish the analysis methodology

For each functional subsystem, define a repeatable work package that will:

1. Identify responsibilities and architectural boundaries.
2. Identify applicable product requirements and external specifications.
3. Reconstruct the intended design.
4. Inspect the current implementation.
5. Identify significant components, interfaces and dependencies.
6. Explain important algorithms and processing stages.
7. Reconstruct internal data representations.
8. Explain state ownership and lifecycle.
9. Document normal execution and error handling.
10. Identify design rationale and trade-offs.
11. Identify functional limitations and configuration differences.
12. Collect implementation and verification references.
13. Identify overlaps with the existing security architecture.
14. Record discrepancies and unresolved questions.

Cover both directions of architectural traceability:

- Requirement to implementation: where and how is the functionality provided?
- Implementation to architectural responsibility: why does a significant component or mechanism exist?

Review relevant historical design decisions where they explain the current architecture.

Do not use historical implementation descriptions as proof of current behavior.

## 8. Define the required level of detail

The final document must describe functional mechanisms at implementation level.

An insufficient description would be:

"The JCVM interprets Java Card bytecode."

A suitable description would explain:

- How execution is initiated.
- How executable methods are located.
- How method metadata is represented.
- How an execution frame is established.
- How parameters and local variables are represented.
- How instructions are decoded and dispatched.
- How instruction handlers interact with VM state.
- How method invocation and return are implemented.
- How native methods differ from interpreted methods.
- How exceptions change execution flow.
- How execution results are propagated.
- Which source files and functions implement these mechanisms.
- Which functional tests exercise the behavior.

Apply equivalent granularity throughout the architecture.

Explain coherent mechanisms rather than paraphrasing source code line by line.

## 9. Plan design-decision reconstruction

Identify significant functional design decisions reflected in the implementation and project history.

For each decision, plan to document:

- Architectural problem.
- Selected solution.
- Documented rationale.
- Relevant alternatives, where known.
- Implementation consequences.
- Performance implications.
- Memory implications.
- Complexity and maintainability.
- Specification compatibility.
- Hardware constraints.
- Dependencies and limitations.

Consider decisions concerning:

- Interpreter organization.
- Native API integration.
- Object and reference representation.
- Persistent storage organization.
- Execution-state representation.
- ROM versus dynamically loaded packages.
- Component boundaries.
- Data ownership.
- Resource allocation.
- Hardware abstraction.
- Third-party library integration.
- Compile-time versus runtime configuration.

Distinguish documented rationale from technically reasonable interpretation.

Do not invent historical design deliberations, rejected alternatives or performance measurements.

## 10. Plan functional requirement and compatibility coverage

Identify the complete applicable functional requirement set and the relevant external specification baselines.

Determine how functional requirements are tracked in the repository.

Plan to map:

- Product requirement identifier, where available.
- Supported functionality.
- Applicable external specification.
- Implementing components.
- Relevant source references.
- Verification evidence.
- Implementation status.
- Known limitations.

Distinguish:

- Fully implemented functionality.
- Partially implemented functionality.
- Unsupported functionality.
- Configuration-dependent functionality.
- Planned functionality.
- Functionality whose status remains unresolved.

Do not infer complete Java Card or GlobalPlatform compliance from individual supported features or successful tests.

Do not create a competing normative requirement framework if one already exists.

## 11. Plan evidence and citation conventions

Define consistent repository-local references for:

- Source file paths.
- Function, class and symbol names.
- Relevant line ranges.
- Commit hashes.
- Product requirement identifiers.
- External specification versions and sections.
- Test files and test-case names.
- Recorded test execution results.
- Existing security architecture sections.

Prefer current source references for implementation claims.

Use Git history and previous architecture documents as supplementary evidence.

Define separate classifications for implementation status and verification status.

Suggested verification statuses:

- Confirmed by source inspection.
- Existing functional test identified.
- Historical passing evidence available.
- Test executed and passed during analysis.
- Test executed and failed during analysis.
- Not independently verified.

Never invent source references, specification references, measurements or test results.

## 12. Define the final document structure

Prepare a proposed table of contents covering:

1. Executive summary.
2. Scope, baseline and relationship to the security architecture.
3. Product objectives and supported functionality.
4. System context and external interfaces.
5. High-level functional architecture.
6. Architectural decomposition and component responsibilities.
7. Major design decisions and trade-offs.
8. Detailed subsystem architecture.
9. Internal data models and representations.
10. End-to-end execution flows.
11. State and lifecycle management.
12. Resource and memory architecture.
13. Error handling and recovery.
14. Build, configuration and deployment architecture.
15. Host-side tools and development infrastructure.
16. Specification compatibility and functional coverage.
17. Functional verification and assurance evidence.
18. Functional requirement traceability.
19. Architectural limitations and technical debt.
20. Relationship to the security architecture.
21. References and glossary.

Adapt the structure to the actual implementation.

Identify diagrams that materially improve understanding.

## 13. Define work packages and execution tracking

Divide the analysis into independently executable, bounded work packages suitable for multiple agent sessions.

For each work package specify:

- Scope.
- Required input documents.
- Relevant implementation areas.
- Analysis questions.
- Dependencies.
- Expected evidence.
- Expected document sections.
- Required diagrams.
- Completion criteria.
- Relative complexity.
- Required progress and handoff records.

Define a durable mechanism for tracking:

- Completed work packages.
- Remaining work.
- Collected evidence.
- Unresolved questions.
- Documentation discrepancies.
- Functional requirement coverage.
- Subsystem coverage.
- Execution-flow coverage.
- References to the existing security architecture.

Avoid re-analyzing security mechanisms that have already been adequately documented.

## 14. Scope restrictions

This is a functional architecture documentation and assurance task.

Do not modify:

- Firmware behavior.
- Normative product requirements.
- Security requirements.
- Existing tests.
- Build configurations.
- Existing security architecture conclusions.

Existing non-destructive functional tests may be executed where supported by the environment and repository instructions.

Do not perform destructive hardware operations or modify deployed devices.

Record implementation concerns, functional defects and documentation discrepancies without silently fixing them.

Do not expand this task into a new vulnerability assessment or security remediation project.

## 15. Deliverable

Create:

`docs/FUNCTIONAL_ARCHITECTURE_PLAN.md`

The plan must be repository-specific, comprehensive, actionable and sufficiently detailed that another agent can execute it without reconstructing the methodology from this prompt.

Include an explicit definition of done and acceptance checklist.

Do not write the actual functional architecture document during this planning phase.

Complete this task when the plan has been created and its coverage, feasibility and consistency have been checked against the repository and the existing security architecture mapping.