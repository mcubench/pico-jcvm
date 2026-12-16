/goal

# Reconstruct and document the complete functional architecture of Pico JCVM

Execute the analysis plan defined in:

`docs/FUNCTIONAL_ARCHITECTURE_PLAN.md`

Produce the comprehensive, implementation-backed functional architecture document:

`docs/FUNCTIONAL_ARCHITECTURE.md`

Follow the repository's agent instructions, established product requirements, security requirements and evidence conventions.

## 1. Primary objective

Produce a document that enables a technically competent developer unfamiliar with Pico JCVM to understand:

- What the system does.
- How the system is organized.
- Why its architecture has its current form.
- What individual components are responsible for.
- How components communicate and cooperate.
- How external requests are transformed into internal operations.
- How important algorithms and processing mechanisms work.
- How data is represented, stored and transferred.
- How system state and lifecycle transitions are managed.
- How the functionality is concretely implemented.
- How functional correctness and specification compatibility are verified.
- What limitations and architectural trade-offs remain.

The document must describe the architecture as implemented at the analyzed repository revision.

It must not be a generic Java Card overview, source-code directory, API reference, specification restatement, chronological changelog or security assessment.

## 2. Reuse the completed security architecture mapping

Locate and read the existing security architecture document and its supporting analysis.

Use it as an established source of architectural context, terminology, implementation references and security-related design decisions.

Determine the repository baseline covered by the existing security architecture.

Reuse applicable findings without unnecessarily repeating the underlying security analysis.

The functional architecture must explain the functional mechanisms on which the security architecture depends.

For example:

- Explain the organization and operation of execution frames; reference the security architecture for stack-integrity enforcement.
- Explain object representation and context transitions; reference the security architecture for firewall and isolation guarantees.
- Explain CAP parsing, linking and installation; reference the security architecture for detailed admission restrictions.
- Explain the transaction mechanism; reference the security architecture for security-relevant atomicity and recovery guarantees.
- Explain cryptographic API integration and operation lifecycle; reference the security architecture for secret protection.

Do not omit a functional mechanism merely because it was discussed in the security architecture.

Do not reproduce complete security-specific analyses where a precise cross-reference is sufficient.

If the current implementation differs from the baseline of the existing security architecture, record the discrepancy and affected architecture sections.

Do not silently rewrite existing security conclusions.

## 3. Execute the prepared plan

Read the complete analysis plan before starting.

Establish:

- Repository revision.
- Submodule revisions.
- Applicable hardware targets.
- Build configurations.
- Relevant dependency versions.
- Functional requirement baseline.
- Existing security architecture baseline.
- Applicable specification versions.

Create or resume a durable execution record:

`docs/FUNCTIONAL_ARCHITECTURE_PROGRESS.md`

Execute individual work packages in the planned order, respecting dependencies.

For every work package:

1. Review relevant requirements and existing documentation.
2. Inspect the current implementation.
3. Identify components, responsibilities and interfaces.
4. Reconstruct important processing mechanisms.
5. Reconstruct relevant data representations.
6. Explain normal operation, state transitions and error handling.
7. Identify architectural rationale.
8. Collect implementation and verification references.
9. Identify corresponding security architecture sections.
10. Write or update the relevant document sections.
11. Record completion status, uncertainties and remaining limitations.

Persist useful analysis results incrementally.

Do not postpone all document writing until the entire repository has been analyzed.

When resuming after context compaction or an interrupted session, read the plan, progress record and partially completed document before continuing.

## 4. Reconstruct the actual architecture

Treat existing documents, including `FIRMWARE_JCVM_ARCHITECTURE.md`, as potentially incomplete or outdated.

Verify significant architectural claims against current source code.

Where sources disagree:

- Identify the discrepancy.
- Determine which statement describes the current implementation.
- Preserve the distinction between intended and implemented behavior.
- Document unresolved uncertainty.
- Respect normative product and security requirements.

Do not mechanically concatenate existing documents.

Do not silently promote proposed or partially implemented features into established functionality.

Do not infer functionality solely from the existence of an API declaration, opcode identifier, command constant or test file.

Determine whether the relevant functionality is actually reachable and enabled in applicable configurations.

## 5. Explain the architecture at multiple abstraction levels

The document must provide a coherent progression from high-level architecture to implementation-level mechanisms.

### Level 1: System context

Explain:

- External actors and systems.
- Supported communication interfaces.
- Major system responsibilities.
- Hardware and software environment.
- Runtime versus development infrastructure.

### Level 2: Component architecture

Explain:

- Major components and subsystems.
- Component responsibilities.
- Interfaces and dependencies.
- Data ownership.
- Architectural boundaries.
- Initialization dependencies.
- Relationships between hardware, firmware, runtime and applications.

### Level 3: Functional mechanisms

Explain:

- Important algorithms.
- Processing stages.
- Dispatch and routing.
- Internal representations.
- State transitions.
- Resource management.
- Error propagation.
- Interactions between cooperating components.

### Level 4: Concrete implementation

Identify:

- Source files.
- Functions, types and symbols.
- Relevant branches and conditions.
- Important data fields.
- Implementation-specific constraints.
- Configuration-dependent behavior.
- Functional test references.

Each level must remain consistent with the others.

Do not stop at high-level component descriptions.

## 6. Required depth of functional explanation

For each significant mechanism, explain the following relationship:

Functional requirement › Architectural responsibility › Design decision › Implementing components › Processing mechanism › Data representation › State transition › Result or error behavior › Verification evidence › Limitations.

For example, a description of method invocation should cover, where applicable:

- How the target method is identified.
- How method references and tokens are resolved.
- How method metadata is obtained.
- How invocation type influences dispatch.
- How parameters are transferred.
- How execution state is represented.
- How interpreted and native invocation differ.
- How return values are propagated.
- How exceptions alter the invocation lifecycle.
- Which components own and modify the associated state.
- Which source locations implement each stage.
- Which tests exercise the behavior.

Do not merely state that method invocation is implemented.

Apply equivalent granularity to all significant functional mechanisms.

## 7. Expected writing style and granularity

Use concise but technically dense architectural prose, supported by structured explanations of concrete implementation mechanisms.

The following illustrates the expected style for an executable-content lifecycle section. It is an outline of topics to investigate, not an assertion that these mechanisms have a particular implementation.

**CAP processing and executable-content integration.** Describe how the runtime transforms an externally supplied CAP into an installed, executable application. Individual mechanisms include:

- Reception and accumulation of CAP data through the card-management command interface.
- Identification and processing of the supported CAP components.
- Construction of internal package metadata and component references.
- Resolution of imported packages against available ROM and dynamically loaded packages.
- Representation and resolution of class, field and method references.
- Initialization of package-associated static state.
- Invocation of the applet installation entry point and integration with the application registry.
- Persistence of relevant package and application state.
- Subsequent selection and execution through the JCRE and JCVM.
- Functional handling of incomplete operations and failed lifecycle transitions.

For every mechanism, identify its actual implementation, relevant source files and functions, intermediate representations, state changes and verification evidence.

Reference the existing security architecture for the complete security-specific CAP admission analysis.

The final document must not retain generic statements where source inspection supports a more precise description.

Apply this level of granularity throughout the architecture.

## 8. Document component responsibilities and interfaces

For each significant component, explain:

- Architectural purpose.
- Responsibilities.
- Responsibilities explicitly delegated elsewhere.
- Public or internal interfaces.
- Input and output representations.
- Dependencies.
- State owned by the component.
- Initialization and shutdown behavior.
- Interaction with other components.
- Error-reporting conventions.
- Resource requirements.
- Applicable configuration options.
- Important implementation locations.
- Functional verification evidence.

Identify actual component boundaries, including cases where the source tree does not align neatly with the logical architecture.

Distinguish logical decomposition from physical file organization.

Do not assume that each directory corresponds to an independent architectural component.

## 9. Reconstruct internal data representations

Document the central internal data structures necessary to understand the architecture.

For each important structure, explain:

- What it represents.
- Why it exists.
- Where it is defined.
- How it is constructed and initialized.
- Its architecturally significant fields.
- How it references or relates to other structures.
- Which components own it.
- Which components consume or modify it.
- Its lifecycle.
- Whether it is persistent or transient.
- How it is serialized and restored, where applicable.
- Its capacity and representation constraints.

Pay particular attention to:

- Package and application records.
- CAP component metadata.
- Class and method descriptors.
- Execution frames.
- Operand stacks and local variables.
- Object and array representations.
- Object references.
- Static field storage.
- Application registry.
- Logical-channel state.
- Persistent storage records.
- Transaction state.
- Native API objects.
- Cryptographic operation state.

Include data-model diagrams where they improve understanding.

Do not reproduce every internal structure definition.

Explain representation choices and relationships that influence overall system behavior.

## 10. Reconstruct complete execution flows

Trace representative operations through the actual implementation.

At minimum, consider:

### Firmware startup

Explain the sequence from the firmware entry point through platform initialization, persistent-state restoration, runtime initialization and readiness to process requests.

### APDU processing

Trace an incoming APDU from the external transport through buffering, parsing, command routing, application or card-manager processing and response transmission.

### CAP loading and installation

Trace executable content through reception, component processing, package representation, linking, persistence, installation and registration.

### Applet execution

Trace application selection, execution-context preparation, invocation of application entry points, bytecode interpretation and result propagation.

### Native API invocation

Explain how interpreted code invokes native functionality, including method resolution, argument handling, object interaction and return-value or exception propagation.

### Object allocation

Trace creation and initialization of representative objects and arrays, including their relationship to class metadata, memory management and runtime state.

### Persistent-state modification

Trace a representative persistent update through in-memory representation, transaction handling, storage operations and resulting durable state.

### Cryptographic operation

Trace a representative cryptographic API operation through native dispatch, object state, algorithm selection, backend processing and return-value generation.

### Exception processing

Trace a representative exception from its creation through interpreter or native processing, handler resolution, execution-state changes and eventual return or propagation.

### Reset and recovery

Explain what is reinitialized, what is preserved and how runtime state is reconstructed following reset.

### Application and package removal

Explain the relationship between lifecycle management, registry updates, object ownership, resource reclamation and persistent-state changes.

For every applicable flow:

- Identify entry and exit points.
- Identify participating components.
- Reference actual implementation functions.
- Explain important decisions and branches.
- Identify intermediate representations.
- Explain state mutations.
- Explain resource ownership and lifetime.
- Document functional error handling.
- Identify applicable tests.

Use sequence diagrams where appropriate.

Do not describe fictional execution paths that merely resemble a conventional Java Card implementation.

## 11. Explain state and lifecycle architecture

Identify significant stateful entities and their lifecycle models.

Where applicable, document:

- Firmware startup and operational states.
- Card lifecycle.
- Package lifecycle.
- Applet lifecycle.
- Logical-channel lifecycle.
- Secure-channel operational lifecycle.
- Execution-frame lifecycle.
- Object lifecycle.
- Persistent storage lifecycle.
- Transaction lifecycle.
- Cryptographic object and operation lifecycle.

For each lifecycle, explain:

- Defined states.
- State representation.
- Events that cause transitions.
- Components responsible for transitions.
- Preconditions.
- Resulting state changes.
- Resource allocation and release.
- Normal termination.
- Error termination.
- Reset and restoration behavior.

Use state-machine diagrams where beneficial.

Reference the security architecture for security-specific transition restrictions and invariants.

## 12. Explain design rationale and architectural trade-offs

Identify significant functional design decisions reflected in source code and project history.

For each major decision, explain:

- The problem being addressed.
- The selected solution.
- Documented rationale.
- Relevant alternatives, when supported by evidence.
- Implementation consequences.
- Performance implications.
- Memory implications.
- Portability considerations.
- Complexity and maintainability.
- Specification compatibility.
- Dependencies and limitations.

Pay particular attention to:

- Interpreter dispatch architecture.
- Execution-state representation.
- Object and reference representation.
- Static and instance field storage.
- ROM package integration.
- Dynamic package loading.
- Interpreted and native execution integration.
- Persistent storage layout.
- Transaction management.
- Hardware abstraction.
- Cryptographic backend integration.
- Build-time and runtime configuration.
- Resource management on a constrained microcontroller.

Explain architectural trade-offs without inventing undocumented motivations.

Where rationale is inferred from implementation, label it accordingly.

Do not invent alternatives that the project supposedly considered.

## 13. Document resource and performance architecture

Explain how the implementation uses and manages constrained platform resources.

Where applicable, identify:

- Firmware flash consumption.
- Persistent storage capacity.
- RAM allocation.
- VM stack organization.
- Object storage.
- Transient memory.
- APDU buffers.
- CAP loading buffers.
- Cryptographic working memory.
- Transaction metadata.
- Fixed-size tables.
- Compile-time resource limits.
- Runtime allocation.
- Resource reuse.
- Memory reclamation.
- Capacity-dependent behavior.

For important resource limits, identify the defining constants, configuration options or implementation structures.

Distinguish:

- Hardware limits.
- Compile-time limits.
- Runtime limits.
- Measured resource consumption.
- Calculated resource consumption.
- Qualitative performance implications.

Identify performance-sensitive mechanisms and any existing benchmarks.

Do not invent benchmark results or claim performance improvements without evidence.

Where measurements exist, document their hardware, configuration and execution conditions.

## 14. Document functional error handling and recovery

Explain how failures are represented, propagated and handled.

Cover, where applicable:

- Transport errors.
- APDU parsing errors.
- Unsupported commands.
- Invalid command parameters.
- CAP processing failures.
- Package dependency failures.
- Applet installation failures.
- Method resolution failures.
- Interpreter exceptions.
- Native API errors.
- Unsupported functionality.
- Allocation failures.
- Storage failures.
- Transaction failures.
- Cryptographic API errors.
- Reset and interrupted operations.

Identify:

- Error representations.
- Exception types.
- Status-word mapping.
- Components responsible for error translation.
- Cleanup responsibilities.
- Resulting state.
- Recovery behavior.
- Whether processing can continue.

Distinguish functional recovery mechanisms from security-specific fail-closed guarantees.

Reference the security architecture where failure behavior has already received detailed security analysis.

## 15. Document specification compatibility and supported functionality

Identify the implemented functional scope relative to the relevant Java Card, GlobalPlatform and communication specifications.

Determine actual support for:

- Specification versions.
- CAP formats and components.
- Bytecode instructions.
- Execution semantics.
- Java Card API packages.
- API classes and methods.
- Applet lifecycle features.
- GlobalPlatform commands.
- Communication protocol features.
- Cryptographic algorithms.
- Transaction semantics.
- Persistent and transient object behavior.
- Relevant optional features.

Classify functionality as:

- Implemented.
- Partially implemented.
- Unsupported.
- Configuration-dependent.
- Planned.
- Unresolved.

Where appropriate, identify known deviations from external specifications.

Distinguish API availability from complete behavioral compatibility.

Do not claim full Java Card or GlobalPlatform compliance merely because the implementation supports a subset of functionality or passes selected tests.

Avoid duplicating detailed compatibility matrices if maintained elsewhere in the repository. Reference their authoritative location and summarize the architectural implications.

## 16. Document build and development architecture

Explain how source code is transformed into the deployed system.

Cover, where applicable:

- Build-system entry points.
- Firmware targets.
- Source and library dependencies.
- Generated resources.
- ROM package generation.
- Build profiles.
- Compile-time feature selection.
- Hardware-specific configuration.
- Linker and memory-layout configuration.
- Firmware image generation.
- Deployment workflow.
- Host-side development utilities.
- Applet compilation and conversion.
- Test execution infrastructure.

Explain relevant architectural differences between production, development and test configurations.

Clearly identify components that are not part of the deployed firmware.

## 17. Functional verification and assurance

Identify evidence supporting the documented functional behavior.

Include, where available:

- Unit tests.
- Interpreter instruction tests.
- Object and memory-management tests.
- Java Card API tests.
- GlobalPlatform functional tests.
- APDU and transport tests.
- CAP loading and installation tests.
- Persistent storage tests.
- Transaction and recovery tests.
- Cryptographic known-answer tests.
- Applet execution tests.
- End-to-end integration tests.
- Interoperability tests.
- Hardware tests.
- Regression tests.
- Differential testing.
- Compatibility matrices.
- Benchmarks.

For significant functional claims, identify the relevant test files and test cases.

When available, record:

- Tested behavior.
- Analyzed revision.
- Configuration.
- Execution environment.
- Expected result.
- Observed result.
- Coverage limitations.

Distinguish:

- Source inspection.
- Existence of a test.
- Historical execution evidence.
- Tests executed during the current analysis.
- Verified compatibility.
- Unverified functionality.

Do not imply that the existence of a test proves that the test passed.

Do not imply that selected successful tests demonstrate complete specification compliance.

Review existing non-destructive tests and execute appropriate tests only where supported by the environment and repository instructions.

Record tests that could not be executed and why.

Reuse existing security verification references where relevant, without repeating the completed security assurance analysis.

## 18. Maintain functional requirement traceability

Map the complete applicable product requirement set defined or tracked in the repository.

Produce a traceability matrix containing, where applicable:

- Product requirement identifier.
- Required functionality.
- Relevant external specification.
- Responsible architectural component.
- Functional mechanism.
- Current implementation references.
- Verification evidence.
- Implementation status.
- Verification status.
- Known limitations.
- Reference to the detailed architecture section.

Every applicable product requirement must receive an explicit disposition.

If the repository does not maintain formal functional requirement identifiers, construct a clearly labeled descriptive functionality coverage matrix without introducing new normative requirements.

Do not use the traceability matrix as a substitute for detailed architectural explanations.

Conversely, do not introduce significant claims about supported functionality without supporting implementation evidence.

## 19. Source references

All significant implementation claims must be supported by concrete references.

Use a consistent format containing:

- Repository-relative source path.
- Function, class, type or symbol name.
- Relevant line range.
- Analyzed repository revision where necessary.

Where available, supplement these references with:

- Commit hashes.
- Product requirement identifiers.
- External specification references.
- Test identifiers.
- Recorded execution evidence.
- Existing security architecture references.

Prefer references that remain understandable after source-code line numbers change.

Never invent references.

Historical design documentation and historical test results are supplementary evidence, not substitutes for inspecting the current implementation.

## 20. Architecture diagrams

Include diagrams where they materially improve understanding.

At minimum, consider:

- System context.
- High-level component architecture.
- Component dependency relationships.
- Hardware and firmware layers.
- Firmware initialization sequence.
- APDU processing sequence.
- CAP loading and installation sequence.
- Interpreter execution architecture.
- Interpreted-to-native invocation.
- Object and reference data model.
- Package, class and method metadata relationships.
- Persistent storage organization.
- Transaction lifecycle.
- Application lifecycle.
- Reset and state-restoration sequence.
- Build and deployment architecture.

Use repository-compatible Mermaid diagrams where practical.

Keep diagrams readable by separating abstraction levels.

Do not create a single excessively large diagram covering the entire system.

Ensure that components, relationships, transitions and data flows shown in diagrams are supported by the implementation.

Reuse existing security architecture diagrams through references where they already adequately describe the relevant relationships.

Clearly distinguish implemented architecture from planned or proposed architecture.

## 21. Functional limitations and architectural debt

Provide a dedicated section describing:

- Unsupported features.
- Partially implemented functionality.
- Known specification deviations.
- Configuration-dependent behavior.
- Resource limitations.
- Hardware dependencies.
- Performance constraints.
- Architectural coupling.
- Maintainability limitations.
- Verification gaps.
- Known functional defects.
- Relevant technical debt.
- Unresolved inconsistencies between requirements, documentation and implementation.

Distinguish deliberate scope restrictions from incomplete implementation.

Do not silently treat unsupported functionality as a defect when it is explicitly outside the product scope.

Do not present planned improvements as implemented features.

Reference the security architecture for residual security risks.

## 22. Maintain consistency with the security architecture

Perform an explicit cross-document consistency review.

Verify that the functional and security architecture documents use compatible descriptions of:

- Component boundaries.
- Runtime responsibilities.
- Data representations.
- Execution flows.
- Lifecycle transitions.
- Hardware and firmware assumptions.
- Configuration differences.
- Persistent and transient state.
- Native API integration.
- Resource management.

Identify:

- Functional architecture sections that explain mechanisms used by the security architecture.
- Security architecture sections that provide complementary analysis.
- Differences in repository baseline.
- Contradictory claims.
- Obsolete references.
- Architectural changes that may require future security architecture maintenance.

Use precise cross-references instead of duplicating entire security sections.

Do not claim cross-document consistency where known discrepancies remain unresolved.

## 23. Document quality requirements

The resulting document must:

- Be self-contained and understandable without reading the entire source tree.
- Provide a coherent architectural narrative.
- Explain why the architecture has its current form.
- Use consistent terminology.
- Explain component interactions, not only individual components.
- Include concrete implementation details.
- Explain internal representations and lifecycle behavior.
- Include end-to-end execution flows.
- Reference actual source code.
- Distinguish intended, implemented and verified functionality.
- Identify configuration-dependent behavior.
- Clearly document limitations.
- Avoid unnecessary duplication.
- Complement the existing security architecture.
- Remain maintainable as the implementation evolves.

Do not impose an arbitrary document-length limit.

Completeness, technical precision, architectural clarity and traceability take precedence over brevity.

Use the planned document structure, adapting it where the discovered architecture warrants a different organization.

Record significant deviations from the plan and their rationale.

## 24. Final acceptance gate

Before declaring completion, perform a consistency and coverage review.

Verify that:

- All applicable work packages have been completed.
- All significant functional subsystems have been documented.
- Component responsibilities and dependencies are clear.
- Significant interfaces have been identified.
- Important internal data representations have been explained.
- Major design decisions and trade-offs have been documented.
- Representative end-to-end execution flows have been reconstructed.
- Lifecycle and state transitions have been documented.
- Resource management has been explained.
- Functional error handling and recovery have been documented.
- Supported and unsupported functionality is clearly distinguished.
- All applicable product requirements have explicit dispositions.
- Significant functional claims have implementation references.
- Functional verification evidence is accurately represented.
- Historical documentation has been reconciled with current implementation.
- Diagrams agree with the documented architecture.
- Configuration-dependent behavior is identified.
- Architectural limitations and verification gaps are visible.
- Cross-references to the security architecture are accurate.
- Cross-document inconsistencies are explicitly recorded.
- References point to actual repository content.
- No firmware behavior or normative requirements were changed.

Resolve documentation inconsistencies within the permitted scope.

Record remaining blockers and incomplete evidence explicitly.

## 25. Definition of done

The goal is complete when:

- `docs/FUNCTIONAL_ARCHITECTURE.md` contains the complete functional architecture reconstruction.
- `docs/FUNCTIONAL_ARCHITECTURE_PROGRESS.md` records work-package completion and remaining uncertainties.
- Functional requirement coverage is complete.
- Significant subsystem and execution-flow coverage is complete.
- The final acceptance review has been performed.
- Cross-document consistency with the existing security architecture has been reviewed.
- The document accurately represents the analyzed repository revision.
- Significant unsupported functional claims have been removed or qualified.

Provide a final execution summary containing:

- Analyzed repository revision and configurations.
- Existing security architecture baseline.
- Created or modified documentation files.
- Completed work packages.
- Functional subsystem coverage.
- Functional requirement coverage.
- Reconstructed execution flows.
- Verification evidence reviewed.
- Tests executed, if any, and their actual results.
- Outstanding functional limitations.
- Unresolved architectural questions.
- Discrepancies with the existing security architecture.
- Deviations from the original plan.

Do not declare completion solely because a document exists.

Completion requires architectural coverage, implementation-level evidence, functional traceability and internal consistency.