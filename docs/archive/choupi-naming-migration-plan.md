# CHOUPI class and method naming migration

**Status** Implemented in the local checkout after the code identity step of the [pico-jcvm project rename](../rename-pico-jcvm-plan.md). The build wrappers apply tracked SDK patches to the existing submodule pins. Repository and workspace cutover is tracked separately.

## Naming convention

- Use `pico.jcvm.runtime.RuntimeBridge` for the private ROM bridge and `pico.jcvm.boot.VmBootstrap` for startup. Name the entry methods `initializeCardRegistry` and `enterVpcdInstallerContext` to describe their distinct roles. `SecureRandomBridge` sorts after `RuntimeBridge` to preserve the converter's class token assignment.
- Use concise C++ names in the existing `jcvm` namespace. Keep the owning class in generated entry-point names for clarity. The default for private ROM methods can be `runtime_<Class>_<method>`, for example `jcvm::runtime_RuntimeBridge_makeTransientByteArray`. Use one generator rule scoped to the private bridge package. Preserve existing symbols for standard Java Card and GlobalPlatform packages.
- Keep method names that already say what they do, such as `makeTransientByteArray` and `registerAppletUsingInstallAID`. Where names need clarification, map them explicitly in the migration. For example, `arrayCopyRepack` and `arrayCopyRepackNonAtomic` can become `copyPrimitiveArrayRangeAtomic` and `copyPrimitiveArrayRangeNonAtomic`. These methods copy the encoded primitive range, which can span different element widths. Retain distinctions such as atomic versus non-atomic writes and current versus previous context.
- Use ordinary operation names for direct C++ calls where an existing helper already expresses the behavior. Keep generated dispatch identity and array handling based on the JCA method and descriptor, including overloads. Preserve standardized Java Card API spellings.
- Use `pico.jcvm.rommask` for the host generator. Keep upstream attribution, licenses and historical evidence. Keep the hardware-facing names listed in the [project rename plan](../rename-pico-jcvm-plan.md).

## Compatibility and follow-ups

Preserve public Java Card and GlobalPlatform identities, public export
linkage, private ROM import rejection, installed-state compatibility and
native dispatch behavior. The private ROM bridge retains AID
`A0000000600001`, version 1.0, class token 0 and method token 53 for
shareable lookup. The generated native dispatcher serves that lookup.
The boot package retains AID `01234556789ABCDE` and version
1.0. Validate ROM identities and startup coordinates when changing private
names or generated dispatch.

The inherited `PlateformeGlobale` class and `Interpretor` spelling remain
separate follow-ups. Changes to exported GlobalPlatform types need a
compatibility review. The [disposition record](../../.agent/archive/2026-12-01-task-dispositions.md#superseded-bring-up-notes)
locates the original migration and validation checklist.
