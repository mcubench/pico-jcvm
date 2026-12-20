// INV-03 Phase 9: ROM bootstrap bodies. The ARM and PC images start the VM
// through VmBootstrap.enterVpcdInstallerContext, which has nothing to do:
// card registry and installer state are set up in C++ before it runs. The
// two constructors are private or unused and initialise nothing.
// VmBootstrap.initializeCardRegistry (STM32 entry point, builds the legacy
// PlateformeGlobale registry) stays Java until INV03-GP-API-20261220.

#include "jc_types/jref_t.hpp"

namespace jcvm {

void pico_jcvm_boot_VmBootstrap_init(jref_t) {}

void pico_jcvm_boot_VmBootstrap_enterVpcdInstallerContext() {}

void runtime_SecureRandomBridge_init(jref_t) {}

} // namespace jcvm
