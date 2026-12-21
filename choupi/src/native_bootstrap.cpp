// INV-03 Phase 9: ROM bootstrap bodies. The ARM and PC images start the VM
// through VmBootstrap.enterVpcdInstallerContext, which has nothing to do:
// card registry and installer state are set up in C++ before it runs. The
// VmBootstrap constructor is unused and initialises nothing.
// VmBootstrap.initializeCardRegistry (STM32 entry point) is a no-op since the
// legacy PlateformeGlobale registry was removed (INV03-GP-API-20261220).

#include "jc_types/jref_t.hpp"

namespace jcvm {

void pico_jcvm_boot_VmBootstrap_init(jref_t) {}

void pico_jcvm_boot_VmBootstrap_enterVpcdInstallerContext() {}

void pico_jcvm_boot_VmBootstrap_initializeCardRegistry() {}

} // namespace jcvm
