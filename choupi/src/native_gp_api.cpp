// INV-03 Phase 8: org.globalplatform.GPSystem members that need no card
// registry. The card offers no GlobalPlatform CVM or Secure Channel service
// to applets and does not let applets change the ATR historical bytes, so
// these report absence or refusal exactly as the former Java bodies did.
// The registry-backed members refuse with SecurityException, as the former
// Java bodies did on Pico 2: they looked up a registry applet at A00000A55101
// that the card never creates (user decision INV03-GP-API-20261220: no card
// registry, card lock, termination or content-state change is offered to
// applets, and the legacy registry classes were removed).

#include "jc_types/jref_t.hpp"
#include "exceptions.hpp"
#include "types.hpp"

namespace jcvm {

void org_globalplatform_GPSystem_init(jref_t) {}

// No CVM is offered: GPSystem.getCVM returns null for every identifier.
jref_t org_globalplatform_GPSystem_getCVM(jbyte_t) { return jref_t(); }

// No Secure Channel service is offered to applets.
jref_t org_globalplatform_GPSystem_getSecureChannel() { return jref_t(); }

// The ATR historical bytes cannot be changed; the buffer is not read.
jbool_t org_globalplatform_GPSystem_setATRHistBytes(jref_t, jshort_t, jbyte_t) {
  return FALSE;
}

namespace {
[[noreturn]] void refuseRegistryAccess() { throw Exceptions::SecurityException; }
} // namespace

jbyte_t org_globalplatform_GPSystem_getCardState() { refuseRegistryAccess(); }
jbyte_t org_globalplatform_GPSystem_getCardContentState() { refuseRegistryAccess(); }
jref_t org_globalplatform_GPSystem_getRegistryEntry(jref_t) { refuseRegistryAccess(); }
jref_t org_globalplatform_GPSystem_getService(jref_t, jshort_t) { refuseRegistryAccess(); }
jbool_t org_globalplatform_GPSystem_lockCard() { refuseRegistryAccess(); }
jbool_t org_globalplatform_GPSystem_terminateCard() { refuseRegistryAccess(); }
jbool_t org_globalplatform_GPSystem_setCardContentState(jbyte_t) { refuseRegistryAccess(); }

// Member-free shells that keep the export class tokens of the removed legacy
// registry classes (review INV03-REVIEW-20261221 D2); private, never called.
void org_globalplatform_PlateformeGlobale_init(jref_t) {}
void org_globalplatform_entity_file_init(jref_t) {}
void org_globalplatform_globalServiceProvider_init(jref_t) {}

} // namespace jcvm
