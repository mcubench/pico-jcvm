// INV-03 Phase 8: org.globalplatform.GPSystem members that need no card
// registry. The card offers no GlobalPlatform CVM or Secure Channel service
// to applets and does not let applets change the ATR historical bytes, so
// these report absence or refusal exactly as the former Java bodies did.
// The registry-backed members stay Java until the decision recorded as
// INV03-GP-API-20261220 in .agent/EXT_REQUESTS.md.

#include "jc_types/jref_t.hpp"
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

} // namespace jcvm
