#include "ccid_apdu_route.hpp"

#include <array>
#include <cstdio>
#include <cstdlib>

namespace {

void check(const bool condition, const char *name) {
  if (!condition) {
    std::fprintf(stderr, "TEST:FAIL %s\n", name);
    std::exit(1);
  }
  std::printf("TEST:PASS %s\n", name);
}

} // namespace

int main() {
  using pico_jcvm::CcidApduRoute;
  using pico_jcvm::route_ccid_apdu;

  constexpr std::array<uint8_t, 5> select_default_isd = {
      0x00, 0xa4, 0x04, 0x00, 0x00};
  constexpr std::array<uint8_t, 13> select_explicit_isd = {
      0x00, 0xa4, 0x04, 0x00, 0x08, 0xa0, 0x00,
      0x00, 0x01, 0x51, 0x00, 0x00, 0x00};
  constexpr std::array<uint8_t, 10> select_applet = {
      0x00, 0xa4, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x62, 0x03};
  constexpr std::array<uint8_t, 5> gp_delete = {
      0x80, 0xe4, 0x00, 0x00, 0x00};
  constexpr std::array<uint8_t, 5> public_get_data = {
      0x80, 0xca, 0x00, 0x66, 0x00};
  constexpr std::array<uint8_t, 5> applet_apdu = {
      0x80, 0x10, 0x00, 0x00, 0x00};
  constexpr std::array<uint8_t, 5> applet_get_response = {
      0x00, 0xc0, 0x00, 0x00, 0x00};
  constexpr std::array<uint8_t, 5> secure_get_response = {
      0x84, 0xc0, 0x00, 0x00, 0x00};

  check(route_ccid_apdu(select_default_isd.data(), select_default_isd.size(),
                        true, true) == CcidApduRoute::SelectIsd,
        "default ISD selection routes to card manager");
  check(route_ccid_apdu(select_explicit_isd.data(), select_explicit_isd.size(),
                        true, true) == CcidApduRoute::SelectIsd,
        "explicit ISD AID selection routes to card manager");
  check(route_ccid_apdu(select_applet.data(), select_applet.size(), true,
                        false) == CcidApduRoute::SelectApplet,
        "applet SELECT routes to applet selection handler");
  // APDU-06: with an applet selected, every command except SELECT goes to it;
  // the card manager takes GP commands only while it is itself selected.
  check(route_ccid_apdu(gp_delete.data(), gp_delete.size(), true, true) ==
            CcidApduRoute::Applet,
        "GP-space command reaches the selected applet");
  check(route_ccid_apdu(gp_delete.data(), gp_delete.size(), true, false) ==
            CcidApduRoute::ProtectedCardManager,
        "protected GP command routes to the card manager when it is selected");
  check(pico_jcvm::authorize_ccid_apdu_route(
            CcidApduRoute::ProtectedCardManager, true, false) ==
            CcidApduRoute::AuthenticationFailed,
        "failed SCP authentication cannot fall through to selected applet");
  check(pico_jcvm::authorize_ccid_apdu_route(
            CcidApduRoute::ProtectedCardManager, true, true) ==
            CcidApduRoute::ProtectedCardManager,
        "authenticated GP command remains on the card-manager route");
  check(pico_jcvm::authorize_ccid_apdu_route(
            CcidApduRoute::Applet, true, false) == CcidApduRoute::Applet,
        "active SCP03 does not block ordinary applet APDUs");
  check(pico_jcvm::authorize_ccid_apdu_route(
            CcidApduRoute::PublicCardManager, true, false) ==
            CcidApduRoute::PublicCardManager,
        "active SCP03 does not block public card-manager commands");
  check(route_ccid_apdu(public_get_data.data(), public_get_data.size(), true,
                        true) == CcidApduRoute::Applet,
        "GP GET DATA reaches the selected applet");
  check(route_ccid_apdu(public_get_data.data(), public_get_data.size(), true,
                        false) == CcidApduRoute::PublicCardManager,
        "GP GET DATA routes to the card manager when it is selected");
  for (const uint8_t ins : {0x50, 0x82, 0xd8, 0xe6, 0xe8, 0xf2, 0xcb}) {
    const std::array<uint8_t, 5> gp_command = {
        static_cast<uint8_t>(ins == 0x82 ? 0x84 : 0x80), ins, 0, 0, 0};
    check(route_ccid_apdu(gp_command.data(), gp_command.size(), true, true) ==
              CcidApduRoute::Applet,
          "GP INS reaches the selected applet");
  }
  check(route_ccid_apdu(gp_delete.data(), gp_delete.size(), false, true) ==
            CcidApduRoute::PoweredOff,
        "powered-off card rejects card-manager APDU before dispatch");
  check(pico_jcvm::route_ccid_xfr_block(
            1, gp_delete.data(), gp_delete.size(), true, true) ==
            CcidApduRoute::InvalidSlot,
        "nonzero CCID slot is rejected before APDU dispatch");
  check(route_ccid_apdu(applet_apdu.data(), applet_apdu.size(), true, true) ==
            CcidApduRoute::Applet,
        "ordinary APDU routes to selected applet");
  check(route_ccid_apdu(applet_apdu.data(), applet_apdu.size(), true, false) ==
            CcidApduRoute::NoApplet,
        "ordinary APDU has no applet route when none is selected");
  check(route_ccid_apdu(applet_get_response.data(), applet_get_response.size(),
                        true, true) == CcidApduRoute::Applet,
        "applet GET RESPONSE stays with selected applet without manager data");
  check(route_ccid_apdu(applet_get_response.data(), applet_get_response.size(),
                        true, true, true) == CcidApduRoute::PublicCardManager,
        "GET RESPONSE routes to manager while its segmented response is pending");
  check(route_ccid_apdu(secure_get_response.data(), secure_get_response.size(),
                        true, false) == CcidApduRoute::PublicCardManager,
        "secure-channel GET RESPONSE stays on manager path");
  check(route_ccid_apdu(secure_get_response.data(), secure_get_response.size(),
                        true, true) == CcidApduRoute::Applet,
        "84 C0 without pending manager data reaches the selected applet");
  check(route_ccid_apdu(nullptr, 5, true, false) == CcidApduRoute::Invalid,
        "null APDU input is invalid");
  // Review finding #16: ISO GET DATA belongs to the selected applet; the
  // card manager answers it only while no applet is selected.
  constexpr std::array<uint8_t, 5> iso_get_data = {
      0x00, 0xcb, 0x3f, 0xff, 0x00};
  check(route_ccid_apdu(iso_get_data.data(), iso_get_data.size(), true,
                        false) == CcidApduRoute::PublicCardManager,
        "ISO GET DATA without a selected applet stays with the card manager");
  check(route_ccid_apdu(iso_get_data.data(), iso_get_data.size(), true,
                        true) == CcidApduRoute::Applet,
        "ISO GET DATA reaches the selected applet");
  // Review B6: only the basic channel is supported, so channel bits and the
  // command-chaining bit of an interindustry CLA are rejected, not ignored.
  struct ClaCase { uint8_t cla; uint16_t sw; };
  for (const ClaCase c : {ClaCase{0x01, 0x6881}, ClaCase{0x03, 0x6881},
                          ClaCase{0x40, 0x6881}, ClaCase{0x4f, 0x6881},
                          ClaCase{0x10, 0x6884}, ClaCase{0x50, 0x6881},
                          ClaCase{0xff, 0x6e00}, ClaCase{0x20, 0x6e00}}) {
    const std::array<uint8_t, 5> apdu = {c.cla, 0x10, 0x00, 0x00, 0x00};
    check(route_ccid_apdu(apdu.data(), apdu.size(), true, true) ==
              CcidApduRoute::InvalidCla &&
          pico_jcvm::ccid_invalid_cla_status(c.cla) == c.sw,
          "unsupported CLA is rejected with its status word");
  }
  for (const uint8_t cla : {0x00, 0x04, 0x0c, 0x80, 0x84, 0xb0}) {
    const std::array<uint8_t, 5> apdu = {cla, 0x10, 0x00, 0x00, 0x00};
    check(route_ccid_apdu(apdu.data(), apdu.size(), true, true) ==
              CcidApduRoute::Applet,
          "basic-channel and proprietary CLA still reach the applet");
  }
  std::puts("TEST:SUMMARY pass=45 fail=0");
  return 0;
}
