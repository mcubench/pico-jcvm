#ifndef PICO_JCVM_APDU_STATUS_HPP
#define PICO_JCVM_APDU_STATUS_HPP

#include <cstddef>
#include <cstdint>

// A SELECT response with SW1=61 means the applet is selected and has more
// response data available through GET RESPONSE.
constexpr bool select_status_keeps_applet_selected(uint16_t status) noexcept {
  return status == 0x9000 || (status & 0xff00) == 0x6100;
}

// Return the response-data limit encoded by the Le field of a short or
// extended APDU (Le=00 means 256, extended Le=0000 means 65536). For the
// status word, callers must reserve their own two bytes. Frames without Le
// and malformed frames use the provided implementation buffer limit.
constexpr size_t short_apdu_response_data_limit(
    const uint8_t *command, size_t command_length,
    size_t fallback_limit) noexcept {
  if (command == nullptr || command_length < 5) return fallback_limit;
  size_t le = fallback_limit;
  if (command_length == 5) {
    le = command[4] == 0 ? 256 : command[4];
  } else if (command[4] != 0) {
    // A short case-4 APDU has nonzero Lc and one trailing Le byte. Case-3
    // APDUs do not constrain this response.
    if (command_length != static_cast<size_t>(6 + command[4])) {
      return fallback_limit;
    }
    const uint8_t encoded = command[command_length - 1];
    le = encoded == 0 ? 256 : encoded;
  } else if (command_length >= 7) {
    // Extended: case 2E is 00 Le1 Le2; case 4E is 00 Lc1 Lc2 data Le1 Le2
    // (v0.4.1 review I-02). Case 3E does not constrain the response.
    const size_t field = (static_cast<size_t>(command[5]) << 8) | command[6];
    size_t encoded = 0;
    if (command_length == 7) {
      encoded = field;
    } else if (field != 0 && command_length == 9 + field) {
      encoded = (static_cast<size_t>(command[command_length - 2]) << 8) |
                command[command_length - 1];
    } else {
      return fallback_limit;
    }
    le = encoded == 0 ? 65536 : encoded;
  }
  return le < fallback_limit ? le : fallback_limit;
}

#endif
