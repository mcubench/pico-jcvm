#ifndef PICO_JCVM_CAP_APPLET_INSTALL_OFFSET_HPP
#define PICO_JCVM_CAP_APPLET_INSTALL_OFFSET_HPP

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace pico_jcvm::cap_applet {

inline uint16_t be16(const uint8_t *data) noexcept {
  return static_cast<uint16_t>((static_cast<uint16_t>(data[0]) << 8) |
                               data[1]);
}

// Install method offset of the applet `aid` in a stored CAP's Applet
// component (tag 3). Check the complete component framing before returning
// an offset, including frames after the Applet component.
inline bool find_cap_applet_install_offset(const uint8_t *code, size_t length,
                                    const uint8_t *aid, uint8_t aid_length,
                                    uint16_t &install_offset) noexcept {
  if (code == nullptr || aid == nullptr || aid_length < 5 || aid_length > 16)
    return false;
  size_t offset = 0;
  uint16_t resolved_offset = 0;
  bool found = false;
  while (offset < length) {
    if (length - offset < 3) return false;
    const uint8_t tag = code[offset];
    const size_t component_length = be16(code + offset + 1);
    if (component_length > length - offset - 3) return false;
    if (tag == 3) {
      if (found || component_length < 1) return false;
      const uint8_t *payload = code + offset + 3;
      const uint8_t count = payload[0];
      size_t cursor = 1;
      for (uint8_t index = 0; index < count; ++index) {
        if (cursor >= component_length) return false;
        const uint8_t current_length = payload[cursor++];
        if (current_length < 5 || current_length > 16 ||
            current_length > component_length - cursor ||
            component_length - cursor - current_length < 2) {
          return false;
        }
        const bool matches = current_length == aid_length &&
                             std::memcmp(payload + cursor, aid,
                                         aid_length) == 0;
        const size_t offset_index = cursor + current_length;
        if (matches) {
          if (found) return false;
          found = true;
          resolved_offset = be16(payload + offset_index);
        }
        cursor = offset_index + 2;
      }
      // 0 is the Method handler-count byte and 0xFFFF the inherited-vtable
      // marker; neither is ever an install method (CAP-06).
      if (cursor != component_length || !found || resolved_offset == 0 ||
          resolved_offset == UINT16_MAX)
        return false;
    }
    offset += 3 + component_length;
  }
  if (!found) return false;
  install_offset = resolved_offset;
  return true;
}

} // namespace pico_jcvm::cap_applet

#endif // PICO_JCVM_CAP_APPLET_INSTALL_OFFSET_HPP
