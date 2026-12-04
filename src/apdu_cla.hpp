#ifndef PICO_JCVM_APDU_CLA_HPP
#define PICO_JCVM_APDU_CLA_HPP

#include <cstdint>

namespace pico_jcvm {

constexpr bool is_valid_cla(uint8_t cla) noexcept {
  return cla != 0xff && (cla & 0xe0) != 0x20;
}

constexpr uint8_t cla_channel(uint8_t cla) noexcept {
  if (!is_valid_cla(cla)) return 0;
  return (cla & 0x40) == 0 ? cla & 0x03 : (cla & 0x0f) + 4;
}

constexpr bool is_chaining_cla(uint8_t cla) noexcept {
  return is_valid_cla(cla) && (cla & 0x10) != 0;
}

constexpr bool is_secure_messaging_cla(uint8_t cla) noexcept {
  return is_valid_cla(cla) && (cla & ((cla & 0x40) == 0 ? 0x0c : 0x20)) != 0;
}

constexpr bool is_interindustry_cla(uint8_t cla) noexcept {
  return (cla & 0x80) == 0;
}

} // namespace pico_jcvm

#endif
