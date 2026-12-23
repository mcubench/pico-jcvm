#ifndef PICO_JCVM_SHORT_APDU_HPP
#define PICO_JCVM_SHORT_APDU_HPP

#include <array>
#include <cstdint>
#include <cstring>

namespace pico_jcvm {

constexpr uint16_t kMaxExtendedApduData = 1022;
constexpr uint8_t kT1DefaultIfsc = 32;
constexpr uint8_t kCcidMaxIfsd = 254;

struct ShortApduCommand {
  uint16_t incoming_length = 0;
  uint16_t expected_response_length = 0;
  bool has_expected_response_length = false;
  uint8_t data_offset = 5;
  bool extended = false;
};

// Parse ISO 7816 short APDU cases 1, 2S, 3S, and 4S.
inline bool parse_short_apdu(const uint8_t *command, const uint16_t length,
                             ShortApduCommand &parsed) noexcept {
  parsed = {};
  if (command == nullptr || length < 4) {
    return false;
  }
  if (length == 4) {
    return true; // Case 1
  }
  if (length == 5) {
    parsed.has_expected_response_length = true; // Case 2S
    parsed.expected_response_length = command[4] == 0 ? 256 : command[4];
    return true;
  }

  const uint16_t incoming_length = command[4];
  if (incoming_length == 0) {
    return false;
  }
  if (length == static_cast<uint16_t>(5 + incoming_length)) {
    parsed.incoming_length = incoming_length; // Case 3S
    return true;
  }
  if (length == static_cast<uint16_t>(6 + incoming_length)) {
    parsed.incoming_length = incoming_length; // Case 4S
    parsed.has_expected_response_length = true;
    const uint8_t le = command[length - 1];
    parsed.expected_response_length = le == 0 ? 256 : le;
    return true;
  }
  return false;
}

// Parse the extended cases after ruling out the unambiguous short cases.
inline bool parse_applet_apdu(const uint8_t *command, uint16_t length,
                              ShortApduCommand &parsed) noexcept {
  if (parse_short_apdu(command, length, parsed)) return true;
  if (command == nullptr || length < 7 || command[4] != 0) return false;

  const uint16_t field =
      static_cast<uint16_t>((command[5] << 8) | command[6]);
  parsed.extended = true;
  parsed.data_offset = 7;
  if (length == 7) { // Case 2E
    parsed.has_expected_response_length = true;
    parsed.expected_response_length =
        field == 0 || field > 32767 ? 32767 : field;
    return true;
  }

  if (field == 0 || field > kMaxExtendedApduData) return false;
  const unsigned end = 7u + field;
  if (length != end && length != end + 2) return false;
  parsed.incoming_length = field;
  if (length == end + 2) { // Case 4E
    const uint16_t le =
        static_cast<uint16_t>((command[end] << 8) | command[end + 1]);
    parsed.has_expected_response_length = true;
    parsed.expected_response_length =
        le == 0 || le > 32767 ? 32767 : le;
  }
  return true;
}

// SCP03 protection of a card-manager response of at most kMaxExtendedApduData
// plaintext bytes adds up to one block of R-ENC ISO padding and an 8-byte
// R-MAC. The plaintext limit stays kMaxExtendedApduData; buffers that hold
// the protected stream before 61xx segmentation reserve this headroom
// (daily review 2026-12-22, DR-20261222-M1).
constexpr uint16_t kMaxSecureResponseOverhead = 16 + 8;

class ShortApduResponseChain {
public:
  static constexpr uint16_t capacity =
      kMaxExtendedApduData + kMaxSecureResponseOverhead;

  // Response data can carry secrets; queue() and the last take() clear the
  // whole buffer so no earlier response survives (CCID-13, Step 4 C5).
  bool queue(const uint8_t *data, const uint16_t length) noexcept {
    this->length_ = 0;
    this->offset_ = 0;
    std::memset(this->data_.data(), 0, this->data_.size());
    if ((data == nullptr && length != 0) || length > this->data_.size()) {
      return false;
    }
    if (length != 0) {
      std::memcpy(this->data_.data(), data, length);
    }
    this->length_ = length;
    this->offset_ = 0;
    return true;
  }

  bool has_pending() const noexcept { return this->offset_ < this->length_; }

  uint16_t take(const uint16_t expected_length, uint8_t *output,
                const uint16_t output_capacity,
                uint16_t &status_word) noexcept {
    if (!this->has_pending() || output == nullptr || expected_length == 0 ||
        output_capacity == 0) {
      return 0;
    }
    const uint16_t remaining = this->length_ - this->offset_;
    // The smallest of the three bounds, so a caller buffer is never overrun.
    uint16_t count = expected_length < output_capacity ? expected_length
                                                       : output_capacity;
    if (remaining < count) count = remaining;
    std::memcpy(output, this->data_.data() + this->offset_, count);
    this->offset_ = static_cast<uint16_t>(this->offset_ + count);
    const uint16_t bytes_left = this->length_ - this->offset_;
    if (bytes_left == 0) {
      status_word = 0x9000;
      std::memset(this->data_.data(), 0, this->length_);
      this->length_ = 0;
      this->offset_ = 0;
    } else {
      const uint16_t sw2 = bytes_left >= 256 ? 0 : bytes_left;
      status_word = static_cast<uint16_t>(0x6100 | sw2);
    }
    return count;
  }

private:
  std::array<uint8_t, capacity> data_{};
  uint16_t length_ = 0;
  uint16_t offset_ = 0;
};

} // namespace pico_jcvm

#endif // PICO_JCVM_SHORT_APDU_HPP
