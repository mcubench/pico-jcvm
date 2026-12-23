#ifndef PICO_JCVM_CCID_RX_FRAMING_HPP
#define PICO_JCVM_CCID_RX_FRAMING_HPP

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace ccid_rx {

constexpr size_t kHeaderSize = 10;
constexpr uint8_t kSlotCount = 1;
constexpr uint8_t kXfrBlock = 0x6f;
constexpr uint8_t kSlotActive = 0;

enum class FrameStatus : uint8_t { NeedMore, Complete, Invalid };

inline uint32_t read_le32(const uint8_t *bytes) noexcept {
  return static_cast<uint32_t>(bytes[0]) |
         (static_cast<uint32_t>(bytes[1]) << 8) |
         (static_cast<uint32_t>(bytes[2]) << 16) |
         (static_cast<uint32_t>(bytes[3]) << 24);
}

inline size_t next_transfer_size(size_t buffer_capacity, size_t endpoint_size,
                                 size_t received, size_t expected) noexcept {
  if (received >= buffer_capacity ||
      (expected != 0 && received >= expected)) {
    return 0;
  }
  size_t remaining = buffer_capacity - received;
  if (expected != 0) remaining = std::min(remaining, expected - received);
  return std::min(remaining, endpoint_size);
}

inline FrameStatus inspect(const uint8_t *buffer, size_t received,
                           size_t buffer_capacity, size_t max_message,
                           uint8_t active_slot_state,
                           size_t &expected) noexcept {
  expected = 0;
  if (received > buffer_capacity || max_message < kHeaderSize ||
      (received != 0 && buffer == nullptr)) {
    return FrameStatus::Invalid;
  }
  if (received < kHeaderSize) return FrameStatus::NeedMore;

  const uint32_t payload_length = read_le32(buffer + 1);
  const size_t max_payload = max_message - kHeaderSize;
  // Compare before adding: the wire length is untrusted and 32-bit.
  if (payload_length > max_payload) {
    return FrameStatus::Invalid;
  }
  expected = kHeaderSize + static_cast<size_t>(payload_length);
  // A bad bSlot or an XfrBlock to an inactive card is well framed: consume it
  // whole and let check_command() answer it with a slot error (CCID-02).
  static_cast<void>(active_slot_state);
  if (received > expected) return FrameStatus::Invalid;
  return received == expected ? FrameStatus::Complete : FrameStatus::NeedMore;
}

struct Rejection {
  bool reject;
  uint8_t type;   // RDR_to_PC message type
  uint8_t status; // bStatus: bmCommandStatus (bits 6-7) | bmICCStatus
  uint8_t error;  // bError
};

// CCID Rev 1.1 §6.2.6 slot-error replies for a complete message (CCID-02).
inline Rejection check_command(const uint8_t *header,
                               uint8_t slot_state) noexcept {
  constexpr uint8_t kFailed = 0x40;
  const uint8_t type = header[0];
  const bool known = type == 0x62 || type == 0x63 || type == 0x65 ||
                     type == kXfrBlock || type == 0x72;
  if (!known) {
    // Defined but unsupported commands answer in their own reply type.
    uint8_t unsupported_reply = 0x81; // SlotStatus (also for undefined types)
    if (type == 0x61 || type == 0x6c || type == 0x6d) unsupported_reply = 0x82;
    if (type == 0x6b) unsupported_reply = 0x83;
    if (type == 0x69) unsupported_reply = 0x80;
    if (type == 0x73) unsupported_reply = 0x84;
    return {true, unsupported_reply,
            static_cast<uint8_t>(kFailed | slot_state), 0x00};
  }
  const uint8_t reply = (type == 0x62 || type == kXfrBlock) ? 0x80 : 0x81;
  if (header[5] >= kSlotCount) return {true, reply, kFailed | 0x02, 0x05};
  const uint8_t failed = static_cast<uint8_t>(kFailed | slot_state);
  if (type != kXfrBlock) {
    // Payload-free commands: dwLength (bytes 1-4) must be 0.
    for (uint8_t offset = 1; offset <= 4; ++offset) {
      if (header[offset] != 0) return {true, reply, failed, offset};
    }
    // Byte 7 is bPowerSelect (0..3) for IccPowerOn, else reserved, as 8-9.
    const uint8_t max_byte7 = type == 0x62 ? 3 : 0;
    if (header[7] > max_byte7) return {true, reply, failed, 7};
    if (header[8] != 0) return {true, reply, failed, 8};
    if (header[9] != 0) return {true, reply, failed, 9};
  }
  if (type == kXfrBlock && slot_state != kSlotActive) {
    return {true, 0x80, kFailed | 0x01, 0xfe};
  }
  return {false, 0, 0, 0};
}

constexpr uint8_t kSlotNoCard = 0x02;

// R042-1-2: until the VM bootstrap has returned 9000 the reader reports that
// no card is present. IccPowerOn fails with ICC_MUTE, XfrBlock is refused, and
// slot status, power-off and abort answer with bmICCStatus 2, so no APDU can
// reach the card manager or an applet. Returns reject=false only when card
// service is ready; otherwise the returned reply answers the command.
inline Rejection check_card_service(const uint8_t *header,
                                    bool card_service_ready) noexcept {
  if (card_service_ready) return {false, 0, 0, 0};
  constexpr uint8_t kFailed = 0x40;
  const Rejection malformed = check_command(header, kSlotNoCard);
  if (malformed.reject) {
    return {true, malformed.type,
            static_cast<uint8_t>((malformed.status & 0xc0) | kSlotNoCard),
            malformed.error};
  }
  if (header[0] == 0x62) return {true, 0x80, kFailed | kSlotNoCard, 0xfe};
  return {true, 0x81, kSlotNoCard, 0x00};
}

inline bool transfer_fits(size_t transferred, size_t armed,
                          size_t received, size_t buffer_capacity) noexcept {
  return transferred <= armed && received <= buffer_capacity &&
         transferred <= buffer_capacity - received;
}

} // namespace ccid_rx

#endif // PICO_JCVM_CCID_RX_FRAMING_HPP
