#include "ccid_rx_framing.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>

namespace {
constexpr size_t kBufferCapacity = 320;
constexpr size_t kMaxMessage = 300;
constexpr size_t kEndpointSize = 64;

void set_payload(std::array<uint8_t, kBufferCapacity> &frame,
                 uint32_t payload) {
  frame[1] = static_cast<uint8_t>(payload);
  frame[2] = static_cast<uint8_t>(payload >> 8);
  frame[3] = static_cast<uint8_t>(payload >> 16);
  frame[4] = static_cast<uint8_t>(payload >> 24);
}

void framing_rejects_wrapped_lengths() {
  std::array<uint8_t, kBufferCapacity> frame{};
  frame[0] = 0x6f;
  size_t expected = 123;
  for (uint64_t length = 0xfffffff6ull; length <= 0xffffffffull; ++length) {
    set_payload(frame, static_cast<uint32_t>(length));
    const auto result = ccid_rx::inspect(frame.data(), 10, frame.size(),
                                         kMaxMessage, 0, expected);
    assert(result == ccid_rx::FrameStatus::Invalid);
    assert(expected == 0);
  }
}

void framing_accepts_exact_maximum_and_fragmentation() {
  std::array<uint8_t, kBufferCapacity> frame{};
  frame[0] = 0x6f;
  set_payload(frame, static_cast<uint32_t>(kMaxMessage - 10));
  size_t expected = 0;
  assert(ccid_rx::inspect(frame.data(), 5, frame.size(), kMaxMessage, 0,
                          expected) == ccid_rx::FrameStatus::NeedMore);
  assert(expected == 0);
  assert(ccid_rx::inspect(frame.data(), 10, frame.size(), kMaxMessage, 0,
                          expected) == ccid_rx::FrameStatus::NeedMore);
  assert(expected == kMaxMessage);
  assert(ccid_rx::inspect(frame.data(), kMaxMessage - 1, frame.size(),
                          kMaxMessage, 0, expected) ==
         ccid_rx::FrameStatus::NeedMore);
  assert(ccid_rx::inspect(frame.data(), kMaxMessage, frame.size(),
                          kMaxMessage, 0, expected) ==
         ccid_rx::FrameStatus::Complete);
}

void framing_simulates_fragmented_usb_transfers() {
  std::array<uint8_t, kBufferCapacity> frame{};
  frame[0] = 0x6f;
  set_payload(frame, 256);

  size_t received = 0;
  size_t expected = 0;
  size_t transfer_count = 0;
  auto status = ccid_rx::FrameStatus::NeedMore;
  while (status == ccid_rx::FrameStatus::NeedMore) {
    const size_t armed = ccid_rx::next_transfer_size(
        frame.size(), kEndpointSize, received, expected);
    const size_t transferred = std::min(armed, 266 - received);
    assert(armed != 0);
    assert(ccid_rx::transfer_fits(transferred, armed, received, frame.size()));
    received += transferred;
    status = ccid_rx::inspect(frame.data(), received, frame.size(),
                              kMaxMessage, 0, expected);
    ++transfer_count;
    assert(transfer_count <= 8);
  }
  assert(status == ccid_rx::FrameStatus::Complete);
  assert(received == 266);
  assert(expected == 266);
  assert(transfer_count == 5); // 64 + 64 + 64 + 64 + 10

  // A short first packet can split the CCID header; subsequent receive sizes
  // must still fit the buffer and eventually validate the exact full frame.
  received = 5;
  expected = 0;
  status = ccid_rx::inspect(frame.data(), received, frame.size(), kMaxMessage,
                            0, expected);
  assert(status == ccid_rx::FrameStatus::NeedMore);
  while (status == ccid_rx::FrameStatus::NeedMore) {
    const size_t armed = ccid_rx::next_transfer_size(
        frame.size(), kEndpointSize, received, expected);
    const size_t transferred = std::min(armed, 266 - received);
    assert(armed != 0);
    assert(ccid_rx::transfer_fits(transferred, armed, received, frame.size()));
    received += transferred;
    status = ccid_rx::inspect(frame.data(), received, frame.size(),
                              kMaxMessage, 0, expected);
  }
  assert(status == ccid_rx::FrameStatus::Complete);
  assert(received == 266);
}

void framing_rejects_oversize_slot_and_bad_state() {
  std::array<uint8_t, kBufferCapacity> frame{};
  frame[0] = 0x6f;
  size_t expected = 0;

  set_payload(frame, static_cast<uint32_t>(kMaxMessage - 9));
  assert(ccid_rx::inspect(frame.data(), 10, frame.size(), kMaxMessage, 0,
                          expected) == ccid_rx::FrameStatus::Invalid);

  // CCID-02: a well-framed message for a bad slot, or an XfrBlock while the
  // card is off, is consumed whole so it can be answered with a slot error
  // (check_command) instead of being dropped without a reply.
  set_payload(frame, 0);
  frame[5] = 1;
  assert(ccid_rx::inspect(frame.data(), 10, frame.size(), kMaxMessage, 0,
                          expected) == ccid_rx::FrameStatus::Complete);

  frame[5] = 0;
  assert(ccid_rx::inspect(frame.data(), 10, frame.size(), kMaxMessage, 1,
                          expected) == ccid_rx::FrameStatus::Complete);

  frame[0] = 0x65; // GetSlotStatus is valid while the card is inactive.
  assert(ccid_rx::inspect(frame.data(), 10, frame.size(), kMaxMessage, 1,
                          expected) == ccid_rx::FrameStatus::Complete);
}

void framing_rejects_extra_bytes_and_bounds_every_transfer() {
  std::array<uint8_t, kBufferCapacity> frame{};
  frame[0] = 0x65;
  set_payload(frame, 0);
  size_t expected = 0;
  assert(ccid_rx::inspect(frame.data(), 11, frame.size(), kMaxMessage, 1,
                          expected) == ccid_rx::FrameStatus::Invalid);
  assert(ccid_rx::transfer_fits(64, 64, 0, frame.size()));
  assert(!ccid_rx::transfer_fits(65, 64, 0, frame.size()));
  assert(!ccid_rx::transfer_fits(2, 2, 319, frame.size()));

  assert(ccid_rx::next_transfer_size(frame.size(), kEndpointSize, 0, 0) == 64);
  assert(ccid_rx::next_transfer_size(frame.size(), kEndpointSize, 290, 300) ==
         10);
  assert(ccid_rx::next_transfer_size(frame.size(), kEndpointSize, 300, 300) ==
         0);
  assert(ccid_rx::next_transfer_size(frame.size(), kEndpointSize, 319, 0) ==
         1);
  assert(ccid_rx::next_transfer_size(frame.size(), kEndpointSize, 320, 0) ==
         0);
}
} // namespace

// CCID-02 (CCID Rev 1.1 §6.2.6): bmCommandStatus=1 (0x40), bmICCStatus in
// bits 0-1, bError names the failure. Unknown types: CMD_NOT_SUPPORTED (0).
void check_command_rejects_unknown_bad_slot_and_inactive_xfr() {
  std::array<uint8_t, 10> header{};
  // Supported commands on slot 0 pass.
  for (const uint8_t type : {0x62, 0x63, 0x65, 0x72}) {
    header[0] = type;
    assert(!ccid_rx::check_command(header.data(), 1).reject);
  }
  header[0] = 0x6f;
  assert(!ccid_rx::check_command(header.data(), 0).reject);

  // Unknown bMessageType: SlotStatus, failed, CMD_NOT_SUPPORTED.
  for (const uint8_t type : {0x00, 0x60, 0x74, 0xff}) {
    header[0] = type;
    const auto r = ccid_rx::check_command(header.data(), 0);
    assert(r.reject && r.type == 0x81 && r.status == 0x40 && r.error == 0x00);
  }
  // Defined but unsupported commands: CMD_NOT_SUPPORTED in the reply type
  // the spec assigns to each (CCID Rev 1.1 §6.1/§6.2).
  const uint8_t unsupported[][2] = {
      {0x61, 0x82}, {0x6c, 0x82}, {0x6d, 0x82}, // Set/Get/ResetParameters
      {0x6b, 0x83},                             // Escape
      {0x69, 0x80},                             // Secure
      {0x6a, 0x81}, {0x6e, 0x81}, {0x71, 0x81}, // T0APDU, IccClock, Mechanical
      {0x73, 0x84}};                            // SetDataRateAndClockFrequency
  for (const auto &entry : unsupported) {
    header[0] = entry[0];
    const auto r = ccid_rx::check_command(header.data(), 0);
    assert(r.reject && r.type == entry[1] && r.status == 0x40 &&
           r.error == 0x00);
  }

  // Bad slot: failed, no ICC present, bError = offset of bSlot (5); the
  // reply type matches the command.
  header[5] = 1;
  header[0] = 0x6f;
  auto r = ccid_rx::check_command(header.data(), 0);
  assert(r.reject && r.type == 0x80 && r.status == 0x42 && r.error == 0x05);
  header[0] = 0x62;
  r = ccid_rx::check_command(header.data(), 0);
  assert(r.reject && r.type == 0x80 && r.status == 0x42 && r.error == 0x05);
  header[0] = 0x65;
  r = ccid_rx::check_command(header.data(), 0);
  assert(r.reject && r.type == 0x81 && r.status == 0x42 && r.error == 0x05);
  header[5] = 0xff;
  r = ccid_rx::check_command(header.data(), 0);
  assert(r.reject && r.status == 0x42 && r.error == 0x05);
  header[5] = 0;

  // XfrBlock while the card is off: DataBlock, failed, ICC inactive, ICC_MUTE.
  header[0] = 0x6f;
  r = ccid_rx::check_command(header.data(), 1);
  assert(r.reject && r.type == 0x80 && r.status == 0x41 && r.error == 0xfe);
}

// CCID-02 reserved fields (CCID Rev 1.1 §6.1, §6.2.6): a nonzero reserved
// byte fails with bError = its offset. bBWI of XfrBlock is not reserved.
void check_command_rejects_reserved_fields() {
  std::array<uint8_t, 10> header{};
  const auto expect_field = [&](uint8_t type, size_t offset, uint8_t value,
                                uint8_t reply) {
    header.fill(0);
    header[0] = type;
    header[offset] = value;
    const auto r = ccid_rx::check_command(header.data(), 0);
    assert(r.reject && r.type == reply && r.status == 0x40 &&
           r.error == offset);
  };
  for (const uint8_t type : {0x63, 0x65, 0x72}) {
    for (size_t offset = 7; offset <= 9; ++offset) {
      expect_field(type, offset, 1, 0x81);
    }
    expect_field(type, 1, 1, 0x81); // dwLength must be 0
    expect_field(type, 4, 1, 0x81);
  }
  expect_field(0x62, 7, 4, 0x80); // bPowerSelect 0..3
  expect_field(0x62, 8, 1, 0x80);
  expect_field(0x62, 9, 1, 0x80);
  expect_field(0x62, 2, 1, 0x80);
  header.fill(0);
  header[0] = 0x62;
  for (uint8_t power = 0; power <= 3; ++power) {
    header[7] = power;
    assert(!ccid_rx::check_command(header.data(), 1).reject);
  }
  header.fill(0);
  header[0] = 0x6f;
  header[1] = 5;    // XfrBlock carries a payload
  header[7] = 0x0a; // bBWI
  assert(!ccid_rx::check_command(header.data(), 0).reject);
}

// R042-1-2: before the VM bootstrap returns 9000 the reader shows no card.
// No command may reach the APDU path; power-on fails with ICC_MUTE and every
// reply carries bmICCStatus 2. Once service is ready nothing is intercepted.
void card_service_refused_until_bootstrap_passes() {
  std::array<uint8_t, 10> header{};
  header[0] = 0x62; // IccPowerOn
  auto r = ccid_rx::check_card_service(header.data(), false);
  assert(r.reject && r.type == 0x80 && r.status == 0x42 && r.error == 0xfe);
  header[0] = 0x6f; // XfrBlock with a payload, as a SELECT would arrive
  header[1] = 5;
  r = ccid_rx::check_card_service(header.data(), false);
  assert(r.reject && r.type == 0x80 && r.status == 0x42 && r.error == 0xfe);
  header[1] = 0;
  for (const uint8_t type : {0x63, 0x65, 0x72}) {
    header[0] = type;
    r = ccid_rx::check_card_service(header.data(), false);
    assert(r.reject && r.type == 0x81 && r.status == 0x02 && r.error == 0);
  }
  header[0] = 0x61; // SetParameters: unsupported in its own reply type
  r = ccid_rx::check_card_service(header.data(), false);
  assert(r.reject && r.type == 0x82 && r.status == 0x42);
  header[0] = 0x62;
  header[5] = 1; // bad slot keeps its CCID-02 error
  r = ccid_rx::check_card_service(header.data(), false);
  assert(r.reject && r.type == 0x80 && r.status == 0x42 && r.error == 0x05);
  header[5] = 0;
  for (const uint8_t type : {0x62, 0x63, 0x65, 0x6f, 0x72}) {
    header[0] = type;
    assert(!ccid_rx::check_card_service(header.data(), true).reject);
  }
}

int main() {
  framing_rejects_wrapped_lengths();
  framing_accepts_exact_maximum_and_fragmentation();
  framing_simulates_fragmented_usb_transfers();
  check_command_rejects_unknown_bad_slot_and_inactive_xfr();
  check_command_rejects_reserved_fields();
  framing_rejects_oversize_slot_and_bad_state();
  framing_rejects_extra_bytes_and_bounds_every_transfer();
  card_service_refused_until_bootstrap_passes();
  std::puts("CCID_RX_FRAMING:PASS wrapped lengths, boundaries, slots, state, fragmentation");
}
