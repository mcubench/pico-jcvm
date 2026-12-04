#include "context.hpp"
#include "exceptions.hpp"
#include "jc_types/jc_array.hpp"
#include "jc_types/jc_array_type.hpp"
#include "short_apdu.hpp"

#include <cstdio>
#include <cstdlib>
#include <memory>
#include <utility>

namespace {
void expect(const bool condition, const char *name) {
  if (!condition) {
    std::fprintf(stderr, "TEST:FAIL apdu_context %s\n", name);
    std::exit(EXIT_FAILURE);
  }
  std::printf("TEST:PASS apdu_context %s\n", name);
}

template <typename Action>
bool throws_apdu_exception(const Action &action) {
  try {
    action();
  } catch (const jcvm::Exceptions exception) {
    return exception == jcvm::Exceptions::APDUException;
  }
  return false;
}
} // namespace

int main() {
  jcvm::Context context(0, 1);
  jcvm::Context::setActiveContext(&context);

  context.setAPDUBufferRef(jcvm::jref_t{}, 3, 8, true);
  expect(context.getAPDUState() == 0 &&
             context.getAPDUExpectedResponseLength() == 8,
         "reset_for_new_command");
  expect(context.beginAPDUOutgoing(false) == 8 &&
             context.getAPDUState() == 3,
         "begin_outgoing");
  context.waitAPDUExtension();
  expect(context.getAPDUState() == 3, "wait_extension_preserves_outgoing_state");
  context.setAPDUOutgoingLength(4);
  expect(context.getAPDUState() == 4, "outgoing_length_known");

  auto buffer = std::make_shared<jcvm::JC_Array>(
      context.getHeap(), 4, jcvm::JAVA_ARRAY_T_BYTE);
  buffer->setByteEntry(0, 0x11);
  buffer->setByteEntry(1, 0x22);
  buffer->setByteEntry(2, 0x33);
  buffer->setByteEntry(3, 0x44);
  for (const auto &bounds : {std::pair<jcvm::jshort_t, jcvm::jshort_t>{-1, 1},
                             {0, -1}, {32767, 1}, {4, 1}}) {
    expect(throws_apdu_exception([&] {
             context.setAPDUOutgoing(buffer, bounds.first, bounds.second);
           }) && context.consumePendingAPDUExceptionReason() == 2 &&
               context.getAPDUState() == 4 && context.getAPDUOutgoingLength() == 0,
           "invalid_send_buffer_bounds_leave_response_unchanged");
  }
  context.setAPDUOutgoing(buffer, 0, 2);
  expect(context.getAPDUState() == 5 &&
             context.getAPDUOutgoingLength() == 2 &&
             context.getAPDUOutgoingByte(0) == 0x11 &&
             context.getAPDUOutgoingByte(1) == 0x22,
         "partial_outgoing");
  expect(throws_apdu_exception([&] { context.setAPDUOutgoing(buffer, 0, 3); }) &&
             context.consumePendingAPDUExceptionReason() == 1 &&
             context.getAPDUState() == 5 && context.getAPDUOutgoingLength() == 2,
         "reject_send_past_declared_length_then_allow_retry");
  context.setAPDUOutgoing(buffer, 2, 2);
  expect(context.getAPDUState() == 6 &&
             context.getAPDUOutgoingLength() == 4 &&
             context.getAPDUOutgoingByte(2) == 0x33 &&
             context.getAPDUOutgoingByte(3) == 0x44,
         "full_outgoing_appends_chunks");
  expect(throws_apdu_exception(
             [&context] { context.beginAPDUOutgoing(true); }) &&
             context.consumePendingAPDUExceptionReason() == 1 &&
             context.getAPDUState() == 6 && !context.isAPDUOutgoingNoChaining(),
         "reject_direction_change_after_sending");
  expect(throws_apdu_exception(
             [&context, &buffer] { context.setAPDUOutgoing(buffer, -1, 1); }) &&
             context.consumePendingAPDUExceptionReason() == 1,
         "reject_send_after_complete");

  context.setAPDUBufferRef(jcvm::jref_t{}, 0, 0, true);
  expect(throws_apdu_exception(
             [&context] { context.beginAPDUOutgoing(false); }) &&
             context.consumePendingAPDUExceptionReason() == 1 &&
             context.getAPDUState() == 0,
         "reject_explicit_zero_expected_length_without_changing_state");

  context.setAPDUBufferRef(jcvm::jref_t{}, 3, 16, true);
  context.markAPDUIncomingReceived();
  expect(context.getAPDUState() == 2 && context.getAPDUIncomingLength() == 3,
         "full_incoming");
  expect(throws_apdu_exception(
             [&context] { context.markAPDUIncomingReceived(); }) &&
             context.consumePendingAPDUExceptionReason() == 1 &&
             context.getAPDUState() == 2,
         "reject_duplicate_incoming_without_changing_state");
  expect(context.beginAPDUOutgoing(true) == 16 &&
             context.getAPDUState() == 3 && context.isAPDUOutgoingNoChaining(),
         "begin_no_chaining");
  expect(throws_apdu_exception([&context] { context.waitAPDUExtension(); }) &&
             context.consumePendingAPDUExceptionReason() == 1 &&
             context.getAPDUState() == 3,
         "wait_extension_rejects_no_chaining");
  expect(throws_apdu_exception(
             [&context] { context.markAPDUIncomingReceived(); }) &&
             context.consumePendingAPDUExceptionReason() == 1 &&
             context.getAPDUState() == 3,
         "reject_incoming_after_outgoing");
  expect(throws_apdu_exception(
             [&context] { context.setAPDUOutgoingLength(17); }),
         "no_chaining_respects_le");
  context.setAPDUOutgoingLength(16);
  expect(context.getAPDUState() == 4, "no_chaining_valid_length");

  context.setAPDUBufferRef(jcvm::jref_t{}, 0, 256, true);
  expect(context.beginAPDUOutgoing(true) == 256,
         "no_chaining_maximum_le");
  expect(throws_apdu_exception(
             [&context] { context.setAPDUOutgoingLength(253); }),
         "no_chaining_t1_frame_bound");
  context.setAPDUOutgoingLength(252);
  expect(context.getAPDUState() == 4, "no_chaining_frame_valid_length");

  // User decision 2026-11-30 (JCMATHLIB-CASE3-OUTGOING): a case-3 command
  // (no Le) may still carry response data, as on lenient cards; setOutgoing
  // reports 256, the value used when Le is unknown.
  context.setAPDUBufferRef(jcvm::jref_t{}, 0, 0, false);
  expect(context.getAPDUExpectedResponseLength() == 256,
         "expected_length_without_le_is_256");
  expect(context.beginAPDUOutgoing(false) == 256, "outgoing_without_le_is_256");
  context.setAPDUOutgoingLength(32);
  expect(context.getAPDUState() == 4, "outgoing_without_le_accepts_data");
  // Review follow-ups: the case-3 window keeps the short limits, and a case-1
  // command (no Lc, no Le) behaves the same way.
  context.setAPDUBufferRef(jcvm::jref_t{}, 0, 0, false);
  (void)context.beginAPDUOutgoing(false);
  expect(throws_apdu_exception(
             [&context] { context.setAPDUOutgoingLength(257); }),
         "outgoing_without_le_rejects_257");
  context.setAPDUBufferRef(jcvm::jref_t{}, 0, 0, false);
  expect(context.beginAPDUOutgoing(true) == 256,
         "no_chaining_without_le_is_256");
  expect(throws_apdu_exception(
             [&context] { context.setAPDUOutgoingLength(253); }),
         "no_chaining_without_le_rejects_253");
  context.setAPDUBufferRef(jcvm::jref_t{}, 0, 0, false);
  context.markAPDUIncomingReceived();
  expect(context.getAPDUIncomingLength() == 0 && context.getAPDUDataOffset() == 5,
         "case1_incoming_metadata");
  expect(context.beginAPDUOutgoing(false) == 256, "case1_outgoing_is_256");

  for (const uint16_t capacity : {260, 7 + pico_jcvm::kMaxExtendedApduData}) {
    const auto incoming =
        jcvm::Heap::addGlobalArray(capacity, jcvm::JAVA_ARRAY_T_BYTE);
    const uint8_t data_offset = capacity == 260 ? 5 : 7;
    context.setAPDUBufferRef(incoming, 8, 24, true, data_offset);
    const auto rejects_incoming_metadata = [&context] {
      return throws_apdu_exception([&context] { context.getAPDUIncomingLength(); }) &&
             context.consumePendingAPDUExceptionReason() == 1 &&
             throws_apdu_exception([&context] { context.getAPDUDataOffset(); }) &&
             context.consumePendingAPDUExceptionReason() == 1;
    };
    expect(rejects_incoming_metadata() && context.getAPDUState() == 0,
           "incoming_metadata_requires_receive");
    expect(throws_apdu_exception([&context] { context.receiveAPDUBytes(0); }) &&
               context.consumePendingAPDUExceptionReason() == 1,
           "receive_bytes_requires_incoming_state");
    context.markAPDUIncomingReceived();
    expect(context.getAPDUIncomingLength() == 8 &&
               context.getAPDUDataOffset() == data_offset &&
               context.getAPDUState() == 2,
           "incoming_metadata_reports_transport_values");
    expect(throws_apdu_exception([&context] { context.receiveAPDUBytes(-1); }) &&
               context.consumePendingAPDUExceptionReason() == 2,
           "receive_bytes_rejects_negative_offset");
    expect(throws_apdu_exception([&context, capacity] {
             context.receiveAPDUBytes(static_cast<jcvm::jshort_t>(capacity + 1));
           }) && context.consumePendingAPDUExceptionReason() == 2,
           "receive_bytes_rejects_offset_past_buffer");
    expect(context.receiveAPDUBytes(static_cast<jcvm::jshort_t>(capacity)) == 0 &&
               context.receiveAPDUBytes(5) == 0 && context.getAPDUState() == 2,
           "receive_bytes_at_end_returns_zero_preserving_state");
    (void)context.beginAPDUOutgoing(capacity > 260);
    expect(throws_apdu_exception([&context] { context.receiveAPDUBytes(0); }) &&
               context.consumePendingAPDUExceptionReason() == 1,
           "receive_bytes_rejects_outgoing_state");

    const uint16_t buffer_limit = capacity > 260 ? pico_jcvm::kMaxExtendedApduData : 256;
    for (const bool no_chaining : {false, true}) {
      const uint16_t limit = no_chaining ? 252 : buffer_limit;
      context.setAPDUBufferRef(incoming, 8, 1022, true);
      expect(throws_apdu_exception([&] { context.setAPDUOutgoingLength(-1); }) &&
                 context.consumePendingAPDUExceptionReason() == 1,
             "outgoing_length_requires_outgoing_state");
      (void)context.beginAPDUOutgoing(no_chaining);
      expect(rejects_incoming_metadata() && context.getAPDUState() == 3,
             "incoming_metadata_rejects_outgoing_state");
      for (const jcvm::jshort_t length : {-1, 0, 252, 253, 256, 257, 1022, 1023}) {
        context.setAPDUBufferRef(incoming, 8, 1022, true);
        (void)context.beginAPDUOutgoing(no_chaining);
        const bool rejected = throws_apdu_exception(
            [&] { context.setAPDUOutgoingLength(length); });
        if (length < 0 || length > limit) {
          expect(rejected && context.consumePendingAPDUExceptionReason() == 3 &&
                     context.getAPDUState() == 3,
                 "outgoing_rejects_bad_length_without_changing_state");
          context.setAPDUOutgoingLength(0);
        } else {
          expect(!rejected, "outgoing_accepts_length_within_buffer_and_chaining_limits");
        }
        expect(context.getAPDUState() == 4 &&
                   throws_apdu_exception([&] { context.setAPDUOutgoingLength(0); }) &&
                   context.consumePendingAPDUExceptionReason() == 1,
               "outgoing_declares_length_once_and_rejects_later_calls");
      }
    }

    if (capacity > 260) {
      context.setAPDUBufferRef(incoming, 8, 2048, true);
      expect(context.beginAPDUOutgoing(false) == 2048, "extended_outgoing_reports_host_le");
      context.setAPDUOutgoingLength(buffer_limit);
      auto reply = std::make_shared<jcvm::JC_Array>(
          context.getHeap(), buffer_limit, jcvm::JAVA_ARRAY_T_BYTE);
      reply->setByteEntry(0, 0x11);
      reply->setByteEntry(buffer_limit - 1, 0x22);
      context.setAPDUOutgoing(reply, 0, 256);
      context.setAPDUOutgoing(reply, 256, buffer_limit - 256);
      expect(context.getAPDUState() == 6 &&
                 context.getAPDUOutgoingLength() == buffer_limit &&
                 context.getAPDUOutgoingByte(0) == 0x11 &&
                 context.getAPDUOutgoingByte(buffer_limit - 1) == 0x22,
             "extended_outgoing_appends_maximum_response_without_get_buffer");
    }

    jcvm::Heap::releaseGlobalArray(incoming);
  }

  {
    jcvm::Context service(1, 2);
    jcvm::jref_t apdu;
    apdu.setOffset(1);
    apdu.setAsGlobalInstance();
    const auto owner_buffer = jcvm::Heap::addGlobalArray(260, jcvm::JAVA_ARRAY_T_BYTE);
    const auto service_buffer = jcvm::Heap::addGlobalArray(260, jcvm::JAVA_ARRAY_T_BYTE);
    context.setAPDUObjectRef(apdu);
    context.setAPDUBufferRef(owner_buffer, 0, 0, false);
    context.setAPDUProcessActive(true);
    service.setAPDUBufferRef(service_buffer, 0, 0, false);

    expect(jcvm::Context::getAPDUBufferRefFor(apdu) == owner_buffer,
           "apdu_receiver_returns_original_global_array");
    {
      jcvm::Context::ActiveScope active_service(service);
      expect(jcvm::Context::getAPDUBufferRefFor(apdu) == owner_buffer,
             "apdu_receiver_keeps_its_buffer_across_context_switch");
    }

    context.setAPDUProcessActive(false);
    bool rejected = false;
    try {
      jcvm::Context::getAPDUBufferRefFor(apdu);
    } catch (const jcvm::Exceptions exception) {
      rejected = exception == jcvm::Exceptions::SecurityException;
    }
    expect(rejected, "apdu_buffer_is_unavailable_after_processing");
    context.setAPDUObjectRef({});
  }

  jcvm::Context::setActiveContext(nullptr);
  return EXIT_SUCCESS;
}
