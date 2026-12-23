#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "sensitive_buffer.hpp"
#include "device/usbd.h"
#include "device/usbd_pvt.h"
#include "pico/time.h"
#include "pico/unique_id.h"
#include "pico/usb_reset.h"
#include "tusb.h"
#include "scp03.hpp"
#include "gp_dap.hpp"
#include "gp_security_domain.hpp"
#include "apdu_status.hpp"
#include "short_apdu.hpp"
#include "cap_load.hpp"
#include "gp_registry.hpp"
#include "gp_delete.hpp"
#include "gp_get_data.hpp"
#include "cap_store.hpp"
#include "reader_led.hpp"
#include "vm_lifecycle.h"
#include "vm_diagnostics.h"
#include "native_progress_guard.hpp"
#include "ccid_progress_flow.hpp"
#include "vm_filesystem.h"
#include "usb_task_budget.hpp"
#include "ccid_rx_framing.hpp"
#include "ccid_apdu_route.hpp"

#ifdef CHOUPI_ENABLE_TEST_HOOKS
extern "C" void choupi_test_fail_fs_syncs(uint8_t count);
namespace {
// RV-20261106-44: failures queued by the card manager apply only inside the
// next non-SELECT applet APDU and are cleared after it, so they can never
// reach SELECT, card management or the GP-03 authentication counter.
uint8_t test_pending_fs_sync_failures[2] = {0, 0};
}
#endif

namespace {
extern "C" void choupi_target_memory_operation_begin(uint8_t cla,
                                                       uint8_t ins,
                                                       uint8_t profile);
extern "C" void choupi_target_memory_operation_end(void);

constexpr uint8_t kCcidInterface = 2;
constexpr uint8_t kResetInterface = 3;
constexpr uint8_t kResetString = 6;
constexpr uint8_t kEndpointOut = 0x03;
constexpr uint8_t kEndpointIn = 0x83;
constexpr uint16_t kEndpointSize = 64;
constexpr size_t kMaxCcidMessage = 10 + 9 + pico_jcvm::kMaxExtendedApduData;
// A 4096-bit RSA signature is 512 bytes; include room for the APDU status
// word and CCID header so valid algorithm responses are not converted to 6F00.
constexpr size_t kMaxApduResponse = pico_jcvm::kMaxExtendedApduData + 2;
constexpr size_t kMaxCcidResponse = kMaxApduResponse + 10;
constexpr uint8_t kAtr[] = {0x3b, 0x80, 0x01, 0x81};
constexpr bool response_requires_zlp(size_t transfer_length) noexcept {
  return transfer_length != 0 && transfer_length % kEndpointSize == 0;
}
static_assert(response_requires_zlp(64));
static_assert(!response_requires_zlp(63));
static_assert(!response_requires_zlp(0));

bool is_select_by_aid(const uint8_t *apdu, size_t apdu_length) {
  return pico_jcvm::ccid_is_select_by_aid(apdu, apdu_length);
}

// The standard CDC interface remains available for diagnostics. CCID is the
// third interface in this composite device and uses independent endpoints.
constexpr uint16_t kConfigLength = TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN +
                                  9 + 54 + 2 * 7 + TUD_RPI_RESET_DESC_LEN;
const uint8_t kConfiguration[] = {
    TUD_CONFIG_DESCRIPTOR(1, 4, 0, kConfigLength,
                          TUSB_DESC_CONFIG_ATT_REMOTE_WAKEUP, 100),
    TUD_CDC_DESCRIPTOR(0, 4, 0x81, 8, 0x02, 0x82, kEndpointSize),
    9, TUSB_DESC_INTERFACE, kCcidInterface, 0, 2, 0x0b, 0, 0, 5,
    54, 0x21, 0x10, 0x01, 0x00, 0x07, 0x02, 0x00, 0x00, 0x00,
    0xa0, 0x0f, 0x00, 0x00, 0xa0, 0x0f, 0x00, 0x00, 0x00,
    0x80, 0x25, 0x00, 0x00, 0x80, 0x25, 0x00, 0x00, 0x00,
    pico_jcvm::kCcidMaxIfsd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, // dwMechanical
    // Automatic parameter negotiation and short/extended APDU level exchange.
    0x42, 0x00, 0x04, 0x00, // dwFeatures = 0x00040042
    kMaxCcidMessage & 0xff, (kMaxCcidMessage >> 8) & 0xff, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    7, TUSB_DESC_ENDPOINT, kEndpointOut, TUSB_XFER_BULK, 64, 0, 0,
    7, TUSB_DESC_ENDPOINT, kEndpointIn, TUSB_XFER_BULK, 64, 0, 0,
    TUD_RPI_RESET_DESCRIPTOR(kResetInterface, kResetString),
};
static_assert(sizeof(kConfiguration) == kConfigLength,
              "USB configuration descriptor length is inconsistent");

uint8_t rx_buffer[kMaxCcidMessage];
uint8_t tx_buffer[kMaxCcidResponse];
size_t rx_length = 0;
size_t rx_expected = 0;
size_t rx_armed_length = 0;
uint8_t slot_state = 1; // present, inactive
// R042-1-2: set only after the VM bootstrap returned 9000. Until then the
// reader reports no card and no APDU reaches the card manager or an applet.
bool card_service_ready = false;
uint8_t ep_out = 0;
uint8_t ep_in = 0;
volatile bool message_pending = false;

// Clear APDU and response bytes on paths that drop a message (transfer
// error, rejected submit, bus reset), so they do not stay in RAM until the
// next message overwrites them (CCID-13, CRY-12).
void wipe_ccid_payloads() noexcept {
  std::memset(rx_buffer, 0, sizeof(rx_buffer));
  std::memset(tx_buffer + 10, 0, sizeof(tx_buffer) - 10);
}
volatile bool tx_zlp_pending = false;
bool pending_final_response = false;
uint8_t pending_final_response_rhport = 0;
uint16_t pending_final_response_length = 0;
uint32_t pending_response_retry_after_us = 0;
bool pending_response_retry_deadline_armed = false;
uint8_t pending_response_submit_failures = 0;
constexpr uint32_t kPendingResponseRetryIntervalUs = 1000;
bool pending_out_rearm = false;
uint8_t pending_out_rearm_rhport = 0;
uint32_t pending_out_rearm_after_us = 0;
uint8_t pending_rhport = 0;
#ifdef CHOUPI_ENABLE_TELEMETRY
volatile uint8_t debug_stage = 0;
volatile uint8_t debug_endpoint = 0;
volatile uint16_t debug_rx_events = 0;
volatile uint16_t debug_task_count = 0;
volatile uint8_t debug_last_apdu_length = 0;
volatile uint8_t debug_last_apdu_header[5] = {};
volatile uint8_t debug_last_message_type = 0;
volatile uint8_t debug_last_payload_length = 0;
volatile uint16_t debug_xfr_block_count = 0;
volatile uint16_t debug_last_response_length = 0;
volatile uint16_t debug_last_response_status = 0;
volatile uint8_t debug_last_response_apdu[5] = {};
volatile uint8_t debug_last_response_data[64] = {};
volatile uint8_t debug_last_response_data_length = 0;
volatile bool debug_response_data_available = false;
volatile uint16_t debug_out_xfer_errors = 0;
volatile uint16_t debug_in_xfer_errors = 0;
volatile uint16_t debug_out_rearm_errors = 0;
volatile uint16_t debug_in_submit_errors = 0;
volatile uint16_t debug_invalid_messages = 0;
volatile uint8_t debug_last_xfer_result = 0;
volatile uint16_t debug_unknown_message_count = 0;
volatile uint8_t debug_last_unknown_message = 0;
volatile uint8_t debug_recent_commands[12] = {};
volatile uint8_t debug_recent_command_index = 0;
volatile uint16_t debug_command_count = 0;
#endif
bool native_operation_active = false;
bool native_extension_in_flight = false;
uint32_t native_extension_submitted_at_us = 0;
#ifdef CHOUPI_ENABLE_TELEMETRY
bool debug_final_response_in_flight = false;
uint32_t debug_final_response_submitted_at_us = 0;
uint32_t debug_final_response_wait_report_us = 0;
void reset_debug_final_response_tracking() {
  debug_final_response_in_flight = false;
  debug_final_response_submitted_at_us = 0;
  debug_final_response_wait_report_us = 0;
}
#endif
bool ccid_task_active = false;
bool ccid_progress_active = false;
uint8_t native_operation_rhport = 0;
uint8_t native_operation_sequence = 0;
uint32_t native_last_extension_us = 0;
uint8_t native_extension_response[10]{};
#ifdef CHOUPI_ENABLE_PROFILING
choupi_ccid_native_progress_stats_t native_progress_stats{};
bool native_progress_report_pending = false;
#endif
Scp03Session secure_channel;
// Card-manager context: the ISD, or the Supplementary Security Domain slot
// the last SELECT chose. Every secure-channel reset returns to the ISD.
int8_t selected_sd_slot = Scp03Session::kIsdDomain;
void reset_secure_channel() noexcept {
  secure_channel.reset();
  selected_sd_slot = Scp03Session::kIsdDomain;
}
CapLoadSession cap_load_session;
// Secure-channel session that sent INSTALL [for load]; LOAD continues only in
// that session (v0.4.1 review I-05).
uint32_t load_session_serial = 0;
// The queued GET RESPONSE data already carries R-MAC/R-ENC (I-01).
bool pending_response_protected = false;
bool get_status_first_seen = false;
uint16_t get_status_cursor = 0;
uint8_t get_status_p1 = 0;
std::array<uint8_t, 255> get_status_search_data{};
size_t get_status_search_length = 0;
// GET STATUS is handled synchronously by the single CCID task. Keep the
// maximum module-AID scratch list out of the Pico main stack (127 entries use
// over 2 KiB by themselves).
gp::ExecutableModuleAid get_status_modules[127]{};
pico_jcvm::ShortApduResponseChain pending_card_manager_response;

bool segment_card_manager_response(const uint8_t *command,
                                  size_t command_length, uint8_t *response,
                                  size_t response_capacity,
                                  size_t &response_length) noexcept {
  if (response == nullptr || response_length < 2 ||
      response_length > response_capacity) {
    return false;
  }
  // R-MAC / R-ENC cover the whole response (data || 9000); the protected
  // bytes are then split into 61xx pieces that GET RESPONSE returns as they
  // are (v0.4.1 review I-01). Without R-MAC this is a no-op.
  pending_response_protected = secure_channel.wrapResponseBeforeSegmenting(
      response, response_length, response_capacity);
  if (response_length < 2) return false;
  const size_t data_length = response_length - 2;
  // One response never carries more than kMaxApduResponse bytes, whatever
  // the buffer's protection headroom or an extended Le allows.
  size_t data_limit = short_apdu_response_data_limit(
      command, command_length, kMaxApduResponse - 2);
  if (data_limit > kMaxApduResponse - 2) data_limit = kMaxApduResponse - 2;
  if (data_length <= data_limit) return true;
  const size_t remaining = data_length - data_limit;
  if (remaining > pico_jcvm::ShortApduResponseChain::capacity ||
      !pending_card_manager_response.queue(response + data_limit,
                                           static_cast<uint16_t>(remaining))) {
    response_length = 0;
    return false;
  }
  const uint16_t sw2 = remaining >= 256 ? 0 : static_cast<uint16_t>(remaining);
  response[data_limit] = 0x61;
  response[data_limit + 1] = static_cast<uint8_t>(sw2);
  response_length = data_limit + 2;
  return true;
}

uint16_t build_dynamic_get_applications_response(
    uint8_t *output, size_t capacity, size_t &output_length) noexcept {
  const bool written = gp::write_get_applications_response(
      output, capacity, output_length, [&](auto append_aid) {
        for (uint8_t package_id = 56; package_id < 64; ++package_id) {
          uint32_t code_length = 0;
          if (cap_store_data_for_package(package_id, &code_length) == nullptr)
            continue;
          const uint8_t instance_count =
              cap_store_package_instance_count(package_id);
          for (uint8_t index = 0; index < instance_count; ++index) {
            uint8_t applet_aid[16]{};
            uint8_t applet_aid_length = 0;
            uint8_t instance_aid[16]{};
            uint8_t instance_aid_length = 0;
            uint16_t class_index = 0xffff;
            if (!cap_store_package_instance_at(
                    package_id, index, applet_aid, applet_aid_length,
                    instance_aid, instance_aid_length, class_index) ||
                !append_aid(instance_aid, instance_aid_length)) {
              return false;
            }
          }
        }
        return true;
      });
  return written ? 0x9000 : 0x6f00;
}

uint16_t build_dynamic_get_status_page(
    uint8_t p1, const uint8_t *search_data, size_t search_data_length,
    uint8_t *output, size_t capacity, size_t &output_length,
    bool &more_entries) noexcept {
  output_length = 0;
  more_entries = false;
  if (secure_channel.domainSlot() != Scp03Session::kIsdDomain) {
    // An SSD reports only itself (the registry view of an SD).
    return gp::sd_context_get_status(
        secure_channel.domainSlot(), p1, search_data, search_data_length,
        get_status_cursor, output, capacity, output_length);
  }
  if (p1 == 0x80) {
    gp::RegistryView empty{};
    return gp::build_get_status_first_response(
        p1, search_data, search_data_length, empty, output, capacity,
        output_length);
  }
  if (p1 != 0x40 && p1 != 0x20 && p1 != 0x10) return 0x6a86;
  gp::AidSearch search;
  if (!gp::parse_aid_search(search_data, search_data_length, search))
    return 0x6a80;

  uint16_t ordinal = 0;
  if (p1 == 0x40) {
    // Supplementary Security Domains come first, with their privileges.
    uint16_t sd_matches = 0;
    uint16_t emitted = 0;
    const uint16_t sd_status = gp::sd_listing_page(
        search, get_status_cursor, output, capacity, output_length,
        sd_matches, emitted);
    get_status_cursor = static_cast<uint16_t>(get_status_cursor + emitted);
    if (sd_status == 0x6310) more_entries = true;
    if (sd_status != 0x9000) return sd_status;
    ordinal = sd_matches;
  }
  for (uint8_t package_id = 56; package_id < 64; ++package_id) {
    uint32_t code_length = 0;
    if (cap_store_data_for_package(package_id, &code_length) == nullptr)
      continue;
    uint8_t package_aid[16]{};
    uint8_t package_aid_length = 0;
    if (!cap_store_package_aid(package_id, package_aid,
                               package_aid_length)) continue;
    const uint8_t instance_count =
        cap_store_package_instance_count(package_id);

    if (p1 == 0x40) {
      for (uint8_t index = 0; index < instance_count; ++index) {
        uint8_t applet_aid[16]{};
        uint8_t applet_aid_length = 0;
        uint8_t instance_aid[16]{};
        uint8_t instance_aid_length = 0;
        uint16_t class_index = 0xffff;
        if (!cap_store_package_instance_at(
                package_id, index, applet_aid, applet_aid_length,
                instance_aid, instance_aid_length, class_index) ||
            !gp::aid_matches_search(search, instance_aid,
                                    instance_aid_length)) continue;
        if (ordinal++ < get_status_cursor) continue;
        uint8_t entry[48]{};
        size_t entry_length = 0;
        if (!gp::append_registry_entry(
                entry, sizeof(entry), entry_length, instance_aid,
                instance_aid_length, package_aid, package_aid_length, 0x07))
          return 0x6f00;
        if (entry_length > capacity - output_length) {
          more_entries = true;
          return 0x6310;
        }
        std::memcpy(output + output_length, entry, entry_length);
        output_length += entry_length;
        ++get_status_cursor;
      }
    } else if (gp::aid_matches_search(search, package_aid,
                                      package_aid_length)) {
      uint8_t declared_applet_count = 0;
      if (p1 == 0x10) {
        while (declared_applet_count != UINT8_MAX) {
          uint8_t applet_aid[16]{};
          uint8_t applet_aid_length = 0;
          if (!choupi_cap_package_applet_aid(
                  package_id, declared_applet_count, applet_aid,
                  &applet_aid_length)) break;
          ++declared_applet_count;
        }
      }
      if (ordinal++ < get_status_cursor) continue;
      uint8_t entry[256]{};
      size_t entry_length = 0;
      bool appended = false;
      if (p1 == 0x10) {
        if (declared_applet_count > 127) return 0x6f00;
        for (uint8_t index = 0; index < declared_applet_count; ++index) {
          if (!choupi_cap_package_applet_aid(
                  package_id, index, get_status_modules[index].value,
                  &get_status_modules[index].length)) return 0x6f00;
        }
        appended = gp::append_load_file_entry_modules(
            entry, sizeof(entry), entry_length, package_aid,
            package_aid_length, get_status_modules,
            declared_applet_count);
      } else {
        appended = gp::append_load_file_entry(
            entry, sizeof(entry), entry_length, package_aid,
            package_aid_length, nullptr, 0, false);
      }
      if (!appended) return 0x6f00;
      if (entry_length > capacity - output_length) {
        more_entries = output_length != 0;
        return more_entries ? 0x6310 : 0x6f00;
      }
      std::memcpy(output + output_length, entry, entry_length);
      output_length += entry_length;
      ++get_status_cursor;
    }
  }
  return 0x9000;
}

bool try_queue_out(uint8_t rhport) {
  const size_t transfer_length = ccid_rx::next_transfer_size(
      sizeof(rx_buffer), kEndpointSize, rx_length, rx_expected);
  if (transfer_length == 0) {
#ifdef CHOUPI_ENABLE_TELEMETRY
    ++debug_invalid_messages;
#endif
    rx_length = 0;
    rx_expected = 0;
    rx_armed_length = 0;
    return true;
  }
  if (!usbd_edpt_xfer(rhport, ep_out, rx_buffer + rx_length,
                      static_cast<uint16_t>(transfer_length))) {
#ifdef CHOUPI_ENABLE_TELEMETRY
    ++debug_out_rearm_errors;
#endif
    return false;
  }
  rx_armed_length = transfer_length;
  return true;
}

void queue_out(uint8_t rhport) {
  if (ep_out == 0) return;
  if (usbd_edpt_busy(rhport, ep_out)) {
    pending_out_rearm = false;
    return;
  }
  if (try_queue_out(rhport)) {
    pending_out_rearm = false;
  } else {
    pending_out_rearm = true;
    pending_out_rearm_rhport = rhport;
    pending_out_rearm_after_us = time_us_32() + kPendingResponseRetryIntervalUs;
  }
}

void service_pending_out_rearm() {
  if (!pending_out_rearm ||
      static_cast<int32_t>(time_us_32() - pending_out_rearm_after_us) < 0) {
    return;
  }
  pending_out_rearm_after_us =
      time_us_32() + kPendingResponseRetryIntervalUs;
  (void)choupi::retry_pending_ccid_transfer(
      pending_out_rearm, false,
      [] { return usbd_edpt_busy(pending_out_rearm_rhport, ep_out); },
      [] { return try_queue_out(pending_out_rearm_rhport); });
}

void service_pending_final_response() {
  const uint32_t now = time_us_32();
  if (choupi::pending_ccid_retry_deadline_waiting(
          pending_response_retry_deadline_armed, now,
          pending_response_retry_after_us))
    return;
  pending_response_retry_deadline_armed = true;
  pending_response_retry_after_us = now + kPendingResponseRetryIntervalUs;
  const bool endpoint_busy =
      usbd_edpt_busy(pending_final_response_rhport, ep_in);
  if (choupi::stale_ccid_extension_completion(
          pending_final_response, native_extension_in_flight,
          endpoint_busy, native_extension_submitted_at_us, now)) {
#ifdef CHOUPI_ENABLE_TELEMETRY
    std::printf("CHOUPI:CCID_EXTENSION_RECOVER age_us=%lu\r\n",
                static_cast<unsigned long>(now -
                                          native_extension_submitted_at_us));
    std::fflush(stdout);
#endif
    // The endpoint is idle, but its completion callback was lost. Once the
    // applet has returned, the stale time-extension state must not block the
    // final response indefinitely.
    native_extension_in_flight = false;
  }
#ifdef CHOUPI_ENABLE_TELEMETRY
  // The response-delivery watchdog needs a trace even when the endpoint is
  // reported busy or its extension timestamp is unexpectedly fresh. Without
  // this state, stage 6 alone cannot distinguish those two retry blockers.
  static uint32_t last_wait_report_us = 0;
  if (pending_final_response &&
      (native_extension_in_flight || endpoint_busy) &&
      static_cast<uint32_t>(now - last_wait_report_us) >= 1000000U) {
    std::printf("CHOUPI:CCID_RESPONSE_WAIT ext=%u busy=%u active=%u "
                "age_us=%lu retries=%u\r\n",
                native_extension_in_flight ? 1u : 0u,
                endpoint_busy ? 1u : 0u, native_operation_active ? 1u : 0u,
                static_cast<unsigned long>(now -
                                          native_extension_submitted_at_us),
                static_cast<unsigned>(pending_response_submit_failures));
    std::fflush(stdout);
    last_wait_report_us = now;
  }
#endif
  bool submit_attempted = false;
  const bool submitted = choupi::retry_pending_ccid_transfer(
      pending_final_response, native_extension_in_flight,
      [] {
        return usbd_edpt_busy(pending_final_response_rhport, ep_in);
      },
      [&] {
        submit_attempted = true;
        return usbd_edpt_xfer(pending_final_response_rhport, ep_in, tx_buffer,
                              pending_final_response_length);
      });
  if (submitted) {
    pending_final_response_length = 0;
    pending_response_submit_failures = 0;
#ifdef CHOUPI_ENABLE_TELEMETRY
    debug_final_response_in_flight = true;
    debug_final_response_submitted_at_us = now;
#endif
    return;
  }
#ifdef CHOUPI_ENABLE_TELEMETRY
  if (debug_final_response_in_flight &&
      static_cast<uint32_t>(now - debug_final_response_wait_report_us) >=
          1000000U) {
    std::printf("CHOUPI:CCID_RESPONSE_IN_FLIGHT age_us=%lu busy=%u\r\n",
                static_cast<unsigned long>(
                    now - debug_final_response_submitted_at_us),
                usbd_edpt_busy(pending_final_response_rhport, ep_in) ? 1u
                                                                    : 0u);
    std::fflush(stdout);
    debug_final_response_wait_report_us = now;
  }
#endif
  if (submit_attempted) {
#ifdef CHOUPI_ENABLE_TELEMETRY
    ++debug_in_submit_errors;
#endif
    if (choupi::record_pending_ccid_submit_failure(
            pending_response_submit_failures)) {
      // A permanently rejected IN transfer must not leave Bulk-OUT disarmed.
      // Drop this response so the host can retry the APDU after rearming.
      pending_final_response = false;
      pending_final_response_length = 0;
      pending_response_submit_failures = 0;
      tx_zlp_pending = false;
      wipe_ccid_payloads();
      queue_out(pending_final_response_rhport);
      return;
    }
  }

  // Submit the terminating ZLP from the main USB task and keep retrying if
  // TinyUSB temporarily refuses the endpoint transfer.
  if (!pending_final_response && tx_zlp_pending &&
      !native_extension_in_flight &&
      !usbd_edpt_busy(pending_final_response_rhport, ep_in)) {
    if (usbd_edpt_xfer(pending_final_response_rhport, ep_in, nullptr, 0)) {
      tx_zlp_pending = false;
      pending_response_submit_failures = 0;
    } else {
#ifdef CHOUPI_ENABLE_TELEMETRY
      ++debug_in_submit_errors;
#endif
      if (choupi::record_pending_ccid_submit_failure(
              pending_response_submit_failures)) {
        tx_zlp_pending = false;
        pending_response_submit_failures = 0;
        queue_out(pending_final_response_rhport);
      }
    }
  }
}

// Per-power-session APDU counters for the DF7E health record (RAM only).
uint32_t health_apdus = 0;
uint32_t health_sw_error = 0;
#ifdef CHOUPI_ENABLE_TELEMETRY
uint32_t health_last_error_index = 0;
uint16_t health_last_error_command = 0;
#endif
uint16_t health_last_error_sw = 0;

#ifdef CHOUPI_ENABLE_TELEMETRY
struct SelectTrace {
  uint32_t index;
  uint16_t sw;
  uint16_t length;
  uint8_t bytes[23]; // Extended SELECT header and a full 16-byte AID.
};

std::array<SelectTrace, 64> select_traces{};
size_t select_trace_head = 0;
size_t select_trace_count = 0;
uint32_t select_traces_dropped = 0;
absolute_time_t select_trace_ready = nil_time;

void record_select_trace(const uint8_t *apdu, uint16_t length, uint16_t sw) {
  if (select_trace_count == select_traces.size()) {
    ++select_traces_dropped;
    return;
  }
  auto &trace =
      select_traces[(select_trace_head + select_trace_count) % select_traces.size()];
  trace.index = health_apdus;
  trace.sw = sw;
  trace.length = length;
  const size_t captured =
      length < sizeof(trace.bytes) ? length : sizeof(trace.bytes);
  std::memcpy(trace.bytes, apdu, captured);
  ++select_trace_count;
}

void print_select_trace() {
  // Windows can probe CCID before the capture program has opened CDC.
  if (!tud_cdc_connected()) {
    select_trace_ready = nil_time;
    return;
  }
  // Let the host finish configuring and opening the serial stream.
  if (is_nil_time(select_trace_ready)) {
    select_trace_ready = make_timeout_time_ms(100);
  }
  if (!time_reached(select_trace_ready)) return;
  if (select_traces_dropped != 0) {
    std::printf("CHOUPI:SELECT_TRACE dropped=%lu\r\n",
                static_cast<unsigned long>(select_traces_dropped));
    select_traces_dropped = 0;
  }
  if (select_trace_count == 0) return;

  const auto &trace = select_traces[select_trace_head];
  const size_t captured =
      trace.length < sizeof(trace.bytes) ? trace.length : sizeof(trace.bytes);
  std::printf("CHOUPI:SELECT_TRACE apdu=%lu len=%u sw=%04X bytes=",
              static_cast<unsigned long>(trace.index),
              static_cast<unsigned>(trace.length),
              static_cast<unsigned>(trace.sw));
  for (size_t index = 0; index < captured; ++index) {
    std::printf("%02X", static_cast<unsigned>(trace.bytes[index]));
  }
  size_t offset = 5;
  size_t aid_length = captured > 5 ? trace.bytes[4] : 0;
  if (captured > 7 && aid_length == 0) {
    offset = 7;
    aid_length = (static_cast<size_t>(trace.bytes[5]) << 8) | trace.bytes[6];
  }
  std::printf(" aid=");
  if (captured >= offset && trace.bytes[2] == 0x04 &&
      aid_length >= 5 && aid_length <= 16 && aid_length <= captured - offset) {
    for (size_t index = offset; index < offset + aid_length; ++index) {
      std::printf("%02X", static_cast<unsigned>(trace.bytes[index]));
    }
  } else {
    std::printf("-");
  }
  std::printf("\r\n");
  std::fflush(stdout);
  select_trace_head = (select_trace_head + 1) % select_traces.size();
  --select_trace_count;
}
#endif

void send_response(uint8_t rhport, uint8_t type, const uint8_t *payload,
                   size_t payload_length, uint8_t status = 0,
                   uint8_t error = 0, uint8_t specific = 0) {
  const uint8_t sequence = rx_buffer[6];
  if (type == 0x80 && rx_buffer[0] == 0x6f) {
    ++health_apdus;
    const uint16_t sw = payload != nullptr && payload_length >= 2
        ? static_cast<uint16_t>((payload[payload_length - 2] << 8) |
                                payload[payload_length - 1])
        : 0;
#ifdef CHOUPI_ENABLE_TELEMETRY
    if (sw != 0 && rx_expected >= 14 && rx_buffer[10] == 0x00 &&
        rx_buffer[11] == 0xa4) {
      record_select_trace(rx_buffer + 10, rx_expected - 10, sw);
    }
#endif
    // 6F00: internal error; 6999: VM lost the selected applet context.
    if (sw == 0x6f00 || sw == 0x6999) {
      ++health_sw_error;
#ifdef CHOUPI_ENABLE_TELEMETRY
      health_last_error_index = health_apdus;
      health_last_error_command = static_cast<uint16_t>(
          (static_cast<uint16_t>(rx_buffer[10]) << 8) | rx_buffer[11]);
#endif
      health_last_error_sw = sw;
    }
  }
  if (payload_length + 10 > sizeof(tx_buffer)) {
    payload_length = 0;
    status = 0x40; // failed
    error = 0x01;  // command not supported
  }
  tx_buffer[0] = type;
  tx_buffer[1] = static_cast<uint8_t>(payload_length);
  tx_buffer[2] = static_cast<uint8_t>(payload_length >> 8);
  tx_buffer[3] = static_cast<uint8_t>(payload_length >> 16);
  tx_buffer[4] = static_cast<uint8_t>(payload_length >> 24);
  tx_buffer[5] = rx_buffer[5]; // echo requested slot
  tx_buffer[6] = sequence; // sequence number
  tx_buffer[7] = status;
  tx_buffer[8] = error;
  tx_buffer[9] = specific;
#ifdef CHOUPI_ENABLE_TELEMETRY
  // Preserve the last APDU transfer result across the reader's subsequent
  // GetSlotStatus polling. Updating this snapshot for every CCID response
  // loses the useful APDU response before the periodic serial report.
  if (type == 0x80 && rx_buffer[0] == 0x6f && rx_expected >= 15) {
    debug_last_response_length = static_cast<uint16_t>(payload_length);
    debug_last_response_status =
        payload != nullptr && payload_length >= 2
            ? static_cast<uint16_t>(
                  (static_cast<uint16_t>(payload[payload_length - 2]) << 8) |
                  payload[payload_length - 1])
            : 0;
    for (uint8_t index = 0; index < sizeof(debug_last_response_apdu); ++index) {
      debug_last_response_apdu[index] = rx_buffer[10 + index];
    }
    debug_response_data_available = false;
    if (rx_buffer[11] == 0xf2 && rx_buffer[12] == 0x10) {
      const size_t debug_data_length =
          payload_length < sizeof(debug_last_response_data)
              ? payload_length
              : sizeof(debug_last_response_data);
      debug_last_response_data_length =
          static_cast<uint8_t>(debug_data_length);
      for (size_t index = 0; index < sizeof(debug_last_response_data); ++index) {
        debug_last_response_data[index] =
            payload != nullptr && index < debug_data_length ? payload[index] : 0;
      }
      debug_response_data_available = true;
    }
  }
  debug_stage = 6;
#endif
  if (payload_length != 0) {
    std::memcpy(tx_buffer + 10, payload, payload_length);
  }
  rx_length = 0;
  rx_expected = 0;
  rx_armed_length = 0;
  const uint16_t transfer_length = static_cast<uint16_t>(payload_length + 10);
  // Bulk IN transfers ending on a full packet need a terminating ZLP so the
  // host can distinguish completion from a longer CCID response. TinyUSB's
  // low-level endpoint API leaves this class-specific framing to the driver.
  tx_zlp_pending = response_requires_zlp(transfer_length);
  pending_final_response_rhport = rhport;
  pending_final_response_length = transfer_length;
  pending_final_response = true;
  pending_response_submit_failures = 0;
  pending_response_retry_deadline_armed = false;
  pending_response_retry_after_us = 0;
  service_pending_final_response();
}

class NativeOperationScope {
public:
  NativeOperationScope(uint8_t rhport, uint8_t sequence, uint8_t cla,
                       uint8_t ins, uint8_t profile) {
    native_operation_active = true;
    native_operation_rhport = rhport;
    native_operation_sequence = sequence;
    native_last_extension_us = time_us_32();
#ifdef CHOUPI_ENABLE_PROFILING
    native_progress_stats = {};
    native_progress_stats.sequence = sequence;
    native_progress_report_pending = false;
    choupi_target_memory_operation_begin(cla, ins, profile);
#endif
  }
  ~NativeOperationScope() {
    native_operation_active = false;
#ifdef CHOUPI_ENABLE_PROFILING
    native_progress_report_pending = native_progress_stats.calls != 0;
    choupi_target_memory_operation_end();
#endif
  }
  NativeOperationScope(const NativeOperationScope &) = delete;
  NativeOperationScope &operator=(const NativeOperationScope &) = delete;
};

#ifdef CHOUPI_ENABLE_PROFILING
// One line per applet APDU: VM time (including post-APDU object deletion),
// end-of-APDU filesystem sync time, and the overlay activity behind it.
void report_fs_apdu(uint8_t ins, uint32_t vm_us, uint32_t sync_us,
                    bool security_domain = false) {
  ChoupiFsApduStats stats{};
  choupi_fs_take_apdu_stats(&stats);
  uint32_t files = 0;
  uint32_t bytes = 0;
  choupi_persistent_memory_usage(&files, &bytes, nullptr);
  std::printf("CHOUPI:FS_APDU ins=%02X vm_us=%lu sync_us=%lu writes=%lu "
              "write_bytes=%lu erases=%lu synced=%lu elided=%lu "
              "sync_bytes=%lu journaled=%lu journal_bytes=%lu files=%lu "
              "bytes=%lu journal_erase_bytes=%lu%s\r\n",
              static_cast<unsigned>(ins), static_cast<unsigned long>(vm_us),
              static_cast<unsigned long>(sync_us),
              static_cast<unsigned long>(stats.writes),
              static_cast<unsigned long>(stats.write_bytes),
              static_cast<unsigned long>(stats.erases),
              static_cast<unsigned long>(stats.syncs_written),
              static_cast<unsigned long>(stats.syncs_elided),
              static_cast<unsigned long>(stats.sync_bytes),
              static_cast<unsigned long>(stats.syncs_journaled),
              static_cast<unsigned long>(stats.journal_bytes),
              static_cast<unsigned long>(files),
              static_cast<unsigned long>(bytes),
              static_cast<unsigned long>(stats.journal_erase_bytes),
              security_domain ? " target=sd" : "");
}

#endif
void process_message(uint8_t rhport) {
  const uint8_t command = rx_buffer[0];
#ifdef CHOUPI_ENABLE_TELEMETRY
  debug_recent_commands[debug_recent_command_index] = command;
  debug_recent_command_index =
      static_cast<uint8_t>((debug_recent_command_index + 1) %
                           sizeof(debug_recent_commands));
  ++debug_command_count;
  debug_last_message_type = command;
  debug_last_payload_length = static_cast<uint8_t>(
      rx_expected >= 10 && rx_expected - 10 < 256 ? rx_expected - 10 : 0xff);
#endif
  const ccid_rx::Rejection unavailable =
      ccid_rx::check_card_service(rx_buffer, card_service_ready);
  if (unavailable.reject) {
    slot_state = ccid_rx::kSlotNoCard;
    send_response(rhport, unavailable.type, nullptr, 0, unavailable.status,
                  unavailable.error);
    return;
  }
  const ccid_rx::Rejection rejection =
      ccid_rx::check_command(rx_buffer, slot_state);
  if (rejection.reject) {
#ifdef CHOUPI_ENABLE_TELEMETRY
    ++debug_unknown_message_count;
    debug_last_unknown_message = command;
#endif
    send_response(rhport, rejection.type, nullptr, 0, rejection.status,
                  rejection.error);
    return;
  }
  switch (command) {
  case 0x62: // PC_to_RDR_IccPowerOn
    // Treat every reader power-on as a card reset. This also drops the
    // previously selected applet and clears its CLEAR_ON_RESET arrays before
    // persistent applet state is restored for the next SELECT.
    choupi_vm_clear_selected_applet();
    slot_state = 0;
    reset_secure_channel();
    get_status_first_seen = false;
    cap_load_session.abortTransfer();
    cap_load_session.restoreInstalled();
    pending_card_manager_response.queue(nullptr, 0);
    send_response(rhport, 0x80, kAtr, sizeof(kAtr));
    break;
  case 0x63: // PC_to_RDR_IccPowerOff
    // Power-off is a reset boundary, not an applet lifecycle transition.
    // Drop the selected context and clear transient/session state without
    // executing applet deselect() code while the card is losing power.
    choupi_vm_clear_selected_applet();
    slot_state = 1;
    reset_secure_channel();
    get_status_first_seen = false;
    cap_load_session.abortTransfer();
    pending_card_manager_response.queue(nullptr, 0);
    send_response(rhport, 0x81, nullptr, 0, slot_state);
    break;
  case 0x65: // PC_to_RDR_GetSlotStatus
    send_response(rhport, 0x81, nullptr, 0, slot_state);
    break;
  case 0x6f: { // PC_to_RDR_XfrBlock
#ifdef CHOUPI_ENABLE_TELEMETRY
    ++debug_xfr_block_count;
#endif
    if (rx_buffer[8] != 0 || rx_buffer[9] != 0) {
      // This bounded implementation takes one complete APDU per XfrBlock.
      send_response(rhport, 0x80, nullptr, 0, 0x40, 0x08);
      break;
    }
    const size_t apdu_length = rx_expected - 10;
    const uint8_t *apdu = rx_buffer + 10;
    pico_jcvm::CcidApduRoute route =
        pico_jcvm::route_ccid_xfr_block(
            rx_buffer[5], apdu, apdu_length, slot_state == 0,
            choupi_vm_is_applet_selected() != 0,
            pending_card_manager_response.has_pending());
    if (route == pico_jcvm::CcidApduRoute::InvalidSlot) {
      send_response(rhport, 0x80, nullptr, 0, 0x40, 0x05);
      break;
    }
    if (route == pico_jcvm::CcidApduRoute::PoweredOff) {
      send_response(rhport, 0x80, nullptr, 0, 0x42);
      break;
    }
    if (route == pico_jcvm::CcidApduRoute::InvalidCla) {
      const uint16_t sw = pico_jcvm::ccid_invalid_cla_status(apdu[0]);
      const uint8_t rejected[2] = {static_cast<uint8_t>(sw >> 8),
                                   static_cast<uint8_t>(sw)};
      send_response(rhport, 0x80, rejected, sizeof(rejected));
      break;
    }
#ifdef CHOUPI_ENABLE_TELEMETRY
    debug_last_apdu_length =
        static_cast<uint8_t>(apdu_length < 5 ? apdu_length : 5);
    for (uint8_t index = 0; index < sizeof(debug_last_apdu_header); ++index) {
      debug_last_apdu_header[index] =
          index < debug_last_apdu_length ? apdu[index] : 0;
    }
#endif
    // kMaxApduResponse is the limit of every response sent; the extra bytes
    // only hold R-ENC padding and R-MAC of a card-manager response before it
    // is split into 61xx pieces (segment_card_manager_response).
    uint8_t response[kMaxApduResponse +
                     pico_jcvm::kMaxSecureResponseOverhead] = {0x6d, 0x00}; // instruction not supported
    jcvm::SensitiveBytesGuard response_wipe(response, sizeof(response));
    size_t response_length = 2;
    // ISO 7816-4: a SELECT for an AID that is not installed fails with 6A82
    // and leaves the current selection unchanged.
    bool select_target_known = false;
    if (route == pico_jcvm::CcidApduRoute::SelectApplet && apdu_length >= 5 &&
        apdu[4] >= 5 && apdu[4] <= 16 && apdu_length >= 5u + apdu[4]) {
      uint8_t found_package = 0xff;
      uint8_t found_applet_aid[16]{};
      uint8_t found_applet_aid_length = 0;
      uint16_t found_class_index = 0xffff;
      select_target_known = cap_store_find_instance(
          apdu + 5, apdu[4], found_package, found_applet_aid,
          found_applet_aid_length, found_class_index);
    }
    // A SELECT of a Supplementary Security Domain AID selects the card
    // manager in that SD's context (own keys, own secure channel).
    int8_t select_sd_slot = Scp03Session::kIsdDomain;
    if (route == pico_jcvm::CcidApduRoute::SelectApplet && apdu_length >= 5 &&
        apdu[4] >= 5 && apdu[4] <= 16 && apdu_length >= 5u + apdu[4]) {
      uint8_t slot = 0;
      gp::SecurityDomainRecord sd;
      bool sd_fault = false;
      // A damaged record of another SD must not hide this one (F-05).
      if (gp::sd_find_readable(apdu + 5, apdu[4], slot, sd, sd_fault) ==
          gp::SdLookup::Found) {
        select_sd_slot = static_cast<int8_t>(slot);
        select_target_known = true;
      }
    }
    if (apdu_length >= 2 && apdu[0] == 0x00 && apdu[1] == 0xa4) {
      const uint8_t instance_aid_length =
          cap_load_session.instanceAidLength();
      const bool selecting_same_applet =
          cap_load_session.installed() &&
          is_select_by_aid(apdu, apdu_length) &&
          apdu[4] == instance_aid_length &&
          std::memcmp(apdu + 5, cap_load_session.instanceAid(),
                      instance_aid_length) == 0;
      const bool selecting_isd =
          route == pico_jcvm::CcidApduRoute::SelectIsd;
      if (select_target_known || selecting_isd) {
        // GP: deselecting the ISD (or reselecting it) ends its secure channel
        // session; PC/SC reconnects without a power cycle must not inherit it.
        reset_secure_channel();
        selected_sd_slot = select_sd_slot;
        get_status_first_seen = false;
        (void)choupi_vm_deselect_applet(selecting_same_applet ? 1 : 0);
      }
    }
    if (select_sd_slot != Scp03Session::kIsdDomain) {
      uint8_t fci[2 + 2 + 16 + 2];
      fci[0] = 0x6f;
      fci[1] = static_cast<uint8_t>(2 + apdu[4]);
      fci[2] = 0x84;
      fci[3] = apdu[4];
      std::memcpy(fci + 4, apdu + 5, apdu[4]);
      fci[4 + apdu[4]] = 0x90;
      fci[5 + apdu[4]] = 0x00;
      std::memcpy(response, fci, 6u + apdu[4]);
      send_response(rhport, 0x80, response, 6u + apdu[4]);
      break;
    }
    if (route == pico_jcvm::CcidApduRoute::SelectIsd) {
      constexpr uint8_t isd_fci[] = {
          0x6f, 0x0a, 0x84, 0x08, 0xa0, 0x00, 0x00,
          0x01, 0x51, 0x00, 0x00, 0x00, 0x90, 0x00};
      std::memcpy(response, isd_fci, sizeof(isd_fci));
      send_response(rhport, 0x80, response, sizeof(isd_fci));
      break;
    }
    // Card Recognition Data is used to discover the card and its secure
    // channel before authentication, so expose GET DATA on the open channel.
    // APDU-06: with an applet selected every command except SELECT is the
    // applet's; the card manager handles GP commands only while it is
    // selected (route_ccid_apdu). Gate every card-manager intercept on it.
    const bool to_card_manager = route != pico_jcvm::CcidApduRoute::Applet;
    const bool gp_get_data = to_card_manager && apdu_length >= 5 &&
                             apdu[0] == 0x80 && apdu[1] == 0xca;
    const bool iso_get_data = to_card_manager && apdu_length >= 5 &&
                              apdu[0] == 0x00 && apdu[1] == 0xcb;
    const bool get_response = apdu_length >= 5 && apdu[1] == 0xc0 &&
                              (apdu[0] == 0x00 || apdu[0] == 0x84);
    if (!get_response) pending_card_manager_response.queue(nullptr, 0);
    if (apdu_length >= 7 && apdu_length <= 0xffff && apdu[4] == 0x00 &&
        to_card_manager &&
        ((apdu[0] == 0x00 && apdu[1] == 0xa4) ||
         (!secure_channel.active() && (gp_get_data || iso_get_data)))) {
      // These never need more than 255 bytes: an extended form is a length
      // error. SELECT is never secure-messaged, so this holds with an open
      // channel too, which it leaves untouched (as the emulator does).
      pico_jcvm::ShortApduCommand framing{};
      if (pico_jcvm::parse_applet_apdu(
              apdu, static_cast<uint16_t>(apdu_length), framing) &&
          framing.extended) {
        response[0] = 0x67;
        response[1] = 0x00;
        send_response(rhport, 0x80, response, 2);
        break;
      }
    }
    // Transport-level GET RESPONSE (CLA 00): the queued bytes are either an
    // unauthenticated response or one that is already protected in full.
    if ((!secure_channel.active() || pending_response_protected) &&
        apdu_length >= 5 && apdu[0] == 0x00 && apdu[1] == 0xc0 &&
        pending_card_manager_response.has_pending()) {
      pico_jcvm::ShortApduCommand parsed{};
      uint16_t status = 0x6a86;
      size_t data_length = 0;
      if (pico_jcvm::parse_short_apdu(apdu, apdu_length, parsed) &&
          apdu[2] == 0x00 && apdu[3] == 0x00 &&
          parsed.has_expected_response_length) {
        status = 0x9000;
        data_length = pending_card_manager_response.take(
            parsed.expected_response_length, response,
            static_cast<uint16_t>(kMaxApduResponse - 2), status);
      }
      response[data_length++] = static_cast<uint8_t>(status >> 8);
      response[data_length++] = static_cast<uint8_t>(status);
      send_response(rhport, 0x80, response, data_length);
      break;
    }
    if (!secure_channel.active() && (gp_get_data || iso_get_data)) {
      const bool application_list = apdu[2] == 0x2f && apdu[3] == 0x00;
      const bool valid_command = application_list
          ? apdu_length == 8 && apdu[4] == 0x02 && apdu[7] == 0x00 &&
                gp::valid_get_applications_tag_list(apdu + 5, 2)
          : apdu_length == 5;
      const bool written = valid_command &&
          (application_list
               ? build_dynamic_get_applications_response(
                     response, kMaxApduResponse, response_length) == 0x9000
               : gp::write_get_data_response(apdu[2], apdu[3], response,
                                             kMaxApduResponse, response_length,
                                             gp_get_data,
                                             Scp03Session::keyVersion(selected_sd_slot)));
      if (written && !segment_card_manager_response(
                         apdu, apdu_length, response, sizeof(response),
                         response_length)) {
        response[0] = 0x6f;
        response[1] = 0x00;
        response_length = 2;
      } else if (!written) {
        response[0] = valid_command ? 0x6f : 0x6a;
        response[1] = valid_command ? 0x00 : 0x80;
        response_length = 2;
      }
      send_response(rhport, 0x80, response, response_length);
      break;
    }
    if (!secure_channel.active() &&
        route == pico_jcvm::CcidApduRoute::ProtectedCardManager) {
      response[0] = 0x69;
      response[1] = 0x82;
      send_response(rhport, 0x80, response, response_length);
      break;
    }
    if (to_card_manager && apdu_length >= 2 && apdu[0] == 0x80 &&
        apdu[1] == 0x50) {
      size_t data_length = 0;
      if (secure_channel.initializeUpdate(apdu, apdu_length, response,
                                          kMaxApduResponse - 2, data_length,
                                          selected_sd_slot)) {
        response[data_length] = 0x90;
        response[data_length + 1] = 0x00;
        response_length = data_length + 2;
      } else if (secure_channel.lastAuthenticationBlocked()) {
        response[0] = 0x69; // 6983: card management locked (GP-03)
        response[1] = 0x83;
      } else {
        response[0] = apdu_length >= 5 && apdu[4] != 0x08 ? 0x67 : 0x6a;
        response[1] = apdu_length >= 5 && apdu[4] != 0x08 ? 0x00 : 0x86;
      }
      send_response(rhport, 0x80, response, response_length);
      break;
    }
    if (to_card_manager && apdu_length >= 2 && apdu[0] == 0x84 &&
        apdu[1] == 0x82) {
      if (secure_channel.externalAuthenticate(apdu, apdu_length)) {
        response[0] = 0x90;
        response[1] = 0x00;
      } else {
        response[0] = 0x69;
        // 6983: authentication blocked by the GP-03 rate limit.
        response[1] = secure_channel.lastAuthenticationBlocked() ? 0x83 : 0x82;
      }
#ifdef CHOUPI_ENABLE_PROFILING
      report_fs_apdu(0x82, 0, 0); // flash traffic of the GP-03 counter
#endif
      send_response(rhport, 0x80, response, response_length);
      break;
    }

    size_t command_data_length = 0;
    const uint8_t *command_data = nullptr; // plaintext after C-DECRYPTION
    // verifyCommand resets the session on a C-MAC failure, so authorize with
    // the state the command arrived in (bad C-MAC still answers 6982).
    const bool channel_was_active = secure_channel.active();
    if (to_card_manager && channel_was_active && apdu[0] == 0x84 &&
        apdu_length <= 0xffff) {
      pico_jcvm::ShortApduCommand framing{};
      if (!pico_jcvm::parse_applet_apdu(
              apdu, static_cast<uint16_t>(apdu_length), framing)) {
        // Malformed Lc/Le framing: wrong length, not a MAC failure, so the
        // session and its MAC chain stay untouched.
        response[0] = 0x67;
        response[1] = 0x00;
        send_response(rhport, 0x80, response, 2);
        break;
      }
    }
    // An applet's own CLA 84 command must not be checked (and fail) against
    // the card manager's session.
    const bool authenticated = to_card_manager && channel_was_active &&
                              secure_channel.verifyCommand(
                                  apdu, apdu_length, command_data,
                                  command_data_length);
    route = pico_jcvm::authorize_ccid_apdu_route(
        route, channel_was_active, authenticated);
    if (route == pico_jcvm::CcidApduRoute::AuthenticationFailed) {
      response[0] = 0x69;
      response[1] = 0x82;
      send_response(rhport, 0x80, response, response_length);
      break;
    }
    if (authenticated && apdu_length >= 4) {
      const uint8_t instruction = apdu[1];
      const uint8_t p1 = apdu[2];
      const uint8_t p2 = apdu[3];
      const bool in_sd_context =
          secure_channel.domainSlot() != Scp03Session::kIsdDomain;
#ifdef CHOUPI_ENABLE_PROFILING
      // gp_ssd_install can commit before dispatch reaches the INSTALL branch.
      bool ssd_delete = false;
      if (instruction == 0xe4 || instruction == 0xe6 || instruction == 0xe8) {
        choupi_fs_take_apdu_stats(nullptr);
      }
#endif
      uint16_t ssd_status = 0;
      const bool ssd_install =
          instruction == 0xe6 && p1 == 0x0c && p2 == 0x00 && !in_sd_context &&
          gp_ssd_install(command_data, command_data_length, ssd_status);
      if (in_sd_context &&
          (instruction == 0xe4 || instruction == 0xe6 || instruction == 0xe8)) {
        // GP-06: an SSD cannot load, install or delete; those are ISD work.
        response[0] = 0x69;
        response[1] = 0x85;
      } else if (instruction == 0xc0 &&
                 pending_card_manager_response.has_pending()) {
        pico_jcvm::ShortApduCommand parsed{};
        uint16_t status = 0x6a86;
        size_t data_length = 0;
        if (p1 == 0x00 && p2 == 0x00 &&
            pico_jcvm::parse_short_apdu(apdu, apdu_length, parsed) &&
            parsed.has_expected_response_length) {
          status = 0x9000;
          data_length = pending_card_manager_response.take(
              parsed.expected_response_length, response,
              static_cast<uint16_t>(kMaxApduResponse - 2), status);
        }
        response[data_length++] = static_cast<uint8_t>(status >> 8);
        response[data_length++] = static_cast<uint8_t>(status);
        response_length = data_length;
        if (pending_response_protected) secure_channel.discardPendingWrap();
#ifdef CHOUPI_ENABLE_TEST_HOOKS
      } else if (instruction == 0xfd && (p1 == 0x01 || p1 == 0x02)) {
        // RV-20261106-44 diagnostic firmware only (authenticated): applet
        // APDU number P1 from now sees its first P2 syncs/tag commits fail.
        test_pending_fs_sync_failures[p1 - 1] = p2;
        response[0] = 0x90;
        response[1] = 0x00;
        response_length = 2;
      } else if (instruction == 0xfd && p1 == 0x03) {
        // Diagnostic firmware only (authenticated): the next GP LOAD fails
        // after the CAP-store write (C12-04 flash metric).
        cap_load_test_fail_next_publish();
        response[0] = 0x90;
        response[1] = 0x00;
        response_length = 2;
#endif
      } else if (instruction == 0xd8) {
        size_t data_length = 0;
        uint16_t status = 0x6a80;
        if (apdu_length >= 5 && command_data_length <= apdu_length - 5) {
          if (in_sd_context && p2 == 0x01) {
            // DAP verification key: RSA public key, plaintext (format 1).
            // GP-02: key loading needs C-DECRYPTION like the keyset path.
            uint8_t kvn = 0;
            status = secure_channel.keyLoadingStatus();
            if (status == 0x9000) {
              status = gp_sd_put_dap_key(
                  static_cast<uint8_t>(secure_channel.domainSlot()), p1,
                  command_data, command_data_length, kvn);
            }
            if (status == 0x9000) {
              response[0] = kvn;
              data_length = 1;
            }
          } else {
            status = secure_channel.putKey(p1, p2, command_data,
                                           command_data_length, response,
                                           kMaxApduResponse - 2, data_length);
          }
        }
#ifdef CHOUPI_ENABLE_PROFILING
        report_fs_apdu(0xd8, 0, 0); // flash traffic of the keyset write
#endif
        response[data_length++] = static_cast<uint8_t>(status >> 8);
        response[data_length++] = static_cast<uint8_t>(status);
        response_length = data_length;
      } else if (instruction == 0xe4) {
        gp::DeleteRequest request;
        const bool valid_request =
            apdu_length >= 5 &&
            command_data_length <= apdu_length - 5 &&
            gp::parse_delete_request(p1, p2, command_data,
                                     command_data_length, request);
        uint16_t status = 0x6a80;
        if (valid_request &&
            gp_sd_delete(request.aid, request.aid_length, status)) {
#ifdef CHOUPI_ENABLE_PROFILING
          ssd_delete = true;
#endif
          get_status_first_seen = false;
        } else if (valid_request) {
          uint8_t deleted_package_id = 0xff;
          const bool deleting_package = cap_store_find_package(
              request.aid, request.aid_length, deleted_package_id);
          (void)choupi_vm_deselect_applet(0);
          get_status_first_seen = false;
          {
            // DELETE scans grow with the persistent store; keep CCID time
            // extensions flowing while it runs.
            NativeOperationScope operation(rhport, rx_buffer[6], apdu[0],
                                           apdu[1], 0);
            status = cap_load_session.deleteObject(
                request.aid, request.aid_length,
                request.delete_related_objects);
          }
          if (status == 0x9000 ||
              cap_load_session.deletePersistentStateCommitted()) {
            // Persistent DELETE may commit before CAP metadata cleanup. Drop
            // runtime state whenever durable state is gone, even if the APDU
            // reports a recoverable 6581 from the later cleanup stage.
            choupi_vm_forget_deleted_applet_contexts(
                request.aid, request.aid_length, deleted_package_id,
                deleting_package ? 1 : 0);
          }
        }
        response[0] = static_cast<uint8_t>(status >> 8);
        response[1] = static_cast<uint8_t>(status);
      } else if (instruction == 0xe6 && p1 == 0x02 && p2 == 0x00 &&
          cap_load_session.beginInstallForLoad(command_data,
                                               command_data_length)) {
        load_session_serial = secure_channel.sessionSerial();
        response[0] = 0x90;
        response[1] = 0x00;
      } else if (instruction == 0xe8) {
        // A load started in an earlier secure channel cannot be resumed.
        if (load_session_serial != secure_channel.sessionSerial()) {
          cap_load_session.abortTransfer();
        }
        bool accepted = false;
        if (apdu_length >= 5 && command_data_length <= apdu_length - 5) {
          // Final LOAD validates the CAP and uses flash before replying.
          NativeOperationScope operation(rhport, rx_buffer[6], apdu[0],
                                         apdu[1], 0);
          accepted = cap_load_session.addLoadBlock(
              p1, p2, command_data, command_data_length);
        }
        const uint16_t load_status =
            accepted ? 0x9000 : cap_load_session.loadFailureStatusWord();
        response[0] = static_cast<uint8_t>(load_status >> 8);
        response[1] = static_cast<uint8_t>(load_status);
      } else if (ssd_install) {
        // INSTALL [for install and make selectable] of a Supplementary
        // Security Domain: a registry record, no applet and no CAP.
        get_status_first_seen = false;
        response[0] = static_cast<uint8_t>(ssd_status >> 8);
        response[1] = static_cast<uint8_t>(ssd_status);
      } else if (instruction == 0xe6 && p1 == 0x0c && p2 == 0x00) {
        if (cap_load_session.installAndMakeSelectable(
                command_data, command_data_length)) {
          response[0] = 0x90;
          response[1] = 0x00;
        } else {
#ifdef CHOUPI_ENABLE_TELEMETRY
          response[0] = cap_load_session.installFailureStage();
          response[1] = static_cast<uint8_t>(
              cap_load_session.installVmStatus() >> 8);
          response[2] = static_cast<uint8_t>(
              cap_load_session.installVmStatus());
          response[3] = cap_load_session.installVmExceptionId();
          response[4] = cap_load_session.installVmExceptionOpcode();
          response[5] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionPc() >> 24);
          response[6] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionPc() >> 16);
          response[7] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionPc() >> 8);
          response[8] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionPc());
          response[9] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionPrefix() >> 24);
          response[10] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionPrefix() >> 16);
          response[11] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionPrefix() >> 8);
          response[12] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionPrefix());
          response[13] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionOperand() >> 8);
          response[14] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionOperand());
          response[15] = cap_load_session.installVmExceptionStackDepth();
          response[16] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionOpcodeHistory() >> 24);
          response[17] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionOpcodeHistory() >> 16);
          response[18] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionOpcodeHistory() >> 8);
          response[19] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionOpcodeHistory());
          response[20] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionDepthHistory() >> 24);
          response[21] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionDepthHistory() >> 16);
          response[22] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionDepthHistory() >> 8);
          response[23] = static_cast<uint8_t>(
              cap_load_session.installVmExceptionDepthHistory());
          response[24] = cap_load_session.installVmDebugStage();
          response[25] = static_cast<uint8_t>(
              cap_load_session.installVmDebugContext() >> 24);
          response[26] = static_cast<uint8_t>(
              cap_load_session.installVmDebugContext() >> 16);
          response[27] = static_cast<uint8_t>(
              cap_load_session.installVmDebugContext() >> 8);
          response[28] = static_cast<uint8_t>(
              cap_load_session.installVmDebugContext());
          const uint16_t install_status =
              cap_load_session.installFailureStatusWord();
          response[29] = static_cast<uint8_t>(install_status >> 8);
          response[30] = static_cast<uint8_t>(install_status);
          response_length = 31;
#else
          const uint16_t install_status =
              cap_load_session.installFailureStatusWord();
          response[0] = static_cast<uint8_t>(install_status >> 8);
          response[1] = static_cast<uint8_t>(install_status);
#endif
        }
      } else if (instruction == 0xf2 && apdu_length >= 5) {
        if (p2 != 0x02 && p2 != 0x03) {
          response[0] = 0x6a;
          response[1] = 0x86;
        } else {
          uint16_t status = 0x9000;
          if (p2 == 0x03) {
            status = gp::validate_get_status_next(
                get_status_first_seen, p1, command_data, command_data_length);
            if (status == 0x9000 && !gp::get_status_query_matches(
                    get_status_p1, get_status_search_data.data(),
                    get_status_search_length, p1, command_data,
                    command_data_length)) {
              status = 0x6985;
            }
          } else {
            get_status_cursor = 0;
            get_status_first_seen = false;
            if (command_data_length > get_status_search_data.size()) {
              status = 0x6a80;
            } else {
              get_status_p1 = p1;
              get_status_search_length = command_data_length;
              if (command_data_length != 0) {
                std::memcpy(get_status_search_data.data(), command_data,
                            command_data_length);
              }
            }
          }
          bool more_entries = false;
          response_length = 0;
          if (status == 0x9000) {
            const size_t response_data_limit =
                secure_channel.responseDataLimit(
                    short_apdu_response_data_limit(
                        apdu, apdu_length, kMaxApduResponse - 2));
            status = build_dynamic_get_status_page(
                p1, command_data, command_data_length, response,
                response_data_limit, response_length, more_entries);
            // An Le too small for one registry entry is a wrong length
            // (v0.4.1 review I-02), not an internal error.
            if (status == 0x6f00 &&
                response_data_limit <
                    secure_channel.responseDataLimit(kMaxApduResponse - 2)) {
              status = 0x6700;
              response_length = 0;
            }
            if (more_entries) status = 0x6310;
          }
          if (status == 0x9000 || status == 0x6310) {
            response[response_length++] = static_cast<uint8_t>(status >> 8);
            response[response_length++] = static_cast<uint8_t>(status);
            get_status_first_seen = true;
          } else {
            response[0] = static_cast<uint8_t>(status >> 8);
            response[1] = static_cast<uint8_t>(status);
            response_length = 2;
          }
        }
      } else if (instruction == 0xca || instruction == 0xcb) {
        const bool application_list = p1 == 0x2f && p2 == 0x00;
        const bool valid_command = !application_list ||
            gp::valid_get_applications_tag_list(command_data,
                                                command_data_length);
        const bool written = valid_command &&
            (application_list
                 ? build_dynamic_get_applications_response(
                       response, kMaxApduResponse, response_length) == 0x9000
                 : gp::write_get_data_response(p1, p2, response,
                                               kMaxApduResponse, response_length,
                                               instruction == 0xca,
                                               Scp03Session::keyVersion(secure_channel.domainSlot())));
        if (written && !segment_card_manager_response(
                           apdu, apdu_length, response, sizeof(response),
                           response_length)) {
          response[0] = 0x6f;
          response[1] = 0x00;
          response_length = 2;
        } else if (!written) {
          response[0] = valid_command ? 0x6f : 0x6a;
          response[1] = valid_command ? 0x00 : 0x80;
          response_length = 2;
        }
      } else {
        response[0] = 0x6d;
        response[1] = 0x00;
      }
#ifdef CHOUPI_ENABLE_PROFILING
      if (instruction == 0xe4 || instruction == 0xe6 || instruction == 0xe8) {
        report_fs_apdu(instruction, 0, 0, ssd_install || ssd_delete);
      }
#endif
    } else if (secure_channel.active()) {
      response[0] = 0x69;
      response[1] = 0x82;
    }
    if (authenticated) {
      secure_channel.wrapResponse(response, response_length, kMaxApduResponse);
      send_response(rhport, 0x80, response, response_length);
      break;
    }
    if (route == pico_jcvm::CcidApduRoute::SelectApplet &&
        !select_target_known) {
      response[0] = 0x6a;
      response[1] = 0x82;
      response_length = 2;
    } else if (route == pico_jcvm::CcidApduRoute::SelectApplet) {
      (void)cap_load_session.restoreInstalledForAid(apdu + 5, apdu[4]);
      const uint8_t installed_aid_length =
          cap_load_session.instanceAidLength();
      const bool select_instance_command =
          cap_load_session.installed() && apdu[4] == installed_aid_length &&
          std::memcmp(apdu + 5, cap_load_session.instanceAid(),
                      installed_aid_length) == 0;
#ifdef CHOUPI_ENABLE_TELEMETRY
      std::printf("CHOUPI:SELECT_APDU len=%u lc=%u installed=%u aid_len=%u match=%u\r\n",
                  static_cast<unsigned>(apdu_length),
                  static_cast<unsigned>(apdu[4]),
                  cap_load_session.installed() ? 1u : 0u,
                  static_cast<unsigned>(installed_aid_length),
                  select_instance_command ? 1u : 0u);
      std::fflush(stdout);
#endif
      if (select_instance_command) {
#ifdef CHOUPI_ENABLE_PROFILING
        // Count SELECT like an applet APDU: its boundary can run a carried
        // object-deletion pass (2026-12-19 review, INV-14 measurement).
        choupi_fs_take_apdu_stats(nullptr);
        const uint32_t select_vm_started_us = time_us_32();
#endif
        uint8_t package_id = 0;
        uint16_t install_method_offset = 0;
        const uint8_t lookup_status = choupi_vm_find_applet(
            cap_load_session.instanceAid(),
            cap_load_session.instanceAidLength(), &package_id,
            &install_method_offset);
#ifdef CHOUPI_ENABLE_TELEMETRY
        std::printf("CHOUPI:SELECT lookup=%u package=%u install=%04X\r\n",
                    static_cast<unsigned>(lookup_status),
                    static_cast<unsigned>(package_id),
                    static_cast<unsigned>(install_method_offset));
        std::fflush(stdout);
#endif
        if (lookup_status != 0 ||
            !choupi_vm_is_dynamic_package(package_id)) {
          response[0] = 0x6a;
          response[1] = 0x82;
          response_length = 2;
        } else {
          uint16_t applet_class_index = 0xffff;
          const bool has_applet_class =
              cap_load_session.appletClassIndex(applet_class_index);
#ifdef CHOUPI_ENABLE_TELEMETRY
          std::printf("CHOUPI:SELECT class_found=%u class=%04X\r\n",
                      has_applet_class ? 1u : 0u,
                      static_cast<unsigned>(applet_class_index));
          std::fflush(stdout);
#endif
        bool select_failed = false;
          if (has_applet_class) {
            const uint8_t restore_status = choupi_vm_restore_applet(
                package_id, applet_class_index, cap_load_session.instanceAid(),
                cap_load_session.instanceAidLength());
#ifdef CHOUPI_ENABLE_TELEMETRY
            std::printf("CHOUPI:SELECT restore=%u\r\n",
                        static_cast<unsigned>(restore_status));
            std::fflush(stdout);
#endif
            if (restore_status != 0) {
              response[0] = restore_status == 2 ? 0x6a : 0x6f;
              response[1] = restore_status == 2 ? 0x84 : 0x00;
              response_length = 2;
            select_failed = true;
            }
          }
        if (!select_failed && applet_class_index != 0xffff) {
            const uint16_t select_status = choupi_vm_select_applet();
#ifdef CHOUPI_ENABLE_TELEMETRY
            std::printf("CHOUPI:SELECT select=%04X\r\n",
                        static_cast<unsigned>(select_status));
            std::fflush(stdout);
#endif
            if (select_status != 0x9000) {
              response[0] = static_cast<uint8_t>(select_status >> 8);
              response[1] = static_cast<uint8_t>(select_status);
              response_length = 2;
            select_failed = true;
            }
          }
        if (!select_failed) {
            uint16_t applet_response_length = 0;
            // SELECT itself is delivered to the applet, as is each later
            // command. Flash once per incoming applet APDU, not for reader
            // polling or card-manager traffic.
            choupi_reader_led_activity();
#ifdef CHOUPI_ENABLE_TELEMETRY
            std::printf("CHOUPI:SELECT process=begin\r\n");
            std::fflush(stdout);
#endif
            uint16_t process_status = 0xffff;
            {
              NativeOperationScope operation(
                  rhport, rx_buffer[6], apdu[0], apdu[1],
                  apdu_length > 8 ? apdu[8] : 0);
              process_status = choupi_vm_process_applet(
                  apdu, static_cast<uint16_t>(apdu_length), response,
                  static_cast<uint16_t>(kMaxApduResponse),
                  &applet_response_length);
            }
#ifdef CHOUPI_ENABLE_TELEMETRY
            std::printf("CHOUPI:SELECT process=end sw=%04X len=%u\r\n",
                        static_cast<unsigned>(process_status),
                        static_cast<unsigned>(applet_response_length));
            std::fflush(stdout);
#endif
            if (process_status == 0xffff || applet_response_length < 2 ||
                applet_response_length > kMaxApduResponse) {
              response[0] = 0x6f;
              response[1] = 0x00;
              response_length = 2;
              (void)choupi_vm_deselect_applet(0);
            } else {
              response_length = applet_response_length;
              if (!select_status_keeps_applet_selected(process_status)) {
                (void)choupi_vm_deselect_applet(0);
              } else {
#ifdef CHOUPI_ENABLE_PROFILING
                const uint32_t select_vm_us = time_us_32() - select_vm_started_us;
                const uint32_t select_sync_started_us = time_us_32();
#endif
                const uint8_t select_sync_status = fs_sync();
#ifdef CHOUPI_ENABLE_PROFILING
                report_fs_apdu(0xa4, select_vm_us,
                               time_us_32() - select_sync_started_us);
#endif
                if (select_sync_status != 0) {
                  response[0] = 0x6f;
                  response[1] = 0x00;
                  response_length = 2;
                  (void)choupi_vm_deselect_applet(0);
                }
              }
            }
          }
        }
      } else {
        response[0] = 0x6a;
        response[1] = 0x82;
        response_length = 2;
      }
    } else if (route == pico_jcvm::CcidApduRoute::Applet &&
               apdu_length <= UINT16_MAX) {
      uint16_t applet_response_length = 0;
      choupi_reader_led_activity();
      uint16_t status = 0xffff;
#ifdef CHOUPI_ENABLE_PROFILING
      choupi_fs_take_apdu_stats(nullptr);
      const uint32_t vm_started_us = time_us_32();
#endif
      {
        NativeOperationScope operation(
            rhport, rx_buffer[6], apdu[0], apdu[1],
            apdu_length > 8 ? apdu[8] : 0);
#ifdef CHOUPI_ENABLE_TEST_HOOKS
        choupi_test_fail_fs_syncs(test_pending_fs_sync_failures[0]);
        test_pending_fs_sync_failures[0] = test_pending_fs_sync_failures[1];
        test_pending_fs_sync_failures[1] = 0;
#endif
        status = choupi_vm_process_applet(
            apdu, static_cast<uint16_t>(apdu_length), response,
            static_cast<uint16_t>(kMaxApduResponse), &applet_response_length);
#ifdef CHOUPI_ENABLE_TEST_HOOKS
        choupi_test_fail_fs_syncs(0);
#endif
      }
#ifdef CHOUPI_ENABLE_PROFILING
      const uint32_t vm_elapsed_us = time_us_32() - vm_started_us;
#endif
#ifdef CHOUPI_ENABLE_TELEMETRY
      std::printf("CHOUPI:CCID_APPLET stage=vm_return status=%04X len=%u\r\n",
                  static_cast<unsigned>(status),
                  static_cast<unsigned>(applet_response_length));
      std::fflush(stdout);
#endif
      if (status != 0xffff) {
        response_length = applet_response_length;
#ifdef CHOUPI_ENABLE_TELEMETRY
        std::printf("CHOUPI:CCID_APPLET stage=fs_sync_begin\r\n");
        std::fflush(stdout);
        const uint32_t fs_sync_started_us = time_us_32();
#endif
#ifdef CHOUPI_ENABLE_PROFILING
        const uint32_t sync_started_us = time_us_32();
#endif
        const uint8_t sync_status = fs_sync();
#ifdef CHOUPI_ENABLE_PROFILING
        report_fs_apdu(apdu[1], vm_elapsed_us,
                       time_us_32() - sync_started_us);
#endif
#ifdef CHOUPI_ENABLE_TELEMETRY
        const uint32_t fs_sync_elapsed_us =
            time_us_32() - fs_sync_started_us;
        std::printf("CHOUPI:CCID_APPLET stage=fs_sync_end status=%u "
                    "elapsed_us=%lu\r\n",
                    static_cast<unsigned>(sync_status),
                    static_cast<unsigned long>(fs_sync_elapsed_us));
        std::fflush(stdout);
#endif
        if (sync_status != 0) {
          response[0] = 0x6f;
          response[1] = 0x00;
          response_length = 2;
        }
      }
    } else if (route == pico_jcvm::CcidApduRoute::NoApplet) {
      response[0] = 0x69;
      response[1] = 0x99;
      response_length = 2;
    }
#ifdef CHOUPI_ENABLE_TELEMETRY
    std::printf("CHOUPI:CCID_APPLET stage=response_submit_begin len=%u\r\n",
                static_cast<unsigned>(response_length));
    std::fflush(stdout);
#endif
    send_response(rhport, 0x80, response, response_length);
#ifdef CHOUPI_ENABLE_TELEMETRY
    std::printf("CHOUPI:CCID_APPLET stage=response_submit_return pending=%u "
                "zlp=%u in_busy=%u submit_errors=%u\r\n",
                pending_final_response ? 1u : 0u, tx_zlp_pending ? 1u : 0u,
                usbd_edpt_busy(rhport, ep_in) ? 1u : 0u,
                static_cast<unsigned>(debug_in_submit_errors));
    std::fflush(stdout);
#endif
    break;
  }
  case 0x72: // PC_to_RDR_Abort
    send_response(rhport, 0x81, nullptr, 0, slot_state);
    break;
  default: // unreachable: check_command() rejects unknown types
    send_response(rhport, 0x81, nullptr, 0, 0x40 | slot_state, 0x00);
    break;
  }
}

void driver_init() {
#ifdef CHOUPI_ENABLE_TELEMETRY
  debug_stage = 1;
#endif
  rx_length = 0;
  rx_expected = 0;
  rx_armed_length = 0;
  message_pending = false;
  tx_zlp_pending = false;
  pending_final_response = false;
  pending_final_response_rhport = 0;
  pending_final_response_length = 0;
  pending_response_submit_failures = 0;
  pending_response_retry_after_us = 0;
  pending_response_retry_deadline_armed = false;
  pending_out_rearm = false;
  pending_out_rearm_rhport = 0;
  pending_out_rearm_after_us = 0;
  native_operation_active = false;
  native_extension_in_flight = false;
  native_extension_submitted_at_us = 0;
#ifdef CHOUPI_ENABLE_TELEMETRY
  reset_debug_final_response_tracking();
#endif
  slot_state = 1;
  ep_out = 0;
  ep_in = 0;
  reset_secure_channel();
  cap_load_session.reset();
  choupi_reader_led_set_reader_mode(false);
}

bool driver_deinit() {
  native_operation_active = false;
  native_extension_in_flight = false;
  native_extension_submitted_at_us = 0;
#ifdef CHOUPI_ENABLE_TELEMETRY
  reset_debug_final_response_tracking();
#endif
  tx_zlp_pending = false;
  pending_final_response = false;
  pending_final_response_length = 0;
  pending_response_submit_failures = 0;
  pending_response_retry_after_us = 0;
  pending_response_retry_deadline_armed = false;
  pending_out_rearm = false;
  pending_out_rearm_after_us = 0;
  choupi_reader_led_set_reader_mode(false);
  return true;
}

void driver_reset(uint8_t) {
  choupi_vm_clear_selected_applet();
  wipe_ccid_payloads();
  rx_length = 0;
  rx_expected = 0;
  rx_armed_length = 0;
  message_pending = false;
  tx_zlp_pending = false;
  pending_final_response = false;
  pending_final_response_rhport = 0;
  pending_final_response_length = 0;
  pending_response_submit_failures = 0;
  pending_response_retry_after_us = 0;
  pending_response_retry_deadline_armed = false;
  pending_out_rearm = false;
  pending_out_rearm_rhport = 0;
  pending_out_rearm_after_us = 0;
  native_operation_active = false;
  native_extension_in_flight = false;
  native_extension_submitted_at_us = 0;
#ifdef CHOUPI_ENABLE_TELEMETRY
  reset_debug_final_response_tracking();
#endif
  slot_state = 1;
  get_status_first_seen = false;
  ep_out = 0;
  ep_in = 0;
  reset_secure_channel();
  cap_load_session.abortTransfer();
  choupi_reader_led_set_reader_mode(false);
}

uint16_t driver_open(uint8_t rhport,
                     tusb_desc_interface_t const *interface_desc,
                     uint16_t max_length) {
  if (interface_desc->bInterfaceClass != 0x0b ||
      interface_desc->bInterfaceNumber != kCcidInterface) {
    return 0;
  }
  uint16_t consumed = interface_desc->bLength;
  const uint8_t *descriptor = reinterpret_cast<const uint8_t *>(interface_desc) +
                              interface_desc->bLength;
  while (consumed + 2 <= max_length && descriptor[1] != TUSB_DESC_INTERFACE) {
    if (descriptor[1] == TUSB_DESC_ENDPOINT) {
      auto endpoint = reinterpret_cast<const tusb_desc_endpoint_t *>(descriptor);
      if (tu_edpt_dir(endpoint->bEndpointAddress) == TUSB_DIR_OUT) {
        ep_out = endpoint->bEndpointAddress;
      } else {
        ep_in = endpoint->bEndpointAddress;
      }
      if (!usbd_edpt_open(rhport, endpoint)) {
        return 0;
      }
    }
    if (descriptor[0] < 2) {
      return 0;
    }
    consumed = static_cast<uint16_t>(consumed + descriptor[0]);
    descriptor += descriptor[0];
  }
  if (ep_out == 0 || ep_in == 0) {
    return 0;
  }
#ifdef CHOUPI_ENABLE_TELEMETRY
  debug_stage = 2;
#endif
  choupi_reader_led_set_reader_mode(true);
  queue_out(rhport);
  return consumed;
}

bool driver_control(uint8_t rhport, uint8_t stage,
                    tusb_control_request_t const *request) {
  if (stage != CONTROL_STAGE_SETUP || request->bmRequestType_bit.type !=
                                          TUSB_REQ_TYPE_CLASS ||
      request->wIndex != kCcidInterface) {
    return false;
  }
  if (request->bRequest == 0x03 && request->bmRequestType_bit.direction ==
                                       TUSB_DIR_IN) { // GetDataRates
    static uint8_t rate[4] = {0x00, 0xc2, 0x01, 0x00}; // 115200 bit/s
    return tud_control_xfer(rhport, request, rate, sizeof(rate));
  }
  return false;
}

bool driver_xfer(uint8_t rhport, uint8_t endpoint, xfer_result_t result,
                 uint32_t transferred) {
  if (result != XFER_RESULT_SUCCESS) {
#ifdef CHOUPI_ENABLE_TELEMETRY
    debug_last_xfer_result = static_cast<uint8_t>(result);
    if (endpoint == ep_out) {
      ++debug_out_xfer_errors;
    } else if (endpoint == ep_in) {
      ++debug_in_xfer_errors;
    }
#endif
#ifdef CHOUPI_ENABLE_TELEMETRY
    if (endpoint == ep_in) {
      debug_final_response_in_flight = false;
      debug_final_response_submitted_at_us = 0;
    }
#endif
    if (choupi::recover_ccid_extension_transfer_error(
            endpoint == ep_in, native_extension_in_flight)) {
      native_extension_submitted_at_us = 0;
      return true;
    }
    // Drop a partial command or a response that could not be delivered. The
    // host owns APDU retry semantics; keep the reader endpoint armed so a
    // subsequent CCID command can recover without a USB re-enumeration.
    rx_length = 0;
    rx_expected = 0;
    rx_armed_length = 0;
    message_pending = false;
    tx_zlp_pending = false;
    pending_final_response = false;
    pending_final_response_length = 0;
    pending_response_submit_failures = 0;
    pending_response_retry_deadline_armed = false;
    native_extension_in_flight = false;
    native_extension_submitted_at_us = 0;
    wipe_ccid_payloads();
    queue_out(rhport);
    return true;
  }
  if (endpoint == ep_in) {
    if (native_extension_in_flight) {
      native_extension_in_flight = false;
      native_extension_submitted_at_us = 0;
#ifdef CHOUPI_ENABLE_PROFILING
      ++native_progress_stats.extensions_completed;
#endif
#ifdef CHOUPI_ENABLE_TELEMETRY
      debug_stage = 7;
#endif
      // Keep Bulk-OUT unarmed until the original XfrBlock gets its final
      // response. Reusing rx_buffer for a concurrent slot-status command
      // would corrupt the APDU still executing in the VM.
      return true;
    }
    if (tx_zlp_pending) {
#ifdef CHOUPI_ENABLE_TELEMETRY
      debug_stage = 7;
#endif
      return true;
    }
#ifdef CHOUPI_ENABLE_TELEMETRY
    debug_final_response_in_flight = false;
    debug_final_response_submitted_at_us = 0;
#endif
    if (choupi::ccid_in_transfer_completion_rearms_out(
            native_extension_in_flight, tx_zlp_pending)) {
#ifdef CHOUPI_ENABLE_TELEMETRY
      debug_stage = 7;
#endif
      // The final response is delivered and no retry follows; clear its
      // payload (CCID-13, Step 4 C5).
      std::memset(tx_buffer + 10, 0, sizeof(tx_buffer) - 10);
      queue_out(rhport);
    }
    return true;
  }
  const size_t armed_length = rx_armed_length;
  rx_armed_length = 0;
  if (endpoint != ep_out ||
      !ccid_rx::transfer_fits(transferred, armed_length, rx_length,
                              sizeof(rx_buffer)) ||
      transferred == 0) {
#ifdef CHOUPI_ENABLE_TELEMETRY
    ++debug_invalid_messages;
#endif
    rx_length = 0;
    rx_expected = 0;
    std::memset(rx_buffer, 0, sizeof(rx_buffer));
    queue_out(rhport);
    return false;
  }
#ifdef CHOUPI_ENABLE_TELEMETRY
  debug_endpoint = endpoint;
  ++debug_rx_events;
  debug_stage = 3;
#endif
  rx_length += transferred;
  const ccid_rx::FrameStatus frame_status = ccid_rx::inspect(
      rx_buffer, rx_length, sizeof(rx_buffer), kMaxCcidMessage, slot_state,
      rx_expected);
  if (frame_status == ccid_rx::FrameStatus::Invalid) {
#ifdef CHOUPI_ENABLE_TELEMETRY
    ++debug_invalid_messages;
#endif
    rx_length = 0;
    rx_expected = 0;
    std::memset(rx_buffer, 0, sizeof(rx_buffer));
    queue_out(rhport);
    return false;
  }
  if (frame_status == ccid_rx::FrameStatus::Complete) {
    // TinyUSB invokes this class callback from its low-priority USB worker
    // IRQ. Defer APDU parsing and especially VM INSTALL execution to the main
    // loop so the IRQ never performs flash, allocation, or Java bytecode work.
    pending_rhport = rhport;
    message_pending = true;
#ifdef CHOUPI_ENABLE_TELEMETRY
    debug_stage = 4;
#endif
  } else {
    queue_out(rhport);
  }
  return true;
}

const usbd_class_driver_t kDriver = {
    .name = "CCID",
    .init = driver_init,
    .deinit = driver_deinit,
    .reset = driver_reset,
    .open = driver_open,
    .control_xfer_cb = driver_control,
    .xfer_cb = driver_xfer,
    .sof = nullptr,
};
const usbd_class_driver_t kApplicationDrivers[] = {
    kDriver,
    usb_reset_interface_driver,
};
} // namespace

extern "C" void choupi_ccid_health_counters(uint32_t *apdus, uint32_t *sw_error,
                                            uint32_t *last_error_index,
                                            uint16_t *last_error_command,
                                            uint16_t *last_error_sw) {
  *apdus = health_apdus;
  *sw_error = health_sw_error;
#ifdef CHOUPI_ENABLE_TELEMETRY
  *last_error_index = health_last_error_index;
  *last_error_command = health_last_error_command;
#else
  *last_error_index = 0;
  *last_error_command = 0;
#endif
  *last_error_sw = health_last_error_sw;
}

extern "C" void choupi_ccid_set_card_service_ready(bool ready) {
  card_service_ready = ready;
  slot_state = ready ? 1 : ccid_rx::kSlotNoCard;
}

extern "C" void choupi_ccid_task(void) {
  const uint8_t rhport = pending_rhport;
  choupi::dispatch_pending_ccid_task(
      ccid_task_active, message_pending, [&] {
#ifdef CHOUPI_ENABLE_TELEMETRY
        ++debug_task_count;
        debug_stage = 5;
#endif
        process_message(rhport);
        // The command is answered; clear its APDU bytes (they can carry a PIN
        // or key material) but keep the CCID header, which a deferred final
        // response still echoes (CCID-13, Step 4 C5).
        std::memset(rx_buffer + 10, 0, sizeof(rx_buffer) - 10);
      });
  service_pending_final_response();
  service_pending_out_rearm();
#ifdef CHOUPI_ENABLE_TELEMETRY
  print_select_trace();
#endif
}

namespace {
struct CcidProgressHooks {
  bool endpoint_ready() const { return ep_in != 0; }
  uint32_t now_us() const { return time_us_32(); }
  void service_usb() const {
#ifdef CHOUPI_ENABLE_PROFILING
    const uint32_t started_us = time_us_32();
    const uint32_t events = tud_task_budgeted(choupi::kUsbTaskEventBudget);
    const uint32_t elapsed_us = time_us_32() - started_us;
    ++native_progress_stats.usb_service_calls;
    native_progress_stats.usb_service_total_us += elapsed_us;
    native_progress_stats.usb_events += events;
    if (elapsed_us > native_progress_stats.usb_service_max_us)
      native_progress_stats.usb_service_max_us = elapsed_us;
    if (events > native_progress_stats.usb_events_max)
      native_progress_stats.usb_events_max = events;
#else
    (void)tud_task_budgeted(choupi::kUsbTaskEventBudget);
#endif
  }
  bool endpoint_busy() const {
    return usbd_edpt_busy(native_operation_rhport, ep_in);
  }
  bool submit_extension(uint8_t sequence) const {
    native_extension_response[0] = 0x80; // RDR_to_PC_DataBlock
    native_extension_response[1] = 0;
    native_extension_response[2] = 0;
    native_extension_response[3] = 0;
    native_extension_response[4] = 0;
    native_extension_response[5] = 0; // slot
    native_extension_response[6] = sequence;
    native_extension_response[7] = 0x80; // present/active + time extension
    native_extension_response[8] = 0;
    native_extension_response[9] = 0;
    if (usbd_edpt_xfer(native_operation_rhport, ep_in,
                       native_extension_response,
                       sizeof(native_extension_response))) {
#ifdef CHOUPI_ENABLE_PROFILING
      ++native_progress_stats.extensions_submitted;
#endif
#ifdef CHOUPI_ENABLE_TELEMETRY
      debug_stage = 6;
#endif
      native_extension_submitted_at_us = time_us_32();
      return true;
    }
#ifdef CHOUPI_ENABLE_TELEMETRY
    ++debug_in_submit_errors;
#endif
    return false;
  }
};
} // namespace

extern "C" void choupi_ccid_native_crypto_progress(void) {
#ifdef CHOUPI_ENABLE_PROFILING
  const uint32_t started_us = time_us_32();
#endif
  choupi::service_ccid_native_progress(
      ccid_progress_active, native_operation_active,
      native_extension_in_flight, native_last_extension_us,
      native_operation_sequence, CcidProgressHooks{});
#ifdef CHOUPI_ENABLE_PROFILING
  const uint32_t elapsed_us = time_us_32() - started_us;
  ++native_progress_stats.calls;
  native_progress_stats.total_us += elapsed_us;
  if (elapsed_us > native_progress_stats.max_call_us)
    native_progress_stats.max_call_us = elapsed_us;
#endif
}

#ifdef CHOUPI_ENABLE_PROFILING
extern "C" bool choupi_ccid_debug_take_native_progress_stats(
    choupi_ccid_native_progress_stats_t *stats) {
  if (stats == nullptr || !native_progress_report_pending) return false;
  *stats = native_progress_stats;
  native_progress_report_pending = false;
  return true;
}

#endif
#ifdef CHOUPI_ENABLE_TELEMETRY
extern "C" void choupi_ccid_debug_state(uint8_t *stage, uint8_t *endpoint,
                                         uint16_t *rx_events,
                                         uint16_t *task_count,
                                         uint8_t *last_apdu_length,
                                         uint8_t *last_apdu_header,
                                         uint8_t *last_message_type,
                                         uint8_t *last_payload_length,
                                         uint16_t *xfr_block_count,
                                         uint16_t *out_xfer_errors,
                                         uint16_t *in_xfer_errors,
                                         uint16_t *out_rearm_errors,
                                         uint16_t *in_submit_errors,
                                         uint16_t *invalid_messages,
                                         uint8_t *last_xfer_result) {
  if (stage != nullptr) *stage = debug_stage;
  if (endpoint != nullptr) *endpoint = debug_endpoint;
  if (rx_events != nullptr) *rx_events = debug_rx_events;
  if (task_count != nullptr) *task_count = debug_task_count;
  if (last_apdu_length != nullptr) {
    *last_apdu_length = debug_last_apdu_length;
  }
  if (last_apdu_header != nullptr) {
    for (uint8_t index = 0; index < sizeof(debug_last_apdu_header); ++index) {
      last_apdu_header[index] = debug_last_apdu_header[index];
    }
  }
  if (last_message_type != nullptr) {
    *last_message_type = debug_last_message_type;
  }
  if (last_payload_length != nullptr) {
    *last_payload_length = debug_last_payload_length;
  }
  if (xfr_block_count != nullptr) {
    *xfr_block_count = debug_xfr_block_count;
  }
  if (out_xfer_errors != nullptr) {
    *out_xfer_errors = debug_out_xfer_errors;
  }
  if (in_xfer_errors != nullptr) {
    *in_xfer_errors = debug_in_xfer_errors;
  }
  if (out_rearm_errors != nullptr) {
    *out_rearm_errors = debug_out_rearm_errors;
  }
  if (in_submit_errors != nullptr) {
    *in_submit_errors = debug_in_submit_errors;
  }
  if (invalid_messages != nullptr) {
    *invalid_messages = debug_invalid_messages;
  }
  if (last_xfer_result != nullptr) {
    *last_xfer_result = debug_last_xfer_result;
  }
}

extern "C" void choupi_ccid_debug_response(uint8_t *apdu_header,
                                            uint16_t *response_length,
                                            uint16_t *status_word) {
  if (apdu_header != nullptr) {
    for (uint8_t index = 0; index < sizeof(debug_last_response_apdu); ++index) {
      apdu_header[index] = debug_last_response_apdu[index];
    }
  }
  if (response_length != nullptr) {
    *response_length = debug_last_response_length;
  }
  if (status_word != nullptr) {
    *status_word = debug_last_response_status;
  }
}

extern "C" bool choupi_ccid_debug_take_response_data(uint8_t *data,
                                                        uint8_t capacity,
                                                        uint8_t *length) {
  if (!debug_response_data_available) return false;
  const uint8_t copied = debug_last_response_data_length < capacity
                            ? debug_last_response_data_length
                            : capacity;
  if (data != nullptr) {
    for (uint8_t index = 0; index < copied; ++index) {
      data[index] = debug_last_response_data[index];
    }
  }
  if (length != nullptr) *length = copied;
  return true;
}

extern "C" void choupi_ccid_debug_unknown(uint8_t *last_message,
                                            uint16_t *message_count) {
  if (last_message != nullptr) *last_message = debug_last_unknown_message;
  if (message_count != nullptr) {
    *message_count = debug_unknown_message_count;
  }
}

extern "C" void choupi_ccid_debug_recent(uint8_t *commands,
                                           uint8_t command_capacity,
                                           uint16_t *command_count) {
  if (command_count != nullptr) *command_count = debug_command_count;
  if (commands == nullptr) return;
  const uint8_t count = command_capacity < sizeof(debug_recent_commands)
                            ? command_capacity
                            : sizeof(debug_recent_commands);
  const uint8_t oldest = debug_recent_command_index;
  for (uint8_t i = 0; i < count; ++i) {
    commands[i] = debug_recent_commands[(oldest + i) %
                                        sizeof(debug_recent_commands)];
  }
}

#endif
extern "C" usbd_class_driver_t const *usbd_app_driver_get_cb(
    uint8_t *driver_count) {
  *driver_count = sizeof(kApplicationDrivers) / sizeof(kApplicationDrivers[0]);
  return kApplicationDrivers;
}

extern "C" const uint8_t *tud_descriptor_device_cb(void) {
  static const tusb_desc_device_t descriptor = {
      .bLength = sizeof(tusb_desc_device_t),
      .bDescriptorType = TUSB_DESC_DEVICE,
      .bcdUSB = 0x0210,
      .bDeviceClass = TUSB_CLASS_MISC,
      .bDeviceSubClass = MISC_SUBCLASS_COMMON,
      .bDeviceProtocol = MISC_PROTOCOL_IAD,
      .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE,
      .idVendor = 0x2e8a,
      .idProduct = 0x0009,
      .bcdDevice = 0x0100,
      .iManufacturer = 1,
      .iProduct = 2,
      .iSerialNumber = 3,
      .bNumConfigurations = 1,
  };
  return reinterpret_cast<const uint8_t *>(&descriptor);
}

extern "C" const uint8_t *tud_descriptor_configuration_cb(uint8_t) {
  return kConfiguration;
}

extern "C" const uint16_t *tud_descriptor_string_cb(uint8_t index,
                                                       uint16_t) {
  static uint16_t descriptor[32];
  static char serial[2 * PICO_UNIQUE_BOARD_ID_SIZE_BYTES + 1]{};
  const char *value = nullptr;
  if (index == 0) {
    descriptor[0] = (TUSB_DESC_STRING << 8) | 4;
    descriptor[1] = 0x0409;
    descriptor[2] = 0x0409;
    return descriptor;
  }
  if (index == 1) value = "Pico2";
  if (index == 2) value = "Pico2 JCVM CCID";
  if (index == 3) {
    if (serial[0] == '\0') {
      pico_get_unique_board_id_string(serial, sizeof(serial));
    }
    value = serial;
  }
  if (index == 4) value = "CHOUPI CDC";
  if (index == 5) value = "JCVM CCID";
  if (index == kResetString) value = "Pico2 BOOTSEL Reset";
  if (value == nullptr) return nullptr;
  size_t length = std::strlen(value);
  if (length > 31) length = 31;
  descriptor[0] = static_cast<uint16_t>((TUSB_DESC_STRING << 8) | (2 + 2 * length));
  for (size_t i = 0; i < length; ++i) descriptor[i + 1] = value[i];
  return descriptor;
}
