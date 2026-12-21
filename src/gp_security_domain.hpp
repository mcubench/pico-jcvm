#ifndef PICO_JCVM_GP_SECURITY_DOMAIN_HPP
#define PICO_JCVM_GP_SECURITY_DOMAIN_HPP

// Supplementary Security Domain registry over the card's record store. One
// fs record per SD (`02 FE 'G' 'P' 'S' 'D' <slot>`), always rewritten whole
// with fs_write_committed, so AID, privileges, lifecycle, SCP03 keyset and
// the DAP key stay consistent across a tear without any journal (AGENTS
// persistence rules, SPEC INV-14). The failed-authentication counter, written
// twice per EXTERNAL AUTHENTICATE, has its own 1-byte record
// (`02 FE 'G' 'P' 'S' 'C' <slot>`, v0.4.1 review I-06) like the ISD's; it
// needs no group atomicity with the SD record. The record's own counter field
// is read only while no counter record exists (cards from before the split).
//
// Header-only and inline: the unit tests include it with in-memory fs stubs.

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "ffi.h"
#include "sensitive_buffer.hpp"
#include "gp_dap.hpp"
#include "gp_registry.hpp"
#include "vm_filesystem.h"

namespace gp {

enum class SdLookup : uint8_t { Absent, Found, Fault };

inline constexpr uint8_t kSdDefaultKey[16] = {
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f};

struct SdTag {
  uint8_t bytes[7];
};
inline SdTag sd_tag(uint8_t slot) noexcept {
  return {{0x02, 0xfe, 'G', 'P', 'S', 'D', slot}};
}

// Absent when no record exists; Fault when it exists but cannot be read or
// decoded. A fault must never be treated as "no SD" or "no Mandated DAP".
inline SdLookup sd_load_slot(uint8_t slot, SecurityDomainRecord &record) noexcept {
  record = {};
  if (slot >= kMaxSecurityDomains) return SdLookup::Fault;
  const SdTag tag = sd_tag(slot);
  uint32_t length = 0;
  const uint8_t status = fs_length(tag.bytes, sizeof(tag.bytes), &length);
  if (status == FS_STATUS_NO_SUCH_TAG) return SdLookup::Absent;
  uint8_t raw[kSdRecordLength];
  jcvm::SensitiveBytesGuard raw_wipe(raw, sizeof(raw));
  if (status != FS_STATUS_OK || length != sizeof(raw) ||
      fs_read(tag.bytes, sizeof(tag.bytes), raw, sizeof(raw)) != FS_STATUS_OK ||
      !sd_record_decode(raw, sizeof(raw), record)) {
    record = {};
    return SdLookup::Fault;
  }
  return SdLookup::Found;
}

struct SdCounterTag {
  uint8_t bytes[7];
};
inline SdCounterTag sd_counter_tag(uint8_t slot) noexcept {
  return {{0x02, 0xfe, 'G', 'P', 'S', 'C', slot}};
}

// The slot's failed-authentication count; false (treat as locked) on a fault.
// `legacy` is the SD record's own field, used only without a counter record.
inline bool sd_load_auth_failures(uint8_t slot, uint8_t legacy,
                                  uint16_t &failures) noexcept {
  if (slot >= kMaxSecurityDomains) return false;
  const SdCounterTag tag = sd_counter_tag(slot);
  uint32_t length = 0;
  const uint8_t status = fs_length(tag.bytes, sizeof(tag.bytes), &length);
  if (status == FS_STATUS_NO_SUCH_TAG) {
    failures = legacy;
    return true;
  }
  uint8_t value = 0;
  if (status != FS_STATUS_OK || length != 1 ||
      fs_read(tag.bytes, sizeof(tag.bytes), &value, 1) != FS_STATUS_OK) {
    return false;
  }
  failures = value;
  return true;
}

// Durable before return (SEC_INV_022).
inline bool sd_store_auth_failures(uint8_t slot, uint8_t count) noexcept {
  if (slot >= kMaxSecurityDomains) return false;
  const SdCounterTag tag = sd_counter_tag(slot);
  return fs_write(tag.bytes, sizeof(tag.bytes), &count, 1) == FS_STATUS_OK &&
         fs_commit_tag(tag.bytes, sizeof(tag.bytes)) == FS_STATUS_OK;
}

// Removes the slot's counter record if there is one.
inline bool sd_erase_auth_failures(uint8_t slot) noexcept {
  const SdCounterTag tag = sd_counter_tag(slot);
  uint32_t length = 0;
  const uint8_t status = fs_length(tag.bytes, sizeof(tag.bytes), &length);
  if (status == FS_STATUS_NO_SUCH_TAG) return true;
  return fs_erase(tag.bytes, sizeof(tag.bytes)) == FS_STATUS_OK &&
         fs_commit_tag(tag.bytes, sizeof(tag.bytes)) == FS_STATUS_OK;
}

// Committed before return. `fs_write_committed` restores the old image in
// place on a failed commit; the scratch buffer holds it.
inline uint8_t sd_store_slot_status(uint8_t slot,
                                    const SecurityDomainRecord &record) noexcept {
  uint8_t raw[kSdRecordLength];
  jcvm::SensitiveBytesGuard raw_wipe(raw, sizeof(raw));
  uint8_t scratch[kSdRecordLength];
  jcvm::SensitiveBytesGuard scratch_wipe(scratch, sizeof(scratch));
  sd_record_encode(record, raw);
  const SdTag tag = sd_tag(slot);
  return fs_write_committed(tag.bytes, sizeof(tag.bytes), raw, sizeof(raw),
                            scratch);
}
inline bool sd_store_slot(uint8_t slot, const SecurityDomainRecord &record) noexcept {
  return slot < kMaxSecurityDomains &&
         sd_store_slot_status(slot, record) == FS_STATUS_OK;
}
inline uint16_t sd_store_status_word(uint8_t status) noexcept {
  return status == FS_STATUS_IO_LOCKED ? 0x6f00 : 0x6581;
}

// Walks every slot; any fault makes the whole lookup a fault.
inline SdLookup sd_find(const uint8_t *aid, uint8_t aid_length, uint8_t &slot,
                        SecurityDomainRecord &record) noexcept {
  SdLookup result = SdLookup::Absent;
  for (uint8_t index = 0; index < kMaxSecurityDomains; ++index) {
    SecurityDomainRecord candidate;
    const SdLookup lookup = sd_load_slot(index, candidate);
    if (lookup == SdLookup::Fault) return SdLookup::Fault;
    if (lookup == SdLookup::Found && result == SdLookup::Absent &&
        candidate.aid_length == aid_length &&
        std::memcmp(candidate.aid, aid, aid_length) == 0) {
      slot = index;
      record = candidate;
      result = SdLookup::Found;
    }
  }
  return result;
}

// Like sd_find, but a damaged record only hides itself: the readable slots
// are still searched, and `fault` reports whether any slot could not be
// decoded (v0.4.1 review F-05). For card management of other objects
// (SELECT, DELETE, AID checks of new applets) one damaged record must not
// block the whole card. Whatever depends on every SD (LOAD under Mandated
// DAP, creating an SD) keeps using sd_find / sd_any_mandated_dap and fails
// closed. The damaged record itself is never modified (INV-14).
inline SdLookup sd_find_readable(const uint8_t *aid, uint8_t aid_length,
                                 uint8_t &slot, SecurityDomainRecord &record,
                                 bool &fault) noexcept {
  fault = false;
  SdLookup result = SdLookup::Absent;
  for (uint8_t index = 0; index < kMaxSecurityDomains; ++index) {
    SecurityDomainRecord candidate;
    const SdLookup lookup = sd_load_slot(index, candidate);
    if (lookup == SdLookup::Fault) {
      fault = true;
      continue;
    }
    if (lookup == SdLookup::Found && result == SdLookup::Absent &&
        candidate.aid_length == aid_length &&
        std::memcmp(candidate.aid, aid, aid_length) == 0) {
      slot = index;
      record = candidate;
      result = SdLookup::Found;
    }
  }
  return result;
}

// `mandated` is only meaningful when this returns true; false is a fault.
inline bool sd_any_mandated_dap(bool &mandated) noexcept {
  mandated = false;
  for (uint8_t index = 0; index < kMaxSecurityDomains; ++index) {
    SecurityDomainRecord record;
    const SdLookup lookup = sd_load_slot(index, record);
    if (lookup == SdLookup::Fault) return false;
    if (lookup == SdLookup::Found && sd_is_mandated_dap(record.privileges))
      mandated = true;
  }
  return true;
}

// 9000, 6A80 (AID already an SD), 6A84 (no free slot), 6581 (fault/NVM).
// The caller has already checked the AID against packages, instances, the ISD.
inline uint16_t sd_create(const uint8_t *aid, uint8_t aid_length,
                          const Privileges &privileges) noexcept {
  if (aid_length < 5 || aid_length > 16) return 0x6a80;
  int free_slot = -1;
  for (uint8_t index = 0; index < kMaxSecurityDomains; ++index) {
    SecurityDomainRecord record;
    const SdLookup lookup = sd_load_slot(index, record);
    if (lookup == SdLookup::Fault) return 0x6581;
    if (lookup == SdLookup::Absent) {
      if (free_slot < 0) free_slot = index;
    } else if (record.aid_length == aid_length &&
               std::memcmp(record.aid, aid, aid_length) == 0) {
      return 0x6a80;
    }
  }
  if (free_slot < 0) return 0x6a84;
  SecurityDomainRecord record{};
  record.aid_length = aid_length;
  std::memcpy(record.aid, aid, aid_length);
  record.privileges = privileges;
  record.lifecycle = kSdSelectable;
  for (size_t offset = 1; offset < kSdKeysetLength; offset += 16)
    std::memcpy(record.keyset + offset, kSdDefaultKey, 16);
  // A counter left by a deleted SD (delete torn before its erase) must not
  // carry over; cleared before the record exists, so a tear here leaves no SD.
  if (!sd_erase_auth_failures(static_cast<uint8_t>(free_slot))) return 0x6581;
  const uint8_t status = sd_store_slot_status(static_cast<uint8_t>(free_slot), record);
  return status == FS_STATUS_OK ? 0x9000 : sd_store_status_word(status);
}

// 9000, 6A88 (no such SD), 6985 (Mandated DAP), 6581.
// A Supplementary Security Domain with the Mandated DAP Verification
// privilege cannot be deleted: deleting it would drop the DAP requirement for
// every later load (user decision 2026-12-20, v0.4.1 review F-06).
inline uint16_t sd_delete(const uint8_t *aid, uint8_t aid_length) noexcept {
  uint8_t slot = 0;
  SecurityDomainRecord record;
  bool fault = false;
  const SdLookup lookup = sd_find_readable(aid, aid_length, slot, record, fault);
  if (lookup == SdLookup::Absent) return fault ? 0x6581 : 0x6a88;
  if (lookup == SdLookup::Fault) return 0x6581;
  if (sd_is_mandated_dap(record.privileges)) return 0x6985;
  const SdTag tag = sd_tag(slot);
  uint8_t previous[kSdRecordLength];
  jcvm::SensitiveBytesGuard wipe(previous, sizeof(previous));
  sd_record_encode(record, previous);
  if (fs_erase_committed(tag.bytes, sizeof(tag.bytes), previous,
                         sizeof(previous)) != FS_STATUS_OK) {
    return 0x6581;
  }
  // The SD is gone; a counter left by a failure here is cleared by the next
  // sd_create of this slot.
  (void)sd_erase_auth_failures(slot);
  return 0x9000;
}

// PUT KEY P2=01. P1=00 adds the (single) DAP key, P1=KVN replaces it. 6985:
// the SD has no DAP privilege.
inline uint16_t sd_put_dap_key(uint8_t slot, uint8_t p1,
                               const RsaPublicKey &key) noexcept {
  SecurityDomainRecord record;
  if (sd_load_slot(slot, record) != SdLookup::Found) return 0x6581;
  if (!sd_has_dap(record.privileges)) return 0x6985;
  if (p1 == 0x00) {
    if (record.has_dap_key) return 0x6a80;
  } else if (!record.has_dap_key || p1 != record.dap.kvn) {
    return 0x6a88;
  }
  record.has_dap_key = true;
  record.dap = key;
  record.lifecycle = kSdPersonalized;
  const uint8_t status = sd_store_slot_status(slot, record);
  return status == FS_STATUS_OK ? 0x9000 : sd_store_status_word(status);
}

// GET STATUS P1=40 in the ISD context lists the SDs first. Appends the SD
// entries matching `search` whose match index is >= `start`. `matches` is the
// number of matching SDs, `emitted` the entries written. Returns 9000 (all
// fit), 6310 (page full, more to come) or 6F00.
inline uint16_t sd_listing_page(const AidSearch &search, uint16_t start,
                                uint8_t *output, size_t capacity,
                                size_t &output_length, uint16_t &matches,
                                uint16_t &emitted) noexcept {
  output_length = 0;
  matches = 0;
  emitted = 0;
  for (uint8_t slot = 0; slot < kMaxSecurityDomains; ++slot) {
    SecurityDomainRecord sd;
    const SdLookup lookup = sd_load_slot(slot, sd);
    // A damaged record cannot be listed; it must not hide the rest (F-05).
    if (lookup != SdLookup::Found ||
        !aid_matches_search(search, sd.aid, sd.aid_length)) {
      continue;
    }
    if (matches++ < start) continue;
    uint8_t entry[48]{};
    size_t entry_length = 0;
    if (!append_sd_registry_entry(entry, sizeof(entry), entry_length, sd))
      return 0x6f00;
    if (entry_length > capacity - output_length) {
      // Keep counting so the caller knows where the packages start.
      for (++slot; slot < kMaxSecurityDomains; ++slot) {
        SecurityDomainRecord rest;
        const SdLookup later = sd_load_slot(slot, rest);
        if (later == SdLookup::Found &&
            aid_matches_search(search, rest.aid, rest.aid_length))
          ++matches;
      }
      return 0x6310;
    }
    std::memcpy(output + output_length, entry, entry_length);
    output_length += entry_length;
    ++emitted;
  }
  return 0x9000;
}

// GET STATUS in the context of SD `slot`: the SD reports only itself, under
// P1=40; the other queries find nothing (6A88). `cursor` is the caller's page
// cursor (0 on a first query).
inline uint16_t sd_context_get_status(int8_t slot, uint8_t p1,
                                      const uint8_t *search_data,
                                      size_t search_length, uint16_t &cursor,
                                      uint8_t *output, size_t capacity,
                                      size_t &output_length) noexcept {
  output_length = 0;
  if (p1 != 0x80 && p1 != 0x40 && p1 != 0x20 && p1 != 0x10) return 0x6a86;
  AidSearch search;
  if (p1 != 0x80 && !parse_aid_search(search_data, search_length, search))
    return 0x6a80;
  SecurityDomainRecord own;
  if (slot < 0 || sd_load_slot(static_cast<uint8_t>(slot), own) != SdLookup::Found)
    return 0x6f00;
  if (p1 != 0x40 || cursor != 0 ||
      !aid_matches_search(search, own.aid, own.aid_length))
    return 0x6a88;
  if (!append_sd_registry_entry(output, capacity, output_length, own))
    return 0x6f00;
  cursor = 1;
  return 0x9000;
}

} // namespace gp

#endif // PICO_JCVM_GP_SECURITY_DOMAIN_HPP
