#include "short_apdu.hpp"
#include "apdu_cla.hpp"
#include "apdu_status.hpp"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {
void expect(const bool condition, const char *name) {
  if (!condition) {
    std::fprintf(stderr, "TEST:FAIL short_apdu %s\n", name);
    std::exit(EXIT_FAILURE);
  }
  std::printf("TEST:PASS short_apdu %s\n", name);
}
} // namespace

int main() {
  using pico_jcvm::ShortApduCommand;
  using pico_jcvm::parse_short_apdu;

  expect(pico_jcvm::cla_channel(0x00) == 0 && pico_jcvm::cla_channel(0x03) == 3 &&
             pico_jcvm::cla_channel(0x40) == 4 && pico_jcvm::cla_channel(0x4f) == 19,
         "cla_channels_for_both_encodings");
  expect(pico_jcvm::is_chaining_cla(0x10) && pico_jcvm::is_chaining_cla(0x50) &&
             !pico_jcvm::is_chaining_cla(0x40),
         "cla_chaining_bit_for_both_encodings");
  expect(pico_jcvm::is_secure_messaging_cla(0x04) &&
             !pico_jcvm::is_secure_messaging_cla(0x44) &&
             pico_jcvm::is_secure_messaging_cla(0x60),
         "cla_secure_messaging_bits_for_both_encodings");
  expect(pico_jcvm::is_interindustry_cla(0x00) &&
             !pico_jcvm::is_interindustry_cla(0x80) &&
             pico_jcvm::is_valid_cla(0x80),
         "cla_interindustry_excludes_proprietary_class");
  for (const uint8_t cla : {0x20, 0x3f, 0xff}) {
    expect(!pico_jcvm::is_valid_cla(cla) && pico_jcvm::cla_channel(cla) == 0 &&
               !pico_jcvm::is_chaining_cla(cla) &&
               !pico_jcvm::is_secure_messaging_cla(cla),
           "invalid_cla_has_no_channel_chaining_or_secure_messaging");
  }

  constexpr std::array<uint8_t, 5> le16{0x80, 0xf2, 0x40, 0x02, 0x10};
  expect(short_apdu_response_data_limit(le16.data(), le16.size(), 600) == 16,
         "response_limit_case2_le");
  constexpr std::array<uint8_t, 5> le256{0x80, 0xf2, 0x40, 0x02, 0x00};
  expect(short_apdu_response_data_limit(le256.data(), le256.size(), 600) == 256,
         "response_limit_case2_zero_le");
  constexpr std::array<uint8_t, 9> case4_le32{0x80, 0xf2, 0x40, 0x02,
                                              0x03, 0x4f, 0x00, 0x00, 0x20};
  expect(short_apdu_response_data_limit(case4_le32.data(), case4_le32.size(),
                                        600) == 32,
         "response_limit_case4_le");
  constexpr std::array<uint8_t, 8> case3_status{0x80, 0xf2, 0x40, 0x02,
                                                0x03, 0x4f, 0x00, 0x00};
  expect(short_apdu_response_data_limit(case3_status.data(),
                                       case3_status.size(), 600) == 600,
         "response_limit_case3_uses_capacity");
  constexpr std::array<uint8_t, 6> extended_prefix{0x80, 0xf2, 0x40, 0x02,
                                                   0x00, 0x20};
  expect(short_apdu_response_data_limit(extended_prefix.data(),
                                        extended_prefix.size(), 600) == 600,
         "response_limit_extended_uses_capacity");

  ShortApduCommand parsed;
  constexpr std::array<uint8_t, 4> case1{0x00, 0x84, 0x00, 0x00};
  expect(parse_short_apdu(case1.data(), case1.size(), parsed) &&
             parsed.incoming_length == 0 &&
             !parsed.has_expected_response_length,
         "case1");

  constexpr std::array<uint8_t, 5> case2{0x00, 0xca, 0x00, 0x00, 0x10};
  expect(parse_short_apdu(case2.data(), case2.size(), parsed) &&
             parsed.incoming_length == 0 &&
             parsed.has_expected_response_length &&
             parsed.expected_response_length == 16,
         "case2_le");

  constexpr std::array<uint8_t, 5> case2_max{0x00, 0xca, 0x00, 0x00, 0x00};
  expect(parse_short_apdu(case2_max.data(), case2_max.size(), parsed) &&
             parsed.expected_response_length == 256,
         "case2_zero_le_means_256");

  constexpr std::array<uint8_t, 8> case3{0x00, 0xda, 0x00, 0x00,
                                         0x03, 0xaa, 0xbb, 0xcc};
  expect(parse_short_apdu(case3.data(), case3.size(), parsed) &&
             parsed.incoming_length == 3 &&
             !parsed.has_expected_response_length,
         "case3");

  constexpr std::array<uint8_t, 9> case4{0x00, 0xda, 0x00, 0x00,
                                         0x03, 0xaa, 0xbb, 0xcc, 0x20};
  expect(parse_short_apdu(case4.data(), case4.size(), parsed) &&
             parsed.incoming_length == 3 &&
             parsed.expected_response_length == 32,
         "case4");

  constexpr std::array<uint8_t, 9> case4_max{0x00, 0xda, 0x00, 0x00,
                                             0x03, 0xaa, 0xbb, 0xcc, 0x00};
  expect(parse_short_apdu(case4_max.data(), case4_max.size(), parsed) &&
             parsed.expected_response_length == 256,
         "case4_zero_le_means_256");

  constexpr std::array<uint8_t, 7> extended{0x00, 0xda, 0x00, 0x00,
                                            0x00, 0x00, 0x01};
  expect(!parse_short_apdu(extended.data(), extended.size(), parsed),
         "extended_rejected");
  expect(!parse_short_apdu(case2.data(), 3, parsed), "truncated_rejected");
  expect(!parse_short_apdu(case3.data(), 7, parsed), "bad_lc_rejected");

  expect(pico_jcvm::parse_applet_apdu(extended.data(), extended.size(), parsed) &&
             parsed.extended && parsed.incoming_length == 0 &&
             parsed.expected_response_length == 1,
         "case2e");
  std::array<uint8_t, 9 + pico_jcvm::kMaxExtendedApduData> case4e{
      0x80, 0x10, 0, 0, 0, 0x03, 0xfe};
  expect(pico_jcvm::parse_applet_apdu(case4e.data(), case4e.size(), parsed) &&
             parsed.extended && parsed.data_offset == 7 &&
             parsed.incoming_length == pico_jcvm::kMaxExtendedApduData &&
             parsed.expected_response_length == 32767,
         "case4e_max_lc_and_zero_le");
  expect(pico_jcvm::parse_applet_apdu(case4e.data(), case4e.size() - 2, parsed) &&
             !parsed.has_expected_response_length,
         "case3e");
  expect(!pico_jcvm::parse_applet_apdu(case4e.data(), case4e.size() - 1, parsed),
         "case4e_truncated_le");
  case4e[6] = 0xff;
  expect(!pico_jcvm::parse_applet_apdu(case4e.data(), case4e.size() - 1, parsed),
         "case3e_over_limit");

  std::array<uint8_t, 600> response{};
  for (uint16_t index = 0; index < response.size(); ++index) {
    response[index] = static_cast<uint8_t>(index);
  }
  pico_jcvm::ShortApduResponseChain chain;
  expect(chain.queue(response.data(), response.size()), "chain_queue");
  std::array<uint8_t, 256> chunk{};
  uint16_t status_word = 0;
  expect(chain.take(256, chunk.data(), chunk.size(), status_word) == 256 &&
             std::memcmp(chunk.data(), response.data(), 256) == 0 &&
             status_word == 0x6100,
         "chain_first_chunk_6100");
  expect(chain.take(256, chunk.data(), chunk.size(), status_word) == 256 &&
             std::memcmp(chunk.data(), response.data() + 256, 256) == 0 &&
             status_word == 0x6158,
         "chain_second_chunk_remaining");
  expect(chain.take(256, chunk.data(), chunk.size(), status_word) == 88 &&
             std::memcmp(chunk.data(), response.data() + 512, 88) == 0 &&
             status_word == 0x9000 && !chain.has_pending(),
         "chain_final_chunk");

  // REV6-B8: output_capacity bounds the copy even when fewer bytes remain
  // than the requested Le. The backing buffer is larger than the advertised
  // capacity so an overrun shows as a clobbered canary instead of a crash.
  std::array<uint8_t, 200> response_small{};
  for (uint16_t index = 0; index < response_small.size(); ++index) {
    response_small[index] = static_cast<uint8_t>(index);
  }
  pico_jcvm::ShortApduResponseChain small_chain;
  expect(small_chain.queue(response_small.data(), 100), "chain_small_queue");
  std::array<uint8_t, 200> undersized{};
  undersized.fill(0xA5);
  status_word = 0;
  const uint16_t taken = small_chain.take(256, undersized.data(), 16, status_word);
  bool canaries_intact = true;
  for (uint16_t index = 16; index < undersized.size(); ++index) {
    canaries_intact = canaries_intact && undersized[index] == 0xA5;
  }
  expect(taken == 16 && canaries_intact && status_word == 0x6154 &&
             std::memcmp(undersized.data(), response_small.data(), 16) == 0 &&
             small_chain.has_pending(),
         "chain_remaining_below_le_bounded_by_output_capacity");
  {
    // ISO 7816-4 5.1 case matrix for the applet / card-manager parser.
    struct Case {
      const char *name;
      std::array<uint8_t, 4> header;
      std::vector<uint8_t> tail; // bytes after CLA INS P1 P2
      bool valid;
      uint16_t lc;
      int32_t le; // -1: no Le
      bool extended;
    };
    const auto bytes = [](const size_t n) { return std::vector<uint8_t>(n, 0x5a); };
    const auto cat = [](std::vector<uint8_t> a, const std::vector<uint8_t> &b) {
      a.insert(a.end(), b.begin(), b.end());
      return a;
    };
    const std::array<uint8_t, 4> h{0x80, 0xf2, 0x00, 0x00};
    const std::vector<Case> cases{
        {"case1", h, {}, true, 0, -1, false},
        {"case2S_le0_is_256", h, {0x00}, true, 0, 256, false},
        {"case3S", h, cat({0x03}, bytes(3)), true, 3, -1, false},
        {"case4S", h, cat(cat({0x03}, bytes(3)), {0x10}), true, 3, 16, false},
        {"case2E_le0000_clamps", h, {0x00, 0x00, 0x00}, true, 0, 32767, true},
        {"case2E_le0102", h, {0x00, 0x01, 0x02}, true, 0, 258, true},
        {"case3E", h, cat({0x00, 0x00, 0x02}, bytes(2)), true, 2, -1, true},
        {"case3E_max_1022", h, cat({0x00, 0x03, 0xfe}, bytes(1022)), true, 1022, -1, true},
        {"case4E_le0000", h, cat(cat({0x00, 0x00, 0x02}, bytes(2)), {0x00, 0x00}), true, 2, 32767, true},
        {"case4E_le0010", h, cat(cat({0x00, 0x00, 0x02}, bytes(2)), {0x00, 0x10}), true, 2, 16, true},
        {"extended_lc0_with_data_invalid", h, cat({0x00, 0x00, 0x00}, bytes(2)), false, 0, 0, false},
        {"extended_lc1023_invalid", h, cat({0x00, 0x03, 0xff}, bytes(1023)), false, 0, 0, false},
        {"short_lc0_with_data_invalid", h, cat({0x00}, bytes(1)), false, 0, 0, false},
        {"case3S_trailing_junk_invalid", h, cat(cat({0x03}, bytes(3)), bytes(2)), false, 0, 0, false},
        {"case3E_trailing_junk_invalid", h, cat(cat({0x00, 0x00, 0x02}, bytes(2)), bytes(3)), false, 0, 0, false},
        {"case3E_truncated_invalid", h, cat({0x00, 0x00, 0x05}, bytes(2)), false, 0, 0, false},
        // Length 7: Lc=2 short (3S) wins over extended reading.
        {"length7_short_lc2", h, cat({0x02}, bytes(2)), true, 2, -1, false},
    };
    for (const Case &c : cases) {
      std::vector<uint8_t> apdu(c.header.begin(), c.header.end());
      apdu.insert(apdu.end(), c.tail.begin(), c.tail.end());
      ShortApduCommand got{};
      const bool ok = pico_jcvm::parse_applet_apdu(
          apdu.data(), static_cast<uint16_t>(apdu.size()), got);
      const bool match =
          ok == c.valid &&
          (!ok || (got.incoming_length == c.lc && got.extended == c.extended &&
                   (c.le < 0 ? !got.has_expected_response_length
                             : got.has_expected_response_length &&
                                   got.expected_response_length == c.le)));
      expect(match, c.name);
    }
  }
  return EXIT_SUCCESS;
}
