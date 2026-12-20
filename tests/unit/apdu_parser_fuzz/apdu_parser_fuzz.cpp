#include "short_apdu.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <vector>

namespace {

void expect(bool condition, const char *label) {
  if (!condition) {
    std::fprintf(stderr, "TEST:FAIL %s\n", label);
    std::exit(1);
  }
}

bool reference_parse(const std::vector<uint8_t> &bytes,
                     pico_jcvm::ShortApduCommand &parsed) {
  parsed = {};
  const size_t length = bytes.size();
  if (length < 4) return false;
  if (length == 4) return true;
  if (length == 5) {
    parsed.has_expected_response_length = true;
    parsed.expected_response_length = bytes[4] == 0 ? 256 : bytes[4];
    return true;
  }
  const uint8_t incoming_length = bytes[4];
  if (incoming_length == 0) return false;
  if (length == 5u + incoming_length) {
    parsed.incoming_length = incoming_length;
    return true;
  }
  if (length == 6u + incoming_length) {
    parsed.incoming_length = incoming_length;
    parsed.has_expected_response_length = true;
    parsed.expected_response_length = bytes.back() == 0 ? 256 : bytes.back();
    return true;
  }
  return false;
}

} // namespace

int main() {
  pico_jcvm::ShortApduCommand parsed;
  expect(!pico_jcvm::parse_short_apdu(nullptr, 0, parsed),
         "null_empty_rejected");
  expect(!pico_jcvm::parse_short_apdu(nullptr, 4, parsed),
         "null_nonempty_rejected");

  constexpr unsigned iterations = 250000;
  std::mt19937 generator(0x41504455);
  std::uniform_int_distribution<unsigned> byte_distribution(0, 255);
  std::uniform_int_distribution<unsigned> length_distribution(0, 300);
  for (unsigned iteration = 0; iteration < iterations; ++iteration) {
    std::vector<uint8_t> input(length_distribution(generator));
    for (uint8_t &value : input) {
      value = static_cast<uint8_t>(byte_distribution(generator));
    }

    const bool actual = pico_jcvm::parse_short_apdu(
        input.empty() ? nullptr : input.data(),
        static_cast<uint16_t>(input.size()), parsed);
    pico_jcvm::ShortApduCommand expected;
    const bool reference = reference_parse(input, expected);
    expect(actual == reference, "acceptance_matches_reference");
    expect(parsed.incoming_length == expected.incoming_length &&
               parsed.expected_response_length ==
                   expected.expected_response_length &&
               parsed.has_expected_response_length ==
                   expected.has_expected_response_length,
           "decoded_lengths_match_reference");
  }

  constexpr unsigned extended_iterations = 4096;
  constexpr uint16_t maximum = pico_jcvm::kMaxExtendedApduData;
  std::uniform_int_distribution<uint16_t> incoming_distribution(1, maximum);
  std::uniform_int_distribution<uint16_t> outgoing_distribution(0, UINT16_MAX);
  for (unsigned iteration = 0; iteration < extended_iterations; ++iteration) {
    const uint16_t incoming = incoming_distribution(generator);
    const uint16_t outgoing = outgoing_distribution(generator);
    std::vector<uint8_t> input(7 + incoming);
    input[5] = static_cast<uint8_t>(incoming >> 8);
    input[6] = static_cast<uint8_t>(incoming);
    expect(pico_jcvm::parse_applet_apdu(input.data(), input.size(), parsed) &&
               parsed.extended && parsed.data_offset == 7 &&
               parsed.incoming_length == incoming &&
               !parsed.has_expected_response_length,
           "case3e_with_random_lc");

    input.push_back(static_cast<uint8_t>(outgoing >> 8));
    expect(!pico_jcvm::parse_applet_apdu(input.data(), input.size(), parsed),
           "case4e_rejects_one_byte_le");
    input.push_back(static_cast<uint8_t>(outgoing));
    const auto expected = outgoing == 0 ? 32767 : std::min<int>(32767, outgoing);
    expect(pico_jcvm::parse_applet_apdu(input.data(), input.size(), parsed) &&
               parsed.incoming_length == incoming &&
               parsed.has_expected_response_length &&
               parsed.expected_response_length == expected,
           "case4e_with_random_lc_and_le");
  }

  // Random framing as an SCP03-wrapped extended command (00 Lc1 Lc2, data+MAC,
  // optional Le): acceptance must equal an independent ISO 7816-4 4.3 parser.
  std::uniform_int_distribution<unsigned> extended_length(7, 1100);
  unsigned scp03_accepted = 0;
  for (unsigned iteration = 0; iteration < 100000; ++iteration) {
    std::vector<uint8_t> input(extended_length(generator));
    for (uint8_t &value : input) {
      value = static_cast<uint8_t>(byte_distribution(generator));
    }
    input[0] = 0x84;
    input[4] = 0x00;
    if (iteration & 1) { // make a consistent Lc some of the time
      const unsigned body = input.size() - 7 - ((iteration & 2) ? 2 : 0);
      if (input.size() >= 9 + 8) {
        input[5] = static_cast<uint8_t>(body >> 8);
        input[6] = static_cast<uint8_t>(body);
      }
    }
    const unsigned lc = (input[5] << 8) | input[6];
    const bool expected = lc != 0 && lc <= pico_jcvm::kMaxExtendedApduData &&
                          (input.size() == 7u + lc || input.size() == 9u + lc);
    const bool actual = pico_jcvm::parse_applet_apdu(
        input.data(), static_cast<uint16_t>(input.size()), parsed);
    // Length 7 with Lc field != 0 would be case 2E (Le only), always valid.
    const bool case2e = input.size() == 7;
    expect(actual == (expected || case2e), "scp03_extended_framing_matches_reference");
    scp03_accepted += actual && !case2e;
  }
  expect(scp03_accepted > 10000, "scp03_extended_framing_accepts_valid_inputs");

  std::printf("TEST:PASS apdu_parser_fuzz short_inputs=%u extended_inputs=%u\n",
              iterations, extended_iterations * 3);
  return 0;
}
