#include "jc_handlers/jc_cap.hpp"
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

int main(int argc, char **argv) {
  if (argc < 4 || argc % 3 != 1) {
    std::fprintf(stderr, "usage: driver label accept|reject|any path ...\n");
    return 2;
  }
  unsigned checks = 0;
  unsigned failures = 0;
  unsigned accepted = 0;
  for (int index = 1; index < argc; index += 3) {
    const std::string label(argv[index]);
    const std::string expected(argv[index + 1]);
    std::ifstream input(argv[index + 2], std::ios::binary);
    if (!input.is_open()) {
      std::fprintf(stderr, "NATIVE_PARSE:FAIL case=%s input_open\n", label.c_str());
      ++failures;
      continue;
    }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(input)),
                               std::istreambuf_iterator<char>());
    if (bytes.empty() || bytes.size() > UINT16_MAX) {
      std::fprintf(stderr, "NATIVE_PARSE:FAIL case=%s input_read\n", label.c_str());
      ++failures;
      continue;
    }
    bool parses = false;
    try {
      const jcvm::JC_Cap cap(static_cast<uint16_t>(bytes.size()), bytes.data());
      parses = cap.getHeader() != nullptr;
    } catch (...) {
      parses = false;
    }
    accepted += parses ? 1 : 0;
    const bool expected_ok = expected == "any" ||
        (expected == "accept" && parses) || (expected == "reject" && !parses);
    failures += expected_ok ? 0 : 1;
    ++checks;
    std::printf("NATIVE_PARSE case=%s accept=%u expected=%s bytes=%zu result=%s\n",
                label.c_str(), parses ? 1 : 0, expected.c_str(), bytes.size(),
                expected_ok ? "PASS" : "FAIL");
  }
  std::printf("NATIVE_PARSE:SUMMARY checks=%u accepted=%u rejected=%u expected_failures=%u\n",
              checks, accepted, checks - accepted, failures);
  return failures == 0 ? 0 : 1;
}
