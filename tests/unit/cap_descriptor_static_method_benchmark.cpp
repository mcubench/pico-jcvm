#include "../../src/cap_constant_pool_validation.hpp"

#include <chrono>
#include <cstdio>
#include <vector>

int main() {
  constexpr std::size_t method_count = 5460;
  constexpr std::size_t reference_count = 16383;
  std::vector<uint8_t> descriptor = {1, 0, 0, 0, 0, 0, 0, 0,
                                     static_cast<uint8_t>(method_count >> 8),
                                     static_cast<uint8_t>(method_count)};
  descriptor.reserve(9 + method_count * 12);
  for (std::size_t index = 0; index < method_count; ++index) {
    const std::size_t offset = index + 1;
    const uint8_t record[12] = {0, 0, static_cast<uint8_t>(offset >> 8),
                                static_cast<uint8_t>(offset)};
    descriptor.insert(descriptor.end(), record, record + sizeof(record));
  }
  std::vector<uint8_t> references;
  references.reserve(reference_count * 4);
  for (std::size_t index = 0; index < reference_count; ++index) {
    const uint8_t reference[4] = {6, 0, 0, 1};
    references.insert(references.end(), reference, reference + 4);
  }

  using clock = std::chrono::steady_clock;
  const auto start = clock::now();
  bool valid = false;
  for (unsigned int iteration = 0; iteration < 5; ++iteration) {
    valid = jcvm::cap_constant_pool_validation::
        valid_descriptor_static_method_offsets(references.data(),
                                               reference_count,
                                               descriptor.data(),
                                               descriptor.size());
    if (!valid) return 1;
  }
  const auto elapsed = clock::now() - start;
  const auto microseconds =
      std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count();
  std::printf("D12:BENCHMARK methods=%zu references=%zu iterations=5 total_us=%lld mean_us=%lld result=%s\n",
              method_count, reference_count, static_cast<long long>(microseconds),
              static_cast<long long>(microseconds / 5), valid ? "valid" : "invalid");
  return 0;
}
