#ifndef PICO_JCVM_CAP_IMPORT_CYCLE_HPP
#define PICO_JCVM_CAP_IMPORT_CYCLE_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace pico_jcvm {

struct CapAid {
  uint8_t bytes[16];
  uint8_t length;
};

inline bool cap_aid_equal(const CapAid &left, const CapAid &right) noexcept {
  return left.length == right.length &&
         std::memcmp(left.bytes, right.bytes, left.length) == 0;
}

// REV6-N2 (RTK-07): true when loading `self` with the given imports would
// close an import cycle through packages that are already stored, because
// DELETE refuses a package that another stored package imports and so
// neither member of a cycle could ever be removed.
// `resolve(aid, work)` appends the imports of the stored package `aid` to
// `work` (nothing when no such package is stored). The walk visits each stored
// package once and fails closed (returns true) if it needs more visited
// entries than a card can hold (8 dynamic packages).
template <typename Resolve>
bool closes_import_cycle(const CapAid &self, const CapAid *initial,
                         const size_t initial_count, Resolve resolve) {
  constexpr size_t kMaxVisited = 16;
  std::array<CapAid, kMaxVisited> visited{};
  size_t visited_count = 0;
  std::vector<CapAid> work(initial, initial + initial_count);
  while (!work.empty()) {
    const CapAid current = work.back();
    work.pop_back();
    if (cap_aid_equal(current, self)) return true;
    bool seen = false;
    for (size_t i = 0; i < visited_count; ++i) {
      if (cap_aid_equal(visited[i], current)) seen = true;
    }
    if (seen) continue;
    if (visited_count == kMaxVisited) return true;
    visited[visited_count++] = current;
    resolve(current, work);
  }
  return false;
}

} // namespace pico_jcvm

#endif // PICO_JCVM_CAP_IMPORT_CYCLE_HPP
