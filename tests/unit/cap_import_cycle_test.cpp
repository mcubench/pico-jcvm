#include "cap_import_cycle.hpp"

#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <vector>

namespace {

void check(const bool condition, const char *name) {
  if (!condition) {
    std::fprintf(stderr, "TEST:FAIL %s\n", name);
    std::exit(1);
  }
  std::printf("TEST:PASS %s\n", name);
}

using pico_jcvm::CapAid;
using Graph = std::map<std::string, std::vector<std::string>>;

CapAid aid(const std::string &name) {
  CapAid value{};
  value.length = 5;
  for (size_t i = 0; i < 5; ++i) value.bytes[i] = static_cast<uint8_t>(name[0] + i);
  return value;
}

// stored: package name -> imports. Returns whether loading `self` with
// `imports` closes a cycle.
bool closes(const Graph &stored, const std::string &self,
            const std::vector<std::string> &imports) {
  std::vector<CapAid> initial;
  for (const auto &name : imports) initial.push_back(aid(name));
  return pico_jcvm::closes_import_cycle(
      aid(self), initial.data(), initial.size(),
      [&](const CapAid &package, std::vector<CapAid> &out) {
        for (const auto &entry : stored) {
          if (aid(entry.first).length == package.length &&
              std::equal(package.bytes, package.bytes + package.length,
                         aid(entry.first).bytes)) {
            for (const auto &name : entry.second) out.push_back(aid(name));
            return true;
          }
        }
        return false;
      });
}

} // namespace

int main() {
  check(!closes({}, "A", {}), "no imports never cycles");
  check(!closes({}, "A", {"B"}), "import of a package that is not stored is fine");
  check(!closes({{"B", {}}}, "A", {"B"}), "import of a stored leaf is fine");
  check(closes({{"B", {"A"}}}, "A", {"B"}), "two-package cycle is rejected");
  check(closes({{"B", {"C"}}, {"C", {"A"}}}, "A", {"B"}),
        "three-package cycle is rejected");
  check(!closes({{"B", {"C"}}, {"C", {}}}, "A", {"B"}), "chain without return is fine");
  check(!closes({{"B", {"C", "D"}}, {"C", {"E"}}, {"D", {"E"}}, {"E", {}}}, "A",
                {"B"}),
        "diamond shared dependency is not a cycle");
  check(!closes({{"B", {"C"}}, {"C", {"B"}}}, "A", {"B"}),
        "a stored cycle not through the new package is not this load's concern");
  check(closes({}, "A", {"A"}), "self import is rejected");
  Graph deep;
  for (char c = 'B'; c < 'B' + 20; ++c)
    deep[std::string(1, c)] = {std::string(1, static_cast<char>(c + 1))};
  check(closes(deep, "A", {"B"}), "walk wider than the package table fails closed");
  std::puts("TEST:SUMMARY pass=10 fail=0");
  return 0;
}
