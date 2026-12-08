#include <cxxabi.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <cstdio>
#include <cstdlib>
#include <typeinfo>

extern "C" void __cxa_throw(void *exception, std::type_info *info,
                            void (*destructor)(void *)) {
  using Throw = void (*)(void *, std::type_info *, void (*)(void *));
  static Throw original = reinterpret_cast<Throw>(dlsym(RTLD_NEXT, "__cxa_throw"));
  char *name = abi::__cxa_demangle(info->name(), nullptr, nullptr, nullptr);
  std::fprintf(stderr, "CAPDIFF:THROW type=%s\n", name ? name : info->name());
  std::free(name);
  void *frames[32];
  const int count = backtrace(frames, 32);
  backtrace_symbols_fd(frames, count, 2);
  std::fflush(stderr);
  original(exception, info, destructor);
  __builtin_unreachable();
}
