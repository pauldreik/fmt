#include <fmt/chrono.h>

#include "fuzzer-common.h"
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  constexpr auto N = sizeof(std::time_t);
  if (size != N) return 0;

  const std::time_t x = assign_from_buf<std::time_t>(data);
  data += N;
  size -= N;

  try {
    // auto ignored=fmt::localtime(x);
    auto ignored = fmt::gmtime(x);
  } catch (...) {
  }
  return 0;
}
