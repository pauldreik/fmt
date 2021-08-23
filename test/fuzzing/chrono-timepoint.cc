#include <fmt/chrono.h>

#include "fuzzer-common.h"
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // using C=std::chrono::system_clock;
  // using C=std::chrono::steady_clock;
  using C = std::chrono::high_resolution_clock;
  using D = C::duration;
  using TP = C::time_point;
  using Rep = TP::rep;
  constexpr auto N = sizeof(Rep);
  if (size < N) return 0;

  const auto x = assign_from_buf<Rep>(data);
  D dur{x};
  TP timepoint{dur};
  data += N;
  size -= N;

  try {
    data_to_string format_str(data, size);

    std::string message = fmt::format(format_str.get(), timepoint);
  } catch (...) {
  }
  return 0;
}
