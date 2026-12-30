// Select a fixed FMT_COMPILE format and compare it with the same runtime
// format. Check format_to, formatted_size, and format_to_n, including named
// arguments, dynamic width, floating point, and escaped braces.
// For the license information refer to format.h.

#include <fmt/compile.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <stdexcept>
#include <string>

namespace {
// Compare compiled and runtime strings, sizes, and truncated prefixes.
template <typename Compiled, typename... T>
void check_format(Compiled compiled, fmt::string_view runtime, size_t limit,
                  const T&... values) {
  auto expected = fmt::format(fmt::runtime(runtime), values...);
  auto actual = fmt::format(compiled, values...);
  if (actual != expected) throw std::runtime_error("compiled output mismatch");

  auto via_iterator = std::string();
  fmt::format_to(std::back_inserter(via_iterator), compiled, values...);
  if (via_iterator != expected ||
      fmt::formatted_size(compiled, values...) != expected.size())
    throw std::runtime_error("compiled iterator or size mismatch");

  auto truncated = std::string();
  auto result = fmt::format_to_n(std::back_inserter(truncated), limit, compiled,
                                 values...);
  if (result.size != expected.size() ||
      truncated != expected.substr(0, (std::min)(limit, expected.size())))
    throw std::runtime_error("compiled truncation mismatch");
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 9) return 0;
  auto integer = int64_t();
  auto floating = double();
  std::memcpy(&integer, data + 1, sizeof(integer));
  std::memcpy(&floating, data + 1, sizeof(floating));
  auto length = (std::min)(size - 9, size_t(512));
  auto payload = std::string(reinterpret_cast<const char*>(data + 9), length);
  auto limit = size_t(data[1]);
  switch (data[0] % 11) {
  case 0:
    check_format(FMT_COMPILE("{:+#018x}"), "{:+#018x}", limit, integer);
    break;
  case 1:
    check_format(FMT_COMPILE("pre:{:?}:post"), "pre:{:?}:post", limit, payload);
    break;
  case 2:
    check_format(FMT_COMPILE("{:>{}}"), "{:>{}}", limit, integer,
                 int(data[1] % 64));
    break;
  case 3:
    check_format(FMT_COMPILE("{:.{}f}"), "{:.{}f}", limit, floating,
                 int(data[1] % 18));
    break;
  case 4:
    check_format(FMT_COMPILE("{1}:{0:08x}"), "{1}:{0:08x}", limit, integer,
                 payload);
    break;
  case 5: check_format(FMT_COMPILE("{{{}}}"), "{{{}}}", limit, payload); break;
  case 6: check_format(FMT_COMPILE("{:.6g}"), "{:.6g}", limit, floating); break;
  case 7:
    check_format(FMT_COMPILE("{:*^20}"), "{:*^20}", limit, payload);
    break;
  case 8: {
    auto expected =
        fmt::format("{n}:{s}", fmt::arg("n", integer), fmt::arg("s", payload));
    if (fmt::format(FMT_COMPILE("{n}:{s}"), fmt::arg("n", integer),
                    fmt::arg("s", payload)) != expected)
      throw std::runtime_error("compiled named output mismatch");
    auto via_iterator = std::string();
    fmt::format_to(std::back_inserter(via_iterator), FMT_COMPILE("{n}:{s}"),
                   fmt::arg("n", integer), fmt::arg("s", payload));
    if (via_iterator != expected ||
        fmt::formatted_size(FMT_COMPILE("{n}:{s}"), fmt::arg("n", integer),
                            fmt::arg("s", payload)) != expected.size())
      throw std::runtime_error("compiled named iterator or size mismatch");
    break;
  }
  case 9:
    if (fmt::format(FMT_COMPILE("{n:08x}"), fmt::arg("n", integer)) !=
        fmt::format("{n:08x}", fmt::arg("n", integer)))
      throw std::runtime_error("compiled named spec mismatch");
    break;
  default:
    check_format(FMT_COMPILE("{1}:{0:>{2}}"), "{1}:{0:>{2}}", limit, payload,
                 integer, int(data[1] % 64));
  }
  return 0;
}
