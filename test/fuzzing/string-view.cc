// Put text and formats in bounded views with a nonzero prefix and optional
// suffix; some views end exactly at the allocation boundary.
// Compare their output and errors with terminated copies, using both fixed and
// arbitrary formats. Also use bounded views as printf formats and join
// separators to catch accidental reads past the declared length.
// For the license information refer to format.h.

#include <fmt/format.h>
#include <fmt/printf.h>
#include <fmt/ranges.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "fuzzer-common.h"

namespace {

// A sentinel precedes the view; without a trailing pad it ends at allocation.
struct bounded_view {
  std::vector<char> bytes;
  fmt::string_view view;

  bounded_view(fmt::string_view input, uint8_t mode)
      : bytes(1 + (mode & 3) + input.size() + ((mode & 4) ? 4 : 0), '\x7f') {
    auto offset = 1 + (mode & 3);
    if (input.size() != 0)
      std::memcpy(bytes.data() + offset, input.data(), input.size());
    view = {bytes.data() + offset, input.size()};
  }
};

auto format_or_error(fmt::string_view format, fmt::string_view value)
    -> std::pair<bool, std::string> {
  try {
    return {true, fmt::format(fmt::runtime(format), value, 42)};
  } catch (const fmt::format_error&) {
    return {false, {}};
  }
}

// Compare bounded and terminated inputs, including matching parse failures.
void check_format(fmt::string_view format, fmt::string_view value) {
  auto terminated_format = std::string(format.data(), format.size());
  auto terminated_value = std::string(value.data(), value.size());
  auto expected = format_or_error(terminated_format, terminated_value);
  auto actual = format_or_error(format, value);
  if (actual != expected) throw std::runtime_error("bounded format mismatch");
  if (!actual.first) return;

  auto output = std::string();
  fmt::format_to(std::back_inserter(output), fmt::runtime(format), value, 42);
  if (output != expected.second ||
      fmt::formatted_size(fmt::runtime(format), value, 42) != output.size())
    throw std::runtime_error("bounded format API mismatch");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;
  try {
    auto length = (std::min)(size - 2, size_t(256));
    auto raw = fmt::string_view(as_chars(data + 2), length);
    auto value = bounded_view(raw, data[1]);

    static const char* const formats[] = {
        "{}",       "{:s}",    "{:?}",    "{:.4s}", "|{:>12s}|",
        "{:<8.3s}", "{0}:{1}", "{{{0}}}", "{:>5?}", "{:.3?}"};
    auto selected = fmt::string_view(formats[data[0] % 10]);
    auto format = bounded_view(selected, data[0] >> 3);
    check_format(format.view, value.view);

    // The format string itself may also have embedded NULs or invalid syntax.
    if (data[0] & 0x80) {
      auto raw_format = bounded_view(raw, data[0] >> 3);
      check_format(raw_format.view, value.view);
    }

    static const char* const printf_formats[] = {"%d", "%08x", "%+6d",
                                                 "pre%%-%d"};
    auto printf_format = fmt::string_view(printf_formats[data[0] % 4]);
    auto bounded_printf = bounded_view(printf_format, data[1]);
    if (fmt::sprintf(bounded_printf.view, 42) !=
        fmt::sprintf(printf_format, 42))
      throw std::runtime_error("bounded printf format mismatch");

    auto values = std::vector<int>{1, 2, 3};
    auto joined = fmt::format("{}", fmt::join(values, value.view));
    auto separator = std::string(raw.data(), raw.size());
    if (joined != "1" + separator + "2" + separator + "3")
      throw std::runtime_error("bounded join separator mismatch");
  } catch (const std::runtime_error& error) {
    if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
  }
  return 0;
}
