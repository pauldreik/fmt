// Generate long-double values across the exponent range and special values.
// Compare fmt::format, format_to, and formatted_size for selected styles;
// check exact round trips with strtold and selected precisions with snprintf
// when the C numeric locale makes those comparisons valid.
// For the license information refer to format.h.

#include <fmt/format.h>

#include <clocale>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <string>

#include "fuzzer-common.h"

namespace {

// Choose a finite exponent-range value or a special long-double value.
auto get_value(const uint8_t* data) -> long double {
  auto significand = assign_from_buf<uint64_t>(data + 1);
  auto exponent_bits = assign_from_buf<uint16_t>(data + 9);
  auto limits = std::numeric_limits<long double>();
  long double value = 0;
  switch (data[0] % 8) {
  case 0: {
    auto range = limits.max_exponent - limits.min_exponent + limits.digits + 1;
    auto exponent = limits.min_exponent - limits.digits +
                    static_cast<int>(exponent_bits % range);
    value =
        std::ldexp(static_cast<long double>(significand | 1), exponent - 64);
    break;
  }
  case 1:  value = limits.max(); break;
  case 2:  value = limits.min(); break;
  case 3:  value = limits.denorm_min(); break;
  case 4:  value = limits.infinity(); break;
  case 5:  value = limits.quiet_NaN(); break;
  case 6:  value = 0; break;
  default: value = 1; break;
  }
  return (data[0] & 8) != 0 ? -value : value;
}

// Compare fmt's string, iterator, and size results for one format.
void check_format(fmt::string_view format, long double value) {
  auto expected = fmt::format(fmt::runtime(format), value);
  auto actual = fmt::memory_buffer();
  fmt::format_to(std::back_inserter(actual), fmt::runtime(format), value);
  if (fmt::string_view(actual.data(), actual.size()) != expected ||
      fmt::formatted_size(fmt::runtime(format), value) != expected.size())
    throw std::runtime_error("long-double output mismatch");
}

// Parse exact formats back to the original value in the C numeric locale.
void check_round_trip(fmt::string_view format, long double value) {
  if (!std::isfinite(value)) return;
  // strtold uses the process C locale, while these formats always use '.'.
  auto locale = std::setlocale(LC_NUMERIC, nullptr);
  if (!locale ||
      (std::strcmp(locale, "C") != 0 && std::strcmp(locale, "POSIX") != 0))
    return;
  auto output = fmt::format(fmt::runtime(format), value);
  char* end = nullptr;
  auto parsed = std::strtold(output.c_str(), &end);
  if (end != output.c_str() + output.size() || parsed != value ||
      (value == 0 && std::signbit(parsed) != std::signbit(value)))
    throw std::runtime_error("long-double round trip failure");
}

// Use snprintf as an independent oracle for selected explicit precisions.
void check_printf(fmt::string_view format, const char* printf_format,
                  long double value) {
  if (!std::isfinite(value)) return;
  auto locale = std::setlocale(LC_NUMERIC, nullptr);
  if (!locale ||
      (std::strcmp(locale, "C") != 0 && std::strcmp(locale, "POSIX") != 0))
    return;
  int size = std::snprintf(nullptr, 0, printf_format, value);
  if (size < 0) throw std::runtime_error("long-double printf failed");
  auto reference = std::string(static_cast<size_t>(size) + 1, '\0');
  std::snprintf(&reference[0], reference.size(), printf_format, value);
  reference.resize(static_cast<size_t>(size));
  if (fmt::format(fmt::runtime(format), value) != reference)
    throw std::runtime_error("long-double printf mismatch");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 12) return 0;
  auto value = get_value(data);
  static const char* const formats[] = {
      "{}",   "{:a}", "{:A}",  "{:e}",       "{:E}",      "{:f}",    "{:F}",
      "{:g}", "{:G}", "{:#a}", "{:+020.9g}", "{:40.12f}", "{:.18e}", "{:.50g}"};
  auto selector = data[11] % (sizeof(formats) / sizeof(*formats));
  check_format(formats[selector], value);
  if (selector == 12) check_printf(formats[selector], "%.18Le", value);
  if (selector == 13) check_printf(formats[selector], "%.50Lg", value);
  check_round_trip("{}", value);
  check_round_trip("{:a}", value);
  return 0;
}
