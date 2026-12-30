// Round-trip float and double values through default and high-precision
// formatting. For longer inputs, also generate presentation, width, and
// precision specs and compare fmt output APIs, selected snprintf results,
// and exact round trips where the spec preserves enough digits.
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

auto parse_value(const char* str, char** end, float) -> float {
  return std::strtof(str, end);
}

auto parse_value(const char* str, char** end, double) -> double {
  return std::strtod(str, end);
}

// Compare the default or high-precision output with a parsed value.
template <typename T>
void check_round_trip(fmt::string_view format_str, T value) {
  auto buffer = fmt::memory_buffer();
  fmt::format_to(std::back_inserter(buffer), format_str, value);
  if (format_str == "{}" &&
      fmt::to_string(value) != std::string(buffer.data(), buffer.size()))
    throw std::runtime_error("float to_string mismatch");

  if (std::isnan(value)) {
    auto nan = std::signbit(value) ? "-nan" : "nan";
    if (fmt::string_view(buffer.data(), buffer.size()) != nan)
      throw std::runtime_error("round trip failure");
    return;
  }

  buffer.push_back('\0');
  char* ptr = nullptr;
  if (parse_value(buffer.data(), &ptr, value) != value)
    throw std::runtime_error("round trip failure");
  if (ptr + 1 != buffer.end()) throw std::runtime_error("unparsed output");
}

namespace {
// Compare APIs, selected snprintf output, and exact presentations.
template <typename T>
void check_presentation(const std::string& format, T value, char presentation,
                        bool has_precision, int precision, bool can_roundtrip) {
  auto expected = fmt::format(fmt::runtime(format), value);
  auto actual = std::string();
  fmt::format_to(std::back_inserter(actual), fmt::runtime(format), value);
  if (actual != expected ||
      fmt::formatted_size(fmt::runtime(format), value) != expected.size())
    throw std::runtime_error("float presentation API mismatch");

  auto locale = std::setlocale(LC_NUMERIC, nullptr);
  bool c_locale = locale && (std::strcmp(locale, "C") == 0 ||
                             std::strcmp(locale, "POSIX") == 0);
  if (c_locale && std::isfinite(value) && has_precision && can_roundtrip &&
      precision <= 100 && presentation != 'a' && presentation != 'A') {
    auto printf_format = "%" + format.substr(2, format.size() - 3);
    int size = std::snprintf(nullptr, 0, printf_format.c_str(),
                             static_cast<double>(value));
    if (size < 0) throw std::runtime_error("float printf failed");
    auto reference = std::string(static_cast<size_t>(size) + 1, '\0');
    std::snprintf(&reference[0], reference.size(), printf_format.c_str(),
                  static_cast<double>(value));
    reference.resize(static_cast<size_t>(size));
    if (expected != reference)
      throw std::runtime_error("float printf mismatch");
  }

  bool exact_hex =
      (presentation == 'a' || presentation == 'A') &&
      (!has_precision || precision >= (std::numeric_limits<T>::digits + 3) / 4);
  bool exact_decimal = has_precision &&
                       precision >= std::numeric_limits<T>::max_digits10 &&
                       (presentation == 'e' || presentation == 'E' ||
                        presentation == 'g' || presentation == 'G');
  if (!can_roundtrip || !std::isfinite(value) || (!exact_hex && !exact_decimal))
    return;
  if (!c_locale) return;
  // These modes retain enough digits to recover the original bit pattern.
  char* end = nullptr;
  auto parsed = parse_value(expected.c_str(), &end, value);
  if (end != expected.c_str() + expected.size() || parsed != value ||
      (value == 0 && std::signbit(parsed) != std::signbit(value)))
    throw std::runtime_error("float presentation round trip failure");
}

// Shape presentation specs from bytes so the parser sees valid cases often.
void check_float_presentation(const uint8_t* data, size_t size) {
  if (size < 13) return;
  static const char presentations[] = "aAeEfFgG";
  auto presentation = presentations[data[0] % 8];
  auto mode = data[11] % 8;
  int precision = (unsigned(data[9]) | unsigned(data[10]) << 8);
  precision %= (data[12] & 0x80) ? 5001 : 31;
  bool has_precision = mode >= 4;
  bool can_roundtrip = mode == 0 || mode == 1 || mode == 4 || mode == 5;
  auto format = std::string("{:");
  if (mode == 7) format += "*<";
  if (data[12] & 1) format += '+';
  if (data[12] & 2) format += '#';
  if (mode == 3 || mode == 6) format += '0';
  if (mode == 2 || mode == 3 || mode == 6 || mode == 7)
    format += std::to_string(data[11] % 40 + 1);
  if (has_precision) format += '.' + std::to_string(precision);
  format += presentation;
  format += '}';

  try {
    if (data[0] & 0x80) {
      check_presentation(format, assign_from_buf<float>(data + 1), presentation,
                         has_precision, precision, can_roundtrip);
    } else {
      check_presentation(format, assign_from_buf<double>(data + 1),
                         presentation, has_precision, precision, can_roundtrip);
    }
  } catch (const std::runtime_error& error) {
    if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
  }
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < sizeof(double) || !std::numeric_limits<double>::is_iec559 ||
      !std::numeric_limits<float>::is_iec559)
    return 0;
  check_round_trip("{}", assign_from_buf<double>(data));
  check_round_trip("{}", assign_from_buf<float>(data + 4));
  // A larger than necessary precision is used to trigger the fallback
  // formatter.
  check_round_trip("{:.50g}", assign_from_buf<double>(data));
  check_round_trip("{:.50g}", assign_from_buf<float>(data + 4));
  check_float_presentation(data, size);
  return 0;
}
