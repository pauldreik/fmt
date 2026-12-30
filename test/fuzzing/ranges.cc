// Select integer, string-view, character, or nested ranges from the input.
// Build expected join and range text element by element, including outer
// width and character modes. A separate path tries arbitrary range specs;
// malformed specs are expected to raise format_error.
// For the license information refer to format.h.

#include <fmt/ranges.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

#include "fuzzer-common.h"

struct fuzz_debug_string : std::vector<char> {};

FMT_BEGIN_NAMESPACE
template <>
struct range_format_kind<fuzz_debug_string, char>
    : std::integral_constant<range_format, range_format::debug_string> {};
FMT_END_NAMESPACE

namespace {
void check_equal(const std::string& actual, const std::string& expected,
                 const char* message) {
  if (actual != expected) throw std::runtime_error(message);
}

// Format each element separately to build the join oracle.
template <typename T>
auto format_elements(const std::vector<T>& values, fmt::string_view separator,
                     fmt::string_view format, int width = 0, int precision = 0)
    -> std::string {
  auto output = std::string();
  for (auto it = values.begin(); it != values.end(); ++it) {
    if (it != values.begin()) output.append(separator.data(), separator.size());
    fmt::format_to(std::back_inserter(output), fmt::runtime(format), *it, width,
                   precision);
  }
  return output;
}

// Check joined output and default bracketed range output.
template <typename T>
void check_range(const std::vector<T>& values, fmt::string_view separator,
                 fmt::string_view join_format, int width, int precision,
                 fmt::string_view default_element_format) {
  auto expected_join =
      format_elements(values, separator, join_format, width, precision);
  auto actual_join =
      fmt::format(fmt::runtime(join_format), fmt::join(values, separator),
                  width, precision);
  check_equal(actual_join, expected_join, "join mismatch");

  auto elements = format_elements(values, ", ", default_element_format);
  check_equal(fmt::format("{}", values), '[' + elements + ']',
              "range formatting mismatch");
}

auto pad(const std::string& value, size_t width, char fill, char align)
    -> std::string {
  // This is used with ASCII integer output, where bytes equal display columns.
  if (value.size() >= width) return value;
  size_t padding = width - value.size();
  if (align == '<') return value + std::string(padding, fill);
  if (align == '>') return std::string(padding, fill) + value;
  size_t left = padding / 2;
  return std::string(left, fill) + value + std::string(padding - left, fill);
}

// Build expected padding and element specs for an entire integer range.
void check_outer_int_range(const std::vector<int>& values, uint8_t selector,
                           int width) {
  auto elements = format_elements(values, ", ", "{}");
  auto bracketed = '[' + elements + ']';
  switch (selector % 7) {
  case 0:
    check_equal(fmt::format("{:n}", values), elements, "range n mismatch");
    break;
  case 1:
    check_equal(fmt::format("{:>{}}", values, width),
                pad(bracketed, width, ' ', '>'), "range right align mismatch");
    break;
  case 2:
    check_equal(fmt::format("{:<{}}", values, width),
                pad(bracketed, width, ' ', '<'), "range left align mismatch");
    break;
  case 3:
    check_equal(fmt::format("{:^{}}", values, width),
                pad(bracketed, width, ' ', '^'), "range center align mismatch");
    break;
  case 4:
    check_equal(fmt::format("{:*>{}}", values, width),
                pad(bracketed, width, '*', '>'), "range fill mismatch");
    break;
  case 5:
    check_equal(fmt::format("{:*>{}n}", values, width),
                pad(elements, width, '*', '>'), "range fill n mismatch");
    break;
  default:
    check_equal(fmt::format("{:*>{}:03}", values, width),
                pad('[' + format_elements(values, ", ", "{:03}") + ']', width,
                    '*', '>'),
                "range element spec mismatch");
  }
}

void check_chars(const std::vector<char>& values) {
  auto raw = std::string(values.begin(), values.end());
  auto elements = format_elements(values, ", ", "{:?}");
  check_equal(fmt::format("{}", values), '[' + elements + ']',
              "character range mismatch");
  check_equal(fmt::format("{:s}", values), raw, "character range s mismatch");
  check_equal(fmt::format("{:?s}", values), fmt::format("{:?}", raw),
              "character range debug s mismatch");
}

void check_debug_string(const std::vector<char>& values) {
  auto debug = fuzz_debug_string();
  debug.assign(values.begin(), values.end());
  auto raw = std::string(values.begin(), values.end());
  check_equal(fmt::format("{}", debug), fmt::format("{:?}", raw),
              "debug string range mismatch");
}

void check_nested_chars(const std::vector<std::vector<char>>& values) {
  auto inner = std::string();
  auto inner_unbracketed = std::string();
  auto inner_plain = std::string();
  auto inner_strings = std::string();
  for (size_t i = 0; i < values.size(); ++i) {
    if (i != 0) {
      inner += ", ";
      inner_unbracketed += ", ";
      inner_plain += ", ";
      inner_strings += ", ";
    }
    const auto& value = values[i];
    auto chars = format_elements(value, ", ", "{:?}");
    inner += '[' + chars + ']';
    inner_unbracketed += chars;
    inner_plain += format_elements(value, ", ", "{}");
    inner_strings.append(value.begin(), value.end());
  }
  check_equal(fmt::format("{}", values), '[' + inner + ']',
              "nested character range mismatch");
  check_equal(fmt::format("{:n}", values), inner,
              "nested character range n mismatch");
  check_equal(fmt::format("{:n:n}", values), inner_unbracketed,
              "nested character range n n mismatch");
  check_equal(fmt::format("{:n:n:}", values), inner_plain,
              "nested character range n n element mismatch");
  check_equal(fmt::format("{::s}", values), '[' + inner_strings + ']',
              "nested character range s mismatch");
}

// Arbitrary range specs may fail to parse; other failures must propagate.
void try_raw_range_spec(const uint8_t* data, size_t size) {
  auto length = (std::min)(size - 4, size_t(32));
  auto format = std::string("{:");
  format.append(as_chars(data + 4), length);
  format += '}';
  try {
    if (data[0] & 0x40) {
      auto values = std::vector<char>{static_cast<char>(data[1]),
                                      static_cast<char>(data[2])};
      (void)fmt::format(fmt::runtime(format), values);
    } else {
      auto values = std::vector<int>{int(data[1]) - 128, int(data[2]) - 128};
      (void)fmt::format(fmt::runtime(format), values);
    }
  } catch (const fmt::format_error&) {
  } catch (const std::runtime_error& error) {
    if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
  }
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  if (data[0] & 0x80) try_raw_range_spec(data, size);

  constexpr size_t max_elements = 32;
  auto selector = data[0];
  int width = data[2] % 33;
  int precision = data[3] % 33;
  size_t separator_size = (std::min)(size_t(data[1] % 17), size - 4);
  auto separator = fmt::string_view(as_chars(data + 4), separator_size);
  data += 4;
  size -= 4;
  if (selector % 5 < 2) {
    data += separator_size;
    size -= separator_size;
  }

  switch (selector % 5) {
  case 1: {
    constexpr std::array<fmt::string_view, 5> formats = {
        {"{0}", "{0:>{1}}", "{0:.{2}s}", "{0:<{1}.{2}s}", "{0:?}"}};
    auto values = std::vector<fmt::string_view>();
    while (size != 0 && values.size() < max_elements) {
      size_t length = (std::min)(size_t(*data % 33), size - 1);
      values.emplace_back(as_chars(data + 1), length);
      data += 1 + length;
      size -= 1 + length;
    }
    check_range(values, separator, formats[(selector >> 1) % formats.size()],
                width, precision, "{:?}");
    break;
  }
  case 0: {
    constexpr std::array<fmt::string_view, 4> formats = {
        {"{0}", "{0:+0{1}d}", "{0:#0{1}x}", "{0:>{1}b}"}};
    size_t count = (std::min)(size / 2, max_elements);
    auto values = std::vector<int>();
    values.reserve(count);
    for (size_t i = 0; i < count; ++i)
      values.push_back(int(data[2 * i]) * 256 + data[2 * i + 1] - 32768);
    check_range(values, separator, formats[(selector >> 1) % formats.size()],
                width, precision, "{}");
    check_outer_int_range(values, selector >> 3, width);
    break;
  }
  case 2:
  case 3: {
    auto values = std::vector<char>();
    values.reserve((std::min)(size, max_elements));
    for (size_t i = 0; i < size && i < max_elements; ++i)
      values.push_back(static_cast<char>(data[i]));
    if (selector % 5 == 2)
      check_chars(values);
    else
      check_debug_string(values);
    break;
  }
  default: {
    auto values = std::vector<std::vector<char>>();
    while (size != 0 && values.size() < 8) {
      size_t length = (std::min)(size_t(*data % 17), size - 1);
      values.emplace_back(as_chars(data + 1), as_chars(data + 1 + length));
      data += 1 + length;
      size -= 1 + length;
    }
    check_nested_chars(values);
    break;
  }
  }
  return 0;
}
