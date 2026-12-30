// Select a set, multiset, string set, or map and compare its formatting with
// text built by iterating the container. Check bracket, no-bracket, and width
// modes against format_to and formatted_size; maps also try arbitrary specs.
// For the license information refer to format.h.

#include <fmt/ranges.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <map>
#include <set>
#include <stdexcept>
#include <string>

namespace {
// Check constructed container text when width is byte-measurable, and always
// check agreement between fmt's output APIs.
template <typename Range>
void check_range(const Range& range, const std::string& elements,
                 uint8_t selector, unsigned width, bool ascii_width) {
  auto bracketed = '{' + elements + '}';
  auto format = std::string();
  auto expected = std::string();
  switch (selector % 4) {
  case 0:
    format = "{}";
    expected = bracketed;
    break;
  case 1:
    format = "{:n}";
    expected = elements;
    break;
  case 2:
    format = "{:*>" + std::to_string(width) + '}';
    expected = bracketed;
    break;
  default: format = "{:*>" + std::to_string(width) + "n}"; expected = elements;
  }
  if (selector % 4 >= 2 && ascii_width && expected.size() < width)
    expected.insert(expected.begin(), width - expected.size(), '*');

  auto actual = fmt::format(fmt::runtime(format), range);
  auto iterator_output = std::string();
  fmt::format_to(std::back_inserter(iterator_output), fmt::runtime(format),
                 range);
  if (iterator_output != actual ||
      fmt::formatted_size(fmt::runtime(format), range) != actual.size())
    throw std::runtime_error("associative range API mismatch");
  if ((selector % 4 < 2 || ascii_width) && actual != expected)
    throw std::runtime_error("associative range output mismatch");
}

template <typename Range, typename Format>
auto format_elements(const Range& range, Format format) -> std::string {
  auto result = std::string();
  for (const auto& value : range) {
    if (!result.empty()) result += ", ";
    result += format(value);
  }
  return result;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 3) return 0;
  auto mode = data[0] % 4;
  auto width = unsigned(data[1] % 64);
  auto selector = data[2];
  data += 3;
  size -= 3;
  auto raw_data = data;
  auto raw_size = size;

  if (mode < 2) {
    if (mode == 0) {
      auto values = std::set<int>();
      for (size_t i = 0; i < size && i < 32; ++i)
        values.insert(int(data[i]) - 128);
      auto elements = format_elements(
          values, [](int value) { return std::to_string(value); });
      check_range(values, elements, selector, width, true);
    } else {
      auto values = std::multiset<int>();
      for (size_t i = 0; i < size && i < 32; ++i)
        values.insert(int(data[i]) - 128);
      auto elements = format_elements(
          values, [](int value) { return std::to_string(value); });
      check_range(values, elements, selector, width, true);
    }
    return 0;
  }

  auto strings = std::set<std::string>();
  auto mapping = std::map<std::string, int>();
  for (int i = 0; i < 16 && size; ++i) {
    auto length = (std::min)(size_t(*data++ % 9), --size);
    auto key = std::string(reinterpret_cast<const char*>(data), length);
    data += length;
    size -= length;
    strings.insert(key);
    if (size) {
      mapping.emplace(key, int(*data++) - 128);
      --size;
    }
  }
  if (mode == 2) {
    auto elements = format_elements(strings, [](const std::string& value) {
      return fmt::format("{:?}", value);
    });
    check_range(strings, elements, selector, width, false);
  } else {
    auto elements = format_elements(mapping, [](const auto& item) {
      return fmt::format("{:?}", item.first) + ": " +
             std::to_string(item.second);
    });
    check_range(mapping, elements, selector, width, false);
    if (selector & 0x80) {
      auto format = std::string("{:");
      if (raw_size)
        format.append(reinterpret_cast<const char*>(raw_data),
                      (std::min)(raw_size, size_t(32)));
      format += '}';
      try {
        (void)fmt::format(fmt::runtime(format), mapping);
      } catch (const fmt::format_error&) {
      } catch (const std::runtime_error& error) {
        if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
      }
    }
  }
  return 0;
}
