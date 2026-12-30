// Select C++20 iota, take, filter, or sentinel-ended character views. Build
// the expected text by iterating equivalent values, then compare format,
// format_to, and formatted_size; character views also test string modes.
// For the license information refer to format.h.

#include <fmt/ranges.h>

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <ranges>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
// Compare a view against text built by iterating the same logical values.
template <typename Range>
void check_range(Range& range, const std::string& expected) {
  auto actual = fmt::format("{}", range);
  auto iterator_output = std::string();
  fmt::format_to(std::back_inserter(iterator_output), "{}", range);
  if (actual != expected || iterator_output != expected ||
      fmt::formatted_size("{}", range) != expected.size())
    throw std::runtime_error("C++20 view mismatch");
}

auto format_ints(const std::vector<int>& values) -> std::string {
  auto result = std::string("[");
  for (size_t i = 0; i < values.size(); ++i) {
    if (i) result += ", ";
    result += std::to_string(values[i]);
  }
  return result + ']';
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 3) return 0;
  auto mode = data[0] % 4;
  auto start = int(data[1]) - 128;
  auto count = int(data[2] % 33);
  auto length = (std::min)(size - 3, size_t(64));
  auto payload = std::string(reinterpret_cast<const char*>(data + 3), length);

  if (mode < 2) {
    auto expected = std::vector<int>();
    for (int i = 0; i < count; ++i) expected.push_back(start + i);
    if (mode == 0) {
      auto view = std::views::iota(start, start + count);
      check_range(view, format_ints(expected));
    } else {
      auto view = std::views::iota(start) | std::views::take(count);
      check_range(view, format_ints(expected));
    }
  } else if (mode == 2) {
    auto values = std::vector<int>();
    for (auto byte : payload) values.push_back(int(uint8_t(byte)) - 128);
    int parity = data[1] & 1;
    auto view = values | std::views::filter([parity](int value) {
                  return (value & 1) == parity;
                });
    auto expected = std::vector<int>();
    for (int value : values)
      if ((value & 1) == parity) expected.push_back(value);
    check_range(view, format_ints(expected));
  } else {
    auto view = std::ranges::subrange(
        std::counted_iterator(payload.begin(), payload.size()),
        std::default_sentinel);
    if (fmt::format("{:s}", view) != payload ||
        fmt::format("{:?s}", view) != fmt::format("{:?}", payload))
      throw std::runtime_error("bounded character view mismatch");
  }
  return 0;
}
