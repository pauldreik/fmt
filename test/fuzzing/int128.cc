// Form signed or unsigned 128-bit integers from input bytes, then select base,
// flags, width, and truncation limit. Compare fmt output APIs and, for plain
// formatting, compare digits with an independent base-conversion routine.
// For the license information refer to format.h.

#include <fmt/format.h>

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <stdexcept>
#include <string>

#include "fuzzer-common.h"

#if FMT_USE_INT128
namespace {
// Produce base digits independently of fmt for plain-format comparisons.
auto digits(__uint128_t value, unsigned base) -> std::string {
  constexpr char alphabet[] = "0123456789abcdef";
  auto result = std::string();
  do {
    result.push_back(alphabet[static_cast<unsigned>(value % base)]);
    value /= base;
  } while (value);
  std::reverse(result.begin(), result.end());
  return result;
}
}  // namespace
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
#if FMT_USE_INT128
  uint8_t bytes[19] = {};
  for (size_t i = 0; i < 19; ++i)
    if (size) bytes[i] = data[i % size];
  data = bytes;
  auto high = assign_from_buf<uint64_t>(data + 1);
  auto low = assign_from_buf<uint64_t>(data + 9);
  auto unsigned_value = (static_cast<__uint128_t>(high) << 64) | low;
  auto signed_value = static_cast<__int128_t>(unsigned_value);
  bool use_signed = (data[0] & 1) != 0;
  auto base_selector = (data[0] >> 1) & 3;
  auto base = base_selector == 0   ? 10u
              : base_selector == 1 ? 16u
              : base_selector == 2 ? 8u
                                   : 2u;
  char type = base_selector == 0   ? 'd'
              : base_selector == 1 ? 'x'
              : base_selector == 2 ? 'o'
                                   : 'b';
  auto width = (data[0] & 0x80) ? unsigned(data[17] % 64) : 0u;
  bool alternate = (data[0] & 0x10) != 0;
  bool plus = (data[0] & 0x20) != 0;
  bool zero_pad = (data[0] & 0x40) != 0;
  auto format = std::string("{:");
  if (plus) format.push_back('+');
  if (alternate) format.push_back('#');
  if (zero_pad) format.push_back('0');
  if (width) format += std::to_string(width);
  format.push_back(type);
  format.push_back('}');
  bool plain = !alternate && !plus && !zero_pad && !width;

  auto check = [&](auto value) {
    auto output = std::string();
    try {
      output = fmt::format(fmt::runtime(format), value);
    } catch (const fmt::format_error&) {
      if (plain) throw;
      return;
    }
    auto to = std::string();
    fmt::format_to(std::back_inserter(to), fmt::runtime(format), value);
    if (to != output) throw std::runtime_error("int128 output mismatch");
    auto truncated = std::string();
    auto limit = size_t(data[18]);
    auto result = fmt::format_to_n(std::back_inserter(truncated), limit,
                                   fmt::runtime(format), value);
    if (result.size != output.size() ||
        truncated != output.substr(0, (std::min)(limit, output.size())))
      throw std::runtime_error("int128 truncation mismatch");
    if (plain) {
      auto magnitude = static_cast<__uint128_t>(value);
      auto negative = use_signed && value < 0;
      if (negative) magnitude = __uint128_t(0) - magnitude;
      auto expected = digits(magnitude, base);
      if (negative) expected.insert(expected.begin(), '-');
      if (output != expected) throw std::runtime_error("int128 digit mismatch");
    }
  };
  if (use_signed)
    check(signed_value);
  else
    check(unsigned_value);
#else
  (void)data;
  (void)size;
#endif
  return 0;
}
