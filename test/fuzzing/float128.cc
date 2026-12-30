// Interpret the input as a binary128 value and format it with fmt::to_string.
// In the C numeric locale, parse it with libquadmath and compare bits, except
// for NaNs, whose payload need not survive a text round trip.
// For the license information refer to format.h.

#include <fmt/format.h>

#include <clocale>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>

// Provided by libquadmath, which this target links when available.
extern "C" __float128 strtoflt128(const char*, char**);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static_assert(sizeof(__float128) == 16, "binary128 must have 16 bytes");
  uint8_t bytes[16] = {};
  for (size_t i = 0; i < 16; ++i)
    if (size) bytes[i] = data[i % size];
  auto value = __float128();
  auto bits = __uint128_t();
  std::memcpy(&value, bytes, 16);
  std::memcpy(&bits, bytes, 16);
  auto output = fmt::to_string(value);
  if (output.empty()) throw std::runtime_error("empty binary128 output");

  // strtoflt128 uses the process locale, while fmt::to_string always uses '.'.
  auto locale = std::setlocale(LC_NUMERIC, nullptr);
  if (!locale ||
      (std::strcmp(locale, "C") != 0 && std::strcmp(locale, "POSIX") != 0))
    return 0;
  char* end = nullptr;
  auto parsed = strtoflt128(output.c_str(), &end);
  if (end != output.c_str() + output.size())
    throw std::runtime_error("binary128 output did not parse");
  auto fraction = bits & ((__uint128_t(1) << 112) - 1);
  auto exponent = unsigned((bits >> 112) & 0x7fff);
  bool nan = exponent == 0x7fff && fraction != 0;
  if (!nan) {
    auto parsed_bits = __uint128_t();
    std::memcpy(&parsed_bits, &parsed, 16);
    if (parsed_bits != bits)
      throw std::runtime_error("binary128 roundtrip mismatch");
  }
  return 0;
}
