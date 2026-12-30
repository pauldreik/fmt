// Test fmt's sprintf APIs in five ways:
// 1. Compare zero-precision integer cases with snprintf.
// 2. Check that randomly generated oversized numeric fields are rejected.
// 3. Use an arbitrary format with four arguments of four possible types.
// 4. Use a fixed format with one of 12 argument types; compare with an oracle
//    (often std::to_string) when available, or check for expected rejection.
// 5. Use an arbitrary format with the same argument as in step 4.
// For the license information refer to format.h.

#include <fmt/args.h>
#include <fmt/printf.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

#include "fuzzer-common.h"

namespace {
struct custom_token {
  std::string text;
};
}  // namespace

FMT_BEGIN_NAMESPACE
template <> struct formatter<custom_token> {
  FMT_CONSTEXPR auto parse(parse_context<char>& ctx) -> const char* {
    return ctx.begin();
  }

  template <typename Context>
  auto format(const custom_token& value, Context& ctx) const
      -> decltype(ctx.out()) {
    return std::copy(value.text.begin(), value.text.end(), ctx.out());
  }
};
FMT_END_NAMESPACE

namespace {
// Cases 4 and 5: check one selected argument with a fixed format and then
// with an arbitrary format.
void check_printf_types(const uint8_t* data, size_t size) {
  if (size < 10) return;
  // Byte 0 selects a type, bytes 1-8 supply its numeric value, and byte 9
  // gives the length of the following arbitrary format. The remaining bytes
  // provide the string payload, capped at 256 bytes.
  auto raw = assign_from_buf<uint64_t>(data + 1);
  auto format_size = (std::min)(size - 10, size_t(data[9]));
  auto format = data_to_string(data + 10, format_size);
  auto payload_size = (std::min)(size - 10 - format_size, size_t(256));
  auto payload = std::string(as_chars(data + 10 + format_size), payload_size);
  auto bounded_storage = std::vector<char>(payload_size ? payload_size : 1);
  if (payload_size)
    std::memcpy(bounded_storage.data(), payload.data(), payload_size);
  auto bounded = fmt::string_view(bounded_storage.data(), payload_size);
  auto custom = custom_token{payload};
  auto cstring = payload.c_str();
  auto args = fmt::dynamic_format_arg_store<fmt::printf_context>();
  auto structured = fmt::string_view();
  auto expected = std::string();
  bool has_expected = true;
  // fmt::formatter supports custom_token, but the printf parser must reject it.
  bool expect_rejection = false;

  switch (data[0] % 12) {
  case 0: {
    bool value = (data[1] & 1) != 0;
    args.push_back(value);
    structured = "%d";
    expected = value ? "1" : "0";
    break;
  }
  case 1: {
    char value = static_cast<char>(data[1]);
    args.push_back(value);
    structured = (data[2] & 1) ? "%d" : "%c";
    expected =
        (data[2] & 1) ? std::to_string(int(value)) : std::string(1, value);
    break;
  }
  case 2: {
    auto value = static_cast<signed char>(data[1]);
    args.push_back(value);
    structured = "%hhd";
    expected = std::to_string(int(value));
    break;
  }
  case 3: {
    auto value = static_cast<unsigned char>(data[1]);
    args.push_back(value);
    structured = "%hhu";
    expected = std::to_string(unsigned(value));
    break;
  }
  case 4: {
    auto value = static_cast<short>(raw);
    args.push_back(value);
    structured = "%hd";
    expected = std::to_string(int(value));
    break;
  }
  case 5: {
    auto value = static_cast<unsigned short>(raw);
    args.push_back(value);
    structured = "%hu";
    expected = std::to_string(unsigned(value));
    break;
  }
  case 6: {
    auto value = static_cast<long long>(raw);
    args.push_back(value);
    structured = "%lld";
    expected = std::to_string(value);
    break;
  }
  case 7: {
    auto value = static_cast<unsigned long long>(raw);
    args.push_back(value);
    structured = "%llu";
    expected = std::to_string(value);
    break;
  }
  case 8: {
    auto value = static_cast<long double>(assign_from_buf<double>(data + 1));
    args.push_back(value);
    structured = "%Lf";
    has_expected = false;
    break;
  }
  case 9:
    args.push_back(static_cast<const void*>(cstring));
    structured = "%p";
    has_expected = false;
    break;
  case 10:
    args.push_back(custom);
    structured = "%s";
    expect_rejection = true;
    break;
  default:
    args.push_back(bounded);
    structured = "%s";
    expected = payload;
  }

  try {
    auto actual = fmt::vsprintf(structured, args);
    if (expect_rejection)
      throw std::runtime_error("printf accepted custom formatter argument");
    if (has_expected && actual != expected)
      throw std::runtime_error("printf argument output mismatch");
  } catch (const fmt::format_error&) {
    if (!expect_rejection) throw;
  }
  try {
    (void)fmt::vsprintf(format.get(), args);
  } catch (const fmt::format_error&) {
    // The arbitrary format may not be valid for the selected argument.
  } catch (const std::runtime_error& error) {
    if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
  }
}

// Case 1: build valid %*.* integer formats with precision 0 and value 0, then
// compare fmt's output with snprintf. Most conversions suppress the digits,
// but %#o produces 0; flags and negative widths add useful cases. Match
// signed and unsigned arguments because the wrong type makes snprintf's
// behavior invalid.
void check_zero_precision(const uint8_t* data) {
  constexpr char conversions[] = "diuoxX";
  char conversion = conversions[data[1] % (sizeof(conversions) - 1)];
  bool is_signed = conversion == 'd' || conversion == 'i';
  auto format = std::string("%");
  if (data[2] & 1) format += '-';
  if (is_signed && (data[2] & 2)) format += '+';
  if (is_signed && (data[2] & 4)) format += ' ';
  if (conversion != 'u' && !is_signed && (data[2] & 8)) format += '#';
  if (data[2] & 16) format += '0';
  format += "*.*";
  format += conversion;

  int width = int(data[3]) - 128;
  char expected[256];
  int size;
  std::string actual;
  if (is_signed) {
    size =
        std::snprintf(expected, sizeof(expected), format.c_str(), width, 0, 0);
    actual = fmt::sprintf(format, width, 0, 0);
  } else {
    size =
        std::snprintf(expected, sizeof(expected), format.c_str(), width, 0, 0u);
    actual = fmt::sprintf(format, width, 0, 0u);
  }
  if (size < 0 || static_cast<size_t>(size) >= sizeof(expected) ||
      actual != fmt::string_view(expected, static_cast<size_t>(size)))
    throw std::runtime_error("zero-precision sprintf mismatch for " + format);
}

// Case 2: reject numeric printf fields too large for int. Also check INT_MAX
// precision under FMT_FUZZ, where the output limit prevents allocation.
void check_overflow_specifier(const uint8_t* data) {
#ifdef FMT_FUZZ
  // INT_MAX is a valid precision, but must not overflow while checking for
  // the special "no precision" case. The fuzzing output cap stops allocation.
  if (data[0] == 0xff) {
    bool stopped_at_limit = false;
    try {
      (void)fmt::sprintf("%.2147483647u", 1u);
    } catch (const std::runtime_error& error) {
      if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
      stopped_at_limit = true;
    }
    if (!stopped_at_limit)
      throw std::runtime_error("max precision did not reach fuzzing limit");
  }
#endif

  auto digits = std::string("9");
  for (int i = 0; i < 19; ++i) digits += char('0' + data[1 + i % 8] % 10);

  auto format = std::string();
  switch (data[0] % 3) {
  case 0: format = "%." + digits + "d"; break;
  case 1: format = "%*" + digits + "$d"; break;
  case 2: format = "%.*" + digits + "$d"; break;
  }

  try {
    (void)fmt::sprintf(format, 5, 42);
  } catch (const fmt::format_error&) {
    return;
  }
  // The generated numeric field exceeds int's range, so acceptance is a bug.
  throw std::runtime_error("accepted overflowing printf specifier");
}
}  // namespace

// Cases 1-5: run the directed checks, the four-argument format, and the
// single-argument checks.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 10) return 0;

  if (data[0] & 0x80) check_zero_precision(data);
  if ((data[0] & 0xc0) == 0xc0) check_overflow_specifier(data);

  // Case 3: byte 0 selects a type for each of four arguments. The next eight
  // bytes supply integer values and the bit pattern of a double. A length byte
  // separates the raw format from the raw string argument.
  auto types = data[0];
  auto floating_value = assign_from_buf<double>(data + 1);
  size_t format_size = (std::min)(size - 10, size_t(data[9]));
  auto format = data_to_string(data + 10, format_size);
  size_t string_size = (std::min)(size - 10 - format_size, size_t(4096));
  auto string_value =
      std::string(as_chars(data + 10 + format_size), string_size);

  auto args = fmt::dynamic_format_arg_store<fmt::printf_context>();
  std::array<const char*, 4> cstrings = {};
  for (int i = 0; i < 4; ++i) {
    switch ((types >> (i * 2)) & 3) {
    case 0: args.push_back(int(data[1 + i]) - 128); break;
    case 1: args.push_back(unsigned(data[1 + i])); break;
    case 2: args.push_back(floating_value); break;
    case 3:
      if (data[5 + i] % 3 == 0) {
        args.push_back(string_value);
      } else {
        cstrings[i] = data[5 + i] % 3 == 1 ? string_value.c_str() : nullptr;
        args.push_back(std::ref(cstrings[i]));
      }
      break;
    }
  }

  try {
    (void)fmt::vsprintf(format.get(), args);
  } catch (const fmt::format_error&) {
    // Invalid formats and argument combinations are expected fuzz inputs.
  } catch (const std::runtime_error& error) {
    if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
  }
  check_printf_types(data, size);
  return 0;
}
