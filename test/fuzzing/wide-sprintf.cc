// Test wide printf in two ways:
// 1. Compare valid integer formats, widths, and precisions with swprintf.
// 2. Apply an arbitrary bounded wide format to four selected argument types;
//    valid output is also checked against vfprintf when a FILE is available.
// For the license information refer to format.h.

#include <fmt/args.h>
#include <fmt/printf.h>
#include <fmt/xchar.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "fuzzer-common.h"

namespace {
// Case 1: build a valid integer conversion and compare with swprintf.
void check_valid_integer(const uint8_t* data) {
  constexpr wchar_t conversions[] = L"diuoxX";
  auto conversion =
      conversions[data[1] % (sizeof(conversions) / sizeof(conversions[0]) - 1)];
  auto is_signed = conversion == L'd' || conversion == L'i';
  auto format = std::wstring(L"%");
  if (data[2] & 1) format += L'-';
  if (is_signed && (data[2] & 2)) format += L'+';
  if (is_signed && (data[2] & 4)) format += L' ';
  if (!is_signed && conversion != L'u' && (data[2] & 8)) format += L'#';
  if (data[2] & 16) format += L'0';
  format += L"*.*";
  format += conversion;

  auto width = int(data[3]) - 128;
  auto precision = int(data[4] % 33);
  auto value = int(data[5]) * 256 + data[6] - 32768;
  auto expected = std::array<wchar_t, 256>();
  auto size = is_signed ? std::swprintf(expected.data(), expected.size(),
                                        format.c_str(), width, precision, value)
                        : std::swprintf(expected.data(), expected.size(),
                                        format.c_str(), width, precision,
                                        static_cast<unsigned>(value));
  if (size < 0 || static_cast<size_t>(size) >= expected.size())
    throw std::runtime_error("wide printf reference failed");
  auto bounded = fmt::wstring_view(format.data(), format.size());
  auto unsigned_value = static_cast<unsigned>(value);
  auto actual =
      is_signed ? fmt::vsprintf(bounded, fmt::make_printf_args<wchar_t>(
                                             width, precision, value))
                : fmt::vsprintf(bounded, fmt::make_printf_args<wchar_t>(
                                             width, precision, unsigned_value));
  if (actual != fmt::wstring_view(expected.data(), static_cast<size_t>(size)))
    throw std::runtime_error("wide printf integer mismatch");
}
}  // namespace

// Run case 1 when selected, then use a bounded arbitrary format for case 2.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 10) return 0;
  if (data[0] & 0x80) check_valid_integer(data);

  auto types = data[0];
  auto floating = assign_from_buf<double>(data + 1);
  auto format_size = (std::min)(size - 10, size_t(data[9]));
  auto format = std::vector<wchar_t>();
  format.reserve(format_size);
  for (size_t i = 0; i < format_size; ++i)
    format.push_back(static_cast<wchar_t>(data[10 + i]));
  auto text = std::wstring();
  auto text_size = (std::min)(size - 10 - format_size, size_t(4096));
  text.reserve(text_size);
  for (size_t i = 0; i < text_size; ++i)
    text.push_back(static_cast<wchar_t>(data[10 + format_size + i]));

  auto args = fmt::dynamic_format_arg_store<fmt::wprintf_context>();
  auto cstrings = std::array<const wchar_t*, 4>();
  for (int i = 0; i < 4; ++i) {
    switch ((types >> (i * 2)) & 3) {
    case 0: args.push_back(int(data[1 + i]) - 128); break;
    case 1: args.push_back(unsigned(data[1 + i])); break;
    case 2: args.push_back(floating); break;
    default:
      if (data[5 + i] % 3 == 0) {
        args.push_back(text);
      } else {
        cstrings[i] = data[5 + i] % 3 == 1 ? text.c_str() : nullptr;
        args.push_back(std::ref(cstrings[i]));
      }
    }
  }

  try {
    auto bounded = fmt::wstring_view(format.data(), format.size());
    auto output = fmt::vsprintf(bounded, args);
    if ((data[0] & 0xc0) == 0xc0) {
      auto file = std::unique_ptr<std::FILE, decltype(&std::fclose)>(
          std::tmpfile(), &std::fclose);
      if (file) {
        auto count = fmt::vfprintf(file.get(), bounded, args);
        if (count != static_cast<int>(output.size()))
          throw std::runtime_error("wide printf file count mismatch");
        std::rewind(file.get());
        auto bytes = std::string(output.size() * sizeof(wchar_t), '\0');
        if (!bytes.empty() &&
            (std::fread(&bytes[0], 1, bytes.size(), file.get()) !=
                 bytes.size() ||
             bytes != std::string(reinterpret_cast<const char*>(output.data()),
                                  bytes.size())))
          throw std::runtime_error("wide printf file output mismatch");
        if (std::fgetc(file.get()) != EOF)
          throw std::runtime_error("wide printf file has extra output");
      }
    }
  } catch (const fmt::format_error&) {
  } catch (const std::runtime_error& error) {
    if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
  }
  return 0;
}
