// Select a wide string, integer, or double and compare fmt::format with
// format_to, formatted_size, and format_to_n. Separate modes check localized
// integers and compare fmt::to_wstring with std::to_wstring.
// For the license information refer to format.h.

#include <fmt/xchar.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <locale>
#include <stdexcept>
#include <string>

namespace {
// Compare wide output, size, and a truncated prefix for the selected value.
template <typename T>
void check_format(const wchar_t* format, const T& value, size_t limit) {
  auto runtime = fmt::runtime(fmt::wstring_view(format));
  auto expected = fmt::format(runtime, value);
  auto actual = std::wstring();
  fmt::format_to(std::back_inserter(actual), runtime, value);
  if (actual != expected) throw std::runtime_error("wide output mismatch");
  if (fmt::formatted_size(runtime, value) != expected.size())
    throw std::runtime_error("wide size mismatch");

  auto truncated = std::wstring();
  auto result =
      fmt::format_to_n(std::back_inserter(truncated), limit, runtime, value);
  if (result.size != expected.size() ||
      truncated != expected.substr(0, (std::min)(limit, expected.size())))
    throw std::runtime_error("wide truncation mismatch");
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 9) return 0;

  auto raw = int64_t();
  auto floating = double();
  std::memcpy(&raw, data + 1, sizeof(raw));
  std::memcpy(&floating, data + 1, sizeof(floating));
  auto text = std::wstring();
  auto length = (std::min)(size - 9, size_t(128));
  for (size_t i = 0; i < length; ++i) {
    uint32_t codepoint = data[9 + i];
    switch ((data[0] / 8) % 4) {
    case 1: codepoint += 0x300; break;
    case 2: codepoint += 0xd800; break;
    case 3: codepoint += 0x10000; break;
    }
    text.push_back(static_cast<wchar_t>(codepoint));
  }
  auto limit = size_t(data[1]);
  switch (data[0] % 8) {
  case 0: check_format(L"{}", text, limit); break;
  case 1: check_format(L"{:?}", text, limit); break;
  case 2: check_format(L"{:>20}", text, limit); break;
  case 3: check_format(L"{:d}", raw, limit); break;
  case 4: check_format(L"{:#x}", raw, limit); break;
  case 5: check_format(L"{:.6f}", floating, limit); break;
  case 6: {
#if FMT_USE_LOCALE
    auto locale = std::locale::classic();
    auto expected = fmt::format(locale, L"{:L}", raw);
    auto actual = std::wstring();
    fmt::format_to(std::back_inserter(actual), locale, L"{:L}", raw);
    if (actual != expected ||
        fmt::formatted_size(locale, L"{:L}", raw) != expected.size())
      throw std::runtime_error("wide locale mismatch");
#else
    check_format(L"{:L}", raw, limit);
#endif
    break;
  }
  default:
    if (fmt::to_wstring(raw) != std::to_wstring(raw))
      throw std::runtime_error("wide integer mismatch");
  }
  return 0;
}
