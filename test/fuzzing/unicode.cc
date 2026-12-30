// Test conversion in three ways: feed arbitrary bounded UTF-8 to the decoder,
// round-trip generated valid code points through UTF-8, UTF-16, and wchar_t,
// then compare acceptance of arbitrary wide/UTF-16 input with a validity check.
// For the license information refer to format.h.

#include <fmt/format.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>

namespace {
void append_utf8(std::string& out, uint32_t cp) {
  if (cp < 0x80) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800) {
    out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
  } else if (cp < 0x10000) {
    out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
  } else {
    out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
  }
}

void append_wide(std::wstring& out, uint32_t cp) {
  if (sizeof(wchar_t) == 4) {
    out.push_back(static_cast<wchar_t>(cp));
  } else if (cp < 0x10000) {
    out.push_back(static_cast<wchar_t>(cp));
  } else {
    cp -= 0x10000;
    out.push_back(static_cast<wchar_t>(0xd800 + (cp >> 10)));
    out.push_back(static_cast<wchar_t>(0xdc00 + (cp & 0x3ff)));
  }
}

void append_utf16(std::wstring& out, uint32_t cp) {
  if (cp < 0x10000) {
    out.push_back(static_cast<wchar_t>(cp));
  } else {
    cp -= 0x10000;
    out.push_back(static_cast<wchar_t>(0xd800 + (cp >> 10)));
    out.push_back(static_cast<wchar_t>(0xdc00 + (cp & 0x3ff)));
  }
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  auto raw_size = (std::min)(size - 1, size_t(256));
  try {
    (void)fmt::detail::utf8_to_utf16(
        fmt::string_view(reinterpret_cast<const char*>(data + 1), raw_size));
  } catch (const std::runtime_error& error) {
    if (std::strcmp(error.what(), "invalid utf8") != 0) throw;
  }
  if (size < 5) return 0;
  auto wide = std::wstring();
  auto utf16 = std::wstring();
  auto utf16_units = std::u16string();
  auto utf8 = std::string();
  constexpr uint32_t boundaries[] = {0,      0x7f,   0x80,   0x7ff,   0x800,
                                     0xd7ff, 0xe000, 0xffff, 0x10000, 0x10ffff};
  auto count = (std::min)((size - 1) / 4, size_t(64));
  for (size_t i = 0; i < count; ++i) {
    uint32_t raw = 0;
    std::memcpy(&raw, data + 1 + 4 * i, sizeof(raw));
    uint32_t cp = raw % 0x110000;
    switch (data[0] % 4) {
    case 1: cp = data[1 + 4 * i]; break;
    case 2: cp = raw & 0xffff; break;
    case 3: cp = boundaries[data[1 + 4 * i] % 10]; break;
    }
    if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xe000 + (cp - 0xd800);
    append_wide(wide, cp);
    append_utf16(utf16, cp);
    append_utf8(utf8, cp);
  }
  for (auto unit : utf16) utf16_units.push_back(static_cast<char16_t>(unit));

  auto bounded_wide = fmt::basic_string_view<wchar_t>(wide.data(), wide.size());
  auto converted = fmt::detail::to_utf8<wchar_t>(bounded_wide);
  if (converted.str() != utf8)
    throw std::runtime_error("wide to UTF-8 mismatch");
  auto bounded_utf16 =
      fmt::basic_string_view<char16_t>(utf16_units.data(), utf16_units.size());
  if (fmt::detail::to_utf8<char16_t>(bounded_utf16).str() != utf8)
    throw std::runtime_error("UTF-16 to UTF-8 mismatch");
  auto decoded = fmt::detail::utf8_to_utf16(fmt::string_view(utf8));
  if (decoded.str() != utf16)
    throw std::runtime_error("UTF-8 to UTF-16 mismatch");

  auto raw_wide = std::wstring();
  for (size_t i = 0; i < count; ++i) {
    uint32_t raw = 0;
    std::memcpy(&raw, data + 1 + 4 * i, sizeof(raw));
    raw_wide.push_back(static_cast<wchar_t>(raw));
  }
  auto valid_raw = true;
  for (size_t i = 0; i < raw_wide.size(); ++i) {
    auto cp = static_cast<uint32_t>(raw_wide[i]);
    if (sizeof(wchar_t) == 4) {
      if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) valid_raw = false;
    } else if (cp >= 0xd800 && cp <= 0xdbff) {
      if (i + 1 == raw_wide.size() ||
          static_cast<uint32_t>(raw_wide[i + 1]) < 0xdc00 ||
          static_cast<uint32_t>(raw_wide[i + 1]) > 0xdfff)
        valid_raw = false;
      else
        ++i;
    } else if (cp >= 0xdc00 && cp <= 0xdfff) {
      valid_raw = false;
    }
  }
  auto raw_view =
      fmt::basic_string_view<wchar_t>(raw_wide.data(), raw_wide.size());
  auto output = fmt::memory_buffer();
  bool accepted = fmt::detail::to_utf8<wchar_t>::convert(output, raw_view);
  if (accepted != valid_raw)
    throw std::runtime_error("wide character validity mismatch");
  output.clear();
  bool wtf_accepted = fmt::detail::to_utf8<wchar_t>::convert(
      output, raw_view, fmt::detail::to_utf8_error_policy::wtf);
  if (wtf_accepted != (sizeof(wchar_t) == 2 || valid_raw))
    throw std::runtime_error("wide WTF validity mismatch");

  auto raw16 = std::u16string();
  for (auto unit : raw_wide) raw16.push_back(static_cast<char16_t>(unit));
  auto valid16 = true;
  for (size_t i = 0; i < raw16.size(); ++i) {
    auto cp = static_cast<uint32_t>(raw16[i]);
    if (cp >= 0xd800 && cp <= 0xdbff) {
      if (i + 1 == raw16.size() || raw16[i + 1] < 0xdc00 ||
          raw16[i + 1] > 0xdfff)
        valid16 = false;
      else
        ++i;
    } else if (cp >= 0xdc00 && cp <= 0xdfff) {
      valid16 = false;
    }
  }
  auto raw16_view =
      fmt::basic_string_view<char16_t>(raw16.data(), raw16.size());
  output.clear();
  if (fmt::detail::to_utf8<char16_t>::convert(output, raw16_view) != valid16)
    throw std::runtime_error("UTF-16 validity mismatch");
  output.clear();
  if (!fmt::detail::to_utf8<char16_t>::convert(
          output, raw16_view, fmt::detail::to_utf8_error_policy::wtf))
    throw std::runtime_error("UTF-16 WTF validity mismatch");

  return 0;
}
