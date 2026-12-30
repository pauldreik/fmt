// Test wide APIs selected by the first byte: chrono, ranges, printf, styles,
// streams, files, locale, compiled formats, and named/custom arguments.
// Compare exact output where possible and check agreement between output APIs;
// the file cases also check embedded NULs and write errors.
// For the license information refer to format.h.

#include <fmt/args.h>
#include <fmt/chrono.h>
#include <fmt/compile.h>
#include <fmt/printf.h>
#include <fmt/xchar.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <cwchar>
#include <iomanip>
#include <iterator>
#include <locale>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

struct wide_token {
  std::wstring text;
};

FMT_BEGIN_NAMESPACE
template <> struct formatter<wide_token, wchar_t> {
  bool reverse = false;

  FMT_CONSTEXPR auto parse(parse_context<wchar_t>& ctx) -> const wchar_t* {
    auto it = ctx.begin();
    if (it != ctx.end() && *it == L'r') {
      reverse = true;
      ++it;
    }
    return it;
  }

  template <typename Context>
  auto format(const wide_token& value, Context& ctx) const
      -> decltype(ctx.out()) {
    auto out = ctx.out();
    return reverse ? std::copy(value.text.rbegin(), value.text.rend(), out)
                   : std::copy(value.text.begin(), value.text.end(), out);
  }
};
FMT_END_NAMESPACE

namespace {

struct file_closer {
  void operator()(std::FILE* file) const { std::fclose(file); }
};

// Compare the wide string, iterator, and size APIs for one fixed format.
template <typename T>
void check_format(fmt::wstring_view format, const T& value) {
  auto runtime = fmt::runtime(format);
  auto expected = fmt::format(runtime, value);
  auto actual = std::wstring();
  fmt::format_to(std::back_inserter(actual), runtime, value);
  if (actual != expected ||
      fmt::formatted_size(runtime, value) != expected.size())
    throw std::runtime_error("wide API output mismatch");
}

class wide_numpunct : public std::numpunct<wchar_t> {
 protected:
  auto do_grouping() const -> std::string override { return "\3"; }
  auto do_thousands_sep() const -> wchar_t override { return L'\u202f'; }
  auto do_decimal_point() const -> wchar_t override { return L','; }
};

#if FMT_USE_LOCALE
class wide_time_put : public std::time_put<wchar_t> {
 protected:
  auto do_put(iter_type out, std::ios_base&, char_type, const std::tm*,
              char format, char modifier) const -> iter_type override {
    *out++ = L'[';
    if (modifier) *out++ = static_cast<wchar_t>(modifier);
    *out++ = static_cast<wchar_t>(format);
    *out++ = L']';
    return out;
  }
};

// Compare localized chrono output with the locale's time_put facet.
void check_localized_time(const std::tm& time, fmt::wstring_view directive) {
  auto locale = std::locale(std::locale::classic(), new wide_time_put());
  auto spec =
      std::wstring(L"%") + std::wstring(directive.data(), directive.size());
  auto format = std::wstring(L"{:L") + spec + L'}';
  auto actual = fmt::format(locale, fmt::wstring_view(format), time);
  auto stream = std::wostringstream();
  stream.imbue(locale);
  stream << std::put_time(&time, spec.c_str());
  if (actual != stream.str() ||
      fmt::formatted_size(locale, fmt::runtime(format), time) != actual.size())
    throw std::runtime_error("wide localized chrono mismatch");
}
#endif

// Read back wide FILE output, including any embedded NUL in value.
void check_file_print(const std::wstring& value) {
  auto file = std::unique_ptr<std::FILE, file_closer>(std::tmpfile());
  if (!file) return;
  fmt::print(file.get(), L"{}", value);
  fmt::println(file.get(), L"{}", value);
  std::rewind(file.get());
  auto actual = std::wstring();
  for (auto ch = std::fgetwc(file.get()); ch != WEOF;
       ch = std::fgetwc(file.get()))
    actual.push_back(static_cast<wchar_t>(ch));
  if (actual != value + value + L'\n')
    throw std::runtime_error("wide file print mismatch");
}

#if defined(__linux__) && FMT_USE_EXCEPTIONS
// A read-only FILE must reject both ordinary and embedded-NUL output.
void check_file_errors() {
  for (const auto& value : {std::wstring(L"x"), std::wstring(L"x\0y", 3)}) {
    auto file =
        std::unique_ptr<std::FILE, file_closer>(std::fopen("/dev/null", "r"));
    if (!file) return;
    auto rejected = false;
    try {
      fmt::print(file.get(), L"{}", value);
    } catch (const std::system_error&) {
      rejected = true;
    }
    if (!rejected)
      throw std::runtime_error("wide print accepted a read-only file");
  }
}
#endif

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 10) return 0;
  auto length = (std::min)(size - 9, size_t(64));
  auto text = std::wstring();
  auto ascii = std::wstring();
  for (size_t i = 0; i < length; ++i) {
    auto codepoint = uint32_t(data[9 + i]);
    if (data[0] & 16) codepoint += 0x300;
    text.push_back(static_cast<wchar_t>(codepoint));
    ascii.push_back(static_cast<wchar_t>(data[9 + i] & 0x7f));
  }

  switch (data[0] % 10) {
  case 0: {
    auto time = std::tm();
    time.tm_year = 70 + data[1] % 130;
    time.tm_mon = data[2] % 12;
    time.tm_mday = data[3] % 28 + 1;
    time.tm_hour = data[4] % 24;
    time.tm_min = data[5] % 60;
    time.tm_sec = data[6] % 60;
    time.tm_wday = data[7] % 7;
    time.tm_yday = data[8] % 366;
    static const wchar_t* const formats[] = {L"{:%Y-%m-%d}", L"{:%H:%M:%S}",
                                             L"{:%a %b %d}", L"{:%c}"};
    auto format = fmt::wstring_view(formats[data[1] % 4]);
    check_format(format, time);
    if (data[1] % 4 == 0) {
      auto expected = fmt::format(L"{:04}-{:02}-{:02}", time.tm_year + 1900,
                                  time.tm_mon + 1, time.tm_mday);
      if (fmt::format(fmt::runtime(format), time) != expected)
        throw std::runtime_error("wide date mismatch");
    }
#if defined(__GLIBC__)
    if (data[0] & 0x40) {
      auto zone = std::string("Z");
      for (size_t i = 0; i < length && i < 16; ++i)
        zone.push_back(static_cast<char>('A' + data[9 + i] % 26));
      time.tm_zone = zone.c_str();
      check_format(L"{:%Z}", time);
      auto expected = std::wstring(zone.begin(), zone.end());
      if (fmt::format(L"{:%Z}", time) != expected)
        throw std::runtime_error("wide timezone mismatch");
#  if FMT_USE_LOCALE
      auto localized = fmt::format(std::locale::classic(), L"{:L%Z}", time);
      if (localized != expected)
        throw std::runtime_error("localized wide timezone mismatch");
#  endif
    }
#endif
#if FMT_USE_LOCALE
    if (data[0] & 0x80) {
      static const wchar_t* const directives[] = {L"a", L"b",  L"c", L"x",
                                                  L"X", L"Ec", L"Om"};
      check_localized_time(time, directives[data[1] % 7]);
    }
#endif
    break;
  }
  case 1: {
    auto duration = std::chrono::milliseconds(int(data[1]) - 128);
    static const wchar_t* const formats[] = {L"{:%Q%q}", L"{:%H:%M:%S}",
                                             L"{:%S}"};
    check_format(formats[data[2] % 3], duration);
    break;
  }
  case 2: {
    auto values = std::vector<int>{int(data[1]) - 128, int(data[2]) - 128};
    check_format(L"{}", values);
    auto joined = fmt::format(L"{}", fmt::join(values, L"|"));
    auto expected = fmt::format(L"{}|{}", values[0], values[1]);
    if (joined != expected) throw std::runtime_error("wide join mismatch");
    break;
  }
  case 3: {
    auto values = std::vector<wchar_t>(text.begin(), text.end());
    check_format(L"{:s}", values);
    if (fmt::format(L"{:s}", values) != text)
      throw std::runtime_error("wide character range mismatch");
    break;
  }
  case 4: {
    static const wchar_t* const formats[] = {L"%d", L"%08x", L"%+6d"};
    auto literal = fmt::wstring_view(formats[data[1] % 3]);
    auto storage =
        std::vector<wchar_t>(literal.data(), literal.data() + literal.size());
    auto bounded = fmt::wstring_view(storage.data(), storage.size());
    if (data[1] % 3 == 1) {
      auto value = unsigned(data[2]);
      auto args = fmt::make_printf_args<wchar_t>(value);
      if (fmt::vsprintf(bounded, args) != fmt::vsprintf(literal, args))
        throw std::runtime_error("wide printf mismatch");
    } else {
      auto value = int(data[2]) - 128;
      auto args = fmt::make_printf_args<wchar_t>(value);
      if (fmt::vsprintf(bounded, args) != fmt::vsprintf(literal, args))
        throw std::runtime_error("wide printf mismatch");
    }
    break;
  }
  case 5: {
    auto style = fmt::fg(fmt::rgb(data[1], data[2], data[3]));
    if (data[4] & 1) style |= fmt::text_style(fmt::emphasis::bold);
    auto narrow = std::string();
    for (auto ch : ascii) narrow.push_back(static_cast<char>(ch));
    auto narrow_output = fmt::format(style, "{}", narrow);
    auto expected = std::wstring(narrow_output.begin(), narrow_output.end());
    if (fmt::format(style, L"{}", ascii) != expected)
      throw std::runtime_error("wide style mismatch");
    break;
  }
  case 6: {
    auto stream = std::wostringstream();
    fmt::print(stream, L"{}", text);
    fmt::println(stream, L"{}", text);
    if (stream.str() != text + text + L'\n')
      throw std::runtime_error("wide stream print mismatch");
    break;
  }
  case 7: check_file_print(ascii);
#if defined(__linux__) && FMT_USE_EXCEPTIONS
    if ((data[0] & 0x60) == 0x60) check_file_errors();
#endif
    break;
  case 8: {
#if FMT_USE_LOCALE
    auto locale = std::locale(std::locale::classic(), new wide_numpunct());
    auto value = int64_t(data[1]) * 123456789 + data[2];
    auto actual = fmt::format(locale, L"{:L}", value);
    auto stream = std::wostringstream();
    stream.imbue(locale);
    stream << value;
    if (actual != stream.str())
      throw std::runtime_error("wide localized integer mismatch");
#else
    auto value = int64_t(data[1]) * 123456789 + data[2];
    check_format(L"{:L}", value);
#endif
    break;
  }
  default: {
    auto expected = fmt::format(L"pre:{:>10}:post", text);
    if (fmt::format(FMT_COMPILE(L"pre:{:>10}:post"), text) != expected)
      throw std::runtime_error("wide compiled output mismatch");
    auto actual = std::wstring();
    fmt::format_to(std::back_inserter(actual), FMT_COMPILE(L"pre:{:>10}:post"),
                   text);
    if (actual != expected ||
        fmt::formatted_size(FMT_COMPILE(L"pre:{:>10}:post"), text) !=
            expected.size())
      throw std::runtime_error("wide compiled iterator or size mismatch");
    auto truncated = std::wstring();
    auto limit = size_t(data[1] % 32);
    auto result = fmt::format_to_n(std::back_inserter(truncated), limit,
                                   FMT_COMPILE(L"pre:{:>10}:post"), text);
    if (result.size != expected.size() ||
        truncated != expected.substr(0, (std::min)(limit, expected.size())))
      throw std::runtime_error("wide compiled truncation mismatch");

    auto name = std::wstring(L"n");
    auto name_size = size_t(data[1] % 8 + 1);
    for (size_t i = 0; i < name_size; ++i)
      name.push_back(static_cast<wchar_t>(L'a' + data[i + 1] % 26));
    auto named_format = std::wstring(L"{") + name + L'}';
    auto named_expected = fmt::format(L"{}", text);
    if (fmt::format(fmt::runtime(named_format), fmt::arg(name.c_str(), text)) !=
        named_expected)
      throw std::runtime_error("wide named argument mismatch");
    auto store = fmt::dynamic_format_arg_store<fmt::wformat_context>();
    store.push_back(fmt::arg(name.c_str(), text));
    name.assign(name.size(), L'z');
    if (fmt::vformat(fmt::wstring_view(named_format), store) != named_expected)
      throw std::runtime_error("wide copied name mismatch");
    using namespace fmt::literals;
    if (fmt::format(L"{n}", L"n"_a = text) != named_expected)
      throw std::runtime_error("wide literal name mismatch");
    if (data[0] & 0x80) {
      auto custom = wide_token{text};
      auto format = data[1] & 1 ? L"{:r}" : L"{}";
      check_format(format, custom);
      auto custom_expected = text;
      if (data[1] & 1)
        std::reverse(custom_expected.begin(), custom_expected.end());
      if (fmt::format(fmt::runtime(format), custom) != custom_expected)
        throw std::runtime_error("wide custom formatter mismatch");
      auto custom_store = fmt::dynamic_format_arg_store<fmt::wformat_context>();
      custom_store.push_back(custom);
      custom_store.push_back(fmt::arg(L"custom", custom));
      custom.text.assign(custom.text.size(), L'z');
      if (fmt::vformat(fmt::wstring_view(L"{0}|{custom}"), custom_store) !=
          text + L'|' + text)
        throw std::runtime_error("wide custom argument store mismatch");
    }
  }
  }
  return 0;
}
