// Build plausible chrono directives from the input and apply them to nine
// chrono value kinds. Compare format, format_to, formatted_size, and their
// errors; selected cases also check default formats and UTC offsets directly.
// For the license information refer to format.h.

#include <fmt/chrono.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <stdexcept>
#include <string>

namespace {
// Build one to three plausible directives rather than mostly invalid specs.
template <size_t N>
auto make_format(const uint8_t* data, size_t size,
                 const std::array<const char*, N>& directives) -> std::string {
  auto format = std::string("{:");
  switch ((data[0] / 9) % 4) {
  case 1: format += 'L'; break;
  case 2: format += ">20"; break;
  case 3: format += ">20L"; break;
  }
  auto count = size_t(data[9] % 3 + 1);
  for (size_t i = 0; i < count; ++i) {
    if (i != 0) format += (data[9] & 8) ? '-' : ' ';
    format += directives[data[(10 + i) % size] % N];
  }
  format += '}';
  return format;
}

// Valid output and format errors must agree across three fmt APIs.
template <typename T>
void check_format(const std::string& format, const T& value) {
  auto expected = std::string();
  bool string_failed = false;
  try {
    expected = fmt::format(fmt::runtime(format), value);
  } catch (const fmt::format_error&) {
    string_failed = true;
  }
  auto actual = std::string();
  bool iterator_failed = false;
  try {
    fmt::format_to(std::back_inserter(actual), fmt::runtime(format), value);
  } catch (const fmt::format_error&) {
    iterator_failed = true;
  }
  auto length = size_t();
  bool size_failed = false;
  try {
    length = fmt::formatted_size(fmt::runtime(format), value);
  } catch (const fmt::format_error&) {
    size_failed = true;
  }
  if (string_failed != iterator_failed || string_failed != size_failed)
    throw std::runtime_error("chrono error mismatch");
  if (string_failed) return;
  if (actual != expected) throw std::runtime_error("chrono output mismatch");
  if (length != expected.size())
    throw std::runtime_error("chrono size mismatch");
}

// Compare the default representation with an explicit directive.
template <typename T>
void check_default(const T& value, const char* explicit_format) {
  check_format("{}", value);
  if (fmt::format("{}", value) !=
      fmt::format(fmt::runtime(explicit_format), value))
    throw std::runtime_error("chrono default mismatch");
}

constexpr std::array<const char*, 48> date_directives = {
    {"%Y",  "%y",  "%C",  "%G",  "%g",  "%a",  "%A",  "%w",  "%u",  "%b",
     "%B",  "%m",  "%U",  "%W",  "%V",  "%j",  "%d",  "%e",  "%H",  "%I",
     "%M",  "%S",  "%c",  "%x",  "%X",  "%D",  "%F",  "%r",  "%R",  "%T",
     "%p",  "%z",  "%Z",  "%EY", "%Ey", "%Ec", "%Ex", "%EX", "%Oz", "%Om",
     "%Od", "%OI", "%OS", "%-d", "%_m", "%%",  "%n",  "%t"}};

constexpr std::array<const char*, 18> duration_directives = {
    {"%Q", "%q", "%H", "%I", "%M", "%S", "%j", "%R", "%T", "%p", "%OH", "%OM",
     "%OS", "%-H", "%_M", "%%", "%n", "%t"}};

constexpr std::array<const char*, 5> weekday_directives = {
    {"%a", "%A", "%w", "%u", "%%"}};
constexpr std::array<const char*, 4> day_directives = {
    {"%d", "%e", "%-d", "%%"}};
constexpr std::array<const char*, 5> month_directives = {
    {"%b", "%B", "%m", "%h", "%%"}};
constexpr std::array<const char*, 5> year_directives = {
    {"%Y", "%y", "%C", "%EY", "%%"}};
constexpr std::array<const char*, 10> ymd_directives = {
    {"%Y", "%m", "%d", "%F", "%a", "%A", "%j", "%G", "%V", "%%"}};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 10) return 0;

  auto raw = int64_t();
  auto floating = double();
  std::memcpy(&raw, data + 1, sizeof(raw));
  std::memcpy(&floating, data + 1, sizeof(floating));
  switch (data[0] % 9) {
  case 0: {
    auto time = fmt::gmtime(0);
    time.tm_year = int(data[1]) - 100;
    time.tm_mon = data[2] % 12;
    time.tm_mday = data[3] % 28 + 1;
    time.tm_hour = data[4] % 24;
    time.tm_min = data[5] % 60;
    time.tm_sec = data[6] % 61;
    time.tm_wday = data[7] % 7;
    time.tm_yday = data[8] % 366;
    check_format(make_format(data, size, date_directives), time);
#if defined(__GLIBC__)
    if (data[0] & 0x40) {
      int minutes = int(data[5] % 14) * 60 + int(data[6] % 60);
      int offset = (data[4] & 1 ? -1 : 1) * minutes * 60;
      time.tm_gmtoff = offset;
      check_format("{:%z}", time);
      check_format("{:%Oz}", time);
      char reference[8] = {};
      std::snprintf(reference, sizeof(reference), "%c%02d%02d",
                    offset < 0 ? '-' : '+', minutes / 60, minutes % 60);
      if (fmt::format("{:%z}", time) != reference)
        throw std::runtime_error("chrono UTC offset mismatch");
      std::snprintf(reference, sizeof(reference), "%c%02d:%02d",
                    offset < 0 ? '-' : '+', minutes / 60, minutes % 60);
      if (fmt::format("{:%Oz}", time) != reference)
        throw std::runtime_error("chrono alternative UTC offset mismatch");
    }
#endif
    break;
  }
  case 1: {
    auto milliseconds = std::chrono::milliseconds(raw % 4000000000000LL);
    auto time = fmt::sys_time<std::chrono::milliseconds>(milliseconds);
    check_format(make_format(data, size, date_directives), time);
    break;
  }
  case 2:
    check_format(make_format(data, size, duration_directives),
                 std::chrono::nanoseconds(raw));
    if (data[0] & 0x40) {
      bool rejected = false;
      try {
        (void)fmt::format(fmt::runtime("{:.3%Q}"), std::chrono::seconds(raw));
      } catch (const fmt::format_error&) {
        rejected = true;
      }
      if (!rejected)
        throw std::runtime_error("integral duration accepted precision");
    }
    if (data[0] & 0x80) {
      static const char* const formats[] = {"{:%H:%M:%S}", "{:%T}", "{:%S}",
                                            "{:%Q%q}"};
      auto format = std::string(formats[data[9] % 4]);
      auto period = data[size > 10 ? 10 : 0] % 10;
      switch (period) {
      case 0:
        check_format(format, std::chrono::duration<int64_t, std::exa>(raw));
        break;
      case 1:
        check_format(format, std::chrono::duration<int64_t, std::peta>(raw));
        break;
      case 2:
        check_format(format, std::chrono::duration<int64_t, std::kilo>(raw));
        break;
      case 3:
        check_format(format, std::chrono::duration<int64_t, std::milli>(raw));
        break;
      case 4:
        check_format(format, std::chrono::duration<int64_t, std::micro>(raw));
        break;
      case 5:
        check_format(format, std::chrono::duration<int64_t, std::atto>(raw));
        break;
      case 6: check_format(format, std::chrono::minutes(raw)); break;
      case 7: check_format(format, std::chrono::hours(raw)); break;
      case 8:
        check_format(format,
                     std::chrono::duration<int64_t, std::ratio<86400>>(raw));
        break;
      default:
        check_format(format,
                     std::chrono::duration<int64_t, std::ratio<2, 3>>(raw));
      }
    }
    break;
  case 3:
    check_format(make_format(data, size, duration_directives),
                 std::chrono::duration<double, std::milli>(floating));
    break;
  case 4: {
    auto value = fmt::weekday(data[1] % 7);
    check_format(make_format(data, size, weekday_directives), value);
    check_default(value, "{:%a}");
    break;
  }
  case 5: {
    auto value = fmt::day(data[1] % 28 + 1);
    check_format(make_format(data, size, day_directives), value);
    check_default(value, "{:%d}");
    break;
  }
  case 6: {
    auto value = fmt::month(data[1] % 12 + 1);
    check_format(make_format(data, size, month_directives), value);
    check_default(value, "{:%b}");
    break;
  }
  case 7: {
    auto value = fmt::year(int(data[1]) - 100);
    check_format(make_format(data, size, year_directives), value);
    check_default(value, "{:%Y}");
    break;
  }
  default: {
    auto value = fmt::year_month_day{fmt::year(int(data[1]) - 100),
                                     fmt::month(data[2] % 12 + 1),
                                     fmt::day(data[3] % 28 + 1)};
    check_format(make_format(data, size, ymd_directives), value);
    check_default(value, "{:%F}");
  }
  }
  return 0;
}
