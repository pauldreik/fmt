// Choose a time directive and a custom time_put facet or installed locale.
// Compare localized fmt output with std::put_time, and check agreement with
// format_to, formatted_size, and formatting through the global locale.
// For the license information refer to format.h.

#include <fmt/chrono.h>

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <iomanip>
#include <iterator>
#include <locale>
#include <sstream>
#include <stdexcept>
#include <string>

#if FMT_USE_LOCALE
namespace {

class fuzz_time_put : public std::time_put<char> {
 protected:
  auto do_put(iter_type out, std::ios_base&, char_type, const std::tm*,
              char format, char modifier) const -> iter_type override {
    *out++ = '[';
    if (modifier) *out++ = modifier;
    *out++ = format;
    *out++ = ']';
    return out;
  }
};

// Compare explicit and global-locale fmt calls with std::put_time.
void check_format(const std::locale& locale, const std::tm& time,
                  const std::string& directive) {
  auto format = std::string("{:L%") + directive + '}';
  auto expected = fmt::format(locale, fmt::runtime(format), time);
  auto actual = std::string();
  fmt::format_to(std::back_inserter(actual), locale, fmt::runtime(format),
                 time);
  if (actual != expected || fmt::formatted_size(locale, fmt::runtime(format),
                                                time) != expected.size())
    throw std::runtime_error("localized chrono API mismatch");

  auto stream = std::ostringstream();
  stream.imbue(locale);
  auto time_format = '%' + directive;
  stream << std::put_time(&time, time_format.c_str());
  if (expected != stream.str())
    throw std::runtime_error(
        "localized chrono time_put mismatch: fmt=" + expected +
        " std=" + stream.str() + " directive=" + directive);

  auto previous = std::locale();
  std::locale::global(locale);
  auto global_output = fmt::format(fmt::runtime(format), time);
  std::locale::global(previous);
  if (global_output != expected)
    throw std::runtime_error("global chrono locale mismatch");
}
}  // namespace
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
#if FMT_USE_LOCALE
  if (size < 8) return 0;
  auto time = std::tm();
  time.tm_year = 70 + data[1] % 130;
  time.tm_mon = data[2] % 12;
  time.tm_mday = data[3] % 28 + 1;
  time.tm_hour = data[4] % 24;
  time.tm_min = data[5] % 60;
  time.tm_sec = data[6] % 60;
  time.tm_wday = data[7] % 7;
  time.tm_yday = data[2] % 366;

  auto locale = std::locale(std::locale::classic(), new fuzz_time_put());
  if (data[0] & 0x80) {
    static const char* const names[] = {"de_DE.UTF-8", "fr_FR.UTF-8",
                                        "ja_JP.UTF-8", "sv_SE.UTF-8",
                                        "ar_EG.UTF-8"};
    try {
      locale = std::locale(names[data[1] % 5]);
    } catch (const std::runtime_error&) {
      // The custom facet still reaches localized paths on minimal systems.
    }
  }
  static const char* const directives[] = {
      "a",  "A",  "b",  "B",  "c",  "x",  "X",  "p",  "Ec",
      "Om", "Ow", "Ou", "Od", "OH", "OM", "OS", "EY", "Ey",
      "Oy", "OU", "OW", "OV", "EC", "Oe", "OI"};
  check_format(
      locale, time,
      directives[data[0] % (sizeof(directives) / sizeof(*directives))]);
#else
  (void)data;
  (void)size;
#endif
  return 0;
}
