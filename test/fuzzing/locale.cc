// Build a numeric locale from grouping, separators, and optional fmt facet,
// then select an integer or floating format. Compare fmt output APIs; compare
// integers with std::ostringstream when the selected facets are compatible.
// For the license information refer to format.h.

#include <fmt/format.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <locale>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>

#if FMT_USE_LOCALE
namespace {
class fuzz_numpunct : public std::numpunct<char> {
 private:
  std::string grouping_;
  char separator_;
  char decimal_point_;

 protected:
  auto do_grouping() const -> std::string override { return grouping_; }
  auto do_thousands_sep() const -> char override { return separator_; }
  auto do_decimal_point() const -> char override { return decimal_point_; }

 public:
  fuzz_numpunct(std::string grouping, char separator, char decimal_point)
      : grouping_(std::move(grouping)),
        separator_(separator),
        decimal_point_(decimal_point) {}
};

// Check locale-aware string, iterator, and size output for one number.
template <typename T>
auto check_format(const std::locale& locale, fmt::string_view format, T value)
    -> std::string {
  auto args = fmt::make_format_args(value);
  auto expected = fmt::vformat(locale, format, args);
  auto actual = std::string();
  fmt::vformat_to(std::back_inserter(actual), locale, format, args);
  if (actual != expected) throw std::runtime_error("locale output mismatch");
  if (fmt::formatted_size(locale, fmt::runtime(format), value) !=
      expected.size())
    throw std::runtime_error("locale size mismatch");
  return expected;
}
}  // namespace
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
#if FMT_USE_LOCALE
  if (size < 12) return 0;

  auto grouping = std::string();
  switch (data[1] % 4) {
  case 3: grouping.push_back(char((data[1] >> 6) % 4 + 1)); FMT_FALLTHROUGH;
  case 2: grouping.push_back(char((data[1] >> 4) % 4 + 1)); FMT_FALLTHROUGH;
  case 1: grouping.push_back(char((data[1] >> 2) % 4 + 1));
  }
  constexpr std::array<char, 7> separators = {
      {',', '\'', '_', ' ', '.', '\'', ' '}};
  constexpr std::array<char, 4> decimal_points = {{'.', ',', ';', ':'}};
  auto separator_kind = data[2] % separators.size();
  char separator = separators[separator_kind];
  char decimal_point = decimal_points[data[3] % decimal_points.size()];
  auto locale =
      std::locale(std::locale::classic(),
                  new fuzz_numpunct(grouping, separator, decimal_point));
  auto facet_separator = std::string(1, separator);
  if (separator_kind == 5) facet_separator = "\xe2\x80\x99";
  if (separator_kind == 6) facet_separator = "\xc2\xa0";
  bool custom_facet = (data[0] / 12) % 2 != 0;
  if (custom_facet)
    locale = std::locale(
        locale, new fmt::format_facet<std::locale>(facet_separator, grouping));

  auto int_value = int64_t();
  auto double_value = double();
  std::memcpy(&int_value, data + 4, sizeof(int_value));
  std::memcpy(&double_value, data + 4, sizeof(double_value));
  switch (data[0] % 12) {
  case 0: {
    auto output = check_format(locale, "{:L}", int_value);
    auto stream = std::ostringstream();
    stream.imbue(locale);
    stream << int_value;
    if ((!custom_facet || facet_separator.size() == 1) &&
        output != stream.str())
      throw std::runtime_error("locale integer mismatch");
    break;
  }
  case 1:  check_format(locale, "{:#Lx}", int_value); break;
  case 2:  check_format(locale, "{:020L}", int_value); break;
  case 3:  check_format(locale, "{:L}", double_value); break;
  case 4:  check_format(locale, "{:.6Lf}", double_value); break;
  case 5:  check_format(locale, "{:.3Le}", double_value); break;
  case 6:  check_format(locale, "{:#Lb}", int_value); break;
  case 7:  check_format(locale, "{:10Lo}", int_value); break;
  case 8:  check_format(locale, "{:#010Lx}", int_value); break;
  case 9:  check_format(locale, "{:0>20L}", int_value); break;
  case 10: check_format(locale, "{:+#020.6Lg}", double_value); break;
  default: check_format(locale, "{:.5LF}", double_value);
  }
#else
  (void)data;
  (void)size;
#endif
  return 0;
}
