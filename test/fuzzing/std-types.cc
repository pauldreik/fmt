// Select a standard-library type and one of its relevant format specs.
// Compare format, format_to, formatted_size, and their errors; selected cases
// also check known output and markers for bit references and nested exceptions.
// C++23 builds additionally exercise expected and unexpected.
// For the license information refer to format.h.

#include <fmt/std.h>

#include <algorithm>
#include <atomic>
#include <bitset>
#include <complex>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#ifdef __cpp_lib_expected
#  include <expected>
#endif
#if FMT_CPP_LIB_FILESYSTEM
#  include <filesystem>
#endif
#include <functional>
#include <iterator>
#include <optional>
#ifdef __cpp_lib_source_location
#  include <source_location>
#endif
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <typeinfo>
#include <variant>
#include <vector>

namespace {
struct throwing_value {
  explicit throwing_value(int) { throw std::runtime_error("construct"); }
  throwing_value(throwing_value&&) noexcept(false) {
    throw std::runtime_error("move");
  }
};
}  // namespace

FMT_BEGIN_NAMESPACE
template <> struct formatter<throwing_value> {
  FMT_CONSTEXPR auto parse(parse_context<char>& ctx) -> const char* {
    return ctx.begin();
  }

  template <typename Context>
  auto format(const throwing_value&, Context& ctx) const
      -> decltype(ctx.out()) {
    return ctx.out();
  }
};
FMT_END_NAMESPACE

namespace {
// Output and format errors must agree across the three fmt output APIs.
template <typename T>
auto check_format(fmt::string_view format, const T& value) -> std::string {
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
    throw std::runtime_error("std formatter error mismatch");
  if (string_failed) return {};
  if (actual != expected)
    throw std::runtime_error("std formatter output mismatch");
  if (length != expected.size())
    throw std::runtime_error("std formatter size mismatch");
  return expected;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 9) return 0;

  auto bits = uint64_t();
  auto floating = double();
  std::memcpy(&bits, data + 1, sizeof(bits));
  std::memcpy(&floating, data + 1, sizeof(floating));
  auto payload_size = (std::min)(size - 9, size_t(512));
  auto payload =
      std::string(reinterpret_cast<const char*>(data + 9), payload_size);
#ifdef __cpp_lib_expected
  if (data[0] & 0x80) {
    auto value = std::expected<std::string, std::string>(payload);
    if (data[0] & 1) value = std::unexpected(payload);
    check_format("{}", value);
    if (data[0] & 2) check_format("{}", std::unexpected(payload));
    return 0;
  }
#endif
  auto style = data[2] >> 6;
  switch (data[0] % 20) {
  case 0: {
    auto value = std::optional<std::string>();
    if (style != 0) value = payload;
    check_format(style == 2 ? "{:?}" : "{}", value);
    break;
  }
  case 1: {
    if (style == 3) {
      auto value = std::variant<int, throwing_value>(42);
      try {
        value.emplace<1>(42);
      } catch (const std::runtime_error&) {
      }
      if (value.valueless_by_exception() &&
          check_format("{}", value).find("valueless by exception") ==
              std::string::npos)
        throw std::runtime_error("missing valueless variant marker");
      break;
    }
    auto value = std::variant<int64_t, std::string>();
    if (style % 2 == 0)
      value = static_cast<int64_t>(bits);
    else
      value = payload;
    check_format("{}", value);
    break;
  }
  case 2: {
    auto value =
        std::error_code(static_cast<int>(bits), std::generic_category());
    constexpr const char* formats[] = {"{}", "{:?}", "{:s}", "{:>20?}"};
    check_format(formats[style], value);
    break;
  }
  case 3: {
    auto imaginary = double();
    if (size >= 17) std::memcpy(&imaginary, data + 9, sizeof(imaginary));
    auto value = std::complex<double>(floating, imaginary);
    constexpr const char* formats[] = {"{}", "{:.3f}", "{:>20}", "{:+.6e}"};
    check_format(formats[style], value);
    break;
  }
#if FMT_CPP_LIB_FILESYSTEM
  case 4: {
    auto value = std::filesystem::path(payload);
    constexpr const char* formats[] = {"{}", "{:?}", "{:g}", "{:>20?}"};
    check_format(formats[style], value);
    break;
  }
#endif
  case 5:
    check_format(style % 2 == 0 ? "{}" : "{:>80}", std::bitset<64>(bits));
    break;
  case 6: {
    auto value = static_cast<int>(bits);
    check_format(style % 2 == 0 ? "{}" : "{:#x}", std::ref(value));
    break;
  }
  case 7: {
    auto error = std::exception_ptr();
    if (style == 0) {
      error = std::make_exception_ptr(std::runtime_error(payload));
    } else if (style == 2 && (data[1] & 1)) {
      error = std::make_exception_ptr(42);
    } else {
      try {
        try {
          if (style == 2)
            throw 42;
          else
            throw std::logic_error("inner");
        } catch (...) {
          std::throw_with_nested(std::runtime_error(payload));
        }
      } catch (...) {
        error = std::current_exception();
      }
    }
    auto output = check_format(style == 3 ? "{:>80t}" : "{}", error);
    if (style == 2 && output.find("unknown exception") == std::string::npos)
      throw std::runtime_error("missing nonstandard nested exception");
    if ((style == 1 || style == 3) && output.find("inner") == std::string::npos)
      throw std::runtime_error("missing nested exception");
    break;
  }
  case 8:
    check_format(style % 2 == 0 ? "{}" : "{:#x}",
                 static_cast<std::byte>(data[1]));
    break;
  case 9: {
    auto value = std::atomic<int>(static_cast<int>(bits));
    check_format(style % 2 == 0 ? "{}" : "{:x}", value);
    break;
  }
  case 10:
    check_format(style % 2 == 0 ? "{}" : "{:>40}", std::this_thread::get_id());
    break;
  case 11: check_format("{}", std::monostate()); break;
#if FMT_USE_RTTI
  case 12:
    check_format("{}", (data[1] & 1) ? typeid(std::string) : typeid(int));
    break;
#endif
#ifdef __cpp_lib_source_location
  case 13: check_format("{}", std::source_location::current()); break;
#endif
#ifdef __cpp_lib_atomic_flag_test
  case 14: {
    auto flag = std::atomic_flag();
    if (data[1] & 1) flag.test_and_set();
    check_format(style % 2 == 0 ? "{}" : "{:d}", flag);
    break;
  }
#endif
  case 15: {
    auto values = std::vector<bool>{bool(data[1] & 1), bool(data[2] & 1)};
    auto bit = values[data[3] & 1];
    auto format = style % 2 == 0 ? "{}" : "{:d}";
    if (check_format(format, bit) !=
        fmt::format(fmt::runtime(format), bool(bit)))
      throw std::runtime_error("vector bit reference mismatch");
    break;
  }
  case 16: {
    auto values = std::bitset<64>(bits);
    auto bit = values[data[2] % 64];
    auto format = style % 2 == 0 ? "{}" : "{:d}";
    if (check_format(format, bit) !=
        fmt::format(fmt::runtime(format), bool(bit)))
      throw std::runtime_error("bitset reference mismatch");
    break;
  }
#if FMT_USE_BITINT
  case 17: {
    auto value = static_cast<fmt::detail::bitint<37>>(bits);
    auto format = style % 2 == 0 ? "{}" : "{:#x}";
    if (check_format(format, value) !=
        fmt::format(fmt::runtime(format), static_cast<long long>(value)))
      throw std::runtime_error("signed bitint mismatch");
    break;
  }
  case 18: {
    auto value = static_cast<fmt::detail::ubitint<37>>(bits);
    auto format = style % 2 == 0 ? "{}" : "{:#x}";
    if (check_format(format, value) !=
        fmt::format(fmt::runtime(format),
                    static_cast<unsigned long long>(value)))
      throw std::runtime_error("unsigned bitint mismatch");
    break;
  }
#endif
  case 19: {
    auto value = std::optional<std::error_code>();
    if (data[1] & 1)
      value.emplace(static_cast<int>(bits), std::generic_category());
    check_format(style % 2 == 0 ? "{}" : "{:>40}", value);
    break;
  }
  default: break;
  }
  return 0;
}
