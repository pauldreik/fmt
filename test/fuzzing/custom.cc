// Select a customization hook: format_as, inherited or custom formatter,
// nested formatter, ostream formatter, or dynamic argument store. Compare
// output with the underlying value or a manually built result. Custom formats
// also test bounded, arbitrary format strings and expected parser errors.
// For the license information refer to format.h.

#include <fmt/args.h>
#include <fmt/format.h>
#include <fmt/ostream.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iterator>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fuzz_types {
enum class number : uint32_t {};
auto format_as(number value) -> uint32_t {
  return static_cast<uint32_t>(value);
}

struct wrapped_int {
  int value;
};

struct token {
  std::string text;
};

struct point {
  int x, y;
};

struct streamed {
  std::string text;
};

auto operator<<(std::ostream& out, const streamed& value) -> std::ostream& {
  return out.write(value.text.data(), value.text.size());
}
}  // namespace fuzz_types

FMT_BEGIN_NAMESPACE
template <> struct formatter<fuzz_types::wrapped_int> : formatter<int> {
  template <typename Context>
  auto format(const fuzz_types::wrapped_int& value, Context& ctx) const
      -> decltype(ctx.out()) {
    return formatter<int>::format(value.value, ctx);
  }
};

template <> struct formatter<fuzz_types::token> {
  char mode = 's';

  FMT_CONSTEXPR auto parse(parse_context<char>& ctx) -> const char* {
    auto it = ctx.begin();
    if (it != ctx.end() && (*it == 'q' || *it == 'r')) mode = *it++;
    return it;
  }

  template <typename Context>
  auto format(const fuzz_types::token& value, Context& ctx) const
      -> decltype(ctx.out()) {
    auto out = ctx.out();
    if (mode == 'q') *out++ = '<';
    if (mode == 'r')
      out = std::copy(value.text.rbegin(), value.text.rend(), out);
    else
      out = std::copy(value.text.begin(), value.text.end(), out);
    if (mode == 'q') *out++ = '>';
    return out;
  }
};

template <> struct formatter<fuzz_types::point> : nested_formatter<int> {
  template <typename Context>
  auto format(const fuzz_types::point& value, Context& ctx) const
      -> decltype(ctx.out()) {
    return write(ctx, "(", nested(value.x), ", ", nested(value.y), ")");
  }
};

template <> struct formatter<fuzz_types::streamed> : ostream_formatter {};
FMT_END_NAMESPACE

namespace {
// Check that string, iterator, and size APIs agree for a custom value.
template <typename T>
auto check_format(fmt::string_view format, const T& value) -> std::string {
  auto expected = fmt::format(fmt::runtime(format), value);
  auto actual = std::string();
  fmt::format_to(std::back_inserter(actual), fmt::runtime(format), value);
  if (actual != expected ||
      fmt::formatted_size(fmt::runtime(format), value) != expected.size())
    throw std::runtime_error("custom formatter API mismatch");
  return expected;
}

// Check copied and referenced custom values, names, growth, and clear().
void check_store(const std::string& payload, int value) {
  auto store = fmt::dynamic_format_arg_store<fmt::format_context>();
  {
    auto custom = fuzz_types::token{payload};
    store.push_back(custom);
    store.push_back(fmt::arg("named", custom));
    store.push_back(value);
    store.push_back(fmt::arg("count", value));
  }
  store.reserve(8, 4);
  auto format = fmt::string_view("{0}|{named}|{2}|{count}");
  auto expected = payload + '|' + payload + '|' + std::to_string(value) + '|' +
                  std::to_string(value);
  auto actual = fmt::vformat(format, store);
  auto iterator_output = std::string();
  fmt::vformat_to(std::back_inserter(iterator_output), format, store);
  if (actual != expected || iterator_output != expected)
    throw std::runtime_error("custom argument store mismatch");

  store.clear();
  store.push_back(fuzz_types::token{payload});
  if (fmt::vformat("{}", store) != payload)
    throw std::runtime_error("custom argument store clear mismatch");

  store.clear();
  auto referenced = fuzz_types::token{payload};
  store.push_back(std::cref(referenced));
  referenced.text.push_back('!');
  if (fmt::vformat("{}", store) != referenced.text)
    throw std::runtime_error("custom argument reference mismatch");
}

// Compare bounded and terminated arbitrary formats, including parse errors.
void check_raw_custom_format(const std::string& payload) {
  auto storage = std::vector<char>(payload.empty() ? 1 : payload.size());
  if (!payload.empty())
    std::copy(payload.begin(), payload.end(), storage.begin());
  auto bounded = fmt::string_view(storage.data(), payload.size());
  auto terminated = fmt::string_view(payload.data(), payload.size());
  auto value = fuzz_types::token{payload};
  auto expected = std::string();
  auto actual = std::string();
  bool terminated_failed = false;
  bool bounded_failed = false;
  try {
    expected = fmt::format(fmt::runtime(terminated), value);
  } catch (const fmt::format_error&) {
    terminated_failed = true;
  }
  try {
    actual = fmt::format(fmt::runtime(bounded), value);
  } catch (const fmt::format_error&) {
    bounded_failed = true;
  }
  if (bounded_failed != terminated_failed || actual != expected)
    throw std::runtime_error("bounded custom format mismatch");
  if (bounded_failed) return;
  auto iterator_output = std::string();
  fmt::format_to(std::back_inserter(iterator_output), fmt::runtime(bounded),
                 value);
  if (iterator_output != expected ||
      fmt::formatted_size(fmt::runtime(bounded), value) != expected.size())
    throw std::runtime_error("bounded custom format API mismatch");
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 9) return 0;
  auto x = int32_t();
  auto y = int32_t();
  std::memcpy(&x, data + 1, sizeof(x));
  std::memcpy(&y, data + 5, sizeof(y));
  auto length = (std::min)(size - 9, size_t(256));
  auto payload = std::string(reinterpret_cast<const char*>(data + 9), length);

  switch (data[0] % 6) {
  case 0: {
    static const char* const formats[] = {"{}", "{:#x}", "{:08b}", "{:>20}"};
    auto format = fmt::string_view(formats[data[1] % 4]);
    auto value = static_cast<uint32_t>(x);
    auto custom = fuzz_types::number(value);
    if (check_format(format, custom) !=
        fmt::format(fmt::runtime(format), value))
      throw std::runtime_error("format_as mismatch");
    break;
  }
  case 1: {
    static const char* const formats[] = {"{}", "{:+d}", "{:#x}", "{:>20}"};
    auto format = fmt::string_view(formats[data[1] % 4]);
    if (check_format(format, fuzz_types::wrapped_int{x}) !=
        fmt::format(fmt::runtime(format), x))
      throw std::runtime_error("inherited formatter mismatch");
    break;
  }
  case 2: {
    static const char* const formats[] = {"{}", "{:q}", "{:r}"};
    auto selector = data[1] % 3;
    auto output = check_format(formats[selector], fuzz_types::token{payload});
    auto expected = payload;
    if (selector == 1) expected = '<' + payload + '>';
    if (selector == 2) std::reverse(expected.begin(), expected.end());
    if (output != expected) throw std::runtime_error("custom parser mismatch");
    if (data[0] & 0x80) {
      try {
        check_raw_custom_format(payload);
      } catch (const std::runtime_error& error) {
        if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
      }
    }
    break;
  }
  case 3: {
    static const char* const formats[] = {"{}", "{:>20}", "{:#x}", "{:>20x}"};
    auto output = check_format(formats[data[1] % 4], fuzz_types::point{x, y});
    if (data[1] % 4 == 0 && output != fmt::format("({}, {})", x, y))
      throw std::runtime_error("nested formatter mismatch");
    break;
  }
  case 4: {
    static const char* const formats[] = {"{}", "{:>20}", "{:?}"};
    auto format = fmt::string_view(formats[data[1] % 3]);
    auto value = fuzz_types::streamed{payload};
    auto stream = std::ostringstream();
    stream << value;
    if (check_format(format, value) !=
        fmt::format(fmt::runtime(format), stream.str()))
      throw std::runtime_error("ostream formatter mismatch");
    break;
  }
  default: check_store(payload, x);
  }
  return 0;
}
