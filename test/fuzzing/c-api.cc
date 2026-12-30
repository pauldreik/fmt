// Test the C API with a selected argument type, output capacity, and fixed or
// fuzzed format. Compare valid output with the C++ API, including truncated
// buffers, size queries, and optional FILE output. Also check invalid tags,
// argument counts, and file errors return the expected error codes.
// For the license information refer to format.h.

#include <fmt/fmt-c.h>
#include <fmt/format.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

namespace {

template <typename T> auto read_bits(const uint8_t* data, size_t size) -> T {
  auto bytes = std::array<uint8_t, sizeof(T)>();
  for (size_t i = 0; i < sizeof(T); ++i) bytes[i] = size ? data[i % size] : 0;
  auto value = T();
  std::memcpy(&value, bytes.data(), sizeof(value));
  return value;
}

struct file_closer {
  void operator()(std::FILE* file) const { std::fclose(file); }
};

// Identify integer width specs whose large output can be checked by prefix.
auto has_simple_width(const std::string& format) -> bool {
  auto open = format.find("{:"), close = format.find('}', open);
  if (open == std::string::npos || close == std::string::npos ||
      close == open + 2 || format.find('{', open + 1) != std::string::npos ||
      format.find('}', close + 1) != std::string::npos)
    return false;
  for (auto i = open + 2; i < close; ++i)
    if (format[i] < '0' || format[i] > '9') return false;
  if (format[open + 2] == '0') {
    size_t width = 0;
    for (auto i = open + 2; i < close; ++i) {
      width = width * 10 + size_t(format[i] - '0');
      if (width > 1000000) return false;
    }
  }
  return true;
}

// Check the C API's bounded buffer, size query, and optional FILE output.
void check_output(const std::string& format, size_t capacity,
                  const fmt_arg* args, size_t count,
                  const std::string* expected, bool check_file) {
  auto buffer = std::vector<char>(capacity + 2, char(0xa5));
  int result =
      fmt_vformat(buffer.data() + 1, capacity, format.c_str(), args, count);
  if (!expected) {
    if (result != fmt_error)
      throw std::runtime_error("C API accepted invalid format");
    return;
  }
  if (expected->size() > INT_MAX || result != int(expected->size()))
    throw std::runtime_error("C API result size mismatch");
  auto written = (std::min)(capacity, expected->size());
  if (buffer.front() != char(0xa5) || buffer.back() != char(0xa5) ||
      std::memcmp(buffer.data() + 1, expected->data(), written) != 0)
    throw std::runtime_error("C API truncated output mismatch");
  if (fmt_vformat(nullptr, 0, format.c_str(), args, count) != result)
    throw std::runtime_error("C API size query mismatch");

  if (!check_file || expected->size() > 4096) return;
  auto file = std::unique_ptr<std::FILE, file_closer>(std::tmpfile());
  if (!file) return;
  if (fmt_vprint(file.get(), format.c_str(), args, count) != 0)
    throw std::runtime_error("C API file print failed");
  std::rewind(file.get());
  auto printed = std::string(expected->size(), '\0');
  auto n = printed.empty()
               ? size_t(0)
               : std::fread(&printed[0], 1, printed.size(), file.get());
  if (n != expected->size() || printed != *expected ||
      std::fgetc(file.get()) != EOF)
    throw std::runtime_error("C API file output mismatch");
}

// Compare bounded prefixes even when the complete C++ output hits FMT_FUZZ's
// allocation limit.
template <typename... T>
void check_large_output(const std::string& format, size_t capacity,
                        const fmt_arg* args, size_t count, const T&... values) {
  auto prefix = std::vector<char>(capacity + 2, char(0xa5));
  size_t reference_size = 0;
  try {
    reference_size = fmt::format_to_n(prefix.data() + 1, capacity,
                                      fmt::runtime(format), values...)
                         .size;
  } catch (const fmt::format_error&) {
    if (fmt_vformat(nullptr, 0, format.c_str(), args, count) != fmt_error)
      throw std::runtime_error("C API accepted invalid large format");
    return;
  } catch (const std::runtime_error& error) {
    if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
    auto buffer = std::vector<char>(capacity + 2, char(0xa5));
    int result =
        fmt_vformat(buffer.data() + 1, capacity, format.c_str(), args, count);
    if (result < 0 && result != fmt_error)
      throw std::runtime_error("C API large format error mismatch");
    if (buffer.front() != char(0xa5) || buffer.back() != char(0xa5))
      throw std::runtime_error("C API wrote beyond bounded output");
    return;
  }
  auto buffer = std::vector<char>(capacity + 2, char(0xa5));
  int result =
      fmt_vformat(buffer.data() + 1, capacity, format.c_str(), args, count);
  int expected_result =
      reference_size > INT_MAX ? fmt_error : static_cast<int>(reference_size);
  auto written = (std::min)(capacity, reference_size);
  if (result != expected_result || prefix.front() != char(0xa5) ||
      prefix.back() != char(0xa5) || buffer.front() != char(0xa5) ||
      buffer.back() != char(0xa5) ||
      std::memcmp(buffer.data() + 1, prefix.data() + 1, written) != 0)
    throw std::runtime_error("C API large truncated output mismatch");
}

// Use C++ formatting as the reference for one C argument and its error path.
template <typename T>
void check_value(const std::string& format, size_t capacity, const fmt_arg& arg,
                 const T& value, bool check_file) {
  try {
    auto expected = fmt::format(fmt::runtime(format), value);
    check_output(format, capacity, &arg, 1, &expected, check_file);
  } catch (const fmt::format_error&) {
    check_output(format, capacity, &arg, 1, nullptr, false);
  } catch (const std::runtime_error& error) {
    if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
    // Huge padding of text or custom fill can make bounded formatting linear
    // in the requested width. Keep the integer width boundary cases below.
    if ((arg.type != fmt_int && arg.type != fmt_uint) ||
        !has_simple_width(format))
      return;
    check_large_output(format, capacity, &arg, 1, value);
  }
}

void check_zero_args(const std::string& format, size_t capacity,
                     bool check_file) {
  try {
    auto expected = fmt::format(fmt::runtime(format));
    check_output(format, capacity, nullptr, 0, &expected, check_file);
  } catch (const fmt::format_error&) {
    check_output(format, capacity, nullptr, 0, nullptr, false);
  } catch (const std::runtime_error& error) {
    if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
    check_large_output(format, capacity, nullptr, 0);
  }
}

void check_pair(const std::string& format, size_t capacity, long long value,
                long long width) {
  auto args = std::array<fmt_arg, 2>();
  args[0].type = fmt_int;
  args[0].value.int_value = value;
  args[1].type = fmt_int;
  args[1].value.int_value = width;
  try {
    auto expected = fmt::format(fmt::runtime(format), value, width);
    check_output(format, capacity, args.data(), args.size(), &expected, false);
  } catch (const fmt::format_error&) {
    check_output(format, capacity, args.data(), args.size(), nullptr, false);
  } catch (const std::runtime_error& error) {
    if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
  }
}

// Fill all 16 supported argument slots and reference the first and last.
void check_max_args(const uint8_t* data, size_t size, size_t capacity) {
  auto args = std::array<fmt_arg, 16>();
  for (size_t i = 0; i < args.size(); ++i) {
    args[i].type = i & 1 ? fmt_uint : fmt_int;
    if (i & 1)
      args[i].value.uint_value = data[(i + 3) % size];
    else
      args[i].value.int_value = int(data[(i + 3) % size]) - 128;
  }
  auto expected = std::to_string(args[0].value.int_value) + '|' +
                  std::to_string(args[15].value.uint_value);
  check_output("{0}|{15}", capacity, args.data(), args.size(), &expected,
               false);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 3) return 0;
  auto kind = data[0] % 11;
  auto capacity = size_t(data[1] % 65);
  auto format = std::string();
  if (data[0] & 0x40) {
    auto length = (std::min)(size - 3, size_t(data[2] % 65));
    format.assign(reinterpret_cast<const char*>(data + 3), length);
    format.resize(std::strlen(format.c_str()));
  } else {
    static const char* const formats[] = {"{}", "{:>8}", "{:.3}", "{:+}",
                                          "{:#x}"};
    format = formats[data[2] % 5];
  }
  auto payload = std::string(reinterpret_cast<const char*>(data + 3),
                             (std::min)(size - 3, size_t(64)));
  auto arg = fmt_arg();
  bool check_file = (data[0] & 0x80) != 0;
  switch (kind) {
  case 0: {
    auto value = read_bits<long long>(data + 3, size - 3);
    arg.type = fmt_int;
    arg.value.int_value = value;
    check_value(format, capacity, arg, value, check_file);
    break;
  }
  case 1: {
    auto value = read_bits<unsigned long long>(data + 3, size - 3);
    arg.type = fmt_uint;
    arg.value.uint_value = value;
    check_value(format, capacity, arg, value, check_file);
    break;
  }
  case 2: {
    bool value = (data[2] & 1) != 0;
    arg.type = fmt_bool;
    arg.value.bool_value = value;
    check_value(format, capacity, arg, value, check_file);
    break;
  }
  case 3: {
    char value = static_cast<char>(data[2]);
    arg.type = fmt_char;
    arg.value.char_value = value;
    check_value(format, capacity, arg, value, check_file);
    break;
  }
  case 4: {
    auto value = read_bits<float>(data + 3, size - 3);
    arg.type = fmt_float;
    arg.value.float_value = value;
    check_value(format, capacity, arg, value, check_file);
    break;
  }
  case 5: {
    auto value = read_bits<double>(data + 3, size - 3);
    arg.type = fmt_double;
    arg.value.double_value = value;
    check_value(format, capacity, arg, value, check_file);
    break;
  }
  case 6: {
    auto value = std::ldexp(static_cast<long double>(int(data[2]) - 128),
                            int(data[1]) - 128);
    if (data[2] == 0xff) value = std::numeric_limits<long double>::infinity();
    if (data[2] == 0xfe) value = std::numeric_limits<long double>::quiet_NaN();
    arg.type = fmt_long_double;
    arg.value.long_double_value = value;
    check_value(format, capacity, arg, value, check_file);
    break;
  }
  case 7: {
    auto value = payload.c_str();
    arg.type = fmt_cstring;
    arg.value.cstring = value;
    check_value(format, capacity, arg, value, check_file);
    break;
  }
  case 8: {
    auto value =
        data[2] & 1 ? static_cast<const void*>(payload.c_str()) : nullptr;
    arg.type = fmt_pointer;
    arg.value.pointer = value;
    check_value(format, capacity, arg, value, check_file);
    break;
  }
  case 9: check_zero_args(format, capacity, check_file); break;
  default:
    using tag_type = typename std::underlying_type<fmt_type>::type;
    auto tag = static_cast<tag_type>(data[2] & 1 ? -1 - int(data[2])
                                                 : int(data[2]) + 16);
    std::memcpy(&arg.type, &tag, sizeof(tag));
    if (fmt_vformat(nullptr, 0, format.c_str(), &arg, 1) !=
        fmt_error_invalid_arg)
      throw std::runtime_error("C API accepted invalid argument tag");
    if (fmt_vprint(stdout, format.c_str(), &arg, 1) != fmt_error_invalid_arg)
      throw std::runtime_error("C API print accepted invalid argument tag");
  }
  if (fmt_vformat(nullptr, 0, format.c_str(), &arg, 17) !=
      fmt_error_invalid_arg)
    throw std::runtime_error("C API accepted too many arguments");
  if (fmt_vprint(stdout, format.c_str(), &arg, 17) != fmt_error_invalid_arg)
    throw std::runtime_error("C API print accepted too many arguments");
  if (data[0] & 0x20) {
    static const char* const pair_formats[] = {"{0}|{1}", "{0:>{1}}", "{1} {0}",
                                               "{0:+0{1}d}"};
    auto pair_format =
        data[0] & 0x40 ? format : std::string(pair_formats[data[2] % 4]);
    check_pair(pair_format, capacity, int(data[1]) - 128, data[2] % 65);
  }
  if (data[0] & 0x10) check_max_args(data, size, capacity);
#if defined(__linux__)
  if ((data[0] & 0x0f) == 0x0f) {
    auto file =
        std::unique_ptr<std::FILE, file_closer>(std::fopen("/dev/null", "r"));
    if (file) {
      auto value = fmt_arg();
      value.type = fmt_int;
      value.value.int_value = 42;
      if (fmt_vprint(file.get(), "{}", &value, 1) != fmt_error)
        throw std::runtime_error("C API accepted a read-only file");
    }
  }
#endif
  return 0;
}
