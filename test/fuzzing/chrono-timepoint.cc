// Copyright (c) 2021, Paul Dreik
// A fuzzer for system-clock timepoint formatting.
// For the license information refer to format.h.

#include <fmt/chrono.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <stdexcept>
#include <string>

#include "fuzzer-common.h"

namespace {
template <typename T>
void check_format(fmt::string_view format, const T& value) {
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

  size_t formatted_size = 0;
  bool size_failed = false;
  try {
    formatted_size = fmt::formatted_size(fmt::runtime(format), value);
  } catch (const fmt::format_error&) {
    size_failed = true;
  }

  if (string_failed != iterator_failed || string_failed != size_failed)
    throw std::runtime_error("timepoint error mismatch");
  if (!string_failed &&
      (expected != actual || expected.size() != formatted_size))
    throw std::runtime_error("timepoint output mismatch");
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 10) return 0;
  static const char* const structured[] = {
      "{}", "{:%Y-%m-%d}", "{:%T}", "{:%z}", "{:>30%F %T}", "{:%S}", "{:%Z}"};
  auto format = data[0] & 0x80
                    ? fmt::string_view(structured[data[9] % 7])
                    : fmt::string_view(as_chars(data + 9),
                                       (std::min)(size - 9, size_t(256)));

  try {
    switch (data[0] % 3) {
    case 0: {
      using duration = std::chrono::system_clock::duration;
      using rep = duration::rep;
      if (size < 1 + sizeof(rep)) return 0;
      rep count = 0;
      std::memcpy(&count, data + 1, sizeof(count));
      check_format(format,
                   std::chrono::system_clock::time_point(duration(count)));
      break;
    }
    case 1: {
      auto count = assign_from_buf<int64_t>(data + 1);
      auto time = fmt::sys_time<std::chrono::milliseconds>(
          std::chrono::milliseconds(count));
      check_format(format, time);
      break;
    }
    default: {
      auto value = assign_from_buf<double>(data + 1);
      if (data[0] & 0x40) value = -std::ldexp(1.0, -54 - int(data[2] % 60));
      auto time = fmt::sys_time<std::chrono::duration<double>>(
          std::chrono::duration<double>(value));
      check_format(format, time);
    }
    }
  } catch (const std::runtime_error& error) {
    if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
  }
  return 0;
}
