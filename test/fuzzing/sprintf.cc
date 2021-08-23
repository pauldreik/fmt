// Copyright (c) 2021, Paul Dreik
// For the license information refer to format.h.

#include <fmt/chrono.h>
#include <fmt/printf.h>

#include <cstdint>
#include <ctime>
#include <exception>

#include "fuzzer-common.h"

template <typename Repr> void invoke_fmt(const uint8_t* data, size_t size) {
  if (size <= sizeof(Repr)) return;
  const auto repr = assign_from_buf<Repr>(data);
  data += sizeof(Repr);
  size -= sizeof(Repr);
  data_to_string format_str(data, size);
  try {
    auto ignored = fmt::sprintf(format_str.get(), repr);
  } catch (std::exception&) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return 0;

  const auto first = data[0];
  data++;
  size--;

  switch (first) {
  case 0:
    invoke_fmt<bool>(data, size);
    break;
  case 1:
    invoke_fmt<char>(data, size);
    break;
  case 2:
    invoke_fmt<unsigned char>(data, size);
    break;
  case 3:
    invoke_fmt<signed char>(data, size);
    break;
  case 4:
    invoke_fmt<short>(data, size);
    break;
  case 5:
    invoke_fmt<unsigned short>(data, size);
    break;
  case 6:
    invoke_fmt<int>(data, size);
    break;
  case 7:
    invoke_fmt<unsigned int>(data, size);
    break;
  case 8:
    invoke_fmt<long>(data, size);
    break;
  case 9:
    invoke_fmt<unsigned long>(data, size);
    break;
  case 10:
    invoke_fmt<float>(data, size);
    break;
  case 11:
    invoke_fmt<double>(data, size);
    break;
  case 12:
    invoke_fmt<long double>(data, size);
    break;
  }
  return 0;
}
