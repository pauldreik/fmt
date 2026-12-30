// Test fmt::print and fmt::println on memory-backed FILE streams:
// 1. Compare successful writes with fmt::format_to, including embedded NULs.
// 2. Check that writes to a full stream fail without crossing its boundary.
// 3. Check that a read-only stream rejects writes and keeps its contents.
// For the license information refer to format.h.

#include <fmt/format.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#include "fuzzer-common.h"

namespace {
using file_ptr = std::unique_ptr<std::FILE, decltype(&std::fclose)>;

auto open_file(std::vector<char>& storage, size_t capacity, const char* access,
               std::array<char, 256>& stdio_buffer, int mode,
               size_t buffer_size) -> file_ptr {
  auto stream =
      file_ptr(fmemopen(storage.data() + 1, capacity, access), std::fclose);
  if (!stream ||
      std::setvbuf(stream.get(), stdio_buffer.data(), mode, buffer_size) != 0)
    throw std::runtime_error("could not configure memory stream");
  return stream;
}

void check_canaries(const std::vector<char>& storage, size_t capacity) {
  if (storage.front() != 'Z' || storage[capacity + 1] != 'Z')
    throw std::runtime_error("memory stream wrote past its capacity");
}

// Case 1: compare successful FILE writes with formatting into a string.
void print_success(fmt::string_view first, fmt::string_view second, int mode,
                   size_t buffer_size, int format_kind, int width) {
  auto expected = std::string();
  auto out = std::back_inserter(expected);
  switch (format_kind) {
  case 0:  fmt::format_to(out, "{}{}", first, second); break;
  case 1:  fmt::format_to(out, "{:?}{:?}", first, second); break;
  case 2:  fmt::format_to(out, "{:>{}}{}", first, width, second); break;
  case 3:  fmt::format_to(out, "start:{}\nend:{}", first, second); break;
  default: fmt::format_to(out, "{}{}\n", first, second);
  }

  size_t capacity = expected.size() + 1;
  auto storage = std::vector<char>(capacity + 2, 'Z');
  auto stdio_buffer = std::array<char, 256>();
  auto stream =
      open_file(storage, capacity, "w", stdio_buffer, mode, buffer_size);
  switch (format_kind) {
  case 0:
    fmt::print(stream.get(), "{}", first);
    fmt::print(stream.get(), "{}", second);
    break;
  case 1:
    fmt::print(stream.get(), "{:?}", first);
    fmt::print(stream.get(), "{:?}", second);
    break;
  case 2:
    fmt::print(stream.get(), "{:>{}}", first, width);
    fmt::print(stream.get(), "{}", second);
    break;
  case 3:
    fmt::print(stream.get(), "start:{}\n", first);
    fmt::print(stream.get(), "end:{}", second);
    break;
  default: fmt::println(stream.get(), "{}{}", first, second);
  }
  if (std::fflush(stream.get()) != 0)
    throw std::runtime_error("could not flush memory stream");
  if (std::ftell(stream.get()) != static_cast<long>(expected.size()) ||
      std::memcmp(storage.data() + 1, expected.data(), expected.size()) != 0)
    throw std::runtime_error("file print mismatch");
  stream.reset();
  check_canaries(storage, capacity);
}

// Case 2: require a write error and verify the full stream's canaries.
void print_full_stream(fmt::string_view payload, int mode, size_t buffer_size,
                       size_t capacity) {
  auto storage = std::vector<char>(capacity + 2, 'Z');
  auto stdio_buffer = std::array<char, 256>();
  auto stream =
      open_file(storage, capacity, "w", stdio_buffer, mode, buffer_size);
  auto large = std::string(payload.data(), payload.size());
  if (large.size() < 512) large.append(512 - large.size(), 'x');

  bool failed = false;
  for (int i = 0; i < 2; ++i) {
    try {
      fmt::print(stream.get(), "{}", large);
    } catch (const std::system_error&) {
      failed = true;
    }
  }
  if (std::fflush(stream.get()) != 0) failed = true;
  stream.reset();
  check_canaries(storage, capacity);
  if (!failed) throw std::runtime_error("full memory stream accepted writes");
}

// Case 3: require a write error without changing the read-only stream.
void print_read_only(fmt::string_view payload, int mode, size_t buffer_size,
                     bool read_first) {
  size_t capacity = (std::min)(payload.size(), size_t(256)) + 1;
  auto storage = std::vector<char>(capacity + 2, 'Z');
  std::memcpy(storage.data() + 1, payload.data(), capacity - 1);
  auto before = std::string(storage.data() + 1, capacity);
  auto stdio_buffer = std::array<char, 256>();
  auto stream =
      open_file(storage, capacity, "r", stdio_buffer, mode, buffer_size);
  if (read_first && std::fgetc(stream.get()) == EOF)
    throw std::runtime_error("could not read memory stream");

  bool failed = false;
  try {
    fmt::print(stream.get(), "X{}", payload);
  } catch (const std::system_error&) {
    failed = true;
  }
  stream.reset();
  check_canaries(storage, capacity);
  if (!failed || std::memcmp(storage.data() + 1, before.data(), capacity) != 0)
    throw std::runtime_error("read-only memory stream was writable");
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 3) return 0;

  constexpr size_t max_payload_size = 4096;
  constexpr std::array<int, 3> modes = {{_IOFBF, _IOLBF, _IONBF}};
  int mode = modes[(data[0] / 4) % modes.size()];
  size_t buffer_size = size_t(data[1]) + 1;
  size_t payload_size = (std::min)(size - 3, max_payload_size);
  auto payload = fmt::string_view(as_chars(data + 3), payload_size);

  switch (data[0] % 4) {
  case 0: {
    size_t split = payload_size * data[2] / 255;
    auto first = fmt::string_view(payload.data(), split);
    auto second =
        fmt::string_view(payload.data() + split, payload_size - split);
    try {
      print_success(first, second, mode, buffer_size, (data[0] / 12) % 5,
                    data[1]);
    } catch (const std::runtime_error& error) {
      // FMT_FUZZ caps the temporary buffer used by unbuffered FILE output.
      if (std::strcmp(error.what(), "fuzzing limit reached") != 0) throw;
    }
    break;
  }
  case 1:
    print_full_stream(payload, mode, buffer_size, size_t(data[2]) + 1);
    break;
  default: print_read_only(payload, mode, buffer_size, data[0] % 4 == 3);
  }
  return 0;
}
