// Select file and buffered-file operations on a pipe: write, print, duplicate,
// move, and close. Read back the bytes to check successful paths; other modes
// require invalid descriptor, direction, or open operations to report errors.
// A separate mode exercises output_file, string_buffer, and writer.
// For the license information refer to format.h.

#include <fmt/os.h>

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

#if FMT_USE_FCNTL && !defined(_WIN32)
namespace {
void write_all(fmt::file& file, const std::string& text) {
  auto offset = size_t();
  while (offset != text.size()) {
    auto written = file.write(text.data() + offset, text.size() - offset);
    if (written == 0) throw std::runtime_error("pipe write stalled");
    offset += written;
  }
}

auto read_all(fmt::file& file) -> std::string {
  auto result = std::string();
  char buffer[256];
  while (auto count = file.read(buffer, sizeof(buffer)))
    result.append(buffer, count);
  return result;
}
}  // namespace
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
#if FMT_USE_FCNTL && !defined(_WIN32)
  if (size < 2) return 0;
  auto length = (std::min)(size - 2, size_t(1024));
  auto payload = std::string(reinterpret_cast<const char*>(data + 2), length);
  auto mode = data[0] % 16;
  if (mode == 4) {
    auto out =
        fmt::output_file("/dev/null", fmt::buffer_size = size_t(data[1]) + 1);
    if (data[0] & 0x80) {
      auto moved = fmt::ostream(std::move(out));
      fmt::writer writer = moved;
      writer.print("{}", payload);
      moved.close();
    } else {
      out.print("{}", payload);
      out.close();
    }
    auto buffer = fmt::string_buffer();
    fmt::writer writer = buffer;
    writer.print("{}", payload);
    if (buffer.str() != payload)
      throw std::runtime_error("writer output mismatch");
    return 0;
  }

  auto pipe = fmt::pipe();
  if (mode == 5) {
    char marker = 'X';
    bool write_failed = false;
    bool read_failed = false;
    try {
      pipe.read_end.write(&marker, 1);
    } catch (const std::system_error&) {
      write_failed = true;
    }
    try {
      pipe.write_end.read(&marker, 1);
    } catch (const std::system_error&) {
      read_failed = true;
    }
    if (!write_failed || !read_failed)
      throw std::runtime_error("invalid pipe operation succeeded");
    return 0;
  }

  auto expected = payload;
  switch (mode) {
  case 0:
    write_all(pipe.write_end, payload);
    pipe.write_end.close();
    break;
  case 1: {
    auto stream = pipe.write_end.fdopen("w");
    stream.print("{}", payload);
    stream.close();
    break;
  }
  case 2: {
    auto duplicate = fmt::file::dup(pipe.write_end.descriptor());
    pipe.write_end.close();
    write_all(duplicate, payload);
    duplicate.close();
    break;
  }
  case 6:
  case 7: {
    auto moved = fmt::file();
    if (mode == 6)
      moved = fmt::file(std::move(pipe.write_end));
    else
      moved = std::move(pipe.write_end);
    if (pipe.write_end.descriptor() != -1)
      throw std::runtime_error("file move retained descriptor");
    write_all(moved, payload);
    moved.close();
    break;
  }
  case 8:
  case 9: {
    auto stream = pipe.write_end.fdopen("w");
    auto moved = fmt::buffered_file();
    if (mode == 8)
      moved = fmt::buffered_file(std::move(stream));
    else
      moved = std::move(stream);
    if (stream.get())
      throw std::runtime_error("buffered file move retained stream");
    moved.print("{}", payload);
    moved.close();
    break;
  }
  case 10: {
    if (pipe.read_end.size() < 0)
      throw std::runtime_error("pipe size is negative");
    auto invalid = fmt::file();
    auto rejected = false;
    try {
      invalid.size();
    } catch (const std::system_error&) {
      rejected = true;
    }
    if (!rejected) throw std::runtime_error("invalid file size succeeded");
    write_all(pipe.write_end, payload);
    pipe.write_end.close();
    break;
  }
  case 11: {
    auto duplicate = fmt::file::dup(pipe.write_end.descriptor());
    pipe.write_end.dup2(duplicate.descriptor());
    auto error = std::error_code();
    pipe.write_end.dup2(duplicate.descriptor(), error);
    if (error) throw std::runtime_error("dup2 set error on valid descriptor");
    pipe.write_end.close();
    write_all(duplicate, payload);
    duplicate.close();
    break;
  }
  case 12: {
    auto stream = fmt::buffered_file("/dev/null", "w");
    if (stream.descriptor() < 0)
      throw std::runtime_error("buffered file has no descriptor");
    stream.print("{}", payload);
    stream.close();
    auto output = fmt::file("/dev/null", fmt::file::WRONLY);
    if (output.size() < 0) throw std::runtime_error("file size is negative");
    output.close();
    write_all(pipe.write_end, payload);
    pipe.write_end.close();
    break;
  }
  case 13: {
    auto error = std::error_code();
    pipe.write_end.dup2(-1, error);
    if (!error) throw std::runtime_error("invalid dup2 succeeded");
    auto rejected = false;
    try {
      pipe.write_end.dup2(-1);
    } catch (const std::system_error&) {
      rejected = true;
    }
    if (!rejected) throw std::runtime_error("invalid dup2 did not throw");
    write_all(pipe.write_end, payload);
    pipe.write_end.close();
    break;
  }
  case 14: {
    auto open_failed = false;
    auto buffered_open_failed = false;
    try {
      auto missing = fmt::file("/dev/null/does-not-exist", fmt::file::RDONLY);
      (void)missing;
    } catch (const std::system_error&) {
      open_failed = true;
    }
    try {
      auto missing = fmt::buffered_file("/dev/null/does-not-exist", "r");
      (void)missing;
    } catch (const std::system_error&) {
      buffered_open_failed = true;
    }
    auto dup_failed = false;
    try {
      auto invalid = fmt::file::dup(-1);
      (void)invalid;
    } catch (const std::system_error&) {
      dup_failed = true;
    }
    if (!open_failed || !buffered_open_failed || !dup_failed)
      throw std::runtime_error("invalid file operation succeeded");
    write_all(pipe.write_end, payload);
    pipe.write_end.close();
    break;
  }
  case 15: {
    if (fmt::getpagesize() <= 0) throw std::runtime_error("invalid page size");
    auto rejected = false;
    try {
      auto stream = pipe.write_end.fdopen("");
      (void)stream;
    } catch (const std::system_error&) {
      rejected = true;
    }
    if (!rejected) throw std::runtime_error("invalid fdopen succeeded");
    write_all(pipe.write_end, payload);
    pipe.write_end.close();
    break;
  }
  default: {
    expected = fmt::format("{:?}", payload);
    auto stream = pipe.write_end.fdopen("w");
    stream.print("{:?}", payload);
    stream.close();
  }
  }
  if (read_all(pipe.read_end) != expected)
    throw std::runtime_error("pipe contents mismatch");
#else
  (void)data;
  (void)size;
#endif
  return 0;
}
