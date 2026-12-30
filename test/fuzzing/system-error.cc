// Check three system-error paths: compare format_system_error and system_error
// with std::system_error, then compare format_error_code with its bounded
// fallback text, including messages too long to fit the fallback buffer.
// For the license information refer to format.h.

#include <fmt/format.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <system_error>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  auto error_code = int32_t();
  std::memcpy(&error_code, data, sizeof(error_code));
  auto length = (std::min)(size - 4, size_t(2048));
  auto message = std::string(reinterpret_cast<const char*>(data + 4), length);
  auto ec = std::error_code(error_code, std::generic_category());

  auto out = fmt::memory_buffer();
  fmt::format_system_error(out, error_code, message.c_str());
  auto expected = std::system_error(ec, message.c_str());
  if (fmt::to_string(out) != expected.what())
    throw std::runtime_error("system error message mismatch");

  auto formatted = fmt::system_error(error_code, "{}", message);
  if (formatted.code() != ec ||
      std::strcmp(formatted.what(), std::system_error(ec, message).what()) != 0)
    throw std::runtime_error("formatted system error mismatch");

  fmt::detail::format_error_code(out, error_code, message);
  auto suffix = std::string("error ") + std::to_string(error_code);
  auto fallback = message.size() + 2 + suffix.size() <= 500
                      ? message + ": " + suffix
                      : suffix;
  if (fmt::to_string(out) != fallback)
    throw std::runtime_error("bounded error message mismatch");
  return 0;
}
