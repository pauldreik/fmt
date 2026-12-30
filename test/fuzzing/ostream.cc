// Select ostream print/println, streamed integers or strings, or chunked buffer
// writes. Compare the stream contents with fmt::format or the original input.
// For the license information refer to format.h.

#include <fmt/ostream.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <locale>
#include <sstream>
#include <stdexcept>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 9) return 0;
  auto raw = int64_t();
  std::memcpy(&raw, data + 1, sizeof(raw));
  auto length = (std::min)(size - 9, size_t(1024));
  auto payload = std::string(reinterpret_cast<const char*>(data + 9), length);
  auto output = std::ostringstream();
  output.imbue(std::locale::classic());
  switch (data[0] % 5) {
  case 0: {
    auto split = length * data[1] / 255;
    auto first = fmt::string_view(payload.data(), split);
    auto second = fmt::string_view(payload.data() + split, length - split);
    fmt::print(output, "{}{}", first, second);
    if (output.str() != fmt::format("{}{}", first, second))
      throw std::runtime_error("ostream print mismatch");
    break;
  }
  case 1:
    fmt::println(output, "{:?}", payload);
    if (output.str() != fmt::format("{:?}\n", payload))
      throw std::runtime_error("ostream println mismatch");
    break;
  case 2:
    output << raw;
    if (fmt::format("{}", fmt::streamed(raw)) != output.str())
      throw std::runtime_error("streamed integer mismatch");
    break;
  case 3:
    if (fmt::format("{:>20}", fmt::streamed(payload)) !=
        fmt::format("{:>20}", payload))
      throw std::runtime_error("streamed string mismatch");
    break;
  default: {
    auto buffer = fmt::memory_buffer();
    buffer.append(payload);
    fmt::detail::write_buffer(output, buffer, size_t(data[1] % 16 + 1));
    if (output.str() != payload)
      throw std::runtime_error("ostream chunked write mismatch");
  }
  }
  return 0;
}
