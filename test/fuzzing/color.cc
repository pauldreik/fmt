// The first input byte selects foreground color, background color, and
// emphasis; the next five bytes choose their values. Remaining bytes form a
// text payload, capped at 512 bytes. The fuzzer checks:
// 1. Equivalent style combinations agree; duplicate terminal colors fail.
// 2. fmt::format, format_to, and fmt::styled produce the same output.
// 3. The payload sits between the style prefix and reset sequence.
// 4. Selected print/println or vprint/vprintln calls write the expected bytes
//    to a temporary FILE.
// These checks compare fmt APIs and output placement. All calls use the fixed
// "{}" format; there is no independent ANSI escape-sequence oracle.
// For the license information refer to format.h.

#include <fmt/color.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6) return 0;

  constexpr fmt::terminal_color terminal_colors[] = {
      fmt::terminal_color::black,        fmt::terminal_color::red,
      fmt::terminal_color::green,        fmt::terminal_color::yellow,
      fmt::terminal_color::blue,         fmt::terminal_color::magenta,
      fmt::terminal_color::cyan,         fmt::terminal_color::white,
      fmt::terminal_color::bright_black, fmt::terminal_color::bright_red,
      fmt::terminal_color::bright_green, fmt::terminal_color::bright_yellow,
      fmt::terminal_color::bright_blue,  fmt::terminal_color::bright_magenta,
      fmt::terminal_color::bright_cyan,  fmt::terminal_color::bright_white};
  auto style = fmt::text_style();
  if (data[0] & 1) {
    style |= (data[0] & 8) ? fmt::fg(terminal_colors[data[1] % 16])
                           : fmt::fg(fmt::rgb(data[1], data[2], data[3]));
  }
  if (data[0] & 2) {
    style |= (data[0] & 16) ? fmt::bg(terminal_colors[data[2] % 16])
                            : fmt::bg(fmt::rgb(data[2], data[3], data[4]));
  }
  if (data[0] & 4)
    style |= fmt::text_style(static_cast<fmt::emphasis>(data[5]));

  auto length = (std::min)(size - 6, size_t(512));
  auto payload = std::string(reinterpret_cast<const char*>(data + 6), length);
  if (data[0] & 0x20) {
    auto packed = (uint32_t(data[1]) << 24) | (uint32_t(data[2]) << 16) |
                  (uint32_t(data[3]) << 8) | data[4];
    auto composed = fmt::fg(fmt::rgb(static_cast<fmt::color>(packed))) |
                    fmt::bg(fmt::rgb()) |
                    (fmt::emphasis::bold | fmt::emphasis::italic);
    auto sequential = fmt::text_style();
    sequential |= fmt::fg(fmt::rgb(packed));
    sequential |= fmt::bg(fmt::rgb(0, 0, 0));
    sequential |= fmt::text_style(fmt::emphasis::bold);
    sequential |= fmt::text_style(fmt::emphasis::italic);
    if (fmt::format(composed, "{}", payload) !=
        fmt::format(sequential, "{}", payload))
      throw std::runtime_error("composed color style mismatch");
  }
#if FMT_USE_EXCEPTIONS
  if (data[0] & 0x40) {
    auto rejected = false;
    try {
      (void)(fmt::fg(terminal_colors[data[1] % 16]) |
             fmt::fg(terminal_colors[data[2] % 16]));
    } catch (const fmt::format_error&) {
      rejected = true;
    }
    if (!rejected)
      throw std::runtime_error("duplicate terminal color was accepted");
  }
#endif
  auto expected = fmt::format(style, "{}", payload);
  auto actual = std::string();
  fmt::format_to(std::back_inserter(actual), style, "{}", payload);
  if (actual != expected) throw std::runtime_error("styled output mismatch");
  if (fmt::format("{}", fmt::styled(payload, style)) != expected)
    throw std::runtime_error("styled argument mismatch");

  auto empty = fmt::format(style, "{}", "");
  if (style == fmt::text_style()) {
    if (expected != payload) throw std::runtime_error("plain style mismatch");
  } else {
    auto reset = empty.rfind("\x1b[0m");
    if (reset == std::string::npos ||
        expected != empty.substr(0, reset) + payload + empty.substr(reset))
      throw std::runtime_error("styled payload mismatch");
  }

  if (data[0] & 0x80) {
    auto file = std::unique_ptr<FILE, decltype(&std::fclose)>(std::tmpfile(),
                                                              &std::fclose);
    if (!file) return 0;
    bool newline = (data[1] & 1) != 0;
    bool runtime = (data[1] & 2) != 0;
    if (newline) {
      if (runtime)
        fmt::vprintln(file.get(), style, "{}", fmt::make_format_args(payload));
      else
        fmt::println(file.get(), style, "{}", payload);
      expected.push_back('\n');
    } else if (runtime) {
      fmt::vprint(file.get(), style, "{}", fmt::make_format_args(payload));
    } else {
      fmt::print(file.get(), style, "{}", payload);
    }
    std::rewind(file.get());
    auto printed = std::string(expected.size(), '\0');
    auto size = printed.empty()
                    ? size_t(0)
                    : std::fread(&printed[0], 1, printed.size(), file.get());
    if (size != printed.size() || printed != expected ||
        std::fgetc(file.get()) != EOF)
      throw std::runtime_error("styled FILE output mismatch");
  }
  return 0;
}
