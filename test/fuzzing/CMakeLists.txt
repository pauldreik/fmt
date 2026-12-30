# Copyright (c) 2019, Paul Dreik

# Link in the main function. Useful for reproducing, kcov, gdb, afl, valgrind.
# (Note that libFuzzer can also reproduce, just pass it the files.)
option(FMT_FUZZ_LINKMAIN "Enables the reproduce mode, instead of libFuzzer" On)

# For oss-fuzz - insert $LIB_FUZZING_ENGINE into the link flags, but only for
# the fuzz targets, otherwise the CMake configuration step fails.
set(FMT_FUZZ_LDFLAGS
    ""
    CACHE STRING "LDFLAGS for the fuzz targets")

# Adds a binary for reproducing, i.e. no fuzzing, just enables replaying data
# through the fuzzers.
function (add_fuzzer source)
  get_filename_component(basename ${source} NAME_WE)
  set(name ${basename}-fuzzer)
  add_executable(${name} ${source} fuzzer-common.h)
  if (FMT_FUZZ_LINKMAIN)
    target_sources(${name} PRIVATE main.cc)
  endif ()
  target_link_libraries(${name} PRIVATE fmt)
  if (FMT_FUZZ_LDFLAGS)
    target_link_libraries(${name} PRIVATE ${FMT_FUZZ_LDFLAGS})
  endif ()
  target_compile_features(${name} PRIVATE cxx_std_14)
endfunction ()

foreach (
  source
  chrono-duration.cc
  chrono-timepoint.cc
  float.cc
  named-arg.cc
  one-arg.cc
  two-args.cc
  sprintf.cc
  wide-apis.cc
  wide.cc
  wide-sprintf.cc
  string-view.cc
  unicode.cc
  color.cc
  os-file.cc
  ostream.cc
  long-double.cc
  int128.cc
  chrono-structured.cc
  chrono-locale.cc
  ranges.cc
  assoc-ranges.cc
  custom.cc
  compiled.cc
  locale.cc
  system-error.cc)
  add_fuzzer(${source})
endforeach ()

# The test directory enables C in its own scope; a combined build needs it here
# too for fmt-c's public C compile feature.
if (FMT_TEST)
  enable_language(C)
endif ()
add_fuzzer(c-api.cc)
target_link_libraries(c-api-fuzzer PRIVATE fmt::fmt-c)

include(CheckCXXSourceCompiles)
check_cxx_source_compiles(
  [[
  #include <cstdio>
  int main() {
    char buffer[1];
    return fmemopen(buffer, sizeof(buffer), "w") == nullptr;
  }
]]
  FMT_HAS_FMEMOPEN)
if (FMT_HAS_FMEMOPEN)
  add_fuzzer(file-print.cc)
endif ()

include(CheckCXXSourceCompiles)
set(_fmt_required_libraries ${CMAKE_REQUIRED_LIBRARIES})
set(CMAKE_REQUIRED_LIBRARIES quadmath)
check_cxx_source_compiles(
  [[
  extern "C" __float128 strtoflt128(const char*, char**);
  int main() {
    char* end = nullptr;
    return strtoflt128("1", &end) != __float128(1);
  }
]]
  FMT_HAS_FLOAT128_QUADMATH)
set(CMAKE_REQUIRED_LIBRARIES ${_fmt_required_libraries})
unset(_fmt_required_libraries)
if (FMT_HAS_FLOAT128_QUADMATH)
  add_fuzzer(float128.cc)
  target_compile_definitions(float128-fuzzer PRIVATE FMT_USE_FLOAT128=1
                                                     FMT_HEADER_ONLY=1)
  target_link_libraries(float128-fuzzer PRIVATE quadmath)
endif ()

include(CheckCXXSourceCompiles)
set(_fmt_cxx_standard ${CMAKE_CXX_STANDARD})
set(CMAKE_CXX_STANDARD 20)
check_cxx_source_compiles(
  [[
  #include <iterator>
  #include <ranges>
  #include <string>
  int main() {
    auto view = std::views::iota(0, 2);
    auto text = std::string();
    auto bounded = std::ranges::subrange(
        std::counted_iterator(text.begin(), 0), std::default_sentinel);
    return *view.begin() + std::ranges::distance(bounded);
  }
]]
  FMT_HAS_CXX20_RANGES)
set(CMAKE_CXX_STANDARD ${_fmt_cxx_standard})
unset(_fmt_cxx_standard)
if (FMT_HAS_CXX20_RANGES)
  add_fuzzer(views.cc)
  target_compile_features(views-fuzzer PRIVATE cxx_std_20)
endif ()

add_fuzzer(std-types.cc)
target_compile_features(std-types-fuzzer PRIVATE cxx_std_17)
