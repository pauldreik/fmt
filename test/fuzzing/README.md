# Running the fuzzers locally

There is a [helper script](build.sh) to build the fuzzers, which has only been
tested on Debian and Ubuntu linux so far. There should be no problems fuzzing on
Windows (using clang>=8) or on Mac, but the script will probably not work out of
the box.

Build the libFuzzer targets with Clang from the repository root.

```sh
cmake -S . -B build/fuzzers \
  -DCMAKE_CXX_COMPILER=clang++-22 \
  -DCMAKE_CXX_FLAGS="-fsanitize=fuzzer-no-link,undefined,address -fno-sanitize-recover=undefined -g" \
  -DFMT_TEST=OFF \
  -DFMT_SAFE_DURATION_CAST=ON \
  -DFMT_FUZZ=ON \
  -DFMT_FUZZ_LINKMAIN=OFF \
  -DFMT_FUZZ_LDFLAGS="-fsanitize=fuzzer,undefined,address"
cmake --build build/fuzzers --parallel 8
```

On an x86-64 machine with SSE4.1, add `-msse4.1` to `CMAKE_CXX_FLAGS` in a
separate build to fuzz the SIMD float writer. The flag must also be used when
building the fmt library.
