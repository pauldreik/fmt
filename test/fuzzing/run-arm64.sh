#!/usr/bin/env bash
# Build and run every available libFuzzer target on an AArch64 machine.
# Corpora and crash artifacts persist across runs; each run gets separate logs.
# For the license information refer to format.h.

set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
script_path=$repo_root/test/fuzzing/run-arm64.sh
BUILD_DIR=${BUILD_DIR:-$repo_root/build/fuzz-arm64}
CAMPAIGN_DIR=${CAMPAIGN_DIR:-$repo_root/build/fuzz-arm64-campaign}
CLANG_CXX=${CLANG_CXX:-clang++-20}
FUZZ_SECONDS=${FUZZ_SECONDS:-3600}
FUZZ_JOBS=${FUZZ_JOBS:-4}
BUILD_JOBS=${BUILD_JOBS:-4}
MAX_LEN=${MAX_LEN:-4096}
RSS_LIMIT_MB=${RSS_LIMIT_MB:-512}

if [[ ${1:-} == --run-one ]]; then
  binary=$2
  name=${binary##*/}
  corpus=$CAMPAIGN_DIR/corpus/$name
  artifacts=$CAMPAIGN_DIR/artifacts/$name
  log=$RUN_DIR/logs/$name.log
  mkdir -p -- "$corpus" "$artifacts"
  printf 'Starting %s at %s\n' "$name" "$(date -Is)"
  if "$binary" "$corpus" \
      "-max_total_time=$FUZZ_SECONDS" "-max_len=$MAX_LEN" \
      "-rss_limit_mb=$RSS_LIMIT_MB" -timeout=30 -print_final_stats=1 \
      "-artifact_prefix=$artifacts/" > "$log" 2>&1; then
    result=0
  else
    result=$?
  fi
  printf '%s\n' "$result" > "$RUN_DIR/status/$name"
  if ((result == 0)); then
    printf 'Passed  %s\n' "$name"
  else
    printf 'Failed  %s (exit %s; see %s)\n' "$name" "$result" "$log" >&2
  fi
  # xargs stops scheduling work when a child exits 255.
  if ((result != 0)); then exit 1; fi
  exit 0
fi

if (($# != 0)); then
  printf 'Usage: %s\n' "$script_path" >&2
  exit 2
fi

for setting in FUZZ_SECONDS FUZZ_JOBS BUILD_JOBS MAX_LEN RSS_LIMIT_MB; do
  value=${!setting}
  if [[ ! $value =~ ^[1-9][0-9]*$ ]]; then
    printf '%s must be a positive integer\n' "$setting" >&2
    exit 2
  fi
done

arch=$(uname -m)
if [[ $arch != aarch64 && ${ALLOW_OTHER_ARCH:-0} != 1 ]]; then
  printf 'Expected AArch64, found %s. Set ALLOW_OTHER_ARCH=1 to override.\n' \
    "$arch" >&2
  exit 2
fi
if ! command -v "$CLANG_CXX" >/dev/null 2>&1; then
  printf 'C++ compiler not found: %s\n' "$CLANG_CXX" >&2
  exit 2
fi
if ! command -v cmake >/dev/null 2>&1; then
  printf 'cmake is required\n' >&2
  exit 2
fi

mkdir -p -- "$BUILD_DIR" "$CAMPAIGN_DIR/corpus" \
  "$CAMPAIGN_DIR/artifacts" "$CAMPAIGN_DIR/runs"
BUILD_DIR=$(cd -- "$BUILD_DIR" && pwd)
CAMPAIGN_DIR=$(cd -- "$CAMPAIGN_DIR" && pwd)
RUN_DIR=$CAMPAIGN_DIR/runs/$(date -u +%Y%m%dT%H%M%SZ)-$$
mkdir -p -- "$RUN_DIR/logs" "$RUN_DIR/status"
export CAMPAIGN_DIR RUN_DIR FUZZ_SECONDS MAX_LEN RSS_LIMIT_MB
export ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=1}
export UBSAN_OPTIONS=${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}

printf 'commit: %s\n' "$(git -C "$repo_root" rev-parse HEAD)" > "$RUN_DIR/build.txt"
printf 'machine: %s\n' "$(uname -a)" >> "$RUN_DIR/build.txt"
"$CLANG_CXX" --version | head -n 1 >> "$RUN_DIR/build.txt"
if command -v locale >/dev/null 2>&1; then
  locale -a > "$RUN_DIR/locales.txt"
fi

cmake -S "$repo_root" -B "$BUILD_DIR" \
  "-DCMAKE_CXX_COMPILER=$CLANG_CXX" \
  -DCMAKE_BUILD_TYPE=Debug \
  '-DCMAKE_CXX_FLAGS=-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined' \
  -DFMT_DOC=OFF -DFMT_TEST=OFF -DFMT_INSTALL=OFF \
  -DFMT_SAFE_DURATION_CAST=ON -DFMT_FUZZ=ON \
  -DFMT_FUZZ_LINKMAIN=OFF \
  '-DFMT_FUZZ_LDFLAGS=-fsanitize=fuzzer,address,undefined' \
  2>&1 | tee "$RUN_DIR/configure.log"
cmake --build "$BUILD_DIR" --parallel "$BUILD_JOBS" \
  2>&1 | tee "$RUN_DIR/build.log"

targets=()
skipped=()
for source in "$repo_root"/test/fuzzing/*.cc; do
  name=${source##*/}
  [[ $name == main.cc ]] && continue
  name=${name%.cc}-fuzzer
  binary=$BUILD_DIR/bin/$name
  if [[ -x $binary ]]; then
    targets+=("$binary")
  else
    case $name in
      file-print-fuzzer|float128-fuzzer|views-fuzzer) skipped+=("$name") ;;
      *) printf 'Missing required fuzzer: %s\n' "$name" >&2; exit 1 ;;
    esac
  fi
done
if ((${#targets[@]} == 0)); then
  printf 'No fuzz targets were built\n' >&2
  exit 1
fi

printf 'Running %s targets, %s at a time, for %s seconds each.\n' \
  "${#targets[@]}" "$FUZZ_JOBS" "$FUZZ_SECONDS"
printf 'Estimated duration: %s hours plus build time.\n' \
  "$(( ((${#targets[@]} + FUZZ_JOBS - 1) / FUZZ_JOBS) * FUZZ_SECONDS / 3600 ))"
if ((${#skipped[@]})); then
  printf 'Unavailable optional targets: %s\n' "${skipped[*]}"
fi
printf 'Corpora: %s/corpus\nArtifacts: %s/artifacts\nLogs: %s/logs\n' \
  "$CAMPAIGN_DIR" "$CAMPAIGN_DIR" "$RUN_DIR"

# A failed fuzzer must not prevent the remaining targets from running.
if ! printf '%s\0' "${targets[@]}" |
    xargs -0 -r -n 1 -P "$FUZZ_JOBS" bash "$script_path" --run-one; then
  printf 'At least one target failed; checking per-target status below.\n' >&2
fi

passed=0
failed=0
for binary in "${targets[@]}"; do
  name=${binary##*/}
  status_file=$RUN_DIR/status/$name
  if [[ -f $status_file && $(< "$status_file") == 0 ]]; then
    passed=$((passed + 1))
  else
    failed=$((failed + 1))
    printf 'Review %s and %s\n' "$RUN_DIR/logs/$name.log" \
      "$CAMPAIGN_DIR/artifacts/$name" >&2
  fi
done
printf 'Finished: %s passed, %s failed. Corpora remain in %s/corpus.\n' \
  "$passed" "$failed" "$CAMPAIGN_DIR"
if ((failed != 0)); then exit 1; fi
