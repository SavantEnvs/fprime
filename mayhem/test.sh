#!/usr/bin/env bash
# mayhem/test.sh — run upstream's own gtest unit tests, every suite upstream registers with CTest
# (built by build.sh with normal flags), and report CTRF counts. The suites assert command responses, events, telemetry
# and decoded values, so a neutered component fails them.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

passed=0; failed=0; skipped=0
# Every test upstream registers with CTest (what `fprime-util check --all` runs), minus the exclusions
# in mayhem/oracle_suites.py, which states the reason for each. build.sh built the same list.
runs="$(python3 mayhem/oracle_suites.py "$SRC/build-fprime-test" runs)" || { echo "cannot list the CTest suites" >&2; emit_ctrf gtest 0 1 0; exit 1; }
[ -n "$runs" ] || { echo "no suites listed" >&2; emit_ctrf gtest 0 1 0; exit 1; }
while IFS=$'\t' read -r t wd bin args; do
  if [ ! -x "$bin" ]; then
    echo "missing $bin (mayhem/build.sh should have built it)" >&2
    failed=$((failed + 1)); continue
  fi
  # CTest runs each suite from its WORKING_DIRECTORY (the component's source directory), and some
  # suites write relative paths such as test/ut/output/. Run each from a scratch copy of that
  # directory so the source tree stays clean.
  work="$(mktemp -d)"
  cp -r "$wd/." "$work/"
  # shellcheck disable=SC2086
  out="$(cd "$work" && timeout 600 "$bin" $args 2>&1 </dev/null)"; rc=$?
  rm -rf "$work"
  total=$(printf '%s\n' "$out" | sed -n 's/^\[==========\] \([0-9]*\) tests\? from .* ran\..*/\1/p' | tail -1)
  p=$(printf '%s\n' "$out" | sed -n 's/^\[  PASSED  \] \([0-9]*\) tests\?.*/\1/p' | tail -1)
  f=$(printf '%s\n' "$out" | sed -n 's/^\[  FAILED  \] \([0-9]*\) tests\?, listed below.*/\1/p' | tail -1)
  s=$(printf '%s\n' "$out" | sed -n 's/^\[  SKIPPED \] \([0-9]*\) tests\?, listed below.*/\1/p' | tail -1)
  p=${p:-0}; f=${f:-0}; s=${s:-0}
  # Fw/SerializableFile/test/ut/Test.cpp is not gtest: it FW_ASSERTs each of its 5 checks (save, load,
  # compare, bad save, bad load) and prints "Passed" after each, so count those and require all 5.
  if [ "$t" = Fw_SerializableFile_ut_exe ] && [ -z "$total" ]; then
    total=5; p=$(printf '%s\n' "$out" | grep -c '^Testing .*\.\.\. Passed$')
    [ "$rc" -eq 0 ] && [ "$p" -eq 5 ] || { f=$((5 - p)); [ "$f" -gt 0 ] || f=1; }
  fi
  echo "$t: rc=$rc total=${total:-?} passed=$p failed=$f skipped=$s"
  # A suite that ran nothing, or exited non-zero without reported failures, counts as one failure.
  if [ -z "$total" ] || [ "$p" -eq 0 ] || { [ "$rc" -ne 0 ] && [ "$f" -eq 0 ]; }; then
    f=$((f + 1))
    printf '%s\n' "$out" | tail -20
  fi
  passed=$((passed + p)); failed=$((failed + f)); skipped=$((skipped + s))
done <<< "$runs"
emit_ctrf "gtest" "$passed" "$failed" "$skipped"
