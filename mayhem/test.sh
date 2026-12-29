#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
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

# 1) upstream's own gtest suites, built by mayhem/build.sh with upstream's normal flags (g++ -O2, no
# sanitizers): lsmt_test (src/overlaybd/lsmt/test), zfile_test, gzindex_test. Each prints gtest's summary;
# the counts are read from it. EXPECT is the number of tests the suite must run: a binary that does
# nothing (or a patch that exits early) runs fewer and fails.
# Not run: untar_test (src/overlaybd/tar/test) needs photon's extfs (e2fsprogs) -- photon is built without
# it (PHOTON_ENABLE_EXTFS=OFF, upstream's CMake fetches e2fsprogs) -- and src/test/*_test.cpp need the whole
# image service (tcmu, ublk, registry/network); obd_selftest below covers tar extract_all and the config.
passed=0; failed=0; skipped=0
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
run_suite() {   # <binary> <expected test count>
  local bin="$SRC/build/mayhem/$1" expect="$2" out n_run n_pass n_fail n_skip
  [ -x "$bin" ] || { echo "missing $bin: mayhem/build.sh did not build it" >&2; exit 2; }
  out=$(cd "$WORK" && timeout 1500 "$bin" 2>&1); local rc=$?
  echo "$out" | grep -E '^\[  (PASSED|FAILED|SKIPPED)  \]|^\[==========\] [0-9]+ tests? from .* ran' | grep -v 'listed below'
  n_run=$(echo "$out" | sed -n 's/^\[==========\] \([0-9]*\) tests\? from .* ran.*/\1/p' | tail -1); n_run=${n_run:-0}
  n_pass=$(echo "$out" | sed -n 's/^\[  PASSED  \] \([0-9]*\) tests\?\./\1/p' | tail -1); n_pass=${n_pass:-0}
  n_fail=$(echo "$out" | sed -n 's/^\[  FAILED  \] \([0-9]*\) tests\?, listed below.*/\1/p' | tail -1); n_fail=${n_fail:-0}
  n_skip=$(echo "$out" | sed -n 's/^\[  SKIPPED \] \([0-9]*\) tests\?, listed below.*/\1/p' | tail -1); n_skip=${n_skip:-0}
  [ "$rc" -ne 0 ] && [ "$n_fail" -eq 0 ] && n_fail=1     # crashed or timed out mid-run
  if [ "$n_run" -ne "$expect" ]; then
    echo "$1: ran $n_run tests, expected $expect" >&2
    n_fail=$(( n_fail + 1 ))
  fi
  passed=$(( passed + n_pass )); failed=$(( failed + n_fail )); skipped=$(( skipped + n_skip ))
}
run_suite zfile_test 14
run_suite gzindex_test 12
run_suite lsmt_test 73

# 2) a known-answer selftest of ours (normal flags, no sanitizers): LSMT layers and stacks, ZFile lz4+zstd,
# gzip index, tar extract_all, JSON config. It prints "PASS <check>" for each asserted value; EXPECTED is the
# number of checks it must report.
EXPECTED=36
BIN="$SRC/build/mayhem/obd_selftest"
[ -x "$BIN" ] || { echo "missing $BIN: mayhem/build.sh did not build it" >&2; exit 2; }
out=$("$BIN" 2>&1)
rc=$?
echo "$out" | grep -E '^(PASS|FAIL|DONE)'
sp=$(echo "$out" | grep -c '^PASS ')
sf=$(echo "$out" | grep -c '^FAIL ')
if [ "$rc" -ne 0 ] && [ "$sf" -eq 0 ]; then sf=1; fi
missing=$(( EXPECTED - sp - sf ))
[ "$missing" -gt 0 ] && sf=$(( sf + missing ))
passed=$(( passed + sp )); failed=$(( failed + sf ))
emit_ctrf "gtest+obd-selftest" "$passed" "$failed" "$skipped"
