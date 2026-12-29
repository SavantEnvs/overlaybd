#!/usr/bin/env bash
#
# mayhem/build.sh — builds the overlaybd format libraries (LSMT, ZFile, tar, gzindex) with the
# sanitizer flags, links each fuzz harness (libFuzzer + standalone), and builds the known-answer
# selftest (mayhem/test.sh) with normal flags.
#
# Upstream's own build (CMake: photon, e2fsprogs, tcmu, ublk, ...) is not used: it fetches several git
# repos and builds device/network code the harnesses never reach. The format libraries only need
# photon, which the Dockerfile builds once into /opt/toolchains/deps/photon-<ver>/.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
PHOTON=/opt/toolchains/deps/photon-35060ef
EROFS=/opt/toolchains/deps/erofs-utils-eec6f7a/src   # built in the Dockerfile (liberofs.a + config.h)
OB="$SRC/src/overlaybd"
OUT="$SRC/build/mayhem"      # `build` is gitignored upstream
mkdir -p "$OUT"

PHOTON_LIBS="$PHOTON/lib/libphoton_sole.a $PHOTON/lib/libeasy_weak.a $PHOTON/lib/libfstack_weak.a"
EROFS_LIB="$EROFS/lib/.libs/liberofs.a"
SYS_LIBS="-lzstd -lssl -lcrypto -lcurl -lz -laio -lpthread -ldl"
INC="-I$PHOTON/include -I$OB -I$SRC/src -I$SRC/mayhem/harnesses -DOVERLAYBD_VER=overlaybd/0.0.0-undefined -DRAPIDJSON_HAS_STDSTRING=1"
CXXSTD="-std=gnu++17 -fpic -msse4.2 -mcrc32"

# upstream index.cpp wraps the AVX-512 kernels in `#pragma clang attribute push`, which clang rejects
# inside a struct body. Compile a copy where the pragma becomes a per-function target attribute
# (same code, same runtime CPU dispatch). The copy is identical when upstream has no such pragma.
mkdir -p "$OUT/gen"
sed -e '/^#pragma clang attribute push/d;/^#pragma clang attribute pop/d' \
    -e '/struct Avx512InnerSearch/,/^};/ s/^    static typename/    __attribute__((target("avx512f"))) static typename/' \
    "$OB/lsmt/index.cpp" > "$OUT/gen/index.cpp"

# upstream zfile.cpp does arithmetic on `const void *buf` (a GNU extension that clang rejects in C++).
# Compile a copy that casts to `const char *` first; identical when upstream has no such expression.
sed -e 's/copy(ctx, buf+i,/copy(ctx, (const char *)buf+i,/' "$OB/zfile/zfile.cpp" > "$OUT/gen/zfile.cpp"

# build_lib <dir> <cflags...>: compile the library sources into <dir>/libobd.a
build_lib() {
  local dir="$1"; shift
  mkdir -p "$dir"
  local cxxsrcs=("$OB"/lsmt/file.cpp "$OUT/gen/index.cpp" "$OUT/gen/zfile.cpp" "$OB"/zfile/compressor.cpp
                 "$OB"/zfile/crc32/crc32c.cpp "$OB"/tar/header.cpp "$OB"/tar/libtar.cpp
                 "$OB"/tar/tar_file.cpp "$OB"/tar/whiteout.cpp "$OB"/gzindex/gzfile.cpp
                 "$OB"/gzindex/gzip_index_create.cpp)
  local s
  for s in "${cxxsrcs[@]}"; do
    # same basename in different dirs would collide; prefix with the parent dir
    # tar/header.cpp stores an off_t into the misaligned header.devmajor field of every regular file
    # (header.cpp:187), so `alignment` fires on any valid tar; relaxed on this file alone (benign on x86)
    local extra=""
    [ "$(basename "$s")" = header.cpp ] && extra="-fno-sanitize=alignment"
    echo "$CXX $CXXSTD $INC -I$OB/lsmt -I$OB/zfile -I$OB/tar -I$OB/gzindex $* $extra -c $s -o $dir/$(basename "$(dirname "$s")")_$(basename "$s").o"
  done > "$dir/cmds"
  # overlaybd's EROFS glue; compiled against erofs-utils' headers and config like upstream's CMake does
  # erofs_common.cpp:217 computes `extra_buf + offset - start`: the intermediate pointer leaves the
  # 512-byte array on every unaligned write, though the result is in bounds; `array-bounds` is relaxed on
  # that file alone.
  for s in "$OB"/tar/erofs/*.cpp; do
    local extra=""
    [ "$(basename "$s")" = erofs_common.cpp ] && extra="-fno-sanitize=array-bounds"
    echo "$CXX $CXXSTD $INC -I$OB/lsmt -I$OB/tar -I$EROFS/include -include $EROFS/config.h $* $extra -c $s -o $dir/erofs_$(basename "$s").o" >> "$dir/cmds"
  done
  # bundled lz4 adds 0 to a NULL dictionary pointer (benign; pointer-overflow only), relaxed on this file alone
  echo "$CC -fpic -O1 $* -fno-sanitize=pointer-overflow -c $OB/zfile/lz4/lz4.c -o $dir/lz4_lz4.o" >> "$dir/cmds"
  xargs -P "$MAYHEM_JOBS" -I{} bash -c '{}' < "$dir/cmds"
  rm -f "$dir/libobd.a"
  ar rcs "$dir/libobd.a" "$dir"/*.o
}

# 1) sanitized project library for the fuzz harnesses. -fsanitize=fuzzer-no-link adds SanCov to the
# fuzzed code (without it only the harness is instrumented: ~30 edges). The standalone reproducers
# link no libFuzzer runtime, so they get a second copy without it.
build_lib "$OUT/san" $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link
build_lib "$OUT/san_std" $SANITIZER_FLAGS $DEBUG_FLAGS -O1

# 2) lsan_off hook + standalone driver object
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

for h in fuzz_lsmt_ro fuzz_warpfile fuzz_zfile fuzz_untar_meta fuzz_gzfile fuzz_lsmt_stack fuzz_image_config fuzz_erofs_tar; do
  $CXX $CXXSTD $INC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $LIB_FUZZING_ENGINE \
      "$SRC/mayhem/harnesses/$h.cpp" "$OUT/san/libobd.a" "$OUT/lsan_off.o" $EROFS_LIB $PHOTON_LIBS $SYS_LIBS \
      -o "$SRC/$h"
  $CXX $CXXSTD $INC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 \
      "$SRC/mayhem/harnesses/$h.cpp" "$OUT/standalone_main.o" "$OUT/san_std/libobd.a" "$OUT/lsan_off.o" \
      $EROFS_LIB $PHOTON_LIBS $SYS_LIBS -o "$SRC/$h-standalone"
done

# 3) the selftest, with the project's normal flags (no sanitizers), for mayhem/test.sh
build_lib "$OUT/plain" -O2 $COVERAGE_FLAGS
$CXX $CXXSTD $INC -O2 $COVERAGE_FLAGS "$SRC/mayhem/harnesses/obd_selftest.cpp" "$OUT/plain/libobd.a" \
    $EROFS_LIB $PHOTON_LIBS $SYS_LIBS -o "$OUT/obd_selftest"

# 4) upstream's own gtest suites (mayhem/test.sh runs them), built the way upstream builds them: g++ with
# its normal flags (-O2, no sanitizers) against unpatched upstream sources. Upstream's CMake is not used
# (see the top), so the library objects are compiled here and linked per suite. Not built: the extfs-backed
# parts of the tar suite -- see mayhem/test.sh.
TB="$OUT/upstream-tests"
mkdir -p "$TB"
TFL="-std=gnu++17 -fpic -O2 -g -msse4.2 -mcrc32 -Wno-deprecated-declarations -Wno-pointer-arith $COVERAGE_FLAGS"
TINC="$INC -I$OB/lsmt -I$OB/zfile -I$OB/tar -I$OB/gzindex"
TSYS="-lgtest -lgflags -lzstd -lssl -lcrypto -lcurl -lz -laio -lpthread -ldl"
tsrcs=("$OB"/lsmt/file.cpp "$OB"/lsmt/index.cpp "$OB"/zfile/zfile.cpp "$OB"/zfile/compressor.cpp
       "$OB"/zfile/crc32/crc32c.cpp "$OB"/gzip/gz.cpp "$OB"/gzip_cache/cached_fs.cpp
       "$OB"/gzindex/gzfile.cpp "$OB"/gzindex/gzip_index_create.cpp "$OB"/tar/header.cpp "$OB"/tar/libtar.cpp
       "$OB"/tar/tar_file.cpp "$OB"/tar/whiteout.cpp "$SRC"/src/tools/sha256file.cpp
       "$OB"/lsmt/test/test.cpp "$OB"/lsmt/test/inner_search_test.cpp "$OB"/gzindex/test/test.cpp
       "$OB"/zfile/test/test.cpp "$OB"/tar/test/test.cpp)
for s in "${tsrcs[@]}"; do
  echo "g++ $TFL $TINC -c $s -o $TB/$(echo "${s#$SRC/src/}" | tr / _).o"
done | xargs -P "$MAYHEM_JOBS" -I{} bash -c '{}'
gcc -fpic -O2 -g -c "$OB/zfile/lz4/lz4.c" -o "$TB/lz4.o"

# the lsmt suite #includes lsmt/file.cpp and index.cpp, the zfile suite zfile.cpp and compressor.cpp, the tar suite #includes tar_file.cpp
LSMT="$TB/overlaybd_lsmt_file.cpp.o $TB/overlaybd_lsmt_index.cpp.o"
COMMON="$TB/overlaybd_zfile_crc32_crc32c.cpp.o $TB/lz4.o
        $TB/overlaybd_gzip_gz.cpp.o $TB/overlaybd_gzip_cache_cached_fs.cpp.o $TB/overlaybd_gzindex_gzfile.cpp.o
        $TB/overlaybd_gzindex_gzip_index_create.cpp.o $TB/tools_sha256file.cpp.o"
ZF="$TB/overlaybd_zfile_zfile.cpp.o $TB/overlaybd_zfile_compressor.cpp.o"
g++ $TB/overlaybd_lsmt_test_test.cpp.o $TB/overlaybd_lsmt_test_inner_search_test.cpp.o $COMMON $ZF \
    $PHOTON_LIBS $TSYS -lgtest_main -o "$OUT/lsmt_test"
g++ $TB/overlaybd_zfile_test_test.cpp.o $LSMT $COMMON $PHOTON_LIBS $TSYS -lgtest_main -o "$OUT/zfile_test"
g++ $TB/overlaybd_gzindex_test_test.cpp.o $LSMT $COMMON $ZF $PHOTON_LIBS $TSYS -lgtest_main -o "$OUT/gzindex_test"
