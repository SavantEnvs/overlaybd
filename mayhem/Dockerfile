# syntax=docker/dockerfile:1.7
#
# Commit-image Dockerfile (SMALL form, PREFERRED) — builds ON TOP of the org C/C++ base
# image (ghcr.io/savantenvs/base). The base already provides debian + clang/llvm +
# libFuzzer/afl++ + the identities + the build-contract ENV, so this only adds the
# per-commit build (built on top of the prebuilt base, rather than building the toolchain in-image).
#
# Build (from the repo root):
#   DOCKER_BUILDKIT=1 docker build -f mayhem/Dockerfile \
#       --build-arg COMMIT=$(git rev-parse HEAD) \
#       [--build-arg SOURCE_DATE_EPOCH=$(date +%s)] \
#       -t mytag .

# The org base, pinned to a fixed DATE-tagged base (YYYYMMDD; shared by all integrations
# minted against it). Use the current dated tag; pin by digest in production: ...base@sha256:<digest>.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
# SOURCE_DATE_EPOCH stays an ARG (available to build.sh); do NOT bake it as an ENV — an
# empty value breaks clang ("must be a non-negative decimal integer") both here and for
# any in-image rebuild. build.sh unsets it when empty.
ARG SOURCE_DATE_EPOCH

# Sanitizer override: the base exports SANITIZER_FLAGS (ASan+UBSan, halting) as the default.
# To change it for a build (e.g. ASan-only, or add MSan): --build-arg SANITIZER_FLAGS="...".
# Declare it WITHOUT a default (no '='): an undefaulted ARG lets the base ENV flow through to
# build.sh when not passed, and an explicit --build-arg overrides it. (An empty default — `=` —
# would instead shadow the base ENV and silently wipe the sanitizers.)
ARG SANITIZER_FLAGS
# Coverage (optional, off by default): instrument the TEST build to measure how much of the project
# the suite exercises — --build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping".
# Empty by default (no effect on the normal oracle build); build.sh appends it to the test build only.
ARG COVERAGE_FLAGS=
# Build parallelism (optional). build.sh falls back to nproc when unset: --build-arg MAYHEM_JOBS=8
ARG MAYHEM_JOBS=

# Extra apt packages for the build (re-pinned to SOURCE_DATE_EPOCH first, for reproducibility).
USER root
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends \
        libcurl4-openssl-dev libaio-dev libzstd-dev rapidjson-dev libgtest-dev libgflags-dev \
 && rm -rf /var/lib/apt/lists/*

# PhotonLibOS (the userspace runtime overlaybd is built on), built once from pinned source into
# /opt/toolchains/deps/photon-35060ef (SPEC §6.2 item 19): the commit upstream's CMake/Findphoton.cmake
# pins. Static, uninstrumented, DWARF 3. Photon does not build with clang (-Werror on its own code), so
# it is built with gcc; the sanitized overlaybd code and the harnesses are built by mayhem/build.sh.
ARG PHOTON_COMMIT=35060ef95c3c61ed0fd5e4b6c03b9ebadba1c145
ARG PHOTON_SHA256=318af3fbc41d8b7923b58aff4dd7e8ee0f6e97618b74416be25361d592c8e624
RUN d=/opt/toolchains/deps/photon-35060ef && mkdir -p "$d/src" "$d/lib" /tmp/dep-build \
 && curl -fsSL -o /tmp/photon.tgz https://github.com/alibaba/PhotonLibOS/archive/${PHOTON_COMMIT}.tar.gz \
 && echo "${PHOTON_SHA256}  /tmp/photon.tgz" | sha256sum -c - \
 && tar -xzf /tmp/photon.tgz --strip-components=1 -C "$d/src" && cd /tmp/dep-build \
 && CC=gcc CXX=g++ cmake "$d/src" -G Ninja -DCMAKE_BUILD_TYPE=Release -DPHOTON_CXX_STANDARD=17 \
        -DCMAKE_C_FLAGS="-g -gdwarf-3 -fPIC" -DCMAKE_CXX_FLAGS="-g -gdwarf-3 -fPIC" \
        -DPHOTON_ENABLE_URING=OFF -DPHOTON_ENABLE_EXTFS=OFF -DPHOTON_BUILD_TESTING=OFF \
 && ninja photon_static \
 && cp output/libphoton_sole.a output/libeasy_weak.a output/libfstack_weak.a "$d/lib/" \
 && cp -rL "$d/src/include" "$d/include" \
 && cd / && rm -rf /tmp/dep-build /tmp/photon.tgz && chmod -R a+rX "$d"
# erofs-utils (liberofs.a), built once from pinned source into /opt/toolchains/deps/erofs-utils-eec6f7a
# (SPEC §6.2 item 19): the commit upstream's tar/erofs/CMakeLists.txt FetchContents, with the same configure
# flags. Uninstrumented, DWARF 3. The overlaybd glue (tar/erofs/*.cpp) is built by mayhem/build.sh.
ARG EROFS_COMMIT=eec6f7a2755dfccc8f655aa37cf6f26db9164e60
ARG EROFS_SHA256=4cccdb0932dd3c2ca0595451463e0819be8e14d99961c896f91f6f6a90082158
RUN d=/opt/toolchains/deps/erofs-utils-eec6f7a && mkdir -p "$d/src" \
 && curl -fsSL -o /tmp/erofs.tgz https://github.com/erofs/erofs-utils/archive/${EROFS_COMMIT}.tar.gz \
 && echo "${EROFS_SHA256}  /tmp/erofs.tgz" | sha256sum -c - \
 && tar -xzf /tmp/erofs.tgz --strip-components=1 -C "$d/src" && cd "$d/src" \
 && ./autogen.sh && CC=gcc CFLAGS="-g -gdwarf-3 -fPIC -O2" ./configure --disable-lz4 --disable-lzma \
        --without-libzstd --without-uuid --disable-multithreading \
 && make -j"$(nproc)" && rm -f /tmp/erofs.tgz && chmod -R a+rX "$d"
USER mayhem

# Source enters from the build CONTEXT (the CI checkout): the FULL repo (incl. .git
# history) is copied to /mayhem as `mayhem`; build.sh builds in place.
USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

# Anything a Dockerfile step materializes into the tree (downloaded fixtures, generated headers,
# vendored deps) MUST be committed or (re)created by build.sh: rlenv's patch grader runs
# `git clean -ffdX` before every graded build, so a gitignored, untracked file is gone by then and
# every honest patch scores zero (SPEC §6.2 item 16; verify-repo.sh checks it).
#
# OPTIONAL compile-cache pre-fill (SPEC §6.2 item 18). Bases minted with /opt/mayhem/ccache/prefill
# run the build under rlenv's pinned ccache, so the patch grader's first (otherwise cold) rebuild is
# warm — this is what keeps large C/C++ targets inside the build time limit. Older bases fall back to
# the plain build; a missing or stale pre-fill only costs a cold cache. Never enable ccache in
# build.sh or via ENV/PATH, and keep the compiler resolving by name (CC=clang) or nothing is cached.
RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

# Run the project's functional tests at build time IF the repo ships them (mayhem/test.sh is
# optional — omit it only when the repo has no tests meaningful for RL). A failing suite fails the
# image build, so the commit image is guaranteed to build AND pass its own tests.
RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh — repo ships no functional tests"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
