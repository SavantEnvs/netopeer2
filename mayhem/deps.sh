#!/usr/bin/env bash
# Builds netopeer2's CESNET dependencies once, at image-build time, from pinned tags into static,
# uninstrumented prefixes under /opt/toolchains/deps (SPEC 6.2 item 19). Versions satisfy the
# *_DEP_SOVERSION pins in the root CMakeLists.txt. Run as root.
set -euxo pipefail
export CC=clang CXX=clang++
unset SOURCE_DATE_EPOCH
F="-O1 -g -gdwarf-3 -fPIC"
D=/opt/toolchains/deps
b() {
    local n=$1 v=$2 url=$3 sha=$4; shift 4
    local d=$D/$n-$v
    mkdir -p "$d" /tmp/b-$n
    git clone -q --depth 1 --branch "v$v" "$url" "$d/src"
    [ "$(git -C "$d/src" rev-parse HEAD)" = "$sha" ]
    cmake -S "$d/src" -B /tmp/b-$n -DCMAKE_INSTALL_PREFIX="$d" -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_FLAGS="$F" -DBUILD_SHARED_LIBS=OFF -DENABLE_TESTS=OFF -DENABLE_BUILD_TESTS=OFF \
        -DCMAKE_PREFIX_PATH="$D/libyang-6.5.2;$D/libnetconf2-4.8.2" "$@"
    cmake --build /tmp/b-$n -j"$(nproc)"
    cmake --install /tmp/b-$n
    rm -rf /tmp/b-$n
}
b libyang 6.5.2 https://github.com/CESNET/libyang e92f68f894ad8d2dcc5e8a2cf16490178ddd17cf \
    -DENABLE_TOOLS=OFF -DENABLE_STATIC=ON
b libnetconf2 4.8.2 https://github.com/CESNET/libnetconf2 7deb02c15eb34c81ae290b44cffd2bc3cbe75b06 \
    -DENABLE_PAM=OFF -DENABLE_EXAMPLES=OFF
b sysrepo 5.5.2 https://github.com/sysrepo/sysrepo d7965f40f76422cd6cca25aa4b5a2e665d713281 \
    -DENABLE_EXAMPLES=OFF -DREPO_PATH=/tmp/sysrepo-default
# A second libyang with SanCov (-fsanitize=fuzzer-no-link) for the fuzz binaries only, so the parser the
# CLI-config and RPC targets exercise counts in the coverage. The plain one above stays for the upstream
# test suite, which links no coverage runtime.
cmake -S "$D/libyang-6.5.2/src" -B /tmp/b-libyang-cov -DCMAKE_INSTALL_PREFIX="$D/libyang-6.5.2-cov" \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="$F -fsanitize=fuzzer-no-link" -DBUILD_SHARED_LIBS=OFF \
    -DENABLE_TESTS=OFF -DENABLE_BUILD_TESTS=OFF -DENABLE_TOOLS=OFF -DENABLE_STATIC=ON
cmake --build /tmp/b-libyang-cov -j"$(nproc)"
cmake --install /tmp/b-libyang-cov
rm -rf /tmp/b-libyang-cov
