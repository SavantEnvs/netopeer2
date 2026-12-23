#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# SanCov instrumentation of the project code for libFuzzer (the base's SANITIZER_FLAGS has none)
COV="-fsanitize=fuzzer-no-link"

D=/opt/toolchains/deps
PREFIXES="$D/libyang-6.5.2;$D/libnetconf2-4.8.2;$D/sysrepo-5.5.2"
SYSREPOCTL="$D/sysrepo-5.5.2/bin/sysrepoctl"
SYSREPOCFG="$D/sysrepo-5.5.2/bin/sysrepocfg"

# 1) The project with sanitizers + DWARF 3: server objects + libnetopeer2.a (in-process server entry
#    np2_server(), np2_sr_setup()) and the CLI's generated headers. RelWithDebug adds no flags of its own,
#    so asserts stay on (no NDEBUG) and -gdwarf-3 is the only debug info option.
cmake -S . -B mayhem/build/fuzz -DCMAKE_BUILD_TYPE=RelWithDebug \
    -DCMAKE_C_FLAGS="-O1 $SANITIZER_FLAGS $COV $DEBUG_FLAGS" \
    -DCMAKE_PREFIX_PATH="$PREFIXES" -DBUILD_SHARED_LIBS=OFF \
    -DENABLE_TESTS=OFF -DSYSREPO_SETUP=OFF -DBUILD_SERVER=OFF -DBUILD_CLI=ON \
    -DBUILD_NETOPEER2_LIB=ON -DNETOPEER2_LIB_SERVER=ON -DNETOPEER2_LIB_TESTS=OFF \
    -DSYSREPOCTL_EXECUTABLE="$SYSREPOCTL" -DSYSREPOCFG_EXECUTABLE="$SYSREPOCFG"
cmake --build mayhem/build/fuzz -j"$MAYHEM_JOBS" --target netopeer2

B="$SRC/mayhem/build/fuzz"
COMPAT_O=$(find "$B" -name 'compat.c.o' | head -1)
LIBS="$B/lib/libnetopeer2.a $COMPAT_O $D/sysrepo-5.5.2/lib/libsysrepo.a $D/libnetconf2-4.8.2/lib/libnetconf2.a
      $D/libyang-6.5.2-cov/lib/libyang.a -lssh -lssl -lcrypto -lcurl -lpcre2-8 -lcrypt -lpthread -lrt -ldl -lm"
INC="-I$B/lib/include -I$B/cli -I$B/compat -I$B -I$SRC/compat -I$SRC/src -I$SRC/cli
     -I$D/sysrepo-5.5.2/include -I$D/libnetconf2-4.8.2/include -I$D/libyang-6.5.2-cov/include"

# the CLI sources (everything but main.c), sanitized
mkdir -p "$B/cli-obj"
for f in commands completion configuration; do
    $CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS -O1 $INC -c "$SRC/cli/$f.c" -o "$B/cli-obj/$f.o"
done
for f in linenoise utf8; do
    $CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS -O1 $INC -c "$SRC/cli/linenoise/$f.c" -o "$B/cli-obj/$f.o"
done
CLI_OBJ="$B/cli-obj/commands.o $B/cli-obj/completion.o $B/cli-obj/configuration.o $B/cli-obj/linenoise.o $B/cli-obj/utf8.o"

# 2) leak detection off at build time, then each harness twice: libFuzzer and standalone reproducer
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

build_harness() { # name source extra-cflags objs...
    local name=$1 src=$2 extra=$3; shift 3
    $CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS -O1 $INC $extra $LIB_FUZZING_ENGINE "$SRC/mayhem/$src" "$@" \
        "$B/lsan_off.o" $LIBS -o "$SRC/$name"
    $CC $SANITIZER_FLAGS $COV $DEBUG_FLAGS -O1 $INC $extra "$SRC/mayhem/$src" "$B/standalone_main.o" "$@" \
        "$B/lsan_off.o" $LIBS -o "$SRC/$name-standalone"
}
build_harness fuzz_rpc fuzz_rpc.c ""
build_harness fuzz_cli_cmd fuzz_cli_cmd.c "" $CLI_OBJ
build_harness fuzz_cli_config fuzz_cli_config.c "" $CLI_OBJ
build_harness fuzz_cli_history fuzz_cli_config.c "-DFUZZ_CLI_HISTORY" $CLI_OBJ

# 3) The upstream test suite, normal flags (no sanitizers), run by mayhem/test.sh
cmake -S . -B mayhem/build/tests -DCMAKE_BUILD_TYPE=Debug -DCMAKE_PREFIX_PATH="$PREFIXES" -DBUILD_SHARED_LIBS=OFF \
    -DENABLE_TESTS=ON -DENABLE_VALGRIND_TESTS=OFF -DSYSREPO_SETUP=OFF -DBUILD_CLI=OFF \
    -DSYSREPOCTL_EXECUTABLE="$SYSREPOCTL" -DSYSREPOCFG_EXECUTABLE="$SYSREPOCFG"
cmake --build mayhem/build/tests -j"$MAYHEM_JOBS"
