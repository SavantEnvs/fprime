#!/usr/bin/env bash
# mayhem/build.sh — build the F Prime fuzz harnesses (sanitized) and the oracle unit tests (normal flags).
#
# F Prime builds through CMake + the FPP autocoder (fpp-* tools from the image's pinned venv). Each
# harness drives one component through its autocoded <Comp>TesterBase, which F Prime only generates
# for the component's unit-test target, so the fuzz build is a BUILD_TESTING build whose project
# sources are compiled with $SANITIZER_FLAGS + SanCov; mayhem/link_harness.py then compiles each
# harness with that target's flags and links it against the same objects and libraries.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

# googletest is a git submodule (needed by every BUILD_TESTING build). Use the image's cached copy
# of the pinned submodule commit when the checkout did not populate it.
if [ ! -f googletest/CMakeLists.txt ]; then
  mkdir -p googletest
  cp -r /opt/toolchains/deps/googletest/src/. googletest/
fi

# Unit-test targets whose objects/TesterBase the harnesses link against.
FUZZ_UT_TARGETS=(Svc_CmdSequencer_ut_exe Svc_PrmDb_ut_exe Svc_FprimeDeframer_ut_exe Svc_FpySequencer_ut_exe Svc_FileUplink_ut_exe
  Svc_Ccsds_TcDeframer_ut_exe Svc_Ccsds_SpacePacketDeframer_ut_exe Svc_Ccsds_AosDeframer_ut_exe Svc_FrameAccumulator_ut_exe
  Svc_Ccsds_CfdpManager_ut_exe Svc_CmdDispatcher_ut_exe Svc_GenericHub_ut_exe Svc_DpCatalog_ut_exe)

# 1) Sanitized, SanCov-instrumented build (build dirs build-fprime-* are gitignored upstream).
FUZZ_FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
cmake -S . -B build-fprime-fuzz -G Ninja \
  -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Debug \
  -DENABLE_SANITIZER_ADDRESS=OFF -DENABLE_SANITIZER_LEAK=OFF -DENABLE_SANITIZER_UNDEFINED_BEHAVIOR=OFF \
  -DFPRIME_ENABLE_UT_COVERAGE=OFF -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  -DCMAKE_C_FLAGS="$FUZZ_FLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS" \
  -DCMAKE_C_FLAGS_DEBUG="$DEBUG_FLAGS" -DCMAKE_CXX_FLAGS_DEBUG="$DEBUG_FLAGS"
cmake --build build-fprime-fuzz -j"$MAYHEM_JOBS" --target "${FUZZ_UT_TARGETS[@]}"

# 2) Harnesses: libFuzzer binary + standalone reproducer, both with the LSan-off hook.
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o build-fprime-fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build-fprime-fuzz/standalone_main.o
link() {  # <ut-target> <harness source> <output name> [extra cxxflags...]
  local ut="$1" src="$2" out="$3"; shift 3
  python3 mayhem/link_harness.py build-fprime-fuzz "$ut" "$src" "$SRC/$out" \
    "$LIB_FUZZING_ENGINE $SRC/build-fprime-fuzz/lsan_off.o" -- "$@"
  python3 mayhem/link_harness.py build-fprime-fuzz "$ut" "$src" "$SRC/$out-standalone" \
    "$SRC/build-fprime-fuzz/standalone_main.o $SRC/build-fprime-fuzz/lsan_off.o" -- "$@"
}
link Svc_CmdSequencer_ut_exe mayhem/harnesses/fuzz_cmdsequencer.cpp fuzz_cmdsequencer_fprime
link Svc_CmdSequencer_ut_exe mayhem/harnesses/fuzz_cmdsequencer.cpp fuzz_cmdsequencer_ampcs -DFUZZ_AMPCS
link Svc_PrmDb_ut_exe mayhem/harnesses/fuzz_prmdb.cpp fuzz_prmdb
link Svc_FprimeDeframer_ut_exe mayhem/harnesses/fuzz_fprimedeframer.cpp fuzz_fprimedeframer
link Svc_FpySequencer_ut_exe mayhem/harnesses/fuzz_fpysequencer.cpp fuzz_fpysequencer
link Svc_FileUplink_ut_exe mayhem/harnesses/fuzz_fileuplink.cpp fuzz_fileuplink
link Svc_Ccsds_TcDeframer_ut_exe mayhem/harnesses/fuzz_tcdeframer.cpp fuzz_tcdeframer
link Svc_Ccsds_SpacePacketDeframer_ut_exe mayhem/harnesses/fuzz_spacepacketdeframer.cpp fuzz_spacepacketdeframer
link Svc_Ccsds_AosDeframer_ut_exe mayhem/harnesses/fuzz_aosdeframer.cpp fuzz_aosdeframer
link Svc_FrameAccumulator_ut_exe mayhem/harnesses/fuzz_frameaccumulator.cpp fuzz_frameaccumulator
link Svc_Ccsds_CfdpManager_ut_exe mayhem/harnesses/fuzz_cfdpmanager.cpp fuzz_cfdpmanager
link Svc_CmdDispatcher_ut_exe mayhem/harnesses/fuzz_cmddispatcher.cpp fuzz_cmddispatcher
link Svc_GenericHub_ut_exe mayhem/harnesses/fuzz_generichub.cpp fuzz_generichub
link Svc_DpCatalog_ut_exe mayhem/harnesses/fuzz_dpcatalog.cpp fuzz_dpcatalog

# 3) Oracle: upstream's own unit tests, normal flags, no sanitizers
#    (Debug, as upstream builds its UTs: a Release build trips -Werror in STest under NDEBUG).
cmake -S . -B build-fprime-test -G Ninja \
  -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Debug \
  -DENABLE_SANITIZER_ADDRESS=OFF -DENABLE_SANITIZER_LEAK=OFF -DENABLE_SANITIZER_UNDEFINED_BEHAVIOR=OFF \
  -DFPRIME_ENABLE_UT_COVERAGE=OFF \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
# Every test upstream registers with CTest (what `fprime-util check --all` builds and runs), minus the
# exclusions mayhem/oracle_suites.py lists with their reasons; test.sh runs the same list.
mapfile -t TEST_UT_TARGETS < <(python3 mayhem/oracle_suites.py build-fprime-test targets)
[ "${#TEST_UT_TARGETS[@]}" -gt 0 ]
cmake --build build-fprime-test -j"$MAYHEM_JOBS" --target "${TEST_UT_TARGETS[@]}"
