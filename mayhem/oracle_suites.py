#!/usr/bin/env python3
"""List the upstream test suites the oracle builds and runs: every test upstream registers with CTest
(register_fprime_ut and the Os/Drv/Utils add_test calls; `fprime-util check --all` runs the same set),
minus EXCLUDED below, each with the reason the code gives.

usage: oracle_suites.py <build-dir> targets   -> one target name per line (for build.sh)
       oracle_suites.py <build-dir> runs      -> "<name>\t<working dir>\t<command...>" (for test.sh)
`ctest --show-only` only reads the configured tree; it never compiles.
"""
import json
import subprocess
import sys

EXCLUDED = {
    # Svc/LinuxTimer/test/ut/LinuxTimerTester.cpp:124 captures `limit` in a lambda that does not need
    # it; clang (the image's only compiler) rejects that under upstream's -Werror
    # (-Wunused-lambda-capture), GCC (upstream CI) does not warn. LinuxTimer reads no input.
    "Svc_LinuxTimer_ut_exe": "does not compile under clang -Werror (-Wunused-lambda-capture)",
    # Svc/Ccsds/TestUtils/test/ut/main.cpp is `int main() { return 0; }`: it registers no test (TestUtils
    # is a helper library the other Ccsds suites link), so there is nothing to assert.
    "Svc_Ccsds_TestUtils_ut_exe": "an empty main(), no tests",
}


def main() -> int:
    build, mode = sys.argv[1], sys.argv[2]
    out = subprocess.run(
        ["ctest", "--show-only=json-v1"], cwd=build, check=True, capture_output=True, text=True
    ).stdout
    tests = json.loads(out)["tests"]
    if not tests:
        sys.exit("ctest registered no tests")
    for t in tests:
        name = t["name"]
        if name in EXCLUDED:
            continue
        if mode == "targets":
            print(name)
            continue
        props = {p["name"]: p["value"] for p in t.get("properties", [])}
        cmd = t.get("command") or [f"{build}/bin/Linux/{name}"]
        print("\t".join([name, props.get("WORKING_DIRECTORY", build), *cmd]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
