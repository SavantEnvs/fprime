#!/usr/bin/env python3
"""Compile and link one fuzz harness against an F Prime unit-test build (mayhem/ layer).

F Prime's CMake generates each component's <Comp>TesterBase (port wiring and command senders) only
for its unit-test target. This reuses that target's exact compile flags (compile_commands.json) and
its link inputs (build.ninja): the component objects, TesterBase/GTestBase and every module library,
minus upstream's own test sources (test/ut/*) and gtest_main, plus the harness and a fuzzer main.

usage: link_harness.py <build-dir> <ut-target> <harness.cpp> <out> <main-flags-or-objects> [-- extra cxxflags]
"""
import json
import os
import re
import shlex
import subprocess
import sys


def main() -> int:
    argv = sys.argv[1:]
    extra = []
    if "--" in argv:
        i = argv.index("--")
        argv, extra = argv[:i], argv[i + 1:]
    build, target, harness, out, main_spec = argv
    build = os.path.abspath(build)
    with open(os.path.join(build, "compile_commands.json")) as f:
        cmds = json.load(f)
    entry = None
    for c in cmds:
        if f"/{target}.dir/" in c.get("output", c["command"]) and c["file"].endswith("TesterBase.cpp"):
            entry = c
            break
    if entry is None:
        print(f"no TesterBase compile entry for {target}", file=sys.stderr)
        return 1
    args = shlex.split(entry["command"])
    flags = []
    skip = False
    for a in args[1:]:
        if skip:
            skip = False
            continue
        if a in ("-o", "-c"):
            skip = True
            continue
        if a.endswith("TesterBase.cpp"):
            continue
        flags.append(a)
    obj = out + ".harness.o"
    here = os.path.dirname(os.path.abspath(harness))
    cxx = os.environ.get("CXX", "clang++")
    compile_cmd = [cxx] + flags + ["-I", here] + extra + ["-c", os.path.abspath(harness), "-o", obj]
    subprocess.run(compile_cmd, cwd=entry["directory"], check=True)

    with open(os.path.join(build, "build.ninja")) as f:
        text = f.read()
    m = re.search(r"^build bin/[^/]+/" + re.escape(target) + r": \S+ (.*)$", text, re.M)
    if not m:
        print(f"no link edge for {target}", file=sys.stderr)
        return 1
    line = m.group(1)
    explicit, _, rest = line.partition(" | ")
    implicit = rest.split(" || ")[0]
    objs = [o for o in explicit.split() if "/test/ut/" not in o and "TesterHelpers" not in o]
    libs = [l for l in implicit.split() if "gtest_main" not in l and "gmock_main" not in l]
    objs = [os.path.join(build, o) for o in objs]
    libs = [os.path.join(build, l) for l in libs]
    link_cmd = (
        [cxx] + [f for f in flags if f.startswith("-f") or f.startswith("-g") or f.startswith("-O")]
        + [obj] + objs + shlex.split(main_spec)
        + ["-Wl,--start-group"] + libs + ["-Wl,--end-group", "-lpthread", "-o", out]
    )
    subprocess.run(link_cmd, cwd=build, check=True)
    os.unlink(obj)
    return 0


if __name__ == "__main__":
    sys.exit(main())
