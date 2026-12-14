# syntax=docker/dockerfile:1.7
# Commit image for nasa/fprime: fuzz harnesses for the F Prime components that parse uplinked bytes
# and uplinked files, plus upstream's own unit-test suites (every CTest-registered one) as the functional oracle.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

# F Prime's CMake runs the FPP autocoder (fpp-* tools, which need a JRE) and fprime-version-check
# at every configure, so they are installed at image-build time, pinned to upstream's
# requirements.txt versions, into a fixed $HOME-independent venv (air-gapped re-runs need them).
USER root
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends python3-venv python3-pip \
 && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/toolchains/python/fprime-venv \
 && /opt/toolchains/python/fprime-venv/bin/pip install --no-cache-dir \
      fprime-fpp==4.0.0a2 fprime-jre==25.0.4.1.1 fprime-tools==4.4.1a1 \
 && chmod -R a+rX /opt/toolchains/python
ENV PATH=/opt/toolchains/python/fprime-venv/bin:$PATH

# googletest is an upstream git submodule (pinned commit below). CI checks it out; build.sh falls back
# to this cached copy when the submodule is not populated (e.g. a checkout without submodules).
ARG GTEST_REV=58d77fa8070e8cec2dc1ed015d66b454c8d78850
ARG GTEST_SHA256=c6ab3b6b33f51ef7465921f8f8c10c15d7cbc510761a15a18ad85babf6d73278
RUN d=/opt/toolchains/deps/googletest-${GTEST_REV} && mkdir -p "$d/src" \
 && curl -fsSL -o /tmp/gt.tgz https://github.com/google/googletest/archive/${GTEST_REV}.tar.gz \
 && echo "${GTEST_SHA256}  /tmp/gt.tgz" | sha256sum -c - \
 && tar -xzf /tmp/gt.tgz --strip-components=1 -C "$d/src" && rm /tmp/gt.tgz \
 && ln -s "$d" /opt/toolchains/deps/googletest && chmod -R a+rX "$d"

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
