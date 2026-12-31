#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# The module and test-case lists of the CI matrix, sourced by tools/ci/local-matrix.sh, tools/ci/docker-jvm.sh and every
# step of .github/workflows/build.yml that runs Gradle tests or the interop runner: the local gate and GitHub Actions
# cannot drift apart in what they test (review I2). Usage: . tools/ci/matrix.sh  (defines variables, runs nothing)
# shellcheck disable=SC2034   # every variable is used by the scripts that source this file

# Every library module with a JVM test suite (kuicksilver-bench is the allocation gate, run on its own).
KSL_MODULES="kuicksilver-native kuicksilver-tls kuicksilver-ktor-network kuicksilver-quic kuicksilver-testing kuicksilver-testkit kuicksilver-interop kuicksilver-http3 kuicksilver-http2 kuicksilver-ktor-client kuicksilver-ktor-server"
# Modules whose Kotlin/Native tests run on macosArm64 (kuicksilver-interop's native code is the Linux interop executable).
KSL_APPLE_MODULES="kuicksilver-native kuicksilver-tls kuicksilver-ktor-network kuicksilver-quic kuicksilver-testing kuicksilver-testkit kuicksilver-http3 kuicksilver-http2 kuicksilver-ktor-client kuicksilver-ktor-server"
# Modules whose test executables are linked for Linux, iOS simulator and mingw and run outside Gradle (test.kexe / test.exe).
KSL_LINK_MODULES="$KSL_APPLE_MODULES"   # every module with Kotlin/Native targets is linked and its tests run on Linux, Windows and the iOS simulator

ksl_tasks() { # <task> <modules...> -> ":m1:task :m2:task ..."
  local t="$1" m out=""; shift
  for m in "$@"; do out="$out :$m:$t"; done
  printf '%s\n' "${out# }"
}
# shellcheck disable=SC2086
KSL_JVM_TESTS=$(ksl_tasks jvmTest $KSL_MODULES)
# shellcheck disable=SC2086
KSL_MACOS_TESTS=$(ksl_tasks macosArm64Test $KSL_APPLE_MODULES)
KSL_IOS_SIM_TESTS=$(ksl_tasks iosSimulatorArm64Test $KSL_APPLE_MODULES)
# the one class the line above leaves out: the simulator against a peer on the host, which the task starts and stops
KSL_IOS_HOST_INTEROP=":kuicksilver-ktor-client:iosSimulatorArm64HostInteropTest"
KSL_IOS_COMPILE=$(ksl_tasks compileKotlinIosArm64 $KSL_APPLE_MODULES)
KSL_CHECKS="checkSpdxHeaders checkLayerDependencies checkKotlinAbi"
KSL_ARCH_CHECKS="checkQuicArchitecture checkHttp3Architecture checkHttp2Architecture"
KSL_FUZZ_ARGS=(:kuicksilver-quic:jvmTest --tests "io.kuicksilver.quic.fuzz.*" :kuicksilver-http3:jvmTest --tests "io.kuicksilver.http3.fuzz.*" :kuicksilver-http2:jvmTest --tests "io.kuicksilver.http2.fuzz.*" :kuicksilver-ktor-network:jvmTest --tests "io.kuicksilver.ktor.network.fuzz.*" :kuicksilver-ktor-client:jvmTest --tests "io.kuicksilver.ktor.client.fuzz.*")
KSL_SIM_ARGS=(:kuicksilver-testing:jvmTest -Pkuicksilver.sim.runs=200 --tests "io.kuicksilver.testing.MonteCarloTest")

# Runtime image for the linuxArm64 test.kexe: the K/N arm64 sysroot needs glibc 2.25 > manylinux2014.
KSL_UBUNTU_IMAGE="ubuntu:24.04@sha256:534baea6a22c03a63003dbc8dbe78fe34bc0d7e595d9a9dc9834884ff530eb55"
# The JVM image of the Docker JVM steps (tools/ci/docker-jvm.sh, tools/interop/icmp-linux-check.sh): the JDK of
# gradle/toolchains.toml [jvm], by digest (tools/check/pins.sh checks both).
KSL_TEMURIN_IMAGE="eclipse-temurin:21@sha256:3e3c176ffed168beb42c607be9bc1639b466cf00261a0fb04425562c9d0c5c2b"

# QUIC Interop Runner: the full case list for the JVM image, the subset for the Kotlin/Native image, the peers.
KSL_INTEROP_CASES="handshake,transfer,resumption,zerortt,longrtt,chacha20,multiplexing,retry,keyupdate,blackhole,ecn,amplificationlimit,handshakeloss,transferloss,handshakecorruption,transfercorruption,ipv6,v2,rebind-port,rebind-addr,http3"
KSL_INTEROP_NATIVE_CASES="handshake,transfer,resumption,zerortt,retry,keyupdate,ecn,rebind-port,http3"
KSL_INTEROP_PEERS="quic-go ngtcp2 quiche picoquic quinn msquic"
# The wide scope (run-local.sh --wide; interop_scope of build.yml): the runner's other implementations, pinned in
# tools/interop/wide-peers.json, which tools/interop/wide-peers.py check holds to this list; the usual cases and
# connectionmigration (a server offers a preferred address and the client moves there); for the peers wt-<name>, of the
# runner's webtransport suite, that suite's cases with both images; how often a red cell is run again.
KSL_INTEROP_WIDE_PEERS="aioquic neqo kwik lsquic mvfst s2n-quic xquic go-x-net rama nginx haproxy chrome wt-webtransport-go wt-chrome wt-firefox wt-flupke-webtransport wt-ngtcp2 wt-xquic wt-aiopquic"
KSL_INTEROP_WIDE_CASES="$KSL_INTEROP_CASES,connectionmigration"
KSL_INTEROP_WIDE_NATIVE_CASES="$KSL_INTEROP_NATIVE_CASES,connectionmigration"
KSL_INTEROP_WT_CASES="handshake,transfer-unidirectional-receive,transfer-unidirectional-send,transfer-bidirectional-receive,transfer-bidirectional-send,transfer-datagram-receive,transfer-datagram-send"
KSL_INTEROP_WIDE_REPEATS=3
