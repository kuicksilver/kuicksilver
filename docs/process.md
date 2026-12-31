<!-- Copyright 2026 The Kuicksilver Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# How a change is checked

What every change goes through before it reaches a release, and what happens after. Each stage names the script or
document that implements it, so every statement here can be checked against the repository. Where a stage is a
practice that no tool enforces, or is partial, this page says so.

| Stage | What | Where | Enforced by a tool |
|---|---|---|---|
| [1](#1-a-test-that-fails-before-the-fix) | A test that fails before the fix | [CONTRIBUTING.md, Tests](../CONTRIBUTING.md#tests) | partly: that every test can run, the test count per source set and the sleeps in tests are checked ([repository checks](#repository-checks)); that the test failed before the fix is not |
| [2](#2-review-the-code-and-the-rfc-text) | Code review and a check against the RFC text | [CONTRIBUTING.md, Review checklist](../CONTRIBUTING.md#review-checklist) | no |
| [3](#3-where-the-rfc-leaves-a-choice-reference-stacks) | Comparison with reference stacks where the RFC leaves a choice | `docs/spec/rfc/<rfc>.md`, peer notes; commit messages | no |
| [4](#4-the-rfc-compliance-matrix-and-the-threat-model) | The RFC compliance matrix and the threat model | [rfc-compliance.md](spec/rfc-compliance.md), [threat-model.md](spec/threat-model.md) | format, references and the tests named behind a ✅: yes; content: review |
| [5](#5-integration-and-the-local-gate) | Integration branch and the local gate on every target | [`tools/ci/local-matrix.sh`](../tools/ci/local-matrix.sh) | yes |
| [6](#6-hosted-ci) | Hosted CI on pushes and pull requests to `main` and `release/**` | [`.github/workflows/build.yml`](../.github/workflows/build.yml) | runs automatically; no rule requires it green yet (the branch ruleset blocks deletion and force pushes only) |
| [7](#7-before-a-release-soak-fuzzing-benchmarks) | Soak, fuzzing campaigns, benchmarks | `kuicksilver-soak`, `tools/fuzz`, [benchmarks.md](benchmarks.md) | run by hand; the verdicts are computed |
| [8](#8-the-release) | Signed artifacts, SBOM, provenance, verification | [release.md](release.md), [verifying.md](verifying.md) | yes (`tools/release/local-release.sh` refuses) |
| [9](#9-after-a-release) | Vulnerability handling and OpenSSL updates | [SECURITY.md](../SECURITY.md) | no (commitments) |

## 1. A test that fails before the fix

A bug fix starts with a test that fails for the reason of the bug (RED), then the fix makes it pass (GREEN); the pull
request or the commit message names the test and how it failed ([CONTRIBUTING.md, Tests](../CONTRIBUTING.md#tests)).
Every security check has a `negative_*` test that fails when the check is removed; the threat model lists them, in its
text or, section by section, in `tools/check/negative-controls.sections` (written out as
[the threat model's controls appendix](spec/threat-model-controls.md)). Other negative controls carry the prefix too and
are listed in `tools/check/negative-controls.lock` ([repository checks](#repository-checks)). The rule for new tests is
no waiting with `sleep` or `delay`: virtual time or a clock the test moves (`virtualTest` and `steppedTest` in
`kuicksilver-testkit`), the seeded network simulator in `kuicksilver-testing` or `MemoryNetwork`, so a failure reproduces from its seed; some older tests still poll with a deadline. A new test never
uses `delay()` as synchronization: it waits for the event itself (a `CompletableDeferred`, a channel, a job), and
`tools/ci/flake-hunt.sh` reruns a suite 20 times under CPU load to find the tests that still wait with a delay. The
sleeps that remain may only become fewer, and a test that no runner would run, or a drop in the number of tests, fails
the gate ([repository checks](#repository-checks)).

No tool checks that a test failed before the fix; reviewers ask for it, and the pull request template has a box for it
([`.github/PULL_REQUEST_TEMPLATE.md`](../.github/PULL_REQUEST_TEMPLATE.md)). A failing existing test is first treated
as a bug in the code; a test is changed only when it is wrong or fragile, and the commit says why.

### The leak sentinel

Every test, on every platform it runs on, must close what the library opened for it. The owners of the library's
resources record themselves in `LeakRegistry` (`kuicksilver-native`, internal API) when they are made and remove
themselves once they released everything: QUIC endpoints (until every coroutine of the loop ended), connections and
streams, the portable UDP sockets, HTTP/3 sessions, server requests (while `activeServerRequests` holds them),
WebTransport sessions and datagram flows (CONNECT-UDP and WebTransport), HTTP/2 connections, TCP sockets (`tcp.socket` for
one connected out, `tcp.accepted` for one a listener of ours accepted; on Kotlin/Native `tcp.last-close` for the
descriptor of a socket that never connected, from its close until the system's close of that last reference returned,
which on macOS with a network content filter takes 1 s) and listeners, a started Ktor server engine (until
its job and everything under it ended) and a client engine (until the cleanup after `close()` ran). ksl's own counters add
the native objects a connection or a socket makes and frees itself: TLS sessions, keys, session references, UDP sockets
and their wake descriptors (`ksl.ssl`, `ksl.key`, `ksl.session`, `ksl.udp`, `ksl.wake`).

The sentinel (`kuicksilver-testing/sentinel`) is copied into the test source sets of every module with tests by
`build-logic/src/main/kotlin/kuicksilver.leak-sentinel.gradle.kts`, which `kuicksilver.kmp` applies; the modules not built
with it (`kuicksilver-engine-interop`, `-bench`, `-soak`, `-interop`) apply it themselves, and `tools/check/sentinel.py`
fails on a module with tests that applies neither. It runs after each test, after its `@AfterTest` methods, and after each
test class: on the JVM through a JUnit extension found by autodetection; on Kotlin/Native through the test executable's
entry point (`leakSentinelTestMain` wraps the suites the compiler generated, since kotlin.test there has no global
extension; a class's check is one more test of the class, `leakSentinelClassCheck`, as the launcher does not catch a
failure after a class; it uses the launcher's `kotlin.native.internal.test` API, listed in
[ktor-internal-api.md](ktor-internal-api.md#kotlin-internals-the-test-harness-depends-on) to re-check on Kotlin upgrades);
on an Android device through the runner builder AndroidJUnitRunner is given. `LeakSentinelInstalledTest`, copied with it,
runs in every module on every target and fails when the wiring broke.

A test fails when an object it opened is still recorded, or a ksl counter is above where it was when the test started
(the process caches are emptied before that count is taken; before the native library is loaded every count is zero).
Teardown that ends after the test returned (a client's close, a connection's draining) is waited for, woken by every
close and every native free, bounded by 10 s (`KUICKSILVER_LEAK_WAIT_MS`). The failure names each kind and its count; `KUICKSILVER_LEAK_SITES=1` keeps the stack that
opened each object and prints it. Teardown that took longer than 1.5 s (`KUICKSILVER_LEAK_SLOW_MS`) is reported with its
time, the test and the kinds it waited for, and fails the test with `KUICKSILVER_LEAK_STRICT=1`. Strict mode is on
in CI (`build.yml`'s workflow env) and in `tools/ci/local-matrix.sh`, which passes it into its Docker steps (with the
other three variables, when set: `KUICKSILVER_LEAK_SITES=1` names the opener of a leak seen only on Linux). A container
of another architecture than the host runs emulated (linux/amd64 on an Apple Silicon Mac), where a QUIC connection's
closing period (3 x PTO) grows with the slower round trips: 6 connections took 1636 ms to close there, while no teardown
of the native linux-arm64 run reached 1500 ms. Such a container gets `KUICKSILVER_LEAK_SLOW_MS=6000` unless it was set
([`sentinel-slow.sh`](../tools/ci/sentinel-slow.sh), tested by `sentinel-slow-test.sh`); native runs keep 1.5 s.
The wait for a closing period the protocol requires is no slow teardown. A QUIC connection in its closing or draining
state (RFC 9000 section 10.2, 3 x PTO) tells its record when the period ends (`LeakRegistry.closing`). Before its first
RTT sample a connection's PTO is 999 ms (RFC 9002 section 6.2.2), so such a period lasts about 3 s: the in-process test
server's connection drained that long after a 10 ms request timeout cut its client's handshake
(`HttpTimeoutTest.testGetRequestTimeoutPerRequestAttributes`, 3009 ms on the 3-CPU macOS runner, 2026-11-26), while the
client's close took no time. Each object that closed later than the bound is judged on its own (while the sentinel waits
the registry logs every close, so one opened and closed between two looks is seen too): it passes only when it noted
its period within the bound, the period is at most 3 x the PTO the connection set it from (the core reports that PTO
with the period: a 500 ms RTT sample on a starved host makes a 4.5 s period, which passes, while a period of 6 x PTO
does not, whatever the RTT) and no longer than the sentinel's 10 s wait, and it closed within the bound of the period's
end, plus how late its own deadline timer ran when that ended it (the connection measures it: a held-up loop under a
GC pause or a starved host, never a longer period). The trade-off: a stalled loop's lateness is excused up to the
10 s wait, so a timer that fires late for another reason is excused as well, and the "not slow" line prints each
lateness ("timer 2094 ms late") so a stall shows in the CI log. The PTO is the connection's own report: a bug that
inflated the PTO itself would be excused up to the wait, and the recovery tests (`LossDetectionTest`) pin the PTO
formula (RFC 9002 section 6.2.1) and `LifecycleTest` that the period uses it without the backoff. ksl's counters belong to no object: after the bound only TLS sessions and keys are excused, at most one
session and 16 keys per object in its period (a closing connection keeps them to repeat its CONNECTION_CLOSE; a draining
one frees them at once, RFC 9000 section 10.2.2), never UDP sockets, wake descriptors or session references. Marks on
another clock excuse nothing (`LeakSentinelTest`, `ClosingPeriodRecordTest`). An object a look saw whose close
was not logged fails the bound (nothing tells when it closed); time over the bound after every close and free was
accounted for is the sentinel's own looks (each empties the process caches) and passes. A blind spot remains: ksl's
counters are read at each look only, so a native object allocated and freed between two looks is not seen, however late. The emulated containers keep their 6000 ms:
the 1636 ms seen there was closing periods, which this excuses, but no emulated run has checked 1.5 s since. A
Kotlin/Native test task passes the sentinel's variables to its executable, on the iOS simulator as `SIMCTL_CHILD_*`
(simctl hands the app only those, without the prefix); the Windows VM runner and the Android device runs do not get it. Its first finding was a product one: a TLS client's close waited
up to its 3 s bound for the server's `close_notify` behind a response the application never read (`TlsSocketCloseTest`).
A ksl counter that ends
below its start (the test freed objects it did not make) is reported too: such a drop can hide a leak of the same kind.
`LeakSentinelTest` holds the negative controls (an object left open, a native key left open, an allow entry that covers
only its kinds, a slow close in strict mode, a native object freed that the test did not make);
`LeakSentinelEndpointTest` an endpoint left open.

Two things are no test's leak. A fixture that lives for the whole test process and is made by whichever test needs it
first (the QUIC-LB keys of `QuicLbFixtures`, the shared server of the Ktor client contract tests, the 0-RTT ticket pool of
the fuzz targets, the PAC download client) is made inside `LeakSentinel.shared { }` (from any thread). A cache of the
library that lives for the process and holds native objects for no one in particular (`SessionCache.Default`, the TLS
session cache of connections opened without an engine) registers with `LeakRegistry.processCache`, whether tracking is on
or not (a cache made before the sentinel started is not missed); the sentinel empties it before it counts.

In production the registry is off: an owner pays one volatile read when it is made and a `Long` field (no completion
handler is installed and nothing is allocated per owner; `DatagramDemux` makes its map of ids only while tracking), a
close of id 0 returns at once, and a native free costs one more read. Once per process, the registry object itself is
initialized and `SessionCache.Default` registers its cache. The hot paths (a packet, a frame, a read or a write) are not
touched.

[`tools/check/sentinel.allow`](../tools/check/sentinel.allow) lists what is tolerated for now, each line with
its reason: `allow` lets a test class or a test leave the named kinds open (one a pending fix removes names its branch or
commit; an entry naming a test also covers its class's check); `per-class` checks a class only after all its tests, for
fixtures its tests share. [`tools/check/sentinel.py`](../tools/check/sentinel.py) checks the file
([repository checks](#repository-checks)), and the list only shrinks.

What it does not see: objects opened before a test class started (a top-level fixture) are judged by no test; the TLS
contexts and private keys are cached across tests and not counted; a `PacketBuffer` is counted per thread and judged only
by the sans-IO fixtures (`CorePair`, `EndpointPair`); file descriptors are not counted (Ktor's and the JDK's own come and
go with class loading and selectors); timers and coroutines are seen only through the scope of their owner; on an Android
device a class with a runner of its own (`@RunWith`) is not checked, and an ignored class (`@Ignore`) is left to JUnit,
which skips it; Android host tests are compiled by the gate, not run, and have no sentinel.

## 2. Review: the code and the RFC text

Every change goes through two review passes:

- **A code review** against the [Review checklist](../CONTRIBUTING.md#review-checklist): the classes of bugs this
  project has shipped or nearly shipped (a deadline on every wait on a peer, bounded memory per peer, every resource
  closed on every path, no silent fallbacks, documentation claims backed by code, tests that are not flaky by
  construction, and more). New classes found in review or after a release are added to that list.
- **An RFC check** of protocol behaviour against the text of the RFC, quoted section by section rather than from
  memory: every MUST and SHOULD the change touches is met, and the rows of the compliance matrix (stage 4) say so.
  A deviation from a MUST or SHOULD is not accepted as "partial"; it is fixed, or the row says it is not met.

Findings are fixed in their own commits, with a failing test where the finding is a behaviour a test can show (stage 1),
and the fix is reviewed again.

What is not in place: reviews are not yet recorded on GitHub pull requests (changes are integrated locally, stage 5),
and there is no second maintainer: roles, decisions and the access continuity plan are in
[GOVERNANCE.md](../GOVERNANCE.md). `.github/CODEOWNERS` names the maintainer for every path.

## 3. Where the RFC leaves a choice: reference stacks

When an RFC allows several behaviours (a limit, a timer, what to do with a peer that is legal but unusual), the
choice is compared with what established implementations do, from their sources:

- QUIC and HTTP/3: quic-go, quiche, ngtcp2 and msquic, and where relevant picoquic and quinn;
- HTTP/2 and HPACK: nghttp2 and Go's `x/net/http2` (also Netty and OkHttp);
- TLS: OpenSSL and BoringSSL.

The comparison cites the peer's file and line, and is recorded in the commit message and in the notes on peers of the
row's details file (for example [docs/spec/rfc/9113.md](spec/rfc/9113.md), [docs/spec/rfc/9000.md](spec/rfc/9000.md)).
This is a practice of review, not a check a tool runs. The same six QUIC stacks are the peers of the interop runs
(stage 5); [benchmarks.md](benchmarks.md) compares with three of them (quiche, quinn and msquic).

## 4. The RFC compliance matrix and the threat model

- [docs/spec/rfc-compliance.md](spec/rfc-compliance.md) has one row per requirement or topic (met, feature subset,
  planned, not planned) and links each row to its section in `docs/spec/rfc/<rfc>.md`: the requirement, the files that
  implement it, the tests that pin it, history, notes on peers and open items. A change of behaviour updates the row
  and its details in the same commit. [`tools/check/rfc-table.sh`](../tools/check/rfc-table.sh) (negative controls in `rfc-table-test.sh`) checks the table format
  and that every details link and anchor exists; [`tools/check/rfc-tests.py`](../tools/check/rfc-tests.py) that every
  test a ✅ section names exists and that a ✅ section names one ([repository checks](#repository-checks)); whether the
  tests pin what the row claims is a matter of review (stage 2).
- [docs/spec/threat-model.md](spec/threat-model.md) lists the assets, attackers, threats and mitigations, and in
  [section 5](spec/threat-model.md#5-negative-controls--release-gate-checklist) the negative controls the release gate
  runs. A change that touches a threat updates it in the same commit.
- [`tools/check/doc-refs.sh`](../tools/check/doc-refs.sh) checks that every file, anchor, `negative_*` test, C symbol,
  Kotlin member and Gradle task the documentation names exists, and that a guide section a source comment cites by name
  (`docs/guide/<page>.md, "<heading>"`) is a heading of that page; [`tools/check/code-refs.py`](../tools/check/code-refs.py)
  that every source line `docs/spec` cites (`File.kt:N`) is still the line recorded in `tools/check/code-refs.lock`;
  [`tools/check/links.sh`](../tools/check/links.sh) checks the relative links.

## 5. Integration and the local gate

Changes are developed on topic branches. Reviewed branches are merged into an integration branch, and the local gate
runs once on that branch; when it is green, the integration branch goes to `main`. Fixes for a maintenance line are
cherry-picked from `main` to `release/<X.Y>.x` ([release.md](release.md#releasing-from-a-maintenance-branch)).

The gate is [`tools/ci/local-matrix.sh`](../tools/ci/local-matrix.sh), run on the maintainer's Mac with Docker (Linux
and mingw), a running Android emulator, an API 24 emulator of its own and a Windows 11 VM. `tools/ci/local-matrix.sh --dry-run` lists its steps. By
default it has **69 steps**; a release needs `--with-interop --with-windows`, which makes **74** (and `--with-browser`
adds a Chrome WebTransport run, 75). Before step 1 it builds any missing OpenSSL, resolves every dependency and runs the
race tests the branch added or changed 10 times under load ([Race tests repeated under load](#repository-checks)), and it
refuses to start if any of them fails. What the steps cover:

| Area | Steps (names as the script prints them) |
|---|---|
| Lint and documentation | action and image pins (`tools/check/pins.sh`: actions by commit SHA, images by digest (also those of `COPY --from=` and `RUN --mount=from=`) with one digest per tag, the JDK of `gradle/toolchains.toml` wherever a JDK version is written, `pip install` only with `--require-hashes`; the QUIC Interop Runner's own requirements are the one exception, as hashing them needs a download of each package); in one step, every check of `tools/ci/lint-gates.sh` (the list the hosted lint job runs a group per step): documentation references, the [repository checks](#repository-checks) (tests that cannot run, the test-count floor, sleeps in tests, name-service calls in library code, the tests behind ✅ rows, the selects that race started work, race tests that force their order, the numbers behind wall-clock bounds, the commit types of the branch) and their negative controls (with the selection of `tools/ci/race-repeat.sh` on stubs), the configuration migration script on its fixtures (`tools/migrate/config-0.3-test.sh`), the fuzz campaign script on stubs, the reliability report on fixtures, RFC table, links, no local path in what the documentation site is built from (`tools/check/site-paths.sh`: the guide, the main source sets whose KDoc is the API reference, the files the verification pages read, `llms.txt` and `llms-full.txt`; `pages.yml` scans the built pages only after a push; with its negative controls), guide samples and the modules' `Module.md` code against the `@sample` functions of their `commonTest` (with their negative controls), configuration tables, troubleshooting messages, the keep rules the troubleshooting page lists against the modules' `consumer-rules.pro` (`tools/check/keep-rules-doc.py`) and `llms-full.txt` against the code, the translated landing pages against the English quickstart (`tools/check/translations.py`) (with their negative controls), HPACK tables and vectors, ktlint |
| Build integrity | dependency verification of every configuration, SPDX headers, module layers, ABI dumps, sans-IO architecture checks, shared source sets, the API reference and documentation site built with Dokka warnings as errors |
| JVM on macOS | every module's JVM tests, the same suites on JDK 17 and on JDK 25 with restricted native access denied (the hosted CI's `jdk-compat` job; see [old platforms](#old-platforms-jdk-17-and-25-android-api-24) for the modules they cover), the coverage report (no threshold), the engine interop bench (the Ktor client and server engines against Ktor's Netty and CIO engines, OkHttp, the JDK's HttpClient and Netty's HTTP/2 and HTTP/3 codecs; [interop.md](spec/interop.md#engine-interop-the-ktor-engines-against-other-http-stacks-jvm-2026-11-13)), the samples (`realtime-telemetry`, `webtransport-chat` and `http3-server`, their tests, the chat's common code compiled for macOS and the iOS simulator; `kq-cli`, its tests on the JVM and macOS and its `kq` executable for macOS, linked for Linux x64 and arm64 and Windows; the Compose demo's build, its iOS framework and Xcode app and its tests; the iOS sample's tests on the simulator, its app and its XCTest bundle built), the JNI library and its export whitelist, the Intel-Mac library |
| JVM on Linux | every module's JVM suite against the manylinux `libksl.so`, x64 and arm64, in Docker; the system-OpenSSL build mode |
| JVM on Windows | every module's JVM suite in the Windows 11 VM against the mingw-w64 dll (`--with-windows`) |
| Android | the AAR, its size gate, 16 KiB page alignment, R8 keep rules, the ALTSVC frame learner's R8 inlining, the loops ART 7 can deoptimize ([art7-deopt-loops.md](spec/art7-deopt-loops.md)), the Kotlin module index and JVM 17 bytecode of every published AAR (`tools/check/aar-kotlin-module.sh`) and the Compose demo's Android app built from those AARs alone (`tools/check/consumer-smoke.sh --android`), the exports and OpenSSL of `libksl.so`, the device tests on the emulator (`androidConnectedCheck`), the connection migration tests against a server on the host (`androidMigrationDeviceTest`, and the Compose demo's `migrationDemoDeviceTest`), and the device tests again on an API 24 emulator, the minimum SDK (the hosted CI's `android (24)` job) |
| Native macOS and iOS | `macosArm64` tests, `iosSimulatorArm64` tests on the simulator (`HostInteropTest` in a run of its own, against a JVM peer on the host), `iosArm64` compiled, OpenSSL symbol prefix |
| Native Linux | the `linuxX64` and `linuxArm64` test executables of every module, run in Docker; glibc floors; symbol prefix; the deployment guide's commands in a container (`tools/check/deployment-guide.sh`: `curl --http3-only` and `tcpdump` against the engine's Linux executable); the conformance suites h2spec (HTTP/2, `tools/interop/h2spec.sh`), h3spec (HTTP/3 and QUIC, `tools/interop/h3spec.sh`) and the Autobahn\|Testsuite (WebSocket server and client, `tools/interop/autobahn.sh`) against the Linux executables, h2spec and h3spec against the JVM server too |
| Native Windows | the `mingwX64` test executables are linked here, not run: they run in the hosted CI's `windows` job (stage 6) |
| C | the `ksl` C tests under ASan and UBSan on macOS, again against an OpenSSL with brotli's decoder only, as Android and iOS ship it (`tools/c-test.sh --decoder-only`); for mingw-x64 cross-built with `-Werror`, not run; on Linux x64 and arm64 in Docker without sanitizers, with the ICMP error-queue tests required to have run |
| Fuzzing | the committed fuzz inputs of the Jazzer targets as regression tests |
| Simulation | `MonteCarloTest`: 200 seeded QUIC transfers through the network simulator on random links (delay, loss, reordering, MTU), each required to finish without violating the simulator's invariants |
| Performance | the allocation gate of `kuicksilver-bench` |
| Release checks | the negative controls of `tools/check/native-release.sh`, of `tools/prefix/check-no-unprefixed.sh` (unprefixed OpenSSL, zlib and brotli symbols), of `tools/check/build-paths.py` (no home-directory path in an artifact), of `tools/release/local-release.sh` and of `tools/verify/verify-release.sh`; the refusals of the gate's own step selection (`tools/ci/local-matrix-test.sh`), the module scope of its old-platform steps on fixed lists of changed paths (`tools/ci/changed-modules-test.sh`) and the retry rule of `tools/ci/android-connected-check.sh`; OpenSSL built without key logging; the refusals of `tools/openssl/fetch.sh` for a changed zlib or brotli tarball, a zlib signature by another key and a brotli tarball of another commit (`tools/openssl/fetch-test.sh`) |
| Reproducibility | `tools/check/double-build.sh macos-arm64`: OpenSSL, `libksl` and the JNI library built twice from two paths and compared; `tools/check/native-flags-test.sh`: a builder's `CC`, `CPPFLAGS`, `CFLAGS` and `LDFLAGS` are added after the project's flags and never reach a release or the double build ([building.md](guide/building.md#your-compiler-and-flags)) |
| Interop | the JVM and Kotlin/Native interop images against quic-go, ngtcp2, quiche, picoquic, quinn and msquic in the QUIC Interop Runner, with the cells of [`tools/interop/required.json`](../tools/interop/required.json) required green (`--with-interop`; hours) |

A full run (not a dry run) writes a gate record, `build/ci/gate/<commit>.stamp`, with `selection=all`, each step's
result and `result=pass` only when every step passed on a clean tree that stayed on the same commit. The release script
accepts only a passing record of the release commit that ran every step, with `--with-interop --with-windows` and without
`--skip-*` (stage 8).

Every test of a gate run runs in that run. The gate passes one value per run (`-Pkuicksilver.gate.run`) that is an input
of every test task, so no test task is up to date or taken from the build cache, while compilation stays reused; the
samples' own builds delete their test results and run without the build cache. After each test step,
[`tools/ci/step-tests.py`](../tools/ci/step-tests.py) checks the JUnit results written since the step started: every test
task the step names wrote results, the step ran at least one test, and a task without `--tests` ran at least as many
tests as `tools/check/test-count.lock` lists for its source sets. A step that passed without running its tests fails.
The record holds each test step's counts (`step.<n>.tests=tests=... skipped=... failed=...`) and each test task's
(`step.<n>.runner.<task>=tests=... skipped=...`), and its skipped tests, with the `SKIPPED` and `KSL-SKIP` lines of its
log, are listed in `build/ci/<n>.skips`. A task that [`tools/ci/test-skips.lock`](../tools/ci/test-skips.lock) lists
fails its step when it skips more tests than its ceiling there: a test that ran before and now skips (a server that did
not start, a missing tool, a platform check gone wrong) fails the gate instead of passing quietly. A ceiling comes from
the record of a passing run and is lowered when skips go away; a task not listed is counted and not held to a number.
A sample's step (`cd samples/<name> && ../../gradlew jvmTest`) counts as the runner `samples/<name>:jvmTest`. The lock
has no ceilings yet, and the gate says so before step 1: after the next full gate run that passes, each runner's
`step.<n>.runner.<task>` line of its record (`build/ci/gate/<commit>.stamp`) gives the ceiling to write.

After a fix, some steps can be run again without the whole gate: `--only 25,48-50,53` runs the listed steps (numbers
and ranges), `--from 44` runs step 44 and every later one. The numbers are those of a full run with the same
`--skip-*` and `--with-*` options, as `--dry-run` with those options lists them and as a failure line (`[25] ...`,
`build/ci/25.log`) shows them; the steps left out print nothing. Such a run is never a gate: it does not write or change
the stamp, but `build/ci/gate/<commit>.partial`, with the selection and `result=partial-pass` or `partial-fail`, and the
release script and the reliability report refuse it. Before anything runs, the script refuses an unknown or malformed
step number, a number past the last step, an empty list, `--only` together with `--from`, and a selection that leaves
out a step whose output a selected step reads (the AAR for the Android checks, the linked Linux test executables, the
interop images, the Linux C test runs for the ICMP check); it names the steps to add. The preflight builds only the
OpenSSL targets (and their build images) that the selected steps read or run in, and resolves the dependencies only
for the Docker JVM steps. Steps that check what an earlier part of the gate
built (the JNI library's exports, the prefixed OpenSSL archives, the Windows dll, the Linux libraries in the JVM
interop image) build it themselves, or rebuild it when it is not from this run, so a selection never checks a
leftover of an earlier build.

### Old platforms (JDK 17 and 25, Android API 24)

The libraries promise JVM 17 and Android API 24, and the hosted CI tests both (`jdk-compat`, `android (24)`). The gate
runs the same tests in three steps, `jvm: module tests on JDK 17`, `jvm: module tests on JDK 25` and `android: device
tests on API 24 (emulator)`, so that a failure on an old runtime shows up before the push to `main`:

- The JDK steps run the JVM suites of [`tools/ci/matrix.sh`](../tools/ci/matrix.sh) as `jdk-compat` does: compiled
  against the JDK 17 API as always, run on the JDK that `/usr/libexec/java_home -v 17` (or `-v 25`) finds, through
  `-Pkuicksilver.test.jdk` and `-Porg.gradle.java.installations.paths`; on JDK 25 with
  `--illegal-native-access=deny --enable-native-access=ALL-UNNAMED`. A missing JDK fails the step with the command that
  installs one.
- The API 24 step runs `androidConnectedCheck` of the `kuicksilver.kmp` modules, as the `android (24)` job does, with
  its retries of a stalled APK install ([`tools/ci/android-connected-check.sh`](../tools/ci/android-connected-check.sh)).
  It never uses the emulator of the other device steps: [`tools/ci/avd-api24.sh`](../tools/ci/avd-api24.sh) starts the
  AVD `ksl_api24` headless on console port 5580, unless it already runs there, points Gradle at that device alone
  (`ANDROID_SERIAL=emulator-5580`) and shuts it down afterwards only if it started it. Before the tests it checks the
  app heap the device gives (`dalvik.vm.heapgrowthlimit`, else `dalvik.vm.heapsize`): at least 256 MiB, what the hosted
  CI's x86_64 API 24 image gives, where the arm64 image limits an app to 48 MiB and the HTTP/2 device tests run out of
  memory. It boots the emulator with that limit (`-prop dalvik.vm.heapgrowthlimit`), and fails before the tests on an
  emulator started otherwise. The AVD is created once, with the 4 GiB data partition the hosted CI gives API 24, 2 GiB
  of RAM and a 256 MiB heap; `create` run again on an existing AVD sets the same values again:

  ```sh
  "$ANDROID_HOME"/cmdline-tools/latest/bin/sdkmanager "system-images;android-24;default;arm64-v8a"   # if missing
  tools/ci/avd-api24.sh create      # the AVD ksl_api24
  tools/ci/avd-api24.sh status      # whether it exists and whether its emulator runs
  ```

  `KSL_AVD_API24_PORT`, `KSL_AVD_API24_HEAP_LIMIT` and `KSL_AVD_API24_BOOT_TIMEOUT` change the port, the heap limit
  and the boot timeout (the script's header). The current-API device steps, in turn, run on `emulator-5554` only
  ([`tools/ci/device-serial.sh`](../tools/ci/device-serial.sh); `KSL_DEVICE_SERIAL` names another device, never the API 24
  emulator's; the gate record keeps it as `android.device_serial`) and refuse to start without it, so an API 24 emulator left running never takes their tests.

- All three test only the modules that changed since the branch left `origin/main`, and the modules that depend on
  them ([`tools/ci/changed-modules.sh`](../tools/ci/changed-modules.sh)): the dependencies are read from every module's
  `build.gradle.kts`, test scopes included. Committed, staged and unstaged changes count, and untracked files under the
  module directories and the build's own inputs. A change outside the module directories selects every module, unless it
  is one no build or test reads (documentation outside `docs/guide/`, `.github/`, the samples, the gate's and the
  release's own scripts); an unknown path selects every module. With no module changed they pass without running
  anything. `KSL_MATRIX_ALL_MODULES=1` makes them test every module (`0` or unset scopes them; any other value is
  refused), and a release run (`--with-interop --with-windows`) always tests every module. The scope is computed once,
  before step 1, printed (by a dry run too) and written into the gate record (`old_platforms.jvm`,
  `old_platforms.android`, `old_platforms.why`), so a pass that tested no module says so.

### Repository checks

Bug classes that came back after review are checked by scripts under `tools/check/`, each with negative controls on a
scratch repository (`<name>-test.sh`), in step 3 of the local gate (with the negative controls) and in the hosted
CI's lint job; `test-bytecode.py` reads compiled classes, so it runs in the gate's JVM test step (which also compiles the
Android host and device tests) and after the sample builds, after the JVM tests and each sample of the
CI `apple` job and on the Android host and device tests in the CI `android` job. Each takes a few seconds at most. Where a check keeps a lock file, the lock changes in the same
commit as the code it records, so the change is in the diff a reviewer reads.

The list of these checks, and of the other cheap checks of the lint job (the negative controls, fixture and stub tests,
the generated tables and pages, links, SPDX headers, shell syntax and shellcheck), is kept once, in
[`tools/ci/lint-gates.sh`](../tools/ci/lint-gates.sh): each step of the CI lint job runs one group of it
(`--group <name>`), and step 3 of the local gate runs every group in one call, so they cannot drift apart (the group
`deps`, the negative controls of `pin-metadata.py`, needs the BouncyCastle jars of the Gradle distribution: CI runs it in
the `gradle-deps` job, the local gate takes them from the Gradle distribution its wrapper installed). It needs no Gradle
and no network, runs every check of the chosen groups even after one failed, prints one line per check (the output of a
failed one too) and ends with the list of the failed ones. `tools/ci/lint-gates.sh --fast` runs the documentation references
and the checks of the table below (about half a minute), which is worth running before every commit; without options it
runs every group (a few minutes), which is worth running before a push. `--list` prints the checks without running them;
when `KSL_BASE` is unset it is set to [the base every gate takes](#the-base-commit), as the lint job does for a run that
is not a push, and exported to every check; shellcheck is skipped when it is not installed, outside CI. Its negative controls,
[`tools/ci/lint-gates-test.sh`](../tools/ci/lint-gates-test.sh), check that a failing check fails the run and also that
the lint job calls every group and no check of the list directly, that the local gate holds no copy of it, that every
tracked `*-test.sh` is run by something, and that the table below has a row for every repository check of the list and
none for a check that is gone. The
pins, documentation-site, clang-format and ktlint steps download tools or need Gradle and stay outside it.

Outside the list, both run the documentation site tools' tests (`tools/docs/site-test.sh`, with the pinned renderer
of `tools/docs/requirements.txt`: the lint job installs it, the local gate's site step uses it) and the refusals of
strict dependency resolution (`tools/check/resolve-all-test.sh`, which runs Gradle: the `gradle-deps` job and step 4).
Only the local gate runs these, and why:

- the negative controls of `tools/release/local-release.sh`, `tools/verify/verify-release.sh` and
  `tools/check/native-release.sh`: the scripts they test run only on the maintainer's Mac (the release is made there;
  the fixtures use throwaway gpg keyrings, `codesign` and the Mac's libraries);
- `tools/openssl/prebuilt-test.sh`, the refusals of `-Pkuicksilver.openssl.prebuilt`, in the reproducibility step: it
  needs an OpenSSL the gate built for `macos-arm64`, and the hosted jobs restore OpenSSL from their caches without the
  prebuilt mode;
- the shared source sets compiled as metadata, the C tests under TSan and against brotli's decoder only, and the
  coverage report: Gradle and C builds on macOS that the hosted jobs do per target already (the `apple` job runs the C
  tests under ASan and UBSan), left out of the hosted macOS minutes.

| Check | Fails on | Lock or allowlist |
|---|---|---|
| [`test-discovery.py`](../tools/check/test-discovery.py) | a `@Test` (also imported under another name) that no runner runs: declared inside a function body or lambda, at top level, in an object, companion object, object expression, interface or enum class, in an inner or private class, private, with parameters, returning a value by its source (a declared return type, `= 42`, `= assertFailsWith<E> { }`), in a class whose constructor needs an argument, in an abstract or sealed class nothing extends, in a main source set, or in a source set no build script compiles | none: such a test is fixed |
| [`test-bytecode.py`](../tools/check/test-bytecode.py) | in the compiled JVM, Android host and Android device test classes (`build/classes/kotlin/jvm/test`, `build/classes/kotlin/android/hostTest`, `build/classes/kotlin/android/deviceTest`; a module with such tests and no class directory fails) and, with `--targets samples`, the samples' test classes: a test method whose descriptor returns a value (JUnit 5 skips it without a word: `= runBlocking { 1 }`), a static or private one (a test in a top-level function or a local one), one with parameters, a JUnit 4 one that is not public or in a class that is not public, an abstract one, an override of a test without the annotation, one in a local, anonymous or private nested class, one whose class has no non-private constructor without parameters (an object, a companion object, an inner class), or one in an abstract class nothing extends | none |
| [`test-count.py`](../tools/check/test-count.py) | a test (`@Test` or `@FuzzTest`; an `@Ignore`'d or `@Disabled` one does not count) listed in `tools/check/test-count.lock` that is gone, named in the finding, or a test the lock does not list | `--update` rewrites the lock, one sorted line per test; commit it with the change |
| [`test-sleeps.py`](../tools/check/test-sleeps.py) | more sleeps in a test file than `tools/check/test-sleeps.lock` records (a new file: none), unless Git (`git diff -M -C` from [the base](#the-base-commit)) takes the file for a rename or copy of a locked file of the same source set that has as many fewer: a rename, move or split, which `--update` carries; sleeps removed in one file never pay for new ones in another; or fewer sleeps than the lock, until it is lowered. Sleeps are calls of `delay`, `sleep` (`Thread.sleep`), `usleep`, `nanosleep`, `Sleep`, `parkNanos` and `parkUntil`, also under an import alias, as a reference (`Thread::sleep`) or in a string template, and calls of the test sources' polling helpers whose body sleeps (`eventually { }`), a call resolved as Kotlin sees the name (the file's own function first; a private or local one nowhere else; another file's only in the same package or imported) | `--update` lowers the lock and carries moves; a new file that needs a real wait is named in `tools/check/test-sleeps.allow` with its reason |
| [`env-apis.py`](../tools/check/env-apis.py) | a host-name lookup in the main Kotlin, Java and C sources of the library modules, also in a string template or as a reference: Ktor's `hostname`, java.net's `hostName` / `getHostName` / `canonicalHostName`, `InetAddress.getLocalHost`, and `gethostname`, `getnameinfo`, `gethostbyaddr`, `GetNameInfoW`, `NSHost`; also JavaScriptCore's `JSGlobalContextCreate`, whose virtual machine is the process's shared one or its own by how the application is linked | a use that does no lookup is counted per file in `tools/check/env-apis.allow`, `<path> \| <api> \| <count> \| <reason>`: one use more fails |
| [`rfc-tests.py`](../tools/check/rfc-tests.py) | a test or test class named in a ✅ section of `docs/spec/rfc/*.md` that does not exist (`Class.test`, `Class#test`, a `.test` of the class named before it, a bare name in a list of tests that is no test and no name of the sources, a class name close to a test class's but in no source), a ✅ section that names no test, a ✅ summary row whose details section is not ✅ | `tools/check/rfc-tests.lock` lists the ✅ sections without a test when the check came; it only shrinks (`--update`) |
| [`reproducers.py`](../tools/check/reproducers.py) | a file named like a fuzzing artifact (`crash-`, `timeout-`, `oom-`, `leak-`, `slow-unit-`, `minimized-from-`, also with `_` and in any case, so Jazzer's `Crash_<hash>.java` too), tracked or not, anywhere in the tree, without an entry in `tools/fuzz/reproducers.txt`; an entry whose input is gone (renamed or deleted), a link, or no regression or corpus input of a Jazzer target or of the ksl harness (`tools/fuzz/corpus/ksl.parsers`, which the verifier replays through `tools/fuzz/ksl/build.sh`); an unknown state (`live`: the input fails again with the plant; `dead`: it passes even then), a fix that is no commit or (with the history) changed none of the source files its plant changes (documents do not count), a fix commit that added no line its plant removes (compared without comments and spacing: a plant takes back the code of its fix as it is now, so a fix rewritten later is named with the rewrite's commit; a commit that only changed the same file is marked `<hash>~file` and needs a matching one beside it), a plant that changes a file no fix commit changed (a harness made to throw the expected failure), a dead entry without a guard test, a guard test that `tools/check/test-count.lock` does not list, that the JVM tests do not run or that belongs to another module, a live entry without the piece of its failure; a plant (`tools/fuzz/plants/<name>.patch`) that is missing, does not apply to the tree (`git apply --check`), changes nothing, touches an input, a document, the tooling or a guard test's own file, or that no entry uses | the entries themselves; `tools/fuzz/reproducers-verify.sh` checks what they claim |
| [`fuzz-formats.py`](../tools/check/fuzz-formats.py) | for the committed fuzz inputs (`tools/fuzz/corpus/<target>/` and the regression inputs `<Class>Inputs/<method>/`) of a target whose program traces the operations it decodes (`FuzzTrace` in the fuzz packages' `FuzzCase.kt`): a jvm target of `tools/fuzz/campaign.sh` with neither a lock `tools/fuzz/formats/<target>.lock` nor a reason in `tools/fuzz/formats/untraced.txt`, or with both; a lock line that is malformed, unsorted, of no input of its target, of an input that is gone or whose bytes changed, and an input the lock does not list; and, against [the base](#the-base-commit), a recorded input that no longer decodes as recorded there (found by its bytes, so a rename keeps it, or by its path, so a rewrite that keeps its operations does) without a line naming its target added to `tools/fuzz/formats/changes.txt` on the branch; and in `tools/fuzz/formats/flags.txt`, which names every flag bit, setup bit and outcome of the traced connection programs by its constant and its trace name: a malformed row, a trace name that is not its constant's in lowerCamelCase, a value, constant or trace name listed twice, bits that are not 1, 2, 4, ... or outcomes not 0, 1, 2, ... without a gap, a row whose constant is missing or has another value in the program's source or whose name is not the one the program's name table gives, a name of that table no row lists, a constant the program's KDoc does not name, and, against the merge base, a row changed or removed (a renamed or moved flag) without a line in `changes.txt` naming every target of its program. Whether each input still decodes as its lock says is checked by `CommittedCorpusReplayTest` in the JVM tests, which runs every committed input | `KUICKSILVER_FUZZ_FORMATS=record` with the modules' JVM tests writes the locks; a changed decoding needs its reason in `changes.txt` |
| [`commit-msg.sh`](../tools/check/commit-msg.sh) | a commit subject without a conventional type: `type(scope): subject` or `type: subject`, the type one of `fix`, `feat`, `test`, `docs`, `build`, `ci`, `refactor`, `perf`, `bench`, `chore`, `revert` (Git's `Revert "..."` passes too; the gate checks every commit of `main..HEAD` but merges, and a range end that is no commit is an error); a commit hash the message cites that is not in the history of the branch (`HEAD` for the hook): one from before a rebase or another branch's (rule below) | none |
| [`deadline-sites.py`](../tools/check/deadline-sites.py) | a deadline in a main source set without a verdict: a call or reference of kotlinx.coroutines' `withTimeout` or `withTimeoutOrNull` (by its import, an import alias, a star import or the qualified name), a select `onTimeout` clause, a `launch`/`async` timer that begins with `delay(...)` or cancels after it, a `select` that cancels; one site more in a function than its entry judges; an edit to the code of a judged function (the entry holds a hash of the function's body without comments; the finding names the new hash); an entry for a site that is gone. The verdict answers what happens when the deadline fires as the work returns: `pure-wait`, `completedWithin` (the result is kept once the block returned), `made-flag`, `side-effect-free` or `select-atomic`; a site whose caller acts on a result the deadline can drop has no verdict and is fixed | `tools/check/deadline-sites.allow`, `<path> \| <function> \| <form> \| <count> \| sha256:<12 hex> \| <verdict> \| <reason>` |
| [`transport-closes.py`](../tools/check/transport-closes.py) | a `close`, `flushAndClose` or `flush` (also `close(cause)`, and inside a `let`/`also` on the channel) of a transport's write channel in the main sources of `kuicksilver-ktor-network`, `kuicksilver-ktor-server`, `kuicksilver-ktor-client`, `kuicksilver-tls` and `kuicksilver-http2` without a verdict: a receiver named `rawOut`, `transportOut`, `tcpOut`, `writeChannel`, `attachedChannel`, `outputChannel`, `tls.output` or `connection.output`, `output` in `H2Runtime.kt` and `H1Pool.kt`, `output` and `inner` in `SocketTls.kt`, `response`, `output` and `inner` in `ServerPipeline.kt`, `output` and `scope.output` in `TcpListener.kt`, and `output` in `H1Response.kt`. It covers transport channels by name only: a channel under another name, or ended through a helper, is not seen; one site more in a function than its entry judges; an edit to the code of a judged function (the entry holds a hash of the function's body without comments, as in `deadline-sites.py`; the finding names the new hash); an entry for a site that is gone. ktor-io moves a channel's write buffer in those calls without a lock, so a call beside a live writer can corrupt it (CHANGELOG, Security). The verdict says why the writer cannot be writing then: `writer-owned`, `after-writer`, `drain-lock` or `cancel-cause`; a site that may run beside a live writer is fixed (stop the writer, close from it, or `cancel(...)`) | `tools/check/transport-closes.allow`, `<path> \| <function> \| <call> \| <count> \| sha256:<12 hex> \| <verdict> \| <reason>` |
| [`select-races.py`](../tools/check/select-races.py) | a `select` (also `selectUnbiased`, qualified or not) in a main source set with at least two clauses, one of them on a Job or Deferred that its function started with `launch` or `async` before it, without a verdict: when the started work and the other event are ready together either clause may win, and each outcome must be right; one site more in a function than its entry judges; an edit to the code of a judged function (the entry holds a hash of the function's body without comments, as in `deadline-sites.py`; the finding names the new hash); an entry for a site that is gone. Verdicts: `seam` (a started block of the select's clauses calls a `*ForTest` hook through which a test holds either side; checked), `rechecked` (the losing side is looked at again after the select), `both-alike`, `tested-each` (the reason names a test per outcome as `Class.test`; checked that they exist) | `tools/check/select-races.allow`, `<path> \| <function> \| <count> \| sha256:<12 hex> \| <verdict> \| <reason>` |
| [`race-tests.py`](../tools/check/race-tests.py) | a race test (a `@Test` named after a race: `race`, `racing`, `Race`, not `trace` or `grace`; "as the deadline fires", "as it fires", "while it waits"; every test of a file named `*Race*`) whose body, and the functions of its file it calls, use no `*ForTest` hook, no virtual time (`runTest`, `TestScope`, `StandardTestDispatcher`, `testScheduler`, `advanceTimeBy`, `runCurrent`) and no `Simulator`; an entry for a test that is gone or that now uses a seam. Verdicts: `injected-hook` (a hook passed in decides the order), `retry-until-reached` (the test grows its bound until a run provably reached the race, and fails when none did), `not-a-race` (the protocol race of RFC 8305, a pure function, or an invariant that holds in every interleaving) | `tools/check/race-tests.allow`, `<path> \| <test> \| <verdict> \| <reason>` |
| [`wall-bounds.py`](../tools/check/wall-bounds.py) | in a test file that reads a real clock (`TimeSource.Monotonic`, `markNow()` not of a test scheduler, `System.nanoTime()`, `System.currentTimeMillis()`, `measureTime`), a bound asserted with `<`, `<=`, `>` or `>=` against a duration literal (or a constant of the file holding one, or a plain number next to a time) inside `assertTrue`, `assertFalse` or `assert`, and, in any test file, a `withTimeout` of less than 2 s on a real clock (not in a function that calls `runTest` without a real dispatcher, in a `virtualTest` block without one, or in a function of `TestScope` or `VirtualTestScope`; from 2 s on it bounds a wait), without its numbers: how long the good path takes and the bad path the bound is to catch. `separated` is checked: the two on either side of the bound, at least twice apart, at least 1 s from the bound each; an upper bound below 2 s and either side of a two-sided window are `justified` instead, with a reason of at least eight words; one site more than its entry judges; an entry for a bound that is gone | `tools/check/wall-bounds.allow`, `<path> \| <function> \| <bound> \| <count> \| <verdict> \| good <d>, bad <d> \| <reason>` |
| [`real-time.py`](../tools/check/real-time.py) | real time a test cannot control. In a main source set, `TimeSource.Monotonic`, `Dispatchers.Default`, `Dispatchers.IO` or `GlobalScope` written into the code, unless behind `?:` in a statement that takes the test's first (`seams?.dispatcher ?: Dispatchers.Default`, `RuntimeSeams`); in a test source set, a loop that only yields (`while (...) yield()`) and a read of the wall clock (`TimeSource.Monotonic`, `System.nanoTime`, `currentTimeMillis`); inside a `virtualTest` (its block, one handed on to it by a function of the source set, a function on `VirtualTestScope`) any of the first four, `runBlocking`, `Thread.sleep` or a real selector or socket; and a test's dispatcher given to a component without the clock. Not seen: a poll or a clock read behind a helper's name | `tools/check/clock-sites.lock` (main) and `tools/check/real-time.lock` (tests) hold what was there; the counts only go down (`--update`). `tools/check/real-time.allow`: `<kind> <path> \| <how many> \| <reason>`; one not used up is a finding. Nothing inside a `virtualTest` is locked |
| [`test-hooks.py`](../tools/check/test-hooks.py) | a test that sets a global test hook (a `var <name>ForTest` at top level, in an object or a companion object, or a `set...ForTest(x)` function there) and does not put it back to its initial value in a `finally` after the set or in `@AfterTest` (`@After`, `@AfterEach`, `@AfterClass`, `@AfterAll`) of its class; a global hook without an initial value | none: the test resets it, or the hook becomes per instance |
| [`tracked-hashes.py`](../tools/check/tracked-hashes.py) | in every tracked text file, a commit hash by the rule of `commit-msg.sh` above (the two scans are checked to agree): one that names a commit outside the history of `HEAD` and `origin/main`, or a strong cited one that names nothing; write another repository's as `<name>@<hash>` or a URL, a value in backticks | `tools/check/tracked-hashes.allow`, `<hash> \| <reason>`, for a hash of another repository that has to stand alone |
| [`tracked-files.py`](../tools/check/tracked-files.py) | a tracked build cache anywhere (`*.pyc`, `*.pyo`, a file under `__pycache__/`, `.DS_Store`: a Python cache names the checkout's absolute path); a binary file under `tools/` outside the fuzz inputs (`tools/fuzz/corpus/`, `tools/fuzz/ksl/seeds/`); a tracked file, text or binary, that names a home directory of a real account (a macOS, Linux or Windows home directory: `Users` or `home` and the account's name; the tests' placeholder accounts such as `someone` and a fixture's home directory under `$tmp` pass); a tracked file that names, as a word, a name [`privacy.py`](../tools/check/privacy.py) looks for at scan time (the machine's user and host names, `kuicksilver.privacy.names`; the finding gives only the file and line) | none |
| [`wildcard-binds.py`](../tools/check/wildcard-binds.py) | in the test source sets, the harness modules and the samples' tests, a socket bound to the wildcard address in a file that talks to loopback (`127.0.0.1`, `::1`, `localhost`, `getLoopbackAddress()`, ktor-server's `rawHttp`/`slowHttp`): a `tlsConnector`/`sslConnector`/`plainConnector`/Ktor `connector` without `host`, `host = "0.0.0.0"` or `"::"`, a wildcard `InetSocketAddress` handed to a bind or an open (also through a local `val`, or a `val` holding the wildcard host), `java.net.InetSocketAddress(port)`, a bare `"0.0.0.0"` argument of a bind, `.bind(port)`, `.bind(port = ...)`, `.bind()`, `.bind { }`, `.bind(null[, backlog])` or `.bind(localAddress = null)` without an address, `embeddedServer(..., port = ...)` or `embeddedServer(factory, port)` without `host`, `ServerSocket(port[, backlog[, null]])`, `DatagramSocket()`/`DatagramSocket(port)`/`DatagramSocket(port, null)`, an interop server without `host`; in a test source set that runs on Kotlin/Native (any but `jvm*Test` and `android*Test`), loopback or not, a ktor-network `aSocket(...).udp()`/`.tcp()` (a `.configure` between them included) bound to an IPv6 address (a literal, also with a zone ID or as a raw string, an `InetSocketAddress` by position or by `hostname =`, or a `val` whose initializer holds one; a wildcard `"::"` the other rules report counts once), which ktor-network on Native binds as the wildcard `::` and whose datagrams to `::1` never arrive (KTOR-10017: bind with `DatagramIo.open` or `bindTcp`); an entry that matches nothing. On macOS a wildcard socket shares its port with one another process holds on 127.0.0.1, and traffic to 127.0.0.1 reaches that one | `tools/check/wildcard-binds.allow`, `<path> \| <line> \| <reason>` |
| [`kdoc-links.py`](../tools/check/kdoc-links.py) | in the library's main source sets, a KDoc link (`[name]`, `[Owner.member]`, the target of `[label][target]`; not in code spans or blocks) that names no declaration: an unqualified name no class, function, property, constructor `val`, enum entry or parameter of the file declares, or a member its owner (a class of the main sources) declares neither in its body, its constructor, an extension nor a supertype of the main sources; links to other libraries are not checked. Dokka checks the public API's links only, so a renamed option left in internal KDoc was found by review; an entry that matches nothing | `tools/check/kdoc-links.allow`, `<path> \| <link> \| <reason>` |
| [`sentinel.py`](../tools/check/sentinel.py) | a module with tests whose build script applies neither `kuicksilver.kmp` nor `kuicksilver.leak-sentinel`; in `tools/check/sentinel.allow` (the leak sentinel's allowlist, [The leak sentinel](#the-leak-sentinel)): a line without four fields, an unknown mode, an unknown kind (none a main source opens in `LeakRegistry`, nor a ksl counter), a `per-class` line with kinds, a reason under eight words, a class or test no test source declares, a line twice; against every [base](#the-base-commit) (`KSL_BASE`'s, and the merge bases with `origin/main` and `main`; each that has the file): a new line, or a line whose kinds grew | the allowlist itself; it only shrinks |
| [`verification-pins.py`](../tools/check/verification-pins.py) | in `gradle/verification-metadata.xml`, a `.pom` or `.module` entry without a `sha256` or `sha512` (Gradle takes a signature it cannot fetch as none and then wants a checksum: [`pin-metadata.py`](../tools/check/pin-metadata.py) pins it, CONTRIBUTING.md "Dependency verification"), a checksum that is not lower-case hex of its length, an `<also-trust>` under a value `pin-metadata.py` verified by signature, a `<trusted-artifacts>` section, `<verify-metadata>` or `<verify-signatures>` other than true, key servers on, a sample build whose `gradle/verification-metadata.xml` or `gradle/verification-keyring.keys` is not a link to the root file; not seen: whether a pin matches the published file (`pin-metadata.py` and the strict `ksResolveAll` check that) and a metadata file the file does not name (`pin-metadata.py --check` in the `gradle-deps` job) | none |
| [`negative-controls.py`](../tools/check/negative-controls.py) | a `negative_*` test (a `@Test` or `@FuzzTest` of a test source set, an `@Ignore`'d one too, or a C test's label: a string literal that starts with `negative_<what>`, in a `SECTION`, a `CHECK`, an `EXPECT_FAIL` or a table row) that `docs/spec/threat-model.md` does not name (bare, qualified, or by a listed prefix `negative_x_*`), `tools/check/negative-controls.sections` does not place in a section and `tools/check/negative-controls.lock` does not list; a lock line whose test is gone or that is listed elsewhere now; a name the threat model or the sections file lists that is no test, or a prefix that covers none, unless marked `(no test yet: ...)` or `(no test of this name: ...)`; a class qualifier (`FooTest.negative_x`, `negative_x` — `FooTest`) whose class does not declare the test; a sections line out of order, twice, in a section the threat model has no heading for, or for a name its text names; `docs/spec/threat-model-controls.md` or a section's count line out of date | `--update` rewrites the lock with the controls listed nowhere else, one sorted name per line, and writes the sections file out as `docs/spec/threat-model-controls.md` (by section, then by test class) and as each section's count line; commit them with the test |
| [`testcerts-sync.py`](../tools/check/testcerts-sync.py) | a constant of the test PKI's source (`kuicksilver-tls` commonTest `TestCerts.kt`) that is not its DER file of `kuicksilver-native/src/c/test/testdata` (both written by `tools/certs/gen-testcerts.sh`), a DER file without its constant; a tracked `TestCerts.kt` outside `samples/` that is not the source with the package of its directory (and, in a main source set, internal visibility) | none: `--write` derives every copy from the source |
| [`samples-versions.py`](../tools/check/samples-versions.py) | a sample (`samples/*/settings.gradle.kts`) without its own catalog (`gradle/libs.versions.toml`) or that reads the repository's; in a sample's catalog, a version whose name `gradle/libs.versions.toml` has at another value, a library at another version than that catalog or a floor of the repository's build scripts (`settings.gradle.kts`, `build-logic`) gives it, a plugin of the repository's (`org.jetbrains.kotlin.*` against `kotlin`, `com.android.*` against `agp`, by its id, under any key) at another version; a version written in a sample's script instead of its catalog (a coordinate, a plugin's `version "..."`, a `version = "..."`, any version-looking string literal, a `val` too; not in comments, not the `kuicksilver.version` default), or as a version-looking value of a sample's `gradle.properties`; an allow line that matches nothing; not seen: a version built at run time from pieces that do not look like one | `tools/check/samples-versions.allow`, `<file> \| <group:name> \| <reason>`, `<file> \| "<literal>" \| <reason>` or, for `gradle.properties`, `<file> \| <property> \| <reason>`, `mirror of <file>` for a floor held to that file's version; `--write` copies the repository's versions into the samples' catalogs |
| [`plan-rows.py`](../tools/check/plan-rows.py) | a row of the table of `docs/spec/endpoint-selection.md` (its id, `\| A2 \|`) that no row of `ConnectionPlanTest` names first (`Row("A2 ..."`), a plan row whose id is neither a table row nor a failure kind of the spec, and an id the table has twice | none |
| [`test-reads.py`](../tools/check/test-reads.py) | a repository path (`docs/`, `samples/`, `tools/` outside `tools/fuzz/`, `gradle/`, `build-logic/`, a top-level `UPPER.md`) that a module's test reads as a string literal (`File(...)`, `resolve(...)`, `Path.of(...)`, `Paths.get(...)`) and that `build-logic/src/main/kotlin/TestReads.kt` does not declare as an input of that module's test tasks (a test of a guide would pass as up to date after the guide changed); a declared path or module that does not exist | `TestReads.kt` itself |
| [`rfc-blocks.py`](../tools/check/rfc-blocks.py) | in the requirement blocks of `docs/spec/rfc/*.md`: a block that does not parse, a field outside its set (clause, level, status, since, reason, open, req, verify), a done requirement without code and tests, a duplicate id; a section whose Status mark and since are not what its blocks make; a code path that is not tracked or a symbol not declared there; a test item that names no test; a test the section's prose names that no block lists | none |
| [`version.py scan`](../tools/release/version.py) | under `tools/`, `.github/` and `build-logic/` (not in `*-test.sh`), a copy of the version grammar (`(alpha\|beta\|rc)`, `(0\|[1-9]`), a hand-written `X.Y.Z` pattern, a hand-written `X.Y.Z-SNAPSHOT` outside a comment (not in build-logic's `*.gradle.kts`, whose fallbacks are the source and which `local-release.sh` compares) and a hand-written reader of `kuicksilver.version`'s `getOrElse` default: every release tool, workflow and site page takes the form from `version.py check`/`ere` or the module and the default from `version.py default` (`tools/docs/version-at.sh`); an exemption that no longer matches | `SCAN_ALLOWED` in `version.py`, `(path, rule)` with its reason, for a finder that is no validator |

What the checks cannot see: `test-discovery.py` reads the brace structure of the sources, not their types, so a test
whose value comes through a lambda (`= runBlocking { ... }`, a fixture helper) is judged by `test-bytecode.py` alone, and
that one sees the JVM and Android compilations and the samples' only (a test only in an Apple, Linux or Windows source set
is not read there), and a test inherited from a class of another class directory is not followed. `test-sleeps.py` resolves a helper by its name, package and imports, not by types: two
same-named functions both visible to a file (overloads, members of different classes of one package) are taken for one,
a helper of the main sources (`kuicksilver-testing`, `kuicksilver-testkit`) is not followed, a wait written as a busy loop over the clock is no
call it counts, and a new file Git takes for a copy of a file that lost sleeps may take them over. `env-apis.py` matches names, so a lookup
reached through a function of another name (a wrapper) is not seen. `rfc-tests.py` checks that a named test exists, not
that it tests what the row claims. `reproducers.py` knows a reproducer by its name only: one committed under another name
(`seed-*`, a name given with `-exact_artifact_path` or another `-artifact_prefix`) is not asked for an entry, a guard of a
ksl harness reproducer can only be a JVM test of `kuicksilver-native` (the C tests of `tools/c-test.sh` are not named),
a live entry's expected text is only as specific as it is written (a message or a stack frame, not an exception class),
a fix is matched to its plant by the content of the removed lines (a plant that deletes a line equal to one the fix
added, elsewhere in the same file, passes, and so does any edit to a file a fix commit changed), and a plant is a patch a reviewer reads (one that makes a harness throw the expected
text would pass the verifier); whether the records hold is checked weekly and by hand, not on every change. `fuzz-formats.py` and the replay see what a
program's trace says it decoded. `FuzzTraceTest` checks the trace of the two connection programs: every flag and outcome
constant must have its name in the trace, and the constant, value and trace name `tools/fuzz/formats/flags.txt` gives it
(the compiled programs against the same table `fuzz-formats.py` reads from the sources, so a renamed, moved or duplicated
flag fails both), and over every value of the flags byte, of an operation byte and of the 0-RTT
outcome byte, appended to one fixed program, two values with one trace must end alike: the same state, close code and
reason, collection sizes and counters on each side, and, for the connection program, the same bytes of every datagram
either side sent and of every stream byte and datagram an application read (for the 0-RTT program, whose bytes real TLS
randomizes, the length of every datagram and the kind and stream of every event). Not seen: a meaning that fixed program
never reaches (PMTUD switched off in a run too short to probe, a branch only an earlier operation it lacks would open),
a meaning that leaves no trace on the wire, in what the applications read or in those counters before the run ends (a
timer set to fire later), a 0-RTT meaning that changes datagram contents but not their lengths or events, and a meaning
given to a byte read later than the one swept; nor is a decoder change in the other traced programs that their trace does not state. A
decoding that depends on the run (ConnProgram's application calls read nothing for a side without a connection) changes
with a change to the library, not only to the decoder: it fails as a changed decoding and needs its reason. The other
programs trace only what the input decides (the HTTP/2 server target states all its pieces, also those after the core
closed). Targets listed in
`untraced.txt` are not covered (most read the input as the bytes of what they parse; `tls.zeroRttHello`,
`ktor-network.inflate`, `ktor-network.wsGuard`, `client.h1Response`, `server.h1Request`, `quic.rememberedTicket`, `quic.bbrInvariants` and
`http3.h3Connection` have decoders not traced yet; `server.proxyHeader` reads only a mode byte before the header's own
bytes); every Jazzer target is in the campaign's table. The reason rule needs the history: the hosted lint job checks out all of it and compares a push to `main` or `release/**` with the commit before it, anything else with its merge base with `origin/main` (`KSL_BASE`, [the base of every gate](#the-base-commit)); without a base it skips the rule and says so.

`select-races.py` follows a clause's subject only to a `val` or `var` of the same function declared as started with
`launch` or `async` (also through `this@f.` or `CoroutineScope(ctx).`): work started in another function (a Job in a
field, a parameter), a Deferred completed by a callback, a channel of `produce` or `actor`, a started Job reached through
another name or assigned to a `var` declared earlier (`job = launch { }`), and races that are no select (two coroutines
completing one Deferred) are not seen;
`seam` is checked syntactically (a `*ForTest` call in the started block), not that the hook decides the race.
`race-tests.py` knows a race test by its name, so a race test named otherwise is not asked for a seam, and it follows
calls within the file only: a seam reached through a fixture of another file needs an entry. `wall-bounds.py` reads a
bound written as a literal, as a constant of the same file or as a range of literals (`in a..b`); a bound held in a local
variable or computed (`timeout * 2`, `toDuration`, `Duration.parse`), one on the left of the comparison, a comparison
written as `compareTo`, one checked by `if (...) fail()`, a `withTimeoutOrNull` (the test looks at its result in its own
way: an expected null is no latency) and a client's request timeout followed by a look at what completed are not seen,
and the numbers of an entry are what its author measured and read, not a measurement of the check.

**Race tests repeated under load.** [`tools/ci/race-repeat.sh`](../tools/ci/race-repeat.sh) repeats what a branch changed
in its race tests: from the test files changed since the base, a race test as `race-tests.py` names it whose own lines
(declaration and body) changed, and a test whose body gained a line that assigns a `*ForTest` hook (such a line in a helper
outside a test picks its whole class). They run 10 times under CPU load through `tools/ci/flake-hunt.sh`, test by test:
those of `commonTest`, `jvmTest` and `jvmCommonTest` on the JVM, those of `nativeTest`, `appleTest` and `posixTest` as
`macosArm64Test` on a macOS host; other source sets are listed and not run. The base is the newest commit this checkout's
gate passed on having run it (`build/ci/gate/<commit>.stamp` with `result=pass` and `race-repeat=ran`, which the gate
writes) that `HEAD` descends from, so an integration branch
repeats what came since its last gate, else [the base of every gate](#the-base-commit); `--base`, or `KSL_BASE`, names
another. The cost follows the
selection: a branch's own changes take a few minutes (one build per target and 10 runs of the picked tests; nine picks
across four modules took about 70 s for 2 runs), and a first run against `main` with a whole integration branch's worth of
new race tests takes longer. The local gate runs it before step 1 of a full run (not for `--only` or `--from`) and refuses
to start when a run failed (`build/ci/race-repeat.log`); its dry run lists what it would repeat. The hosted CI's lint job
runs its negative controls (`tools/ci/race-repeat-test.sh`, on stubs) and lists the selection against its base commit,
without running it. `--list` prints the selection, `-n` sets the runs.

`--quiet` (`tools/ci/race-repeat.sh --quiet`, also `tools/ci/flake-hunt.sh --quiet`) slows the machine down instead of
loading it, so the runs keep a laptop cool: no busy-loop burners, one test JVM, 3 runs unless `-n` says otherwise, the
build under `nice -n 15` with `--max-workers=1`, `--no-daemon` (a daemon already running would escape the policy below)
and the Kotlin compiler inside it, the test JVMs with `-XX:ActiveProcessorCount=1` (added to a
`-Pkuicksilver.test.jvmArgs` given in `FLAKE_HUNT_GRADLE_ARGS`; `FLAKE_HUNT_QUIET_JVM_ARGS` replaces the flag), and on
macOS the whole build under `taskpolicy -b`, the background band that runs on the efficiency cores and that every process
the build starts inherits. Every 5 s the build's process tree is written with each process's priority to
`quiet-ps.txt`, and the summary counts the samples of test processes outside the background band (priority 4), so a
test JVM that escaped the policy shows. On Linux it is `nice` and the JVM flag only. It models a slow, single-CPU runner, not a loaded
one: a race that only a busy machine's preemption opens may need the default mode.

`deadline-sites.py` resolves the kotlinx functions exactly from each file's imports, but its timer and select forms are
syntactic: a deadline through another library (Ktor's `HttpTimeout`), through a project helper (only the helper's own
definition is a site), a timer that neither begins with `delay` nor cancels after it, or one started otherwise than by
`launch`/`async` (a `Timer`, `invokeOnTimeout`) is not seen. `test-hooks.py` matches hooks by name and owner, not by
types (writes are `=`, `+=`, `-=`, `++`, `--` and a property reference's `set`; a scope function on the owner names it;
a reset after `if`, `else` or a `when` branch counts for nothing): a hook set through reflection or through a variable
holding its object (when an instance property shares its name), a global `val` holding mutable state (an
`AtomicReference`, a `MutableStateFlow` set through `.value`), a name not ending in `ForTest`, a reset skipped by an early
`return` in its `finally`, and background work of an earlier test that outlives the reset are not seen; there is no
runtime check (the JVM cannot read a static field without initializing its class). `tracked-hashes.py` sees
what `commit-msg.sh` sees, in text files only, and the CI `lint` job's shallow clone only lists what it would fail. `wildcard-binds.py`
reads Kotlin and Java syntax, file by file: an address built in another file or passed as a parameter, a wildcard in a
string template or a constant of another file, a file that reaches loopback only through another file's helper (other than `rawHttp`/`slowHttp`), a null
address held in a variable (`DatagramSocket(0, addr)` with `addr = null`), a port by position held in a variable neither
declared as an `Int` nor named like a port (`embeddedServer(Netty, p)`), an IPv6 address a ktor-network bind takes from a parameter or another file or builds in a string template, an IPv6 `InetSocketAddress` held in a variable, a ktor-network bind not chained to its `aSocket(...).udp()`/`.tcp()` (a builder held in a variable, a call between them other than `configure`), and scripts or external peers are not seen; library code is out of its scope (the ktor-client HTTP/3 pool and
`QuicConnection.rebind` pick the loopback address for a loopback peer themselves). It also reports two false findings, to judge in
`wildcard-binds.allow`: a `.bind(null, x)` of something that is not a socket, and `embeddedServer(factory, x)` whose `x`
is named like a port but is not an `Int` (read as the port by position).

**Merging the locks.** `test-count.lock` has one sorted line per test, so two branches that add tests to different
classes merge without a conflict. On a conflict in any lock (`test-count.lock`, `test-sleeps.lock`, `rfc-tests.lock`),
take either side, run the check with `--update` on the merged tree, and read the diff of the lock against each parent:
a line of `test-count.lock` removed there is a test the merge dropped, a finding of the review rather than a conflict to
resolve by hand (in the other two locks a removed or lowered line is a gain).

The subject check also runs as a Git `commit-msg` hook. To install it in a clone (all its worktrees share the hook; Git
runs a hook from the top of the working tree, so each worktree runs its own copy of the script):

```sh
hook="$(git rev-parse --git-path hooks/commit-msg)"
printf '#!/bin/sh\nexec bash tools/check/commit-msg.sh "$1"\n' > "$hook"
chmod +x "$hook"
```

The hook reads the first line of the message that is not a comment; Git's own merge, revert and autosquash subjects
(`Merge ...`, `Revert "..."`, `fixup! ...`) pass there, and the gate fails a `fixup!` that was not squashed.

**Cited hashes.** A rebase or a rewrite of the dates gives every commit a new hash, and a message that cites an old one
points at nothing. `commit-msg.sh` reads the whole message (the hook: without `#` lines and below the `git commit -v`
cut) for words of 7 to 40 hex digits standing alone, not after `/ @ # = + -` or a single `.` (paths, URLs,
identifiers; `a..b` counts) and not followed by `...` (a truncated value). A word is strong when it is lower case, has
a digit and a letter and is not quoted; a number (`40636584799`), a word like `defaced`, an upper-case or a quoted
value (`` `ca5babe14fa53a74` ``) is weak. It is cited after `commit`, `commits`, `review of`, `fix of`, `fixes`,
`fixed in`, `follow-up to`/`of`, `reverts`, `since`, `before` or `after`, and so are the next hashes of a list after
one (`Review of a, b and c`). A word that names a commit in this clone (also one only the reflog keeps) fails unless
one commit with that prefix is in the history of the tip or of `origin/main` (a published commit is never rewritten;
strong words anywhere, weak ones when cited); a strong cited word that names no commit fails too (a value after
`since` or `after` is quoted in backticks), and any other word is taken for a value. Each word counts once per
commit. The message is read bytewise (`LC_ALL=C`, so text in any encoding is read), and a scan that fails is an
error (exit 2), never a pass. Write another repository's or another
branch's commit as `<name>@<hash>` (`quic-go@432b156`) or as a URL. Commits already on `origin/main` are not read, so
the stale citations published before the check stay; Git's `(cherry picked from commit ...)` line names the source on
another branch and is not read. The CI `lint` job checks out one commit (no `fetch-depth`), so it runs the negative
controls only; in a shallow clone the range check lists what it would fail as unchecked and passes.

What it cannot see: a stale hash whose object is gone (a fresh clone, after `git gc` dropped the reflog's) and that
follows no keyword (`c0ffee123 dropped the deadline`, an example hash); a weak word whose object is gone; a hash after `@`, in a path
or a URL; a hash on a `(cherry picked ...)` line; a message whose comment character is not `#` (the hook).

Not covered by the local gate: running the `mingwX64` test executables and the Windows C tests (`ksl_test.exe`;
hosted CI only), the C tests under sanitizers
on Linux, the undecided-connect path of `TcpSocketsNativeTest.negative_anUndecidedConnectEndsAtItsLimit` (where a VPN in
TUN mode answers or refuses a connect to TEST-NET-1 within 500 ms the test prints `SKIPPED ...` and passes; the hosted
CI's Linux `test.kexe` steps set `KSL_REQUIRE_UNDECIDED_CONNECT=1`, passed into the container through `KSL_DOCKER_OPTS`,
which turns that skip into a failure, as a hosted runner leaves the connect undecided), and a physical iOS device ([ios.md, Device checklist](guide/ios.md#device-checklist)). Interop results and
their analysis are in [docs/spec/interop.md](spec/interop.md).

### The base commit

The checks that compare a branch with where it started (`fuzz-formats.py`'s reason rule, the renames `test-sleeps.py`
carries, `sentinel.py`'s ratchet, the tests `tools/ci/race-repeat.sh` repeats and the modules
`tools/ci/changed-modules.sh` scopes the old-platform steps to) take that commit from one place,
[`tools/check/gitbase.py`](../tools/check/gitbase.py): the commit `KSL_BASE` names when it is set (empty: there is none),
else the merge base of `HEAD` with `origin/main`, else with `main`. The hosted lint job has no local `main` (it fetches
`origin/main` only), so `origin/main` comes first; it sets `KSL_BASE` to the commit before a push, or to that merge base,
and `lint-gates.sh` exports the same value to every check when it is unset. Two exceptions say why: a ratchet
(`sentinel.py`) compares with every base it finds (`KSL_BASE`'s and both merge bases), so neither a stale `main` nor a
stale `origin/main` lets in what the other forbids; `race-repeat.sh` takes `--base`, then `KSL_BASE`, then the last gate
this checkout passed that `HEAD` descends from, and only then the merge base. The negative controls of `test-sleeps.py`
and `race-repeat.sh` run in a checkout without a local `main`; `gitbase.py --scan` (lint gates, group `negatives`) refuses a
merge base with `main` or `origin/main` computed anywhere else under `tools/` and `.github/` (its negative controls,
`tools/check/gitbase-test.sh`, end with that scan of the repository).

### Proposed check: lossless hand-offs between coroutines

Not in the gate yet; it is meant to join the static checks under `tools/check` once their shared Kotlin scanner is on
`main`. A coroutine channel's `receive` has a prompt cancellation guarantee: an element already handed to a receiver
that is cancelled before it resumes is dropped unless the channel has `onUndeliveredElement`, and a `flow {}` builder's
`emit` checks the collector's job after the element was taken. Where the element is data or ownership (a capsule, a
request, a peer's stream, a pooled buffer), that is a loss or a leak; `HandOffQueue` in kuicksilver-http3 is the
lossless form. The check would flag, in production source sets:

- a `Channel(...)` whose element type is not `Unit` (declared or inferred from the property type) without an
  `onUndeliveredElement` argument or trailing lambda, when one of `receive`, `receiveCatching`, `onReceive`,
  `receiveAsFlow`, `consumeAsFlow` or `for (x in ch)` reads it;
- `produce`, `actor`, `callbackFlow` and `channelFlow` whose element type is not `Unit`;
- `flow { ... emit(<call that takes an element>) }`, the shape that loses an element to a collector cancelled while it
  ran.

- `select { ch.onReceive { ... } }` on a channel that is exposed publicly as a `ReceiveChannel`;
- a public `Flow` backed by an ownership queue (as `CapsuleStream.capsules` is) whose KDoc does not carry the operator
  caveat: `buffer`, `flowOn`, `conflate`, `produceIn`, `shareIn` and `stateIn` collect ahead in another coroutine and lose
  what they took and had not delivered when the collection is cancelled.

Each finding is either fixed or listed in an allowlist with its reason ("HTTP datagrams: unreliable by RFC 9297",
"single internal consumer, cancelled only with its connection"). Negative controls feed it the forms a regex misses:
an element type inferred from a factory function or a typealias, a channel exposed as `ReceiveChannel` and read in
another file, `select { ch.onReceive }`, comments and string templates that look like code.

## 6. Hosted CI

[`.github/workflows/build.yml`](../.github/workflows/build.yml) is the CI counterpart of the local gate: the same step
names, and the same module and interop case lists from [`tools/ci/matrix.sh`](../tools/ci/matrix.sh). It runs on pushes
to `main` and `release/**`, on pull requests to them, weekly, and by hand. The QUIC Interop Runner jobs run only weekly
and by hand, so hosted CI does not repeat every local step on every push. Its jobs: `lint`; `gradle-deps` (every configuration resolved once with dependency verification on, its dependency
cache shared with the other jobs: [Dependency verification](../CONTRIBUTING.md#dependency-verification)); the OpenSSL
builds in Docker; `linux` (x64 and arm64: C tests, `libksl.so`, JVM suites, system OpenSSL; on x64 also the Autobahn|Testsuite against the JVM WebSocket server and client); `linux-native` and
`linux-native-arm64` (Kotlin/Native test executables; `linux-native` also runs h2spec, h3spec and the Autobahn|Testsuite against the linuxX64 executable); `windows` (the `mingwX64` test executables and the C tests on a
Windows runner); `windows-jvm` (JVM suites on Windows against the mingw-w64 dll); `windows-loops-bench` (by hand only, with `only=windows-loops-bench`: `MultiLoopBenchmark` on Windows, not a gate); `openssl-next` (weekly, or by hand with `only=openssl-next`: the newest OpenSSL 4.x built on linux-x64 and macos-arm64 with the C tests and a JVM smoke test; `continue-on-error`, never required, no artifact); `apple` (ABI dumps, ASan C tests, JVM suites, the Intel-Mac library, the double build) and `apple-native` (`macosArm64`
and `iosSimulatorArm64` suites, `iosArm64` compiled, the release `Kuicksilver.xcframework` built); `android` (API 24 and 35 emulators); `jdk-compat`
(tests on JDK 17 and 25); `jvm-jar` and `consumer-smoke` (the jar with all five JNI libraries, a sample and the Compose demo's Android app built
from a local publication); and, weekly or on request, the QUIC Interop Runner against the six peers, and by hand against its other implementations
([the wide interop run](#the-wide-interop-run)). Nothing in it publishes,
signs or reads a secret, and pull requests from forks run with read-only rights; a maintainer approves the workflow
runs of every pull request from an outside contributor before they start (repository setting).

Every job that runs tests or builds an artifact also uploads a `verify-<job>-a<attempt>` artifact: the test counts, outcomes and
artifact sizes of that job and nothing of the runner (`tools/docs/verify.py collect`). For a release, `pages.yml` turns
the artifacts of the release commit's green run into the "How we verify" pages of the documentation site (platform matrix,
engine interop, conformance suites, fuzzing, sizes, benchmarks, the RFC compliance summary), and refuses data of any
other commit or run ([release.md](release.md), "Every release", step 9); after every green push run on `main` it
publishes the same pages, with the guide and API reference that run built, as the development snapshot `/dev/`. Each such run also adds its allocation
gate, idle footprint and artifact size figures to the benchmark history the benchmarks page draws ([benchmarks.md,
History in CI](benchmarks.md#history-in-ci)).

Hosted CI is not the release gate: a release needs the local gate record (stage 5). A repository ruleset (id 27195213)
covers the default branch and `refs/heads/release/*`: they cannot be deleted and take no non-fast-forward push, and
nobody can bypass it. It requires no status check or pull request, so nothing requires a hosted run to be green before a
change lands; the hosted results are read, not enforced. The other workflows:

- [`codeql.yml`](../.github/workflows/codeql.yml): CodeQL security queries over the C shim and the Kotlin JVM code, on
  pull requests and pushes to `main` and `release/**`, and weekly;
- [`scorecard.yml`](../.github/workflows/scorecard.yml): OpenSSF Scorecard, weekly and on pushes to `main`;
- [`gradle-wrapper.yml`](../.github/workflows/gradle-wrapper.yml): `gradle/wrapper/gradle-wrapper.jar` must be the jar
  of an official Gradle release (Gradle's wrapper-validation action), on pull requests and pushes to `main` and
  `release/**`; a single short job, because Scorecard's Binary-Artifacts check accepts the checked-in jar only when such
  a workflow has a successful run for the newest commit of `main`;
- [`perf.yml`](../.github/workflows/perf.yml): the interop runner's throughput measurements against the floors of
  `tools/interop/perf-thresholds.json`, by hand only (shared runners are too noisy for a weekly verdict; the workflow
  is disabled in the repository settings until the maintainer enables it again); the floors warn and do not fail yet;
- [`fuzz.yml`](../.github/workflows/fuzz.yml): a fuzzing campaign, one runner per target, weekly (2 hours per target)
  and by hand. A finding fails the job and notifies the maintainers; its reproducer and logs are never uploaded,
  because artifacts of a public repository are public and a finding stays private until it is fixed (that a target
  found something is visible in the public run, what it found is not). Its `reproducers` job runs
  `tools/fuzz/reproducers-verify.sh`: with each plant of `tools/fuzz/reproducers.txt` applied in turn, every live
  reproducer must fail again with its recorded failure, every dead one must still pass, and every guard test must fail;
- [`release.yml`](../.github/workflows/release.yml): a hosted release, not used ([release.md](release.md#alternative-the-release-workflow-not-used));
- [`interop-image.yml`](../.github/workflows/interop-image.yml): publishes the interop images of a released version to
  GHCR, by hand;
- [`triage.yml`](../.github/workflows/triage.yml): labels every new issue `triage`, so one opened through the API or by
  a tool, which skips the issue forms (they set the label themselves), is not left unlabelled ([CONTRIBUTING.md,
  Reporting bugs](../CONTRIBUTING.md#reporting-bugs)); no action and no checkout, a token that may write issues only;

### The wide interop run

The weekly run and the gate test six peers, whose required cells must be green. Before a release the runner's other
implementations are tried too, by hand: aioquic, neqo, kwik, lsquic, mvfst, s2n-quic, xquic, go-x-net, rama, nginx and
haproxy (servers only) and Chrome (a client only), with both images of ours, a job per image and peer.

```bash
gh workflow run build.yml --ref <branch> -f interop_scope=wide -f only=linux,interop-images,interop-wide
gh workflow run build.yml --ref <branch> -f interop_scope=all -f only=linux,interop-images,interop,interop-wide
gh workflow run build.yml --ref <branch> -f interop=true        # interop_scope=usual: the six peers, as every week
```

- `wide` runs the other peers (38 jobs), `all` those and the six (50); `wide` with `interop=true` is `all`. GitHub
  starts as many at once as the account's plan allows (20 on the Free plan) and queues the rest. `only` leaves out the jobs the interop run does not need; the cells
  of a peer job it leaves out are `MISSING` in the table.
- The peers, their roles and their images by digest are in
  [`tools/interop/wide-peers.json`](../tools/interop/wide-peers.json);
  `python3 -I tools/interop/wide-peers.py refresh [peer...]` moves the digests to what the tags name now, and its `check`
  is one of the lint gates. The six usual peers and the simulator are run by the tag the runner
  lists; each job writes the digest it really had into `images.txt`, and the table lists them all.
- The cases are the usual ones and `connectionmigration`; the peers `wt-<name>` are the implementations of the runner's
  WebTransport suite (`run.py -p webtransport`) and run its seven cases, a section of its own in the table. A red cell
  is run three times more and shown as `1/4 red`; no repeat replaces a verdict, so a cell that was red once is never
  green.
- The `interop-table` job always runs last and merges every cell, as server and as client, into one table: in the job
  summary and in the artifact `interop-table-a<attempt>`, as Markdown and as JSON
  ([`tools/interop/merge-results.py`](../tools/interop/merge-results.py)). A role a peer lacks is `n/a`. A red cell only
  informs. What is no result fails the job and is named at the top of the table: a cell nobody left a verdict for
  (`MISSING`); a peer whose image the runner refused (`not compliant`), which fails that peer's job too; a case our own
  endpoint ended with 127 (`our exit 127`), which the runner reports as unsupported like the peer's and
  [`run-with-notes.py`](../tools/interop/run-with-notes.py) tells apart; a case the runner itself called unsupported
  because neither side left the key log it needs (`not judged`; a peer's client that sent no QUIC packet at all only lacks
  the case, `? (sent no packet)`); a `handshake` or `transfer` the peer does not support,
  or a role with no supported case, but for the cells `unsupported_basics` of `wide-peers.json` names (Chrome
  speaks HTTP/3 only); results of different commits. In scope `all` the `interop` jobs still
  fail on a red required cell.
- `9/200 asked again` beside a WebTransport datagram cell: that many requests more were sent for 200 files, because no
  answer came within half a second. The simulator's link loses nothing in these cases, so none is expected; above 1 %
  the table shows it, since datagrams an endpoint drops would hide behind the repetition. It fails nothing.
- `-f interop_baseline=<run id>` compares with the table of an earlier run, `-f interop_baseline=<path>` with a table
  (JSON) in the repository; cells that got worse are listed and fail nothing.
- `merge-results.py --public <file>`, by hand on the downloaded artifacts, takes a result file of the public QUIC Interop
  Runner and prints beside each cell with a red verdict how many other implementations pass and fail the same case with
  the same peer. The webtransport suite has a result file of its own there: give `--public` twice. The workflow does not
  use it and downloads no such file. The commit and the run in the table come from the jobs' `images.txt`; `--commit` and
  `--run` give them for artifacts without one.

On a local host with Docker: `bash tools/interop/run-local.sh --wide --repeat-red 3 -t handshake,transfer neqo`.

## 7. Before a release: soak, fuzzing, benchmarks

These run by hand on the maintainer's machine; each has a computed verdict, not a judgement.

- **Soak.** `kuicksilver-soak` runs the whole stack on real UDP for hours against a weighted mix of transfers, aborts,
  idle timeouts, stateless resets, migrations, 0-RTT, endpoint and client churn and Ktor requests, and samples memory,
  descriptors, threads, native objects and the library's own tables. A run passes when every series is flat after
  warm-up, every countable resource returns to its idle baseline after the load stops, every native object is gone
  once the servers stopped and their identities closed, and unexpected failures stay under 0.5% ([CONTRIBUTING.md, Tests](../CONTRIBUTING.md#tests), "Soak and churn"). Before a release: 24 to 72 hours.
  For 0.2.1 these were a 24-hour Kotlin/Native soak and a 37-hour JVM soak ([roadmap.md](roadmap.md)).
- **Whose bytes.** `MixedDataTest` (`kuicksilver-ktor-client`, JVM) sends bytes that say whose they are over HTTP/1.1, HTTP/2,
  HTTP/3 and WebTransport at once, with resets, cancels and closes in the middle of writes, and looks at every byte that
  arrives. Its short form is an ordinary test; `-Pkuicksilver.mixedData.minutes=<m>` runs the long one.
- **Fuzzing campaigns.** [`tools/fuzz/campaign.sh`](../tools/fuzz/campaign.sh) fuzzes every Jazzer target (TLS, QUIC,
  HTTP/3, QPACK, HTTP/2, HPACK, HTTP/1.1, WebSocket, HTTPS records, and stateful fuzzers of QUIC and HTTP/2 connections; `campaign.sh list`) and the libFuzzer harness of the `ksl` C parsing
  code, resumably and in slices, locally and in the weekly hosted run (stage 6); the grown corpora are minimized into
  `tools/fuzz/corpus/`, which the gate replays. A Jazzer target's corpus input is named by the SHA-1 of its bytes, as the
  merge names it, and `CommittedCorpusReplayTest` fails on one that is not (a rewrite renames the file); the ksl harness's
  inputs (`ksl.parsers`) are named by the FNV-1a 64 of their bytes (`tools/fuzz/ksl/fnv.h`, as the driver names them), and
  `tools/c-test.sh` fails on one that is not before it replays them (`tools/fuzz/ksl/corpus-names.c`; `--rename` renames, and
  `campaign.sh minimize` and `prune` rename a merge's output with it, since libFuzzer's merge on Linux names inputs by SHA-1). A crash becomes a committed input, a unit test and a fix, and is
  handled as a private vulnerability report until it is fixed when it may be reachable by a peer. For 0.2.1: 2 hours per target.
  The weekly hosted run is `fuzz.yml`, whose findings stay private; ClusterFuzzLite is not enabled, because it would
  publish a finding's input (an artifact) and stack trace (the job log). `.clusterfuzzlite/` is kept OSS-Fuzz-compatible
  for a future OSS-Fuzz application: it builds the same Jazzer targets (the ksl harness aside) the way OSS-Fuzz builds a
  project, checked by hand with `docker build -f .clusterfuzzlite/Dockerfile`, the image's `compile`, and
  `run_fuzzer <target>` in the OSS-Fuzz base runner image.
- **Browsers.** WebTransport with Chrome (`./gradlew :kuicksilver-ktor-server:jvmTest --tests
  'io.kuicksilver.ktor.server.browser.ChromeWebTransportTest' -Pkuicksilver.browserTests=true`, also the
  `--with-browser` step of the gate) and Firefox (`tools/interop/wt-firefox-manual.sh`), and Safari by hand
  ([interop.md](spec/interop.md)). One run in each browser changes the server's QUIC-LB configuration
  (`updateLoadBalancer`) while the session is open: the server then asks the browser to retire its connection IDs (Retire
  Prior To), and since 0.3.0 it closes a connection whose RETIRE_CONNECTION_ID names the ID of the packet that carries it
  (RFC 9000 §19.16). In Chrome that is `ChromeWebTransportTest.chromeSessionOutlivesAQuicLbChange` (part of the command
  above), in Firefox `WT_LB_CHANGE=1 tools/interop/wt-firefox-manual.sh`; the page's steps must all pass after the change.
  Our own client's side is pinned by `endpoint.EndpointCoreTest.quicLbBackToBackUpdatesWaitForRetirements`.
- **Benchmarks.** [docs/benchmarks.md](benchmarks.md) compares goodput, CPU per GB and handshakes per second with
  quiche, quinn and msquic (`tools/bench/run-table.sh`), with its caveats: one Apple Silicon host, and the amd64 peer
  images run emulated. It is rerun for releases that change performance, not for every release.

## 8. The release

A release is built, checked, signed and uploaded from the maintainer's Mac by
[`tools/release/local-release.sh`](../tools/release/local-release.sh) ([release.md](release.md#every-release)). It refuses
a commit without a passing full gate record, a dirty tree, the wrong branch, a version already on Maven Central, a
`CHANGELOG.md` without the version and date, toolchains other than the pinned ones, and missing credentials; its
refusals have their own tests, run by the gate. It rebuilds all twelve OpenSSL targets from the signature-checked
tarball, checks every native library (architecture, exports, imports, OpenSSL version, no sanitizer or debug sections),
counts the deployment against the Central limits and uploads one signed deployment, which a maintainer publishes after
Central validates it.

A prerelease can be published on GitHub only, never on Maven Central, with `--github-prerelease`
([release.md](release.md#prereleases-on-github-only)); `--central-prerelease` sends a prerelease to Central instead
([release.md](release.md#prereleases-on-maven-central)), as for 0.3.0-rc1; without either mode the script refuses a
prerelease. The GitHub-only mode refuses a final version, runs the same preconditions, build, checks, signing and home-directory scan, does not read or
pass on the Central Portal token and uploads nothing. Instead of the deployment it writes a signed Maven
repository zip of the publication (every artifact with its POM, Gradle module metadata, `.asc` and checksums), a short
file that says how to consume it, and a signed `SHA256SUMS` of every asset, for the maintainer to attach to the GitHub
prerelease. The Swift package commit is prepared as for a release, its binary target the zip of the GitHub prerelease.
Its tag is immutable, so it is pushed last, in this order: an empty package built for the iOS Simulator and iOS
against the local zip (`tools/release/swift-package-check.sh local`); the GitHub prerelease as a draft with the
xcframework zip, whose asset and GitHub's digest are checked against `Package.swift` (`swift-package-check.sh remote
--draft`) before it is published, and the public URL once it is (`remote`); then the Swift package tag, after
`swift-package-check.sh prepush`; then an empty package resolved with `exact: "<version>"` (`resolve`). Commits and
tags are made in UTC, and the checks refuse any other time zone. The clone of the Swift package gets a pre-push hook
([`tools/release/swift-package-pre-push.sh`](../tools/release/swift-package-pre-push.sh)) that runs the same checks on
every push of it, so the immutable tag does not depend on running them by hand: a tag is pushed only as the signed,
annotated tag of the release identity, never as a bare commit, and the clone's own git config carries that identity
(`user.name`, `user.email`, and `kuicksilver.swift.author`, which the checks read): the release key's identity
`Kuicksilver <hello@kuicksilver.io>` for its commit and its tag, whatever the Mac's global one is. A published prerelease does not start `pages.yml`;
its documentation site is built by hand (`gh workflow run pages -f version=<version>`), and `/latest/` stays the newest
final release.

### Privacy pre-push hook

Nothing published may say who or where the maintainer is: no time zone in a commit or tag, no identity but the
configured one, no name, home directory or host name in an author, committer, commit message, added line, changed
path or binary file (a `.pyc` names its checkout, a fuzz input may hold a name: the whole content of each binary file
a commit adds or changes is searched, with its UTF-16 text, the entries of a zip or jar and every member of a gzip or
zlib stream decoded; what cannot be read to its end, a bomb, a corrupt, truncated or encrypted entry, an archive nested
too deep, is refused as "not fully scanned"); and a
tag (only release tags are pushed here, whatever their name) is pushed only as an annotated tag signed by the release
key (checked against `tools/release/kuicksilver-release-key.asc` and its pinned fingerprint).
[`tools/hooks/pre-push`](../tools/hooks/pre-push) refuses such a push;
`tools/release/local-release.sh` refuses to run until it is installed in the checkout and the names and the identity
are configured, while the checkout's `user.name <user.email>` is not that identity, and while the tagger is not a user
ID of the release key (GitHub shows a signed tag as Verified only then). Release tags are made with the tagger per
command (`git -c user.name=… -c user.email=… tag -s`, as the script prints it), so commits keep the checkout's identity. The
hook checks the commits the remote does not have (by a named remote's tracking refs, else by listing it; a remote that
cannot be listed refuses the push), also after a force push. The
names live in the checkout's git config, never in the repository (a space in a name matches ' ', '.', '_', '-' or
nothing; any case; a configured name is found anywhere, also inside a longer word, while the user and host names of
the machine are found as words only, and over built artifacts `build-paths.py` holds every name to the word rule). One matcher decides, for the hook,
`tracked-files.py` and `build-paths.py`: [`tools/check/privacy.py`](../tools/check/privacy.py), with one list of
generic and placeholder accounts that are not looked for:

```
ln -sf ../../tools/hooks/pre-push "$(git rev-parse --git-common-dir)/hooks/pre-push"
git config --add kuicksilver.privacy.names "<first name> <last name>"     # once per name, alias or spelling
git config kuicksilver.privacy.identity "<name> <email>"                   # the only author and committer
git config kuicksilver.privacy.tagger "Kuicksilver <hello@kuicksilver.io>"  # the only tagger: the release key's identity
```

Commit and tag with `TZ=UTC`. The same names, the user and host names of the Mac and its temporary directories are
also looked for in every release output by `tools/check/build-paths.py`, at scan time, with e-mail addresses off its
allowlist and checkout fragments without their home (a worktree's directory). On a hosted runner no private name is configured, so there the
scan finds only the runner's names; the release scan runs on the maintainer's Mac, where the names are.

The hook guards against accidental leaks of the maintainer's own data (a build path in a `.pyc`, a name in a fuzz
input, a jar or a log committed by mistake); it is no defence against someone who crafts an archive to slip a name
past it. A merge is read against its first parent, so what only the merge adds is searched too. What a hand-crafted
file can still get through, accepted:

- the members of a tar are read as the tar's bytes only: a compressed member (a `.gz` or `.z` inside a tar) is not
  opened, and a jar inside it only as the zip after other bytes;
- a zlib or gzip stream that does not start the blob (a PNG's IDAT chunk, a PDF stream) is not inflated, nor are xz,
  bzip2, zstd or brotli outside a zip;
- a name split across two zip entries, or across two members of a stream, is not found;
- a file Git takes for text (no NUL byte in its first 8000 bytes) is searched as the lines it adds only, not decoded;
- a home path right after a letter or digit (a length byte in a class file's constant pool) is not taken for one: the
  same rule keeps a test fixture's home under its temporary directory out of the findings;
- the other way, a binary that merely starts like a zlib stream (`x^` and a byte) and is not one is refused as
  "not fully scanned": that case fails closed.

- **Signatures.** Every artifact on Maven Central and the `v<version>` tag are signed with the release key
  (`22C1F2E4FCE94B28EB2C7DB0492ABD95C8D0EC68`).
- **SBOM.** A CycloneDX 1.6 SBOM of every publication, with the statically linked OpenSSL as a component, validated
  against the schema and attached, signed, to the GitHub release
  ([release.md, Supply chain](release.md#supply-chain-sbom-and-provenance)).
- **Provenance.** A signed in-toto statement with a SLSA provenance v1 predicate: the source commit, the toolchain and
  OpenSSL pins, the gate record and the digest of every uploaded file. This is SLSA Build Level 1: the same machine and
  person build, describe and sign, and no hosted build platform witnesses it ([release.md](release.md#build-provenance)).
- **Verification.** [`tools/verify/verify-release.sh`](../tools/verify/verify-release.sh) checks the tag, every
  signature, the SBOM and the provenance, and rebuilds the native libraries that are reproducible on a Mac, comparing
  them byte for byte with the published ones; the Linux and Windows JNI libraries, the `mingwx64` archives and the
  Kotlin and Gradle outputs (class files, klib IR) are not reproducible yet
  ([verifying.md](verifying.md#which-native-libraries-are-reproducible)).

## 9. After a release

[SECURITY.md](../SECURITY.md) is the process for vulnerabilities: private reports through GitHub, response and fix
targets, coordinated disclosure, GitHub Security Advisories, and the commitments for OpenSSL advisories that affect the
bundled OpenSSL (a patch release within 72 hours for Critical and High, within 7 days for other reachable issues). New
classes of bugs found after a release are added to the [Review checklist](../CONTRIBUTING.md#review-checklist).
