<!--
Copyright 2026 The Kuicksilver Authors
SPDX-License-Identifier: Apache-2.0
-->

# Contributing to Kuicksilver

Thank you for helping. Kuicksilver is a network security component, so the bar for changes is high and the process is
explicit: an issue first for anything that changes behaviour or API, and tests that fail before the fix.
This document says how to build, test and propose changes; [docs/process.md](docs/process.md) describes
every stage a change goes through before it reaches a release, and [GOVERNANCE.md](GOVERNANCE.md) who decides and how.
By participating you agree to the
[Code of Conduct](CODE_OF_CONDUCT.md). Security issues go through [SECURITY.md](SECURITY.md), never a public issue.
Questions about using Kuicksilver, and ideas not yet ready for an issue, go to
[GitHub Discussions](https://github.com/kuicksilver/kuicksilver/discussions).

## Building

### Prerequisites

| Tool | Needed for |
|---|---|
| JDK 21 | Gradle and the build (the toolchain is 21; JVM bytecode targets 17) |
| `curl`, `gpg`, `perl`, `shasum` | fetching and verifying the OpenSSL tarball, building OpenSSL |
| A C compiler (clang or gcc) | the `ksl` shim and its C tests |
| Docker (with `linux/amd64` and `linux/arm64`) | OpenSSL and `libksl` for Linux (manylinux2014, glibc 2.17) and Windows (mingw-w64), Linux test runs |
| Android SDK with NDK r28+ (r27 works: the scripts pass the 16 KiB page flags) | the Android AAR, and the Apple targets' archives (its `llvm-ar` writes them, its `llvm-objcopy` prefixes OpenSSL's symbols); set `ANDROID_NDK_ROOT` or let the scripts pick the pinned NDK, else the newest, in the SDK |
| macOS with Xcode | Apple targets (cinterop needs a Mac host) |
| Python 3 | tools under `tools/` (symbol maps, QPACK tables, link and reference checks) |

The Gradle wrapper (`./gradlew`) downloads Gradle; Kotlin/Native downloads its toolchain into `~/.konan` on the first
native build. Please keep builds polite on shared machines: `--max-workers=2` is what the scripts use.

### OpenSSL

The project builds its own OpenSSL from a pinned release. `gradle/openssl.toml` holds the version, the tarball's
SHA-256 and the release signing key's fingerprint; `tools/openssl/fetch.sh` downloads the tarball and its signature,
checks the signature against the vendored key (`tools/openssl/openssl-release-key.asc`) and the SHA-256, and unpacks
it. `tools/openssl/build.sh <target>` builds a static OpenSSL with the flags in `tools/openssl/configure-flags.txt`;
Linux and mingw targets go through Docker (`tools/openssl/build-docker.sh`). On Kotlin/Native the OpenSSL symbols are
renamed with a `ksl_ossl_` prefix (`tools/prefix`, ADR-0007) so that another OpenSSL in the same binary cannot clash.

You rarely call these scripts by hand: the Gradle tasks (`opensslBuild<Target>`, `buildJniHost`, `buildAndroidJni`,
`buildKslA<Target>`) run them on demand. Outputs land in `build/openssl/<target>` and `build/openssl-prefixed/<target>`.
The scripts add your `CPPFLAGS`, `CFLAGS` and `LDFLAGS` (and, where the compiler is the host's, `CC`) to their own; releases
are built without them ([Building from source](docs/guide/building.md#your-compiler-and-flags)).
Never edit the pin without also updating the SHA-256 (and the key fingerprint if the signer changed), and never
disable the signature check.

### Dependency verification

Gradle checks every plugin and dependency it resolves against `gradle/verification-metadata.xml` (threat model 3.11): a
PGP signature by a key trusted for that publisher's group (the keys are in `gradle/verification-keyring.keys`, so no key
server is needed), or a SHA-256 for artifacts that are not signed or whose key no key server has. An artifact that
matches neither fails the build, the release included. The same holds for every repository: a checksum or signature
belongs to the artifact (group, name, version, file), never to the repository that served it.

In CI (`kuicksilver.centralMirror=true`, set by `.github/actions/setup` unless switched off, below) the builds ask
Google's mirror of Maven Central (`https://maven-central.storage-download.googleapis.com/maven2/`, Google's official
mirror of Maven Central, over HTTPS and without credentials) before Central itself, in `settings.gradle.kts`,
`build-logic/settings.gradle.kts` and the samples. Central answers 429 Too Many Requests to GitHub's runners when many
jobs resolve at once (runs 45958310638, 45987232788). Central stays the fallback: a module the mirror does not have
(yet) is asked of Central next, and Central's occasional 404 for a file it has is no longer the first answer. Gradle
asks the next repository only after a 404, so the mirror is never asked for what Central does not serve (plugin markers,
the Plugin Portal's own plugins, Google's own groups): a 403, 429 or 5xx from the mirror would fail the resolution
instead. The fallback covers a missing module only: a file of a module whose metadata the mirror served (its jar, say)
is asked of the mirror alone, also with `--refresh-dependencies`, so a mirror that lags behind Central fails the build
on that file (strict `ksResolveAll` in the `gradle-deps` job fails on it too, so no cache that misses it is saved). The
remedy is the kill switch: the repository variable `KSL_CENTRAL_MIRROR` set to `off` (Settings, Secrets and variables,
Actions, Variables) makes the setup action write `kuicksilver.centralMirror=false`, and every job asks Central alone
from the next run on; deleting the variable turns the mirror back on. The `gradle-deps` cache key names the mode
(`gradle-deps-v1-mirror-` or `gradle-deps-v1-central-`), since Gradle keeps cached metadata per repository. The mirror
is held to the same verification file, so it changes no trust: a file it served that differs from Central's fails the
build. Builds outside CI, the release included, leave the mirror out (a machine behind a filter may not reach it, and an
unreachable repository fails the resolution); repositories in settings files are never published, so neither the POMs
nor the Gradle module metadata name it. The build has no version range, whose listing would ask every repository. The
`gradle-deps` job of `.github/workflows/build.yml` resolves every configuration once per run and hands its dependency
cache to the other jobs as Gradle's read-only dependency cache, so the matrix does not download the same files at once;
`tools/ci/gradlew-retry.sh` retries a refused download after randomly spread, growing pauses.

When a dependency, a plugin or a toolchain pin changes (Renovate
pull requests too), update the file in the same pull request and review its diff:

```sh
# every configuration of every project and of build-logic, every test compilation, then the tasks that resolve detached
# configurations (ktlint, the ABI tools, Kover, Dokka, publishing)
./gradlew --max-workers=2 -I tools/check/resolve-all.init.gradle.kts --write-verification-metadata sha256,pgp --export-keys \
  -Pkuicksilver.openssl.prebuilt=true -Pkuicksilver.coverage -Pkuicksilver.sign=false -Dmaven.repo.local=/tmp/ksl-m2 \
  :build-logic:ksResolveAll ksResolveAll ksCompileAllTests assemble lintKotlin checkKotlinAbi checkInternalAbi \
  :kuicksilver-native:bundleAndroidMainAar :kuicksilver-native:koverXmlReportJvmTests publishToMavenLocal
```

`--write-verification-metadata` adds what the run resolved and keeps the rest; remove entries of versions no longer used.
The samples `samples/realtime-telemetry`, `samples/webtransport-chat`, `samples/http3-server`, `samples/kq-cli`,
`samples/compose-demo` and `samples/ios` (their own builds) link the same two files; after a change to their plugins or dependencies run
`../../gradlew -I ../../tools/check/resolve-all.init.gradle.kts --write-verification-metadata sha256,pgp --export-keys
ksResolveAll jvmTest` in the first two (`ksResolveAll test` in `http3-server`), the same with `ksResolveAll jvmTest macosArm64Test linkReleaseExecutableMacosArm64
linkReleaseExecutableLinuxX64 linkReleaseExecutableLinuxArm64 linkReleaseExecutableMingwX64` in kq-cli, and the same with `ksResolveAll :composeApp:allTests :androidApp:assembleDebug
:androidApp:assembleDebugAndroidTest :composeApp:linkDebugFrameworkIosSimulatorArm64 :server:test :server:installDist` in the Compose demo
(it replaces the keyring link with a copy: copy it over `gradle/verification-keyring.keys` and put the link back). Run the update with the
pins as they will be committed (an AGP or Kotlin pin that moves afterwards brings other tool artifacts), and check it
with the gate's step `check: dependency verification (every configuration)`:
`./gradlew --max-workers=2 -I tools/check/resolve-all.init.gradle.kts -Pkuicksilver.resolveAll.strict=true --continue
:build-logic:ksResolveAll ksResolveAll` resolves every configuration with verification on and fails on any gap.
Signed `.pom` and `.module` files carry a SHA-256 besides their signature. Gradle takes a signature it cannot fetch
(`--offline`, a 404, 429 or 5xx, or one not cached for the repository that serves the file) as no signature, without a
word: such a file then needs a checksum, and without one the build fails with "checksum is missing from verification
metadata" (runs 47201334437, 48373054716, 48644146020, all on `.pom` and `.module` files, which Gradle checks on every
resolution of their module). With the SHA-256 there, a missing signature is no failure and the checksum decides; a
signature that is there is checked as well. `--write-verification-metadata sha256,pgp` writes no checksum for a signed
file, so after the update, once the strict check passes, pin the new ones:

```sh
# the root build and each sample list what they resolve, with SHA-256s, in a dry-run file: --dry-run runs no task, so
# -Pkuicksilver.resolveAll.eager=true makes the init script resolve what ksResolveAll would once the projects are evaluated
init="$PWD/tools/check/resolve-all.init.gradle.kts"
dry=(--offline --max-workers=2 -Pkuicksilver.openssl.prebuilt=true -I "$init" -Pkuicksilver.resolveAll.eager=true --write-verification-metadata sha256 --dry-run help)
./gradlew "${dry[@]}"
for s in compose-demo http3-server ios kq-cli realtime-telemetry webtransport-chat; do ./gradlew -p "samples/$s" "${dry[@]}"; done
python3 -I tools/check/pin-metadata.py gradle/verification-metadata.xml gradle/verification-metadata.dryrun.xml samples/*/gradle/verification-metadata.dryrun.xml
rm gradle/verification-metadata.dryrun.xml samples/*/gradle/verification-metadata.dryrun.xml
```

`pin-metadata.py` pins a file only when every cached `.asc` of it verifies against `gradle/verification-keyring.keys` by a
key the metadata trusts for that file (and does not ignore), and the cached bytes are the ones the dry-run hashed; any
other result writes nothing. A file listed as left out has no `.asc` in the Gradle cache (the resolution that cached it
ran without verification, or offline): a strict `ksResolveAll` of the build that uses it, online, fetches and checks the
signature; run the pin again after it. `--check` writes nothing and fails while a file is to pin or left out; the
`gradle-deps` job of `.github/workflows/build.yml` runs it for the root build and the samples it builds on Linux, and the
lint job's `tools/check/verification-pins.py` fails on a `.pom` or `.module` entry without a checksum.
Review new `<trusted-key>` entries (the key belongs to the group's publisher: compare its fingerprint with the one the
project publishes) and every new `<ignored-key>` (its artifacts then fall back to a checksum). The file sets
`<key-servers enabled="false"/>`: a build never fetches a key, it uses the keyring only. An update that brings a new
publisher's key needs that line removed for the update run (put it back before the commit); otherwise the key is
written as an `<ignored-key>`. Never set
`--dependency-verification lenient` or `off` in a script or a properties file. If a build fails with "Dependency
verification failed", do not regenerate blindly: find out why the artifact changed first. Gradle writes a report under
`build/reports/dependency-verification/`.

### Common commands

```sh
./gradlew --max-workers=2 :kuicksilver-quic:jvmTest              # one module's JVM tests (builds OpenSSL + libksl for the host first)
./gradlew --max-workers=2 :kuicksilver-quic:macosArm64Test       # the same on Kotlin/Native (macOS host)
bash tools/c-test.sh                                             # the ksl C tests under ASan/UBSan
KSL_TSAN=1 bash tools/c-test.sh                                  # the same under ThreadSanitizer (any data race fails)
bash tools/check/clang-format.sh                                 # C formatting with the clang-format pinned in tools/check/clang-format-requirements.txt (install lines in the script), --fix rewrites
./gradlew checkSpdxHeaders checkLayerDependencies                # headers and module layering
./gradlew :kuicksilver-quic:checkQuicArchitecture :kuicksilver-http3:checkHttp3Architecture :kuicksilver-http2:checkHttp2Architecture   # sans-IO and import rules
./gradlew checkKotlinAbi                                         # public ABI against the dumps in <module>/api/
./gradlew updateKotlinAbi                                        # regenerate the dumps after an intended API change
bash tools/ci/lint-gates.sh --fast                              # the documentation references and repository checks CI's lint job runs (no Gradle); without --fast all its cheap checks
bash tools/check/links.sh                                        # relative links in the Markdown files
bash tools/check/doc-refs.sh                                     # docs: paths, anchors, symbols; docs and comments: private markers
python3 tools/check/code-refs.py                                 # the File.kt:N lines docs/spec cites (--fix re-points moved ones, --write records new ones)
bash tools/check/rfc-table.sh                                    # the RFC compliance summary table: status, version, details link
bash tools/check/rfc-table-test.sh                               # negative controls of rfc-table.sh
python3 tools/check/rfc-tests.py                                 # the tests a ✅ section of docs/spec/rfc names exist, and it names one
python3 tools/check/test-discovery.py                            # every @Test can run (not inside a function body, not in an object, ...)
python3 tools/check/test-bytecode.py                             # the same in the compiled JVM test classes (after compileTestKotlinJvm)
python3 tools/check/test-count.py                                # every test is listed in test-count.lock (--update after an intended change)
python3 tools/check/test-sleeps.py                               # sleeps in tests may only go down (test-sleeps.lock, --update lowers it)
python3 tools/check/real-time.py                                 # no new clock or dispatcher a test cannot replace (clock-sites.lock, real-time.lock); --update lowers them
python3 tools/check/env-apis.py                                  # no host-name lookup in library or test code (counted in env-apis.allow)
bash tools/check/commit-msg.sh --range main..HEAD                # a conventional type in every commit subject of the branch; cited hashes in its history
bash tools/check/guide-sync.sh                                   # the guides' code samples match their GuideSamplesTest blocks, Module.md's its samples/ functions
bash tools/check/guide-sync-test.sh                              # negative controls of guide-sync.sh
bash tools/docs/site.sh "$(bash tools/docs/version-at.sh)" build/site   # the documentation site (Dokka API reference + guide as HTML); install lines in the script; fails when the API counts differ from tools/docs/api-baseline.properties
./gradlew -Pkuicksilver.docs.reportUndocumented :dokkaGenerate   # the API reference alone, warning on every public declaration without KDoc
bash tools/docs/verify-test.sh                                   # the "How we verify" pages generator on fixtures; a new engine interop test class needs a row in tools/docs/engine-pairs.tsv, a new page label a message in every tools/docs/messages/*.json
bash tools/docs/history-test.sh                                  # the benchmark history of those pages (tools/docs/history.py) on fixtures
tools/ci/local-matrix.sh --dry-run                               # list the gate's steps; drop --dry-run to run them
tools/ci/local-matrix.sh --only 25,48-50                         # run again only those steps (or --from 44); never a gate
bash tools/ci/local-matrix-test.sh                               # the step selection's refusals, through --dry-run
```

Kotlin compiler warnings are errors in the main and test compilations of the modules that apply the `kuicksilver.kmp` convention
plugin, and in `kuicksilver-interop`, `kuicksilver-soak` and `kuicksilver-engine-interop` (not in `kuicksilver-bench` and not in the standalone sample builds);
`-Pkuicksilver.warningsAsErrors=false` turns that off for a local build, for example to see all the deprecations a
dependency bump brings before fixing them.

`checkKotlinAbi` over all modules covers every Kotlin/Native target, so it needs every OpenSSL build, including the
Docker ones. Linux JVM tests against the manylinux library run with `tools/ci/docker-jvm.sh linux-x86_64`. The QUIC
Interop Runner is driven by `tools/interop/build-image.sh` and `tools/interop/run-local.sh` (hours; needs the peers'
images). `KSL_INTEROP_TAG=<tag>` makes both use `kuicksilver-interop[-native]:<tag>` instead of `:local`, so a branch's
images can be built and run beside the ones of another checkout. `run-local.sh --wide` runs the runner's other
implementations ([the wide interop run](docs/process.md#the-wide-interop-run)).

Throughput: `bash tools/interop/run-local.sh --perf` runs only the runner's `goodput` and `crosstraffic` measurements
(5 repetitions each, both roles) against the peers listed in `tools/interop/perf-thresholds.json`, then
`tools/interop/check-perf.sh` compares them with the floors there and exits 1 on a regression or on a cell (peer, role,
measurement) with no result; `--perf --results DIR` re-checks an earlier run. To move the floors after an intended change
(or a new peer), run `--perf` on a quiet host, review `bash tools/interop/check-perf.sh --update build/interop/<run> >
/tmp/t.json`, copy it over the thresholds file and update the "Measurements" line of `docs/spec/interop.md` in
the same commit. `bash tools/interop/check-perf-test.sh` runs the checker's exit-code cases on `tools/interop/testdata`.
The comparison with other stacks (goodput, CPU per GB, handshakes per second) is `tools/bench/run-table.sh`; its
method and the published numbers are in `docs/benchmarks.md`.

In the rebind cases `tools/interop/sim-entrypoint.sh` keeps the simulator's ready port closed until its first rebind is
over, so the client's handshake never runs across it: the `rebind-port` and `rebind-addr` cells no longer exercise a
rebind in the middle of the handshake. In `rebind-port` it opens the port 1.25 s after that rebind, so that every
transfer ends between the rebinds at 11 s and 16 s instead of on the one at 11 s: clients poll the port once a second,
so the start moves in whole seconds, and the 10 Mbit/s link, not the peer, sets how long the transfer takes. In
`rebind-addr` it opens it 0.3 s after, as in 0.2.0: the simulator's binding from 11 s on is always 193.167.0.155:745
(fixed seed), and ngtcp2's example server drops every datagram from a source port below 1024 (`prohibited_port()` in its
`examples/server.cc`, an anti-reflection filter), so the transfers there must end before it (the measurements are in the script; the poll phases were measured on an arm64
Docker Desktop host, where msquic, picoquic and quiche run emulated, and may differ on an amd64 host;
`KSL_INTEROP_START_GATE` overrides both). The handshake-time rebind is covered by `core.PathTest` (the
`rebindDuringHandshake` tests: `natRebindDuringHandshakeIsFollowedByTheServer`, `handshakeTimeRebind*`,
`handshakeTimeChallengeIsRepeatedUntilTheClientCanAnswer`, `unansweredHandshakeTimeChallengeDoesNotCloseTheConnection`
and their `negative_*` counterparts). A cell whose verdict rests on the environment is reported as `ENVIRONMENT` and
rerun, up to five times while the rerun hits the environment again (`tools/interop/environment.sh`; `--check-required`
counts a green rerun): a sim capture that was not flushed before teardown (not a cell the runner timed out: it cuts the
simulator's output off and fails the cell without reading a capture, so the timeout stands as the endpoints' verdict; a
host stall that times out a required cell is therefore a red to rerun by hand), and a rebind cell of our server failed
only because the client started just before the simulator's rebind at 1 s, so that nobody could decrypt the
PATH_CHALLENGE the runner checks when it went out (`tools/interop/handshake-challenge.py`), and a rebind cell whose
client's CONNECTION_CLOSE was the first packet from a new path (the rebind landed between the client's last packet and
its close), answered by the server with its own CONNECTION_CLOSE there as RFC 9000 section 10.2 allows, not a
PATH_CHALLENGE (`tools/interop/closing-rebind.py`; every earlier path must have passed the runner's check), and a rebind
cell whose client's last packets arrived from a new path after its CONNECTION_CLOSE had left, so that the server's
PATH_CHALLENGE there reached a client already closing (`tools/interop/closing-challenge.py`; for our client its qlog
may show the closing state began before the challenge arrived even though its CONNECTION_CLOSE left after), and a cell
that ran on the simulator the timed-out cell before it left running (`Container sim Running` in its output: the runner's
`docker compose stop` after a timeout fails, and the reused simulator still sends to the previous server container's MAC;
`run-local.sh` has compose recreate the simulator in every cell, this rule is the backstop), and a cell whose server
container started only after the simulator had stopped waiting for it (`timeout occurred after waiting ... for
server:443` and no capture started: the scenario never ran and no endpoint sent a packet).
`bash tools/interop/environment-test.sh` runs those rules on `tools/interop/testdata`. `bash tools/interop/peer-images-test.sh` runs the pre-run image check (`peer-images.sh`: pull a missing image, `linux/amd64` on an arm64 host without its own manifest, a clear failure naming an image that cannot be obtained) on a stub docker CLI.

The floors were measured on a local host, so the thresholds file says `"blocking": false`: a cell below its floor is a
warning (exit 0) while a failed or missing cell still fails. To make the floors blocking, run `run-local.sh --perf` a
few times on quiet hosts, fold the runs in with `check-perf.sh --update <dir>[,<dir>...]` (it keeps the best mean per
cell), commit the new floors and set `"blocking": true` in the same commit. The `perf` workflow
(`.github/workflows/perf.yml`, manual dispatch only; disabled in the repository settings until the maintainer enables it
again) does the same on GitHub-hosted runners; the release gate is `tools/ci/local-matrix.sh`
([docs/process.md](docs/process.md)).

## Style

- **EditorConfig.** `.editorconfig` is the formatting contract (UTF-8, LF, 4 spaces, 2 for YAML/TOML, 140 columns for
  Kotlin, `ktlint_official` code style). `./gradlew formatKotlin` rewrites, `lintKotlin` runs under `check`; the vendored
  Ktor contract tests keep upstream's style.
- **Explicit API.** Every module uses `explicitApi()`: public declarations carry a visibility modifier and a KDoc that
  states the contract (what it does, what it throws, which thread or coroutine context it expects). Internal helpers stay
  `internal`.
- **ABI dumps.** A change to the public API updates the dumps with `./gradlew updateKotlinAbi` in the same commit;
  reviewers read the `api/` diff. Declarations annotated `@InternalKuicksilverApi` are excluded from the dumps, with the
  companions and nested classes of an annotated top-level class; `checkInternalAbi` (part of `check`) verifies it.
- **Readability.** A human reviewer reads the code, not only a test runner: one statement per line (no `;` between
  statements, no `if (…) { a; b }` on one line), at most 140 columns, a comment says why and cites the RFC section or
  the decision, not what the next line does. Big files are split by responsibility, not by size.
- **SPDX headers.** Every source file starts with the two-line header, as a comment in the file's syntax:
  `Copyright 2026 The Kuicksilver Authors` and `SPDX-License-Identifier: Apache-2.0`. `checkSpdxHeaders` enforces it
  for Kotlin, Gradle scripts, C, shell, Python, cinterop `.def`, TOML, YAML and Dockerfiles; please add it to Markdown
  as well (JSON has no comments).
- **Layers and rules.** A module depends only on the layer directly below it (ADR-0005); the QUIC and HTTP/3 codecs are
  sans-IO (ADR-0004): no sockets, clocks, coroutines or default randomness in those packages. The checks above fail
  otherwise.
- **Commits.** `<type>(<scope>): <what>` on the first line (`feat`, `fix`, `test`, `docs`, `build`, `ci`, `refactor`,
  `perf`, `bench`, `chore`, `revert`; scope is the module or area, for example `quic`, `tls`, `http3`, `ksl`), then a body that says why.
- **Documentation.** Every Kotlin block of a guide page is compiled and run by a `GuideSamplesTest` (or
  `ZeroRttGuideSamplesTest`) in the `jvmTest` source set of the module it is about, marked `// guide:<page>:<name>` in
  both places; change both together. `tools/check/guide-sync.sh` fails on a block that differs from its test, and on a
  block with no marker unless the line before it is `<!-- guide-sync: not compiled (<why>) -->` (a build script, say).
  The code of a module's `Module.md` (its page in the API reference) is checked the same way: the marker is the line
  before the fence, `<!-- guide:<page>:<name> -->` (Dokka keeps it as an HTML comment, so the page shows none), and the
  test side is a sample function in the module's `src/commonTest/kotlin/**/samples/`, compiled with the tests on every
  target, with `// guide:<page>:<name>` on the line above it. Those functions are also the `@sample` targets of the
  KDoc (Dokka reads them through `samples.from` in `build-logic`). Behaviour that touches an RFC or a
  threat updates `docs/spec/rfc-compliance.md` (the summary row and its details in `docs/spec/rfc/<rfc>.md`) or
  `docs/spec/threat-model.md` in the same pull request.

## Tests

**Policy: new functionality MUST come with automated tests, and a bug fix MUST come with a regression test that fails
without the fix.** This covers new public API, new options and changed behaviour as well as new features; a pull
request without such tests is not merged. The tests run in the automated suites (the gate and hosted CI,
[docs/process.md](docs/process.md)), not by hand. Where they go:

| What changed | Where the test goes |
|---|---|
| Behaviour common to all platforms (protocol logic, parsers, limits, the public API) | the module's `commonTest` source set, so it runs on the JVM, Android and every Native target |
| Something only one platform has | that platform's source set of the module: `jvmTest`, `appleTest`, `linuxTest`, `mingwTest`, `nativeTest`, `androidHostTest`, `androidDeviceTest` (device and emulator) |
| Code shared by the JVM and Android (`jvmCommonMain`) | `jvmCommonTest`, compiled for the JVM and Android like `jvmCommonMain` |
| The stable first-screen API of a module | its `jvmFirstScreenTest` compilation: no opt-ins and warnings as errors, so a stable option that needs an opt-in fails to compile |
| The `ksl` C shim | `kuicksilver-native/src/c/test/test_*.c`, run by `tools/c-test.sh` under ASan and UBSan |
| A security check | a `negative_<what>` test that fails when the check is removed, listed in the [threat model](docs/spec/threat-model.md) |
| An RFC requirement | a test named in the requirement's section of `docs/spec/rfc/<rfc>.md` (`tools/check/rfc-tests.py` checks it exists) |
| A crash or hang found by fuzzing | the input under the fuzz target's test resources, a unit test, and a line in `tools/fuzz/reproducers.txt` (Fuzzing, below) |
| A script under `tools/` | its `<name>-test.sh` next to it, with negative controls on a scratch copy |

- **Test first.** A bug fix starts with a test that fails for the reason in the issue (RED), then the fix makes it pass
  (GREEN). Say in the pull request which test went red.
- **Negative controls.** A test named `negative_<what>` is a negative control: it fails when the check it covers (a
  refusal, a limit, a validation) is removed. Every security check has one, listed in the threat model (in its text, or
  as a line `<section> negative_<what>` of `tools/check/negative-controls.sections`, which `negative-controls.py
  --update` writes out as `docs/spec/threat-model-controls.md`); keep those names stable. A negative control of a check
  that guards no security property (a regression's, a protocol rule's) is listed in `tools/check/negative-controls.lock`
  instead, and `tools/check/negative-controls.py` fails on a `negative_*` test in neither list, so the choice is made,
  and reviewed, in the commit that adds the test. In the C tests the name is the start of the label
  (`CHECK(ok, "negative_<what>: ...")`, a `SECTION`, an `EXPECT_FAIL`, a table row). The check works the other way too:
  a name the threat model lists is a test, or it says `(no test yet: ...)`.
- **Determinism, no sleeps.** Do not wait with `sleep` or `delay` for something to happen. Use virtual time
  (`virtualTest` of `kuicksilver-testkit`: components over in-memory networks, whose deadlines pass by themselves; the
  sans-IO core takes time as a parameter), a clock the test moves (`steppedTest` of the same module: engines with real
  sockets), the network simulator in
  `kuicksilver-testing` (seeded and reproducible), `MemoryNetwork` for in-memory UDP, or wait for an explicit event with
  a generous timeout. A new test never uses `delay()` (or `Thread.sleep`) as synchronization, that is, to let another
  coroutine, thread or the peer get somewhere first: it waits on the event itself, a `CompletableDeferred` completed
  where the thing happens, a `Channel`, a `Job` or a state flow. `delay()` stays fine where the delay is the subject,
  such as a slow peer under virtual time. A test that is flaky is a bug; report the seed.
- **Races.** A test of a race forces the order it tests: a `*ForTest` hook inside the started work that holds one side
  (the side not under test can then not win), virtual time or the simulator. Where the code races work it started in a
  `select`, each outcome is right and judged in `tools/check/select-races.allow`; a race test without a seam says why in
  `tools/check/race-tests.allow`. A wall-clock bound in a test is at least twice away from the path it is to catch and
  at least 1 s from both paths, with the numbers in `tools/check/wall-bounds.allow` ([docs/process.md](docs/process.md#repository-checks)).
  The race tests a branch adds or changes run 10 times under load before the gate (`tools/ci/race-repeat.sh`).
- **Flake hunting.** `tools/ci/flake-hunt.sh` runs the chosen modules' tests N times (default 20) under CPU load and
  prints the failures by test, for example
  `tools/ci/flake-hunt.sh -n 20 -b 8 http3 quic` for the JVM or `tools/ci/flake-hunt.sh -t macos -n 5 quic` for
  Kotlin/Native, `-T '*GoAwayTest'` for some tests only; a test process that died is listed apart from the failures.
  `--quiet` replaces the burners with a slow runner that keeps the machine cool (one CPU per test JVM, one worker,
  `nice`, and `taskpolicy -b` on macOS; 3 runs): `tools/ci/race-repeat.sh --quiet` repeats a branch's changed race tests
  that way ([docs/process.md](docs/process.md#repository-checks)).
  `-Pkuicksilver.test.repeat=N` alone repeats a module's `jvmTest` N times in one build, each run with jvmTest's
  filter (`--tests` included) and its own results directory.
- **Platforms.** Common behaviour is tested in `commonTest` so it runs on the JVM, Android and Native. Tests that need a
  Linux-only facility (GSO/GRO, `SO_REUSEPORT` flow hashing) skip themselves elsewhere and run in the Docker steps; the
  accelerated UDP socket itself also runs on macOS and Windows (Windows tests need a Windows host or VM:
  `tools/ci/local-matrix.sh --with-windows`).
- **Coverage.** `./gradlew --max-workers=2 -Pkuicksilver.coverage :koverHtmlReportJvmTests` runs the JVM tests of the
  published modules under Kover and merges their line and branch coverage into `build/reports/kover/htmlJvmTests/index.html`.
  `:koverXmlReportJvmTests` writes the same data as XML to `build/reports/kover/reportJvmTests.xml`, and
  `:<module>:koverHtmlReportJvmTests` reports one module. Only the JVM target is measured: Android host tests cannot load
  the JNI library, and Kover does not instrument Kotlin/Native. The generated QPACK tables are excluded. The report has
  no threshold, by decision; use it to find untested code, not as a gate. Without `-Pkuicksilver.coverage` the Kover
  agent is off for every test task, so ordinary test runs are not instrumented; the report tasks need the property.
- **Engine interop.** `kuicksilver-engine-interop` runs the Ktor client and server engines against Ktor's Netty and
  CIO engines, OkHttp, the JDK's HttpClient and Netty's HTTP/2 and HTTP/3 codecs in one JVM, about a minute:
  `./gradlew --max-workers=2 :kuicksilver-engine-interop:jvmTest` (the gate's step `jvm: engine interop (Ktor engines, OkHttp, JDK, Netty)`). A new pair
  is a subclass of `HttpPairSuite` or `WebSocketPairSuite`; a test that a pair overrides documents the peer's behaviour
  in [interop.md](docs/spec/interop.md#engine-interop-the-ktor-engines-against-other-http-stacks-jvm-2026-11-13) and
  still asserts Kuicksilver's side.
- **Soak and churn.** `kuicksilver-soak` runs the whole stack on real UDP for a set time: a Ktor server (HTTP/1.1 and
  HTTP/3 on one port) and raw QUIC servers, against client coroutines doing a weighted mix of transfers (1 KiB–4 MiB),
  aborted streams, idle timeouts, stateless resets, migrations, 0-RTT resumptions, endpoint and `HttpClient` churn,
  refusals at a full accept queue and Ktor requests over both protocols. It samples RSS, heap after GC, direct buffers,
  descriptors, threads, the `ksl` live-object counters and the library's own tables (connections, connection IDs,
  per-IP and per-remote maps, timer heap, queues, replay register, session caches, client pools, server handlers).
  It is not part of `check`:

  ```sh
  ./gradlew --max-workers=2 :kuicksilver-soak:jvmTest -Pkuicksilver.soak.minutes=30          # JVM
  ./gradlew --max-workers=2 :kuicksilver-soak:macosArm64Test -Pkuicksilver.soak.minutes=30   # Kotlin/Native, macOS
  ./gradlew --max-workers=2 :kuicksilver-soak:linkDebugTestLinuxArm64                        # then, in a container:
  docker run --rm -v "$PWD/kuicksilver-soak/build:/b" -e KSL_SOAK_MINUTES=30 -e KSL_SOAK_REPORT=/b/soak \
    -e KSL_SOAK_COMMIT="$(git rev-parse HEAD)" -e KSL_SOAK_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" ubuntu:24.04 /b/bin/linuxArm64/debugTest/test.kexe
  ```

  Options: `-Pkuicksilver.soak.clients=8`, `.rate=40` (iterations per second, a ceiling), `.sampleSeconds=15`,
  `.warmupMinutes` (default a fifth of the run, at least 2), `.label`, `.report=<dir>` (default
  `kuicksilver-soak/build/soak`), `.scenarios=KtorH3,KtorAbort` (only these scenarios of the mix, each with its weight),
  `.qlog=<dir>` (every Ktor HTTP/3 connection keeps its last qlog records in memory; one that ends by a timeout or an
  internal failure is written to `<dir>` with its peer's trace); the container takes the same as `KSL_SOAK_*` variables,
  plus `KSL_SOAK_COMMIT` and `KSL_SOAK_DATE`, which Gradle sets for its own runs and which the report names as the run's
  commit and start (the column `tools/report/reliability.sh` shows).
  Each unexpected failure is printed with its time and scenario. A run **passes** when, after
  warm-up, every sampled series is flat — its Theil–Sen slope (the median of all pairwise slopes, robust to GC
  saw-teeth and in-flight bursts; beyond 2,048 samples the median of 2²¹ pairs drawn from a fixed seed, so a 72-hour or
  7-day run at the default rate is judged in 16 MiB and well under a second per series) times the window stays within `max(absolute, relative × median)` (32 MiB / 10% for RSS,
  16 MiB / 10% for heap, 8 / 10% for descriptors and threads, 5 / 25% for counts) — every countable resource (`ksl`
  objects, connections, CIDs, maps, timers, queues, handler coroutines, descriptors within 4) is back at its idle
  baseline within 90 s after the load stops, and unexpected failures stay under 0.5% of iterations. The report
  (`<label>.md`, `<label>.csv`) lists every series. When it reports a leak, `-Pkuicksilver.soak.attribute=20` runs each
  scenario alone (`.scenarios=QuicMigration,KtorH3` for some only) and prints what it left behind. On Kotlin/Native
  `kn.heapAfterGcKiB` counts the default allocator's pages (128 KiB steps), not live objects, so it includes fragmentation;
  link with `-Pkuicksilver.soak.allocator=std` (with `linkDebugTest…` for a container) to measure exact live bytes. The
  report also lists RSS and heap at idle before and after the load. Run it on an otherwise
  idle machine: a starved process misses the scenarios' timeouts (a 1 s idle timeout checked within 10 s) and fails on
  unexpected failures, not on resources. Before a beta: 2 h nightly; before a release: 24–72 h.
- **Fuzzing.** Jazzer targets live in `kuicksilver-tls`, `kuicksilver-quic`, `kuicksilver-http3`, `kuicksilver-http2`,
  `kuicksilver-ktor-network`, `kuicksilver-ktor-client` and `kuicksilver-ktor-server` under `src/jvmTest/.../fuzz` (among
  them `ConnectionFuzzTest`, a stateful fuzzer of a client and a server endpoint whose input also picks the sockets' DF
  and ECN, the path MTU, ICMP, Retry, Version Negotiation, Stateless Resets and the preferred address —
  `ConnectionSeededTest` fails when its fixed programs stop reaching one of those, and `KUICKSILVER_FUZZ_REACH=1` with
  `ConnectionReachReport` prints what the seeds and corpora reach —, the 0-RTT targets,
  `ZeroRttFuzzTest.zeroRttConnection` driving such a pair through every 0-RTT outcome against the 0-RTT invariant of
  `docs/architecture.md`, and the HTTP/1.1 targets `H1ResponseFuzzTest` and `H1RequestFuzzTest`;
  `ZeroRttConnectionSeededTest` and `ZeroRttRuntimeSeededTest` run fixed seeds of the 0-RTT target in `jvmTest`,
  `KUICKSILVER_ZRTT_SEEDS=<n>` runs n seeds per case for a longer hunt, and `KUICKSILVER_ZRTT_ONLY=<outcome>,<seed>` runs
  one scenario of `ZeroRttRuntimeSeededTest`, the one a failure names; `HandshakeLossSeededTest` prints how many handshakes
  complete at 30 % loss, `KUICKSILVER_HANDSHAKE_LOSS_SEEDS=<n>` of them per case); `tools/fuzz/ksl/` holds the libFuzzer harness of
  the `ksl` parsing code. Their committed inputs run as regression tests in `jvmTest`: the seeds and reproducers in the
  resources through Jazzer, and the campaigns' minimized corpora in `tools/fuzz/corpus/<target>/` through
  `CommittedCorpusReplayTest` (in each module's `FuzzCase.kt`, for the module's rows of the campaign.sh table; a target
  without a committed corpus yet is listed in `tools/fuzz/no-corpus.txt`, and the test fails for one that is in neither).
  The same test replays the regression inputs too and checks that each committed input of a target whose program traces
  its operations (`fuzzOp`, one call per decoded operation stating what it does) still decodes as
  `tools/fuzz/formats/<target>.lock` records: a change to a program's decoder (`ConnProgram`, `ZeroRttProgram`, the
  pieces of the HTTP/2 and HTTP/3 targets) that makes a committed input do something else fails there. Rewrite the old
  inputs so that they keep their meaning (their fingerprints then stay as they were), or record them again with
  `KUICKSILVER_FUZZ_FORMATS=record` (`dump:<dir>` writes each input's trace, to compare) and give the reason in
  `tools/fuzz/formats/changes.txt`; new inputs (a `minimize`, a new reproducer) are recorded the same way. A new target
  traces its program or is listed with its reason in `tools/fuzz/formats/untraced.txt` (`tools/check/fuzz-formats.py`);
  `tools/c-test.sh` replays `tools/fuzz/corpus/ksl.parsers` under ASan/UBSan. `tools/fuzz/gen-seeds.sh` regenerates the
  QUIC and TLS seed corpora, `tools/fuzz/gen-ws-seeds.py`, `tools/fuzz/gen-svcb-seeds.py`, `tools/fuzz/gen-h1-seeds.py` and `tools/fuzz/gen-proxy-seeds.py`
  write those of the WebSocket, HTTPS record, HTTP/1.1 and PROXY protocol targets, `tools/fuzz/ksl/build.sh --seeds` the ksl seeds.
  `tools/fuzz/planted-check.sh` plants known bugs in a copy of the tree and checks that the HTTP/1.1 targets fail on the
  inputs written for them: run it after changing those targets or the code they fuzz. Long runs use `tools/fuzz/campaign.sh`: it fuzzes
  every target in slices of at most 20 minutes at background priority (`taskpolicy -b`, `nice 19`, one thread), pauses
  between slices, resumes where it stopped (state in `build/fuzz-campaign/`) and gives each slice to the target with the
  least time so far. `tools/fuzz/campaign.sh status` prints hours, executions and coverage per target;
  `tools/fuzz/campaign.sh minimize` merges the grown corpora into `tools/fuzz/corpus/<target>/`, which is committed and
  seeds later campaigns; `tools/fuzz/campaign.sh prune` instead reduces each grown corpus in place to the inputs that add
  coverage beyond that committed corpus and the seeds. Options: `--slice MIN`, `--goal HOURS` per target, `--goals id=HOURS,...` per target, `--hours
  HOURS` of wall clock, `--jobs N` slices at once (each on its own target, default 1), `--nice N` (default 19),
  `--targets id,...` (`tools/fuzz/campaign.sh list`), `--fork N` (libFuzzer/Jazzer fork mode, N workers on the slice's
  target; default off, for a machine the campaign owns). On GitHub, `.github/workflows/fuzz.yml` (weekly, every target for 2 hours,
  and *Actions → fuzz → Run workflow*) gives every target its own runner for `hours_per_target` (`--fork` with one worker
  per CPU, `--nice 0`, `--gap 0`), keeps each grown corpus, pruned, in the Actions cache between runs (one entry per
  target and branch: the `corpus-cache` job deletes the older ones). Its `gradle-deps` job downloads the Gradle
  dependencies once and every fuzz job restores them, so the matrix does not ask Maven Central for them all at once
  (it answers 429). The repository's build caches (Gradle, Kotlin/Native,
  OpenSSL) already exceed the default 10 GB, so the weekly corpora are evicted first; each pruned corpus is therefore
  also kept as the `fuzz-corpus-<target>` artifact for 90 days and restored from there when the cache has no entry (only
  from a fuzz run of this repository on `main`, and only its regular files). A finding fails the target's job, which
  notifies the maintainers; that target's corpus is then neither cached nor uploaded in that run, and its reproducer
  and the slice logs leave the runner only encrypted for the maintainers (`tools/fuzz/seal.sh`, the `fuzz-sealed-<target>`
  artifact, 30 days; in a fork nothing is uploaded): artifacts of a public repository are public, and a finding stays private until
  it is fixed ([SECURITY.md](SECURITY.md)). That a target found something is visible in the public run; what it found
  is not. Reproduce it locally with `tools/fuzz/campaign.sh run --targets <target>`. In the clear only `stats.tsv` is uploaded (`fuzz-stats-<target>`);
  the run summary is the `status` table. A crash you find that a peer could cause goes to us as a private report first ([SECURITY.md](SECURITY.md)), with the input attached. Fixed, it becomes a `crash-*` input next to the seeds, a unit test that
  reproduces it, a fix, and an entry of `tools/fuzz/reproducers.txt`: the fix commit, a plant
  (`tools/fuzz/plants/<name>.patch`, the smallest patch that puts the bug back), the unit test and the piece of the failure
  the input gives with the plant (`tools/check/reproducers.py` checks the entry's form with the repository checks;
  `tools/fuzz/reproducers-verify.sh` applies every plant in a copy of the tree and checks that each live input fails
  again, each dead one still passes and each guard test fails, a few minutes per plant: run it after changing a
  reproducer, a plant, the guarded code or a harness); delete `build/fuzz-campaign/crashed-<target>` so the campaign
  takes the target again. A timeout
  is replayed first: one whose input runs in time alone (a slice starved on a busy machine) is recorded as `load-timeout`
  in `build/fuzz-campaign/load-timeouts/` and is not a finding. The hosted fuzzing is `fuzz.yml` alone, which keeps
  findings private. ClusterFuzzLite is not enabled in this repository: on a finding it uploads the input as a workflow
  artifact and prints the stack trace in the job log, both public in a public repository, which the rule above rules out
  (pinning its actions by commit does not pin the images they run either, which are named by a mutable tag).
  `.clusterfuzzlite/` is kept OSS-Fuzz-compatible for a future OSS-Fuzz application, where a finding stays private
  until it is fixed: it builds every Jazzer target of `tools/fuzz/campaign.sh list` (it reads the campaign's target
  table; the fuzzer of `quic.frameDecode` is `quic_frameDecode`), the ksl harness aside (a C target in a JVM project,
  with test data read from the source tree).

## Reporting bugs

**A vulnerability never goes into a public issue**: report it privately as [SECURITY.md](SECURITY.md) describes (if you
are unsure whether it is one, report it privately). Questions go to
[GitHub Discussions](https://github.com/kuicksilver/kuicksilver/discussions). For a bug, open an issue with the
[bug form](https://github.com/kuicksilver/kuicksilver/issues/new?template=bug.yml), or the
[interoperability form](https://github.com/kuicksilver/kuicksilver/issues/new?template=interop.yml) when another QUIC,
HTTP/3 or TLS implementation is involved. An issue opened through the API or by a tool (`gh issue create`, an AI agent)
skips the forms, so give the same facts in its text:

- **Version**: the Kuicksilver version or commit, and how you depend on it (the BOM, a snapshot from `mavenLocal()`, a
  composite build).
- **Platform**: JVM (JDK, OS and version, CPU architecture), Android (API level, device or emulator, ABI, AGP version)
  or the Kotlin/Native target; the Kotlin, Ktor and Gradle versions.
- **Engine and protocol**: the Ktor client engine, the Ktor server engine or the QUIC and HTTP/3 API itself; whether
  Kuicksilver is the client or the server; which protocol the call used and which you expected (HTTP/3, HTTP/2 or
  HTTP/1.1; [Observability and diagnostics](docs/guide/observability.md) shows how to tell, and why a request did not use
  HTTP/3); for an interoperability problem the peer and its version.
- **A minimal reproducer**: a test or a small program with its configuration, what you expected and what happened, and
  the whole stack trace or error text (an error of [Troubleshooting](docs/guide/troubleshooting.md) by its exact text).
- **Traces, with care**: a qlog trace ([Observability and diagnostics](docs/guide/observability.md)) helps with any
  QUIC or HTTP/3 problem, and a packet capture with the key log of the same connection
  ([TLS guide, Key logging](docs/guide/tls.md#key-logging)) with a handshake or interoperability one. A key log decrypts
  everything its connection carried: attach one only of a test connection, never of production or personal traffic.
  qlog traces, logs and captures name host names, IP addresses, paths and header fields, and may hold cookies or
  tokens: reproduce against a test server where you can, and remove what is private before you attach them.

New issues get the `triage` label (the forms set it; [`.github/workflows/triage.yml`](.github/workflows/triage.yml)
adds it to an issue opened without a form) until a maintainer has read them.

## Proposing a change

1. **Open an issue first** for anything beyond a small fix: new API, changed behaviour, a new dependency, a new
   platform. Describe the use case before the API.
2. **New public API** starts as `@ExperimentalKuicksilverApi`; it becomes stable after it has been used, in a later
   minor release. API that can break security guarantees when misused (custom verifiers, key logging) is
   `@DelicateKuicksilverApi`. Deprecations go warning, then error, then removal, with at least one minor release between
   steps.
3. **Keep pull requests focused**: one concern per pull request, one logical change per commit.
4. Add an entry to [CHANGELOG.md](CHANGELOG.md) under `Unreleased` for any user-visible change.

## License of contributions

Contributions are accepted under the project's license: by submitting a change you agree that it is licensed under
Apache-2.0, as section 5 of the license states, and that you have the right to submit it. No sign-off line is required.

## AI assistance

The maintainers use AI coding tools in this project, and contributors may too, under these rules:

- **You understand every line you submit and you are responsible for it**, exactly as if you had typed it. "The tool
  wrote it" is not an answer in review. Be ready to explain any part of the change.
- **Disclose it.** If an AI tool generated a meaningful part of a commit, add a trailer naming the tool (and model when
  you know it): `Assisted-by: <tool>[:<model>]`, for example `Assisted-by: Claude Code`. Do not use `Co-authored-by:`
  for a tool.
- **Write issues and review comments in your own words.** Summaries are fine; walls of generated text are not.
- **Never paste non-public vulnerability details** (reports, exploits, embargoed advisories) into third-party AI
  services.
- Generated tests must still fail without the fix; generated documentation must match the code.

## Pull request checklist

- [ ] An issue exists for non-trivial changes and is linked.
- [ ] AI help is disclosed with `Assisted-by:` (no sign-off is needed: [License of contributions](#license-of-contributions)).
- [ ] Tests ([policy](#tests)): new functionality has automated tests; a bug fix has a regression test that failed before
      the fix and passes after it; new security checks have a `negative_*` control.
- [ ] `checkSpdxHeaders`, `checkLayerDependencies`, the architecture checks and the affected module tests pass locally.
- [ ] Public API: KDoc written, `./gradlew updateKotlinAbi` run and the `api/` diff reviewed; new API is
      `@ExperimentalKuicksilverApi`.
- [ ] Docs: guides, `docs/spec/rfc-compliance.md` (with `docs/spec/rfc/`) or `docs/spec/threat-model.md` updated where
      behaviour changed; `tools/check/links.sh`, `tools/check/doc-refs.sh` and `tools/check/rfc-table.sh` pass.
- [ ] `CHANGELOG.md` has an `Unreleased` entry for user-visible changes.

## Review checklist

Reviewers (and authors, before asking for review) check every change against the classes of bugs this project has
already shipped or nearly shipped. Each line names the question to ask of the diff.

- **A deadline on every wait on a peer.** Handshakes, request heads, bodies, writes to a slow reader, graceful
  shutdown: what ends the wait if the peer goes silent or trickles one byte at a time? Deadlines that measure
  progress, not a fixed total, so a slow but live peer is not cut off.
- **Backoff on every error-retry loop.** An `accept()` that fails with `EMFILE`, a read that keeps failing: does the
  loop sleep, grow the delay and rate-limit its log, or does it spin a core?
- **Bounded memory and CPU per peer and per run length.** Header and body limits, queue sizes, per-connection state;
  and no work that grows with how long the process has run (a soak verdict that was quadratic in samples).
- **Every resource closed on every path.** Sockets, file descriptors and TLS state on success, failure, cancellation
  and timeout, including when another coroutine already ended the writer or reader.
- **One reader and one writer per stream.** No path that lets two coroutines read the same input concurrently.
- **Connection-reuse promises kept.** A response that leaves request bytes unread, a body still incomplete when the
  head goes out, an unanswered `Expect: 100-continue`: the connection is drained within a limit or closed
  (`Connection: close` and a short linger, so the peer sees a response, not a reset).
- **Retries only where they are safe.** A timeout or failure on a pooled connection is not retried unless the request
  is replayable and the failure proves the request was not processed.
- **No silent fallbacks.** When a mode cannot be honoured (`H3Only` with a proxy or an `http://` URL), the call fails
  with a clear error instead of quietly using another protocol. Fallbacks that are intended are visible to the caller.
- **Errors say what happened and leak nothing.** Status codes match the cause (a body timeout is 408, not a
  relabelled 500), and response bodies carry no internal messages.
- **Documentation claims verified against the code.** Every "the engine does X" in a guide, KDoc or CHANGELOG has a
  test or a line of code behind it; nothing points at files or features that do not exist.
- **A failed channel is not an end.** ktor's `readAvailable` returns -1 and `copyTo` (the limited form too) returns
  normally for a channel closed with a cause, as for one closed cleanly, whenever the cause is already set when they
  look: after the loop or the -1, check `closedCause`, or a reset passes for a complete body (a cut response, a request
  body sent with its last chunk, `close_notify` after a failed stream).
- **Tests that are not flaky by construction.** Ports for TCP and UDP pairs are reserved together, timing budgets
  leave room for a loaded host, and negative tests own every address they assert nothing answers on. No test waits
  for something the protocol allows never to happen (a request stream reset before its HEADERS were read surfaces no
  request), and every wait has a deadline that fails with a message naming what did not happen.
- **Wait for a state that stays, never for an instant.** A test waits for a sticky state: a counter that only grows, a
  record of what happened (all credit ever granted, not what a stream holds now), a completed `Job` or
  `CompletableDeferred`, a state the code cannot leave before the test's next step. Never for an instant state seen
  through a conflated `StateFlow` or a sampled field: under load the state can come and go between two looks, and the
  wait then times out for good (a busy stream that went idle for a moment let the next one take its credit and end
  before the test looked).
- **No pipe into `grep -q` under `pipefail`.** `grep -q` exits at its first match; a writer still writing then dies
  of SIGPIPE and pipefail turns the match into a failure, and a writer that exits non-zero makes the test false
  whatever it printed. Gate scripts read the output into a variable first and grep that (`grep -q x <<< "$out"`).

New classes of bugs found in review or after a release are added to this list.
