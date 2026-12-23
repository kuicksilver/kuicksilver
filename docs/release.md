<!-- Copyright 2026 The Kuicksilver Authors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Releasing

How a version reaches Maven Central. A maintainer starts it; nothing is released until a maintainer presses *Publish*.

The first published version is **0.2.0**. 0.1.0 was a candidate, frozen on 2026-10-09 and never published; no
`v0.1.0` tag or Central deployment exists, and none will.

Since 2026-10-14 a release is built, checked, signed and uploaded **from a maintainer's Mac** with
`tools/release/local-release.sh`, with no GitHub runner; the gate is `tools/ci/local-matrix.sh` on the same machine.
The `build` workflow runs on GitHub-hosted runners for pushes and pull requests to `main` and `release/**`, but it is
not the release gate; the
`release` workflow below is not used and remains an alternative.

## Once: accounts, keys, DNS

Done for the project in October 2026, kept here so it can be repeated for a new maintainer.

1. **Central Portal** (central.sonatype.com): an account, the namespace `io.kuicksilver` verified through a TXT record
   on `kuicksilver.io` (the DNS lives at Cloudflare), a *user token* (username + password) for publishing.
2. **Signing key**: an RSA 4096 GPG key for `Kuicksilver <hello@kuicksilver.io>` (id `492ABD95C8D0EC68`), public part
   on `keyserver.ubuntu.com` and `keys.openpgp.org`, private part in a local key ring, never in the repository.
3. **Gradle properties** outside the repository, in `~/.gradle/gradle.properties`:
   ```
   mavenCentralUsername=<token user>
   mavenCentralPassword=<token password>
   signing.keyId=C8D0EC68
   signing.password=<key passphrase>
   signing.secretKeyRingFile=/Users/<you>/.gnupg/kuicksilver-secring.gpg
   ```
   The in-memory form works as well, from the environment: `ORG_GRADLE_PROJECT_signingInMemoryKey`, `…KeyId`,
   `…KeyPassword`, `ORG_GRADLE_PROJECT_mavenCentralUsername`, `…Password` (the workflow takes them from the repository
   secrets `SIGNING_KEY`, `SIGNING_KEY_ID`, `SIGNING_KEY_PASSWORD`, `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_PASSWORD`).
   `local-release.sh` checks that they are present and never prints them.
4. **Publishing limits**: Sonatype's default for a free namespace is 1167 files and 78 MB (30 days of grace above
   that). On 2026-10-20 `io.kuicksilver` was granted 7 releases, 100 MB and 2620 files per month, and on 2026-11-14
   7 releases, 150 MB and 3900 files per month. One release of 0.2.x (seven modules) is 1404 files and 49.8 MB, so two
   of that size fit in a month (2808 files, 99.6 MB); the project still plans at most one release a month. A Kuicksilver release is
   eight Kotlin Multiplatform modules from 0.3.0 (`kuicksilver-http2` joined, ADR-0017) with up to nine publications each, plus the BOM; the deployment holds every
   artifact with its `.asc`, `.md5` and `.sha1` (the plugin leaves out `maven-metadata` and checksums of signatures).
   `local-release.sh` counts it from a local publication before every upload and refuses above what is left of the
   month (`--allow-over-limit` within the grace); its defaults are the namespace's granted limits (3900 files,
   150000000 bytes, 7 releases; `KSL_CENTRAL_MAX_FILES`, `KSL_CENTRAL_MAX_BYTES` and `KSL_CENTRAL_MAX_RELEASES`
   override them), less what this month's earlier deployments took (`KSL_CENTRAL_USED_FILES`, `KSL_CENTRAL_USED_BYTES`,
   `KSL_CENTRAL_USED_RELEASES`, from the portal). `--count-only` counts the publication a previous run left, without
   building. Size: the `kuicksilver-native` AAR is about 3.6 MB with its three ABIs; the
   `kuicksilver-native` JVM jar carries the five JNI libraries.
5. **Toolchains** of `gradle/toolchains.toml` on the Mac: the pinned NDK (`sdkmanager --install "ndk;<pin>"`) and Xcode
   (`xcode-select -s`); Docker with the `tools/openssl/docker` images (built on first use); a Windows 11 VM (Parallels)
   and a runner for it, named by `KSL_WIN_JVM_TEST`, for the Windows JVM suites. The runner is a maintainer-local script,
   not in the repository: it runs the JVM suites of the given tree (`-w <root>`) in the VM against the mingw-w64 dll and
   ends its output with a `== summary` block of tests, failures and errors per module, which
   `tools/ci/local-matrix.sh --with-windows` reads (no tests run, or any failure, fails the step).
6. **Network and Gradle cache for the Docker JVM steps**: `tools/ci/docker-jvm.sh` runs Gradle offline in a container
   that sees only the host's `~/.gradle/caches/modules-2` (read-only, as `GRADLE_RO_DEP_CACHE`) and the unpacked
   wrapper distribution, never the rest of `~/.gradle` (`gradle.properties` with the credentials above stays on the
   host); its own Gradle home is private to the container, with cache cleanup off. The gate's preflight resolves every
   configuration on the host, online, first, so the host must reach the repositories when the gate starts; if it
   refuses with "the Docker JVM steps would not resolve offline", run the command it prints and see
   `build/ci/preflight-deps.log`.
7. **GitHub Pages** for the documentation site (before the first release that publishes it, 0.3.0): *Settings → Pages →
   Build and deployment → Source: GitHub Actions*, which creates the `github-pages` environment. Its deployment rule
   allows only the default branch, and `.github/workflows/pages.yml` deploys from the release tag: *Settings →
   Environments → github-pages → Deployment branches and tags → Add deployment branch or tag rule*, type Tag, pattern
   `v*`. The workflow creates the `gh-pages` branch on its first run; it is only the store of the published versions,
   never served as a branch.
8. **Swift package repository** `kuicksilver/kuicksilver-swift` (created 2026-11-12, public, empty until 0.3.0-rc1): the
   package Swift apps depend on ([below](#swiftpm-the-kuicksilver-swift-repository)). Only the maintainer pushes to it,
   the commit `local-release.sh` prepares, signed and tagged with the release key (step 6); its default branch is
   `main`. Its rulesets (*Settings → Rules → Rulesets*, applied 2026-11-12) keep what SwiftPM users have resolved from
   changing under them:
   - **Tags are immutable**: every tag, update and deletion blocked, no bypass. SwiftPM records the version and the
     commit it resolved (`Package.resolved`); a moved tag would make those builds fail or silently take other bytes.
     A wrong tag is fixed with a new version, never by moving it.
   - **Only maintainers create tags**: tag creation restricted, with a bypass for repository administrators, so a
     version exists only when the maintainer makes it.
   - **Protect main and release branches**: `main` and `refs/heads/release/*` cannot be deleted or force-pushed
     (non-fast-forward blocked, no bypass), so the history behind every tag stays. A release of an older line goes on
     `release/<X.Y>.x` instead of moving `main` back ([below](#swiftpm-the-kuicksilver-swift-repository)); nothing in
     the release needs a force push or a moved tag.
9. **Identities and "Verified" on GitHub**: commits of this repository are by the maintainer's identity
   (`kuicksilver.privacy.identity`); release tags (`v<version>` here) and the Swift package's commits and tags are by the
   release key's identity `Kuicksilver <hello@kuicksilver.io>` (`kuicksilver.privacy.tagger`, a user ID of the key;
   `local-release.sh` checks that it is one), so that GitHub can show them as Verified. For that, once, on the GitHub
   account that pushes them: add `hello@kuicksilver.io` as a verified e-mail address (*Settings → Emails*), and upload
   the public key `tools/release/kuicksilver-release-key.asc` (*Settings → SSH and GPG keys → New GPG key*). Then check
   that the first signed tag shows Verified. Setting up the checkout: [process.md](process.md#privacy-pre-push-hook).

## Every release

1. Branch `main` (or the version's maintenance branch, see [below](#releasing-from-a-maintenance-branch)), clean, the
   full local gate green **on the release commit**:
   ```
   tools/ci/local-matrix.sh --with-interop --with-windows
   ```
   Hours: the steps of `build.yml`'s matrix on this Mac (Docker for Linux and mingw, the Android emulator running, the
   interop images, the Windows VM). The API 24 device step starts and stops an emulator of its own, from an AVD
   created once with `tools/ci/avd-api24.sh create` ([process.md](process.md#old-platforms-jdk-17-and-25-android-api-24));
   a release run tests every module on JDK 17, JDK 25 and API 24, not only the changed ones. Its last act is the gate record `build/ci/gate/<commit>.stamp`: the commit, the
   options, every step's result, and `result=pass` only when every step passed with the tree clean and on the same
   commit from start to end. Any later commit needs a new run, and only a run of every step counts: one with `--only`
   or `--from` (re-running some steps after a fix) writes `build/ci/gate/<commit>.partial`, never the stamp. The Compose
   demo is part of it: its build and `DemoLogicTest` (`samples/compose-demo`), and on the emulator
   `:androidApp:migrationDemoDeviceTest`, an HTTP/3 download that must survive the switch of the default network while
   the OkHttp one breaks (a skip fails the step).
2. The release commit. `CHANGELOG.md`: move `[Unreleased]` (or the branch's `## [<version>] - unreleased`) under
   `## [<version>] - <date>`, merging the sections of the version's prereleases into it
   ([Prereleases on GitHub only](#prereleases-on-github-only)), with `### Highlights` first (five to ten facts from the
   entries, each linked to its guide page: the site's page of the release starts with them), and at the end of the file adds the link definition
   `[<X.Y.Z>]` and compares `[Unreleased]` from `v<X.Y.Z>`; `docs/spec/rfc-compliance.md` and `docs/roadmap.md` say what the version does and does not
   do. The version in the tree: every Gradle and sample fallback names `<X.Y.Z>-SNAPSHOT` of the version
   (`kuicksilver.kmp.gradle.kts`, `kuicksilver.release.gradle.kts`, `kuicksilver-bom`, and the seven sample builds:
   `samples/realtime-telemetry`, `samples/ios/shared`, `samples/ios/kuicksilver-swift`, `samples/compose-demo`,
   `samples/kq-cli`, `samples/http3-server`, `samples/webtransport-chat`; `tools/release/local-release.sh` checks those and
   any other build file with a `getOrElse("X.Y.Z-SNAPSHOT")`). The tools have no fallback of their own: they read the one
   in `kuicksilver.kmp.gradle.kts` through `tools/release/version.py default` (`tools/docs/version-at.sh`), and
   `version.py scan` (a repository check) fails on a version written anywhere else. That fallback is normally set when the
   line was started, and for a final version the README ("X.Y.Z is on Maven Central", the BOM version of its "Add it"
   block), `docs/install.md` (the BOM version of its blocks, the Swift package line), `docs/guide/ios.md` (the dependency line, the Swift package line, the xcframework
   URL), `docs/guide/quickstart.md` and `llms-small.txt` (the BOM version of their dependency blocks) name the version itself (a prerelease such as
   0.3.0-rc1 changes in them only the pointer to the prerelease, see [Prereleases on Maven
   Central](#prereleases-on-maven-central), and needs only the `0.3.0-SNAPSHOT` fallbacks).
   While a
   minor version is in preparation on `main`, the README's "Add it" block names it, and the README's status line and the
   "Versions" section of `docs/install.md` say that it is in preparation; the blocks of `docs/install.md`, the iOS guide, the
   quickstart and `llms-small.txt` name the newest version on Maven Central, so that they resolve. The release commit
   sets all of them to the version, turns the README's note into "X.Y.Z is on Maven Central" and drops the notes, in
   `docs/install.md` too. The script refuses the release while one of these files names another version or still says
   "release in preparation", "X.Y.Z is in preparation" or "Until X.Y.Z is on Maven Central". For a final version of
   the newest line, the supported-versions table of `SECURITY.md` names it too (today "0.3.0-rc1 until 0.3.0 is out; 0.2.0 and 0.2.1 were removed from Maven Central"; the
   script does not check this). The same commit carries the regenerated reliability page [reliability.md](reliability.md): its numbers are
   never typed by hand. Generate it before the commit, from the artifacts that exist then: the gate record of the last
   commit before this one (the gate that already passed on the branch), the fuzz campaign statistics and the soak reports
   (which name their own run date and commit). Run `tools/report/reliability.sh --check` (it names every missing
   source, e.g. "no fuzz stats at build/fuzz-campaign/stats.tsv", and warns when the gate record is not for `HEAD`,
   which is expected here), then `tools/report/reliability.sh`. The page's Gate section therefore names that earlier
   commit, not the release commit, and says so; the page cannot name the gate of its own commit, because the gate runs
   after it is written. Commit, then run the gate (step 1) on that commit. The 24–72 hour soak of CONTRIBUTING ("Soak and churn")
   precedes a planned release and runs before the page is generated, so the page shows it; a patch release that only moves OpenSSL to a fixed 4.1.x release (SECURITY.md, OpenSSL)
   needs the full gate but not the long soak.
3. Dry run, then the release, from the same commit:
   ```
   tools/release/local-release.sh <version> --dry-run      # everything but the upload; refusals become warnings
   tools/release/local-release.sh <version>                # uploads one deployment, not released
   ```
   (A prerelease for GitHub only, never uploaded to Central: `--github-prerelease`, see
   [Prereleases on GitHub only](#prereleases-on-github-only).)
   The script refuses a malformed or `-SNAPSHOT` version, a prerelease without `--github-prerelease` or
   `--central-prerelease`, a checkout without the privacy pre-push hook and its names
   ([process.md](process.md#privacy-pre-push-hook)), a branch other than `main` or the version's own
   `release/<X.Y>.x` (a detached release commit of either with `--release-commit <sha>`), `main` once `release/<X.Y>.x`
   exists (locally or on origin: a release fetches origin first, a dry run uses what was fetched last), a branch behind
   its `origin` counterpart (pull first; a `--release-commit` may be older on purpose), a version already on Maven
   Central (a release asks `repo1.maven.org` for the BOM's POM and refuses on 200, or when it gets no 200 or 404; a dry
   run does not ask), a tree whose version fallbacks or (final versions) README, `docs/install.md` and iOS
   guide coordinates do not name the version (step 2), a Swift package that cannot be prepared (release mode: the
   repository does not clone, already has the tag `<version>`, or its rendered `Package.swift` does not read back in
   `swift package dump-package`; `tools/release/swift-package.sh prepare`), a dirty tree, a missing or failed gate record for `HEAD` (or one run with
   `--skip-*`, or without `--with-interop --with-windows`), a `CHANGELOG.md` without the version and its date (`## [0.2.0] - 2026-10-18`), an NDK or Xcode other
   than the pins (`--allow-toolchain-drift` to accept), and missing credentials or signing key
   (`tools/release/local-release-test.sh` runs the branch, origin, Central, CHANGELOG, version and Swift package refusals in a
   throwaway repository with a stubbed Central, the version checks on the repository's own files, and
   `tools/release/swift-package.sh` against a local package repository; the local gate runs it). Then:
   - OpenSSL: the pinned tarball fetched and verified; **all twelve targets rebuilt from it** (`KSL_OPENSSL_FRESH=1`:
     `build/openssl` (each worktree has its own) and the build cache are deleted or bypassed, never reused):
     `linux-x64`, `linux-arm64` and `mingw-x64` in Docker (one container at a time, under `nice`; `linux-x64` and
     `mingw-x64` emulated on Apple Silicon), `macos-arm64`, `macos-x64`, `ios-arm64`, `ios-sim-arm64`, the three Android
     ABIs and the two Kotlin/Native Linux targets on the host; `no-sslkeylog` and the absence of the FIPS provider
     (`tools/check/openssl-no-fips.sh`) checked for each. Each build writes
     `provenance.txt` (the tarball's SHA-256 and those of the zlib and brotli built into libcrypto, the configure line,
     the archives' SHA-256), which
     `-Pkuicksilver.openssl.prebuilt=true` checks before Gradle reuses the build (`tools/openssl/prebuilt-test.sh` runs
     its negative controls; `tools/openssl/fetch-test.sh` those of the zlib and brotli verification). `mingw-x64` is the
     `openssl-mingw-x64` the workflow downloads.
   - `Kuicksilver.xcframework.zip` for SwiftPM from those builds (`tools/release/xcframework.sh <version>`: the
     `samples/ios/kuicksilver-swift` umbrella, its layout, `CFBundleShortVersionString`, the checksum, which `swift
     package compute-checksum` must agree with) into `build/release/`, signed and a provenance subject like the SBOM
     archive (below).
   - The five JVM libraries, as `build.yml`'s jobs build them, each into `build/release/jni-artifacts/jni-<classifier>`:
     `osx-aarch_64` and `osx-x86_64` (`.dylib`, the second cross-built with `clang -arch x86_64`), `linux-x86_64` and
     `linux-aarch_64` (manylinux2014 `.so`), `windows-x86_64` (mingw-w64 `.dll`, `tools/ci/jni-windows.sh`). Each is
     checked: architecture, export whitelist (`tools/check/exports.sh`), imported libraries (system ones only), glibc
     floor 2.17 for Linux, the pinned OpenSSL version inside, no sanitizer or coverage instrumentation, no debug
     sections and that it stays mapped (`tools/check/native-release.sh`), its `manifest.sha256`.
   - `tools/ci/collect-jni.sh`, the `kuicksilver-native` jar with `-x :kuicksilver-native:buildJniHost`,
     `collect-jni.sh --check-jar` (all five present), each library in the jar equal to the collected one, the jar
     manifest naming the pinned OpenSSL, the ksl ABI and the commit.
   - `publishToMavenLocal` into `build/release/m2` (never `~/.m2`), file count and size per module against the limits.
     `kuicksilver-bom`'s POM and `.module` constrain exactly the artifacts published at the version, the `-jvm`,
     `-android` and Kotlin/Native platform artifacts included (`tools/check/bom-coverage.py`): a Maven consumer imports
     the BOM and depends on `kuicksilver-<module>-jvm`.
     The published AAR's three `libksl.so` and the static archives in each Kotlin/Native `cinterop-ksl` klib get the
     same checks as the JVM libraries (`tools/check/native-release.sh`: the pinned OpenSSL inside, no instrumentation or
     debug sections, the export whitelist and the `NODELETE` flag for the `.so`, the `ksl_` prefix for the archives). No file of the publication
     and not `Kuicksilver.xcframework.zip` may name a home directory of macOS, Linux or Windows, a temporary directory
     (`/tmp/`, `/var/folders/`, ...), a home-relative path, the user or host name of the Mac or a name of
     `git config kuicksilver.privacy.names`, a checkout fragment without its home (a worktree, an IDE's projects
     directory, an agent's working directory), or an e-mail address off the scanner's allowlist, and may hold no
     compressed debug section, looked for inside every jar, AAR, klib, gzip, bzip2, xz, tar and static archive and in
     their own headers, in UTF-8 and UTF-16 (`tools/check/build-paths.py`, the names only at scan time): 0.2.0 and 0.2.1 were withdrawn for a home directory
     path. The SBOM archive and the provenance below (the Statement, and the bundle's base64 payload) are scanned the
     same way once they are made, before anything is uploaded.
   - The supply-chain files of [Supply chain](#supply-chain-sbom-and-provenance), for the GitHub release and not for
     Central: `build/release/kuicksilver-<version>-sbom.zip` (the CycloneDX SBOM of every publication, checked against
     the CycloneDX 1.6 schema) and `build/release/kuicksilver-<version>.intoto.jsonl` (the build provenance, an in-toto
     bundle whose one DSSE envelope is signed by the release key), each signed with the release key (`.asc`) like
     `Kuicksilver.xcframework.zip`, and the signatures checked. A dry run without a key leaves them unsigned.
   - The Swift package's next commit, not signed, tagged or pushed (`tools/release/swift-package.sh finish`,
     [below](#swiftpm-the-kuicksilver-swift-repository)): a fresh clone of `kuicksilver/kuicksilver-swift` in
     `build/release/kuicksilver-swift` with `Package.swift` naming
     `https://github.com/kuicksilver/kuicksilver/releases/download/v<version>/Kuicksilver.xcframework.zip` and the
     checksum of the zip just built, its README for the version, the licence files, committed on `main` (or
     `release/<X.Y>.x` for an older line). A failure here does not stop the release, which is complete without it: the
     script prints the command to make it again (step 6). A dry run that cannot reach the repository prepares it in a
     new one.
   - `publishToMavenCentral`: **one Gradle invocation, one deployment** (several would produce several deployments and
     inconsistent root metadata), signed, `automaticRelease = false`:
     ```
     ./gradlew --max-workers=2 -Pkuicksilver.version=<version> -Pkuicksilver.openssl.prebuilt=true \
       -x :kuicksilver-native:buildJniHost publishToMavenCentral
     ```
   Logs: `build/release/logs/<step>.log`. `--resume` reuses the JNI libraries an interrupted run already built and
   checked for the same commit; `--repro` builds them and the jar a second time and compares (a report, never fatal);
   `KSL_GRADLE` names another Gradle launcher.
4. Portal (central.sonatype.com → *Publishing* → *Deployments*): the deployment must read **VALIDATED** (every module,
   every platform publication, the BOM, signatures and checksums). Then press *Publish*. A deployment that fails
   validation is dropped in the portal and the script runs again after the fix; nothing was released.
5. Consumer check from Central (allow the sync to `repo1.maven.org` an hour): `tools/check/consumer-smoke.sh --central
   <version>` builds the main source sets of `samples/realtime-telemetry` (JVM and macosArm64) against
   `io.kuicksilver:kuicksilver-quic:<version>` and its transitive modules from Maven Central, without `includeBuild` or
   mavenLocal. Its tests are not run there: they need `kuicksilver-testing`, which is not published. Then
   `tools/check/consumer-smoke.sh --central --android <version>` (`ANDROID_HOME` set): the AARs from `repo1.maven.org`
   through `tools/check/aar-kotlin-module.sh`, and `samples/compose-demo`'s debug APK, which calls the top-level
   `tlsConfig` and `quicClientConfig`, built from Maven Central alone.
6. Only after the deployment is published: `TZ=UTC git -c user.name=Kuicksilver -c user.email=hello@kuicksilver.io tag -s
   v<version> -m "Kuicksilver <version>"` on the release commit (the tagger is the release key's identity, the checkout's
   commit identity stays as it is; the script prints the command), push the
   branch it was released from (`main` or `release/<X.Y>.x`; the script's last lines name it) and the tag, and the
   GitHub release from the tag, with release notes that summarise the changelog section and link to it at the tag
   (`https://github.com/kuicksilver/kuicksilver/blob/v<version>/CHANGELOG.md#<anchor>`). The section itself does not
   fit: GitHub refuses a release body above 125,000 characters, and 0.3.0-rc1's section is about 483,000 (0.2.0's was about
   94,800). Attach the six files of
   step 3, under exactly these names: `kuicksilver-<version>-sbom.zip`, `kuicksilver-<version>.intoto.jsonl`,
   `Kuicksilver.xcframework.zip` and their `.asc`. Attach as well the source tarballs the release build verified, from
   `build/openssl-work/src`: `openssl-<v>.tar.gz` and its `.asc`, `zlib-<v>.tar.gz` and its `.asc`, `brotli-<v>.tar.gz`
   (GitHub's archive of brotli's tag is not promised to stay the same byte for byte, so the pinned SHA-256 may not match a
   later download; these copies are what `tools/verify/verify-release.sh --offline <dir>` takes in `<dir>/openssl/`).
   SwiftPM finds the zip by that URL, and OpenSSF Scorecard's
   Signed-Releases check recognises the provenance by the `.intoto.jsonl` suffix. **Then, once the GitHub release is
   published** (before that the zip's URL does not resolve), the Swift package, in a terminal with the release key,
   exactly as the script printed (step 5 of its last lines):
   ```
   cd build/release/kuicksilver-swift
   export GPG_TTY=$(tty) TZ=UTC
   git commit --amend --no-edit -S22C1F2E4FCE94B28EB2C7DB0492ABD95C8D0EC68
   git tag -s -u 22C1F2E4FCE94B28EB2C7DB0492ABD95C8D0EC68 <version> -m "Kuicksilver <version>"
   git verify-commit HEAD && git verify-tag <version>
   <checkout>/tools/release/swift-package-check.sh prepush <version> --package .   # UTC dates, tag on HEAD, no home path
   git push --atomic https://github.com/kuicksilver/kuicksilver-swift.git main refs/tags/<version>   # release/<X.Y>.x for an older line
   ```
   `--atomic` pushes the branch and the tag together or not at all: without it a rejected branch would still leave the
   tag, which the rulesets make immutable, and the version could never be made again. If the script reported the
   Swift package step as failed, or the push is rejected because the branch moved (never force it: the branch refuses
   non-fast-forward pushes anyway), make the commit again from a fresh clone with
   `<checkout>/tools/release/swift-package.sh finish <version> <checksum> --source-commit <release commit>` (the script
   prints it with its absolute path and the zip's checksum; `swift package compute-checksum
   build/release/Kuicksilver.xcframework.zip` gives the checksum too) and repeat the commands it prints. Check it from an empty Swift package:
   `.package(url: "https://github.com/kuicksilver/kuicksilver-swift", .upToNextMinor(from: "<version>"))` (a prerelease:
   `exact: "<version>"`), `swift package resolve`, and `tools/verify/verify-release.sh <version> --no-rebuild`, which
   checks the package against the release. The version is passed to
   Gradle (`-Pkuicksilver.version`); the tree's `-SNAPSHOT` fallbacks only name the line, and the script checks that they
   do.
7. Context7 (the documentation index coding agents read, configured by `context7.json` at the root): add the new tag to
   `previousVersions`, and point `branch` at the branch whose docs describe the newest published version (it must
   not name a branch with unreleased API). The index refreshes from GitHub; nothing is uploaded.
8. Interop images: after the tag is pushed, *Actions → interop-image → Run workflow* on the tag `v<version>` publishes
   the two QUIC Interop Runner endpoint images to GHCR ([below](#interop-images-on-ghcr)).
9. Documentation site (from 0.3.0): publishing the GitHub release (not a prerelease) starts `.github/workflows/pages.yml`, which builds the
   guide and the API reference of the tag (`tools/docs/site.sh <version>`, with the page layout of the workflow's own
   `tools/docs/site.py`, so a version built again by hand from `main` gets the current layout), adds them to the `gh-pages` branch under
   `/<version>/` (earlier versions stay), points `/latest/` at the newest final release, rewrites what depends on the
   set of versions (the landing page with its install lines and version table, each version's `index.html` and
   search index, the version switcher in every version's page headers; `tools/docs/site.py index`) and deploys the
   branch to <https://kuicksilver.github.io/kuicksilver/> with `actions/deploy-pages` (Pages enabled once: [step 7](#once-accounts-keys-dns) above).
   The guide's sidebar groups and page order come from `docs/guide/nav.toml`: a new guide page goes into one of its
   groups, or the site build (and `tools/docs/site-test.sh`) fails.
   The install snippets of a version's pages name that version (`site.py` writes it, whatever the Markdown says), and
   those of `/dev/` name the newest final release from the moment its pages are on the site; so nothing changes
   `tools/docs/published-version` for a final release until the next prerelease is on Maven Central.
   Check the version's pages once the run is green; *Actions → pages → Run workflow* with the version rebuilds one,
   which is also how pages published earlier get a new page layout. A
   release update of `gh-pages` waits for another release update (a later one can replace one still waiting: re-run a
   cancelled `pages` run); one that races a development-snapshot update is redone on the new `gh-pages`, and each
   deployment publishes `gh-pages` as it is when it starts. Each
   version adds about 30 MB (0.3.0-SNAPSHOT: 29 MB) and `/latest/` is a copy of one (stored once in git); GitHub Pages allows a
   1 GB site, so past about 30 versions the oldest ones are removed from `gh-pages` by hand.
   The same run builds the version's "How we verify" pages (`/<version>/verify/`, in Russian under `ru/verify/` and in
   Simplified Chinese under `zh/verify/`; `tools/docs/verify.py`) from the newest successful `build.yml` run of the
   tag's commit and its `verify-*` artifacts, which are kept 30 days: publish the GitHub release within 30 days of that
   run, or re-run `build.yml` on the commit first, else the pages say "no data". A run or record of another commit fails
   the `verify` job and with it the publication. A later rebuild of the version after the artifacts expired keeps its
   published verification data (`tools/docs/verify.py keep`); with none to keep, the pages say "no data" and the run
   warns, while the guide and the API reference are published as usual.
   The same workflow keeps `/dev/`, the development snapshot of `main`'s tip: after every successful `build.yml` run of
   a push to `main` it publishes that run's guide and API reference (built by its `apple` job as the documentation gate,
   with a "development snapshot of <sha>, not a release" banner and links at the commit) and the verification pages
   from the same run; by hand, *Run workflow* with `ref` (a tag or a full commit SHA on `main`, whose push run is at most
   7 days old) publishes that commit instead. An automatic update goes out only while its commit is still `main`'s tip
   and the published snapshot is not newer (`tools/docs/dev-guard.sh`, right before the push), so a slow run never rolls
   `/dev/` back; every snapshot page is `noindex`, so search engines show the release pages. The landing page lists `dev` beside the releases.
   `/latest/` is a copy of the newest final release; until there is one, of the newest prerelease whose pages were
   built (step 10 of [Prereleases on Maven Central](#prereleases-on-maven-central)), and until there is one, of `/dev/`
   (its pages stay `noindex`). Once a final release is published it is never a prerelease or the snapshot again. Only `/dev/` is kept, not one directory per snapshot: each would add about 30 MB to `gh-pages`.
   Every successful push run on `main`, tip or not, also adds one line to the benchmark history `data/bench-history.jsonl`
   on `gh-pages` (a few kilobytes per run), which the benchmarks page of `/dev/` and of each version published from then
   on draws ([benchmarks.md, History in CI](benchmarks.md#history-in-ci)).
   After the first publication (0.3.0), once <https://kuicksilver.github.io/kuicksilver/latest/verify/index.html> loads,
   add the site link and three badges to the README's badge block, in a commit of their own (they would be broken
   images before):

   ```html
   <a href="https://kuicksilver.github.io/kuicksilver/latest/verify/platforms.html"><img alt="Tests of the latest release" src="https://kuicksilver.github.io/kuicksilver/latest/verify/badges/tests.svg"></a>
   <a href="https://kuicksilver.github.io/kuicksilver/latest/verify/platforms.html"><img alt="Platforms of the latest release" src="https://kuicksilver.github.io/kuicksilver/latest/verify/badges/platforms.svg"></a>
   <a href="https://kuicksilver.github.io/kuicksilver/latest/verify/interop.html"><img alt="Engine interop of the latest release" src="https://kuicksilver.github.io/kuicksilver/latest/verify/badges/engine-interop.svg"></a>
   ```

   and below it: `<a href="https://kuicksilver.github.io/kuicksilver/">Documentation site</a> · <a
   href="https://kuicksilver.github.io/kuicksilver/latest/verify/index.html">How we verify</a>`.

## Releasing from a maintenance branch

Patch releases of a published line come from `release/<X.Y>.x` (`release/0.2.x` for 0.2.1, 0.2.2, ...) while `main`
moves on to the next minor version. `local-release.sh` accepts that branch only for versions of its own X.Y (0.2.1 from
`release/0.2.x`, not 0.3.0), and once the branch exists it refuses that X.Y from `main` (0.2.1 from `main` would ship
0.3.0-line code as 0.2.1); it names the branch in its "not on origin" note and in the push of step 6. A further patch
(0.2.2) needs its own preparing commit on the branch first: the fallbacks to `0.2.2-SNAPSHOT`, the README and the iOS
guide to 0.2.2, `## [0.2.2] - unreleased` in the CHANGELOG; the script refuses the release until they say so.

- **Create it** from `main` at the commit the patch line starts from: `git branch release/0.2.x <commit>` (or from the
  previous release tag when `main` already holds work that must not ship in the patch).
- **Fixes land on `main` first**, reviewed there, and are cherry-picked to the branch (`git cherry-pick -x <sha>`, which
  records the origin). A fix that only applies to the branch (the code it fixes is gone from `main`) is made there, and
  the test that proves it is ported to `main` if the behaviour still exists. Nothing is merged from `main` into the
  branch.
- **CHANGELOG**: entries are written under `[Unreleased]` on `main` as usual and come to the branch with their fixes.
  On the branch, what the patch ships moves under `## [0.2.1] - unreleased` as soon as the branch is made; the script
  refuses that placeholder, and the release commit replaces it with the date (steps 2 and 3 run there, with the gate on
  that commit: a gate on an earlier commit of the branch does not count for it). After the release, the same section goes to `main` (cherry-pick the release commit, or
  edit by hand), so `main`'s `[Unreleased]` keeps only what is not yet released. Version coordinates in the README and
  the guides follow the newest published version on both branches.
- `context7.json` (step 7) points at the branch whose docs describe the newest published version; for a patch release
  of the newest line that is the maintenance branch until the next minor version is released from `main`.

## Prereleases on Maven Central

`--central-prerelease` releases a prerelease (`X.Y.Z-rcN`, say) to Maven Central as [Every release](#every-release)
releases a final version: the same preconditions, gate record, build, checks, signing, SBOM and provenance, one
deployment to the Central Portal, and a GitHub release marked as a prerelease. 0.3.0-rc1 is released this way. A
version on Central can never be removed, and the namespace's quota is counted per month (releases, files and bytes,
[above](#once-accounts-keys-dns)), so use it for a candidate meant to be tried, not for every build.

In this order (the script prints the steps after the upload, with the commands filled in):

1. **Measure.** `tools/release/local-release.sh <version> --central-prerelease --dry-run` builds and counts everything
   and uploads nothing. Its count is held to what is left of the month: give the portal's figures for this month's
   earlier deployments as `KSL_CENTRAL_USED_RELEASES`, `KSL_CENTRAL_USED_FILES` and `KSL_CENTRAL_USED_BYTES` (a dry run
   takes 0 for one not given; an upload refuses until all three are given, 0 when there were none), and it refuses when
   no release is left. To count again later (another month's figures, another limit)
   without building: `tools/release/local-release.sh <version> --count-only` counts the publication the last run left in
   `build/release/m2`.
2. **Release.** `tools/release/local-release.sh <version> --central-prerelease --resume` from the same commit (`--resume`
   reuses the JNI libraries the dry run built and checked). It uploads one deployment, not released.
3. **The upload failed?** On a large bundle the portal can answer HTTP 408, and the bundle may have arrived all the same.
   The script prints the next steps anyway, with this first: open <https://central.sonatype.com/publishing/deployments>
   and use the deployment of this version if there is one; a second upload makes a second deployment, which takes
   another of the month's releases. Only if there is none, *Publish Component* on
   <https://central.sonatype.com/publishing> with the bundle the run left in `build/publish/`,
   `io.kuicksilver-<version>-*.zip`. Earlier runs leave their bundles in the same folder: take the one of this version
   with the newest time.
4. **VALIDATED.** The deployment must read VALIDATED in the portal. A FAILED one is dropped there and the script runs
   again after the fix; it still counts against the month's quota.
5. **Before Publish:** `tools/release/swift-package-check.sh local <version>`, the Swift package against the local zip.
   After Publish nothing about the version can change.
6. **Publish**, then PUBLISHED (minutes; `repo1.maven.org` within about an hour), then the consumer check:
   `tools/check/consumer-smoke.sh --central <version>` and `tools/check/consumer-smoke.sh --central --android <version>`.
7. **The tag**, only once the deployment reads PUBLISHED, as the script prints it (UTC, the release key's identity).
8. **The GitHub release as a draft prerelease**: `gh release create v<version> --draft --prerelease --verify-tag`,
   with the six files of step 6 of [Every release](#every-release) and the source tarballs (the script's command lists
   them all); then `swift-package-check.sh remote <version> --draft`, `gh release edit v<version> --draft=false` and
   `swift-package-check.sh remote <version>`.
9. **The Swift package**, only then (its tag is immutable): the commands the script prints, and
   `tools/release/swift-package-check.sh resolve <version>` from an empty package (`exact: "<version>"`).
10. **Checks and pages.** `tools/verify/verify-release.sh <version>` applies to a Central prerelease as to a final
    release. Its documentation site is built by hand, since a published prerelease does not start `pages.yml`:
    `gh workflow run pages -f version=<version>` (the workflow takes `X.Y.Z-rcN`); it lands under `/<version>/`, and
    `/latest/` stays the newest final release, or becomes this prerelease while there is none (the landing page then
    shows its BOM lines, with a link to its GitHub release for where it is published).

The documentation around it:

- The tree is still the line of the final version: every Gradle and sample fallback names `<X.Y.Z>-SNAPSHOT`, which the
  script checks as for any release. The README keeps naming the final version `X.Y.Z` as the version to depend on, and
  keeps calling it the release in preparation: the script checks the documents' coordinates, and refuses the "release in
  preparation" note, only for a final version.
- The CHANGELOG gets the prerelease's section as described under [Prereleases on GitHub only](#prereleases-on-github-only).
- **The pointer to the prerelease**: after it is on Central, and not before (its coordinates would not resolve), a commit
  of its own on `main` adds it, in the README's status note and the "Versions" section of `docs/install.md`: the
  prerelease's version as the one to try now (`0.3.0-rc1` in the BOM line), next to the build-from-source path. The
  release commit of the final version removes it with the "release in preparation" note. The Gradle blocks of
  `docs/install.md`, `docs/guide/ios.md`, `docs/guide/quickstart.md` and `llms-small.txt` name the prerelease itself, so
  that they resolve; the release commit puts the final version there, and the script refuses the release until it does. The same commit sets `tools/docs/published-version`, the one place that
  holds the version the documentation site tells readers to install: whatever version the Markdown of the guide names,
  `tools/docs/site.py` writes this one into the install snippets of `/dev/`, and a release's own version into the
  snippets of its pages, their Markdown copies and its `llms*.txt` (the site's root has the latest release's). It never names a version that does not resolve yet;
  `tools/docs/site-test.sh` fails while the quickstart's block names another prerelease, and the site build while a
  page's snippet names another version than it should.
- **Text a release froze.** A tag's guide says what was true before the release ("will be on Maven Central"). What became
  untrue on the published pages of a version is corrected in `tools/docs/corrections.json` (the text as the page has it,
  its replacement and why), which `site.py index` applies at the next publication; the tag is not touched.
- **Context7** (`context7.json`): the prerelease's tag (`v0.3.0-rc1`) goes into `previousVersions` after the release, in
  that same commit; the release commit of the final version replaces it with the final tag (`v0.3.0`).

**Rollback.** A version on Central cannot be removed or replaced. When a prerelease turns out broken, release the next
one (`-rc2`) with the fix, after checking that the month's quota still allows a release, and mark the broken one with a
known-issue note on its GitHub release (`gh release edit v<version> --notes-file <notes with the issue first>`). The
pointer commit then names the new prerelease.

## Prereleases on GitHub only

A prerelease (`X.Y.Z-alphaN`, `-betaN`, `-rcN`; N from 1, with no dot and no leading zero, so `rc10` sorts after `rc9`:
the release tools, `release.yml` and `pages.yml` refuse `rc.1` or `rc01`) may be published as a GitHub prerelease only, not on Maven Central:
Central grants this namespace a limited number of releases, bytes and files per month, and a version on Central can
never be replaced or removed. 0.3.0-rc1 is not published this way but on Maven Central
([Prereleases on Maven Central](#prereleases-on-maven-central)); the final 0.3.0 goes to Central as in
[Every release](#every-release).

```
tools/release/local-release.sh <version> --github-prerelease --dry-run   # refusals become warnings
tools/release/local-release.sh <version> --github-prerelease             # builds and signs; uploads nothing
```

The mode refuses a final version (also in a dry run). Everything up to the upload is the same as for a Central release:
the preconditions and the gate record, the twelve OpenSSL builds, the five JNI libraries and their checks, the jar, the
signed `publishToMavenLocal` into `build/release/m2`, the AAR and klib checks, the home-directory scan of every
published file and the xcframework zip, the SBOM, the provenance and their signatures. The differences:

- The Central Portal token is not read: its `ORG_GRADLE_PROJECT_mavenCentral*` variables are unset, every Gradle call
  gets `-PmavenCentralUsername= -PmavenCentralPassword=` (empty, over any `gradle.properties`) and
  `-x publishToMavenCentral`. The signing key is required as for a release. Nothing is uploaded.
- The count against the Central limits is printed but never refuses.
- The Swift package is prepared and committed as for a release (`tools/release/swift-package.sh`, in
  `build/release/kuicksilver-swift`): `Package.swift` names
  `https://github.com/kuicksilver/kuicksilver/releases/download/v<version>/Kuicksilver.xcframework.zip` of the GitHub
  prerelease and its checksum, and the README `exact: "<version>"`. The commit is made in UTC, and
  `tools/release/swift-package-check.sh files` checks its dates and that no file, nor the commit message, names a home
  directory. Nothing there
  is signed, tagged or pushed.
- Instead of the deployment, `tools/release/github-repository.py` makes, in `build/release/`:
  - `kuicksilver-<version>-maven-repository.zip`: every file of the publication of `<version>` (artifacts, POMs, Gradle
    module metadata, `.asc`), with the `.md5`, `.sha1`, `.sha256` and `.sha512` of each artifact and a
    `maven-metadata.xml` per artifact, under one top directory `kuicksilver-<version>-maven-repository/` with a
    `README.md`. The zip is the same for the same publication (sorted entries, the release commit's time). It refuses
    an artifact without its POM, its Gradle module metadata or (signed) its `.asc`.
  - the instructions file, named as the zip with `.md` for `.zip`: the same `README.md`, how to download, check and
    consume it (unzip, then the directory as an `exclusiveContent` `maven { url = uri("file:...") }` repository for `io.kuicksilver` in
    `settings.gradle.kts`, and the BOM).
  - Both are scanned for home-directory paths, are subjects of the provenance and are signed with the release key.
  - `kuicksilver-<version>-SHA256SUMS`: the SHA-256 of every asset (the two files above, the SBOM archive, the
    provenance, `Kuicksilver.xcframework.zip` and their `.asc`; a signed run stops when one is missing), itself
    signed and scanned.

The CHANGELOG across a prerelease (`-alphaN`, `-betaN` or `-rcN`, written `<X.Y.Z-preN>` here). The prerelease's
release commit moves `[Unreleased]` under `## [<X.Y.Z-preN>] - <date>` (the script refuses the prerelease without that
heading, as in [Every release](#every-release), step 2), and what lands after it goes under a new `[Unreleased]`. The
final version's release commit merges the prerelease sections and `[Unreleased]` back into one
`## [<X.Y.Z>] - <date>`: the final's section lists everything since the previous final version, and no prerelease
section stays in the file. The link definitions at the end of the file follow: the prerelease's release commit adds
`[<X.Y.Z-preN>]` and compares `[Unreleased]` from its tag, and the final's release commit removes the
`[<X.Y.Z-preN>]` definition together with its section. So the prerelease's notes link its section at its tag,
`https://github.com/kuicksilver/kuicksilver/blob/v<X.Y.Z-preN>/CHANGELOG.md#<anchor>`, never on `main`, where it is gone
after the final.

The script ends with the commands to run by hand, in this order. A tag of `kuicksilver/kuicksilver-swift` can never be
moved or deleted, so everything SwiftPM will read is checked before that tag is pushed, and the GitHub release stays a
draft (not public, and `pages.yml` does not run) until its zip is checked. Every commit and tag is made with
`TZ=UTC`: a time zone in a public commit or tag says where the maintainer is.

1. `tools/release/swift-package-check.sh local <version>`: `Package.swift` of the prepared commit names the release URL
   of `<version>` and the SHA-256 of `build/release/Kuicksilver.xcframework.zip`; a copy of the package whose binary
   target is that zip (`path:`), and an empty package that depends on it by path, imports `Kuicksilver` and reads
   `KuicksilverInfo.shared.VERSION`, resolve on the Mac and build with `xcodebuild` for the iOS Simulator and for iOS
   devices (the xcframework has these two slices only, so there is no macOS build).
2. The signed tag `v<version>` and its push (`export TZ=UTC`, `git -c user.name=Kuicksilver -c
   user.email=hello@kuicksilver.io tag -s v<version> ...` with the tagger of `kuicksilver.privacy.tagger`,
   `git push origin <branch> v<version>`).
3. `gh release create v<version> --draft --prerelease --verify-tag` with notes that summarise the CHANGELOG section
   and link to it at the tag (above; the section does not fit a release body, see [Every release](#every-release), step
   6), followed by the instructions file, and every asset attached, `Kuicksilver.xcframework.zip` among them.
4. `tools/release/swift-package-check.sh remote <version> --draft`: the draft's zip, fetched with `gh` (a draft's asset
   has no public URL), has the SHA-256 `Package.swift` names, so has GitHub's own digest of the asset, and it is the
   local zip. Then `gh release edit v<version> --draft=false` publishes the release, and
   `swift-package-check.sh remote <version>` checks the zip at the public URL `Package.swift` names. A mismatch stops
   here: fix the release asset, never the tag.
5. The Swift package commit signed, tagged `<version>` and pushed exactly as the script prints it (as in
   [Every release](#every-release), step 6): `swift-package-check.sh prepush <version>` right before the push checks
   that the commit and the tag have UTC dates and the release key's identity `Kuicksilver <hello@kuicksilver.io>` (set
   in the clone's own git config), that the
   annotated tag names the commit, that the tag and the commit are both signed by the release key (checked against the
   pinned key in a keyring of their own), and that no file names a home directory; the
   clone's pre-push hook runs the same checks and refuses a commit pushed as a tag.
6. `tools/release/swift-package-check.sh resolve <version>`: an empty package with
   `.package(url: "https://github.com/kuicksilver/kuicksilver-swift", exact: "<version>")` resolves (SwiftPM fetches
   the tag and checks the zip's checksum) and builds for the iOS Simulator.
7. Maven: an empty Gradle project as the instructions file says (download, `shasum -a 256 -c`, unzip, the `file:`
   repository).

`pages.yml` does not run for a published prerelease (a GitHub-only one has no Maven Central coordinates its pages could
name); *Run workflow* with the version still builds them, but not while no final release exists: `/latest/` would
then be that prerelease and the landing page would offer its BOM lines as the version to try
(`tools/docs/site.py`: `/latest/` is the newest final release, else the newest prerelease, else `/dev/`). `tools/verify/verify-release.sh` reads Maven Central and does not
apply to a GitHub-only prerelease (it does to a [Central one](#prereleases-on-maven-central)): check it with `shasum -a 256 -c kuicksilver-<version>-SHA256SUMS` and
`tools/release/verify-signature.sh` on the assets. `tools/release/local-release-test.sh` runs the mode's refusals, its
credential check, the end of a run on a fixture publication with Gradle and the signature check stubbed, which must
keep three invariants (nothing reaches Central; every published asset is signed and listed in `SHA256SUMS`; nothing
published has a non-UTC date or a home-directory path) and attacks on each that must stop the run (an unsigned asset,
an unsigned file in the publication, a `+0500` zone in the environment, a home path in the Swift package repository
or in a POM, a final version), `github-repository.py` against fixture publications and the checks of
`swift-package-check.sh` (`gh` and the download stubbed; its iOS builds need a real xcframework and are run by hand).

Without `--github-prerelease` or `--central-prerelease` the script refuses a prerelease version, also in a dry run:
Central's monthly quota is small. `--central-prerelease` sends it to Maven Central:
[Prereleases on Maven Central](#prereleases-on-maven-central).

## Supply chain: SBOM and provenance

From 0.2.1 every release has a CycloneDX SBOM and a build provenance statement, both made by `local-release.sh` (dry run
included) and attached to the GitHub release. Neither goes to Maven Central. From 0.3.0 the GitHub release also carries
`Kuicksilver.xcframework.zip` for SwiftPM ([below](#swiftpm-the-kuicksilver-swift-repository)), a subject of
the provenance.

### SBOM

`./gradlew sbomZip` (the root plugin `kuicksilver.release`) runs `cyclonedxSbom` in every published module
(`build-logic/src/main/kotlin/Sbom.kt`, `SbomWiring.kt`) and writes one CycloneDX 1.6 JSON document per publication,
`<artifactId>-<version>.cdx.json`, 64 for 0.2.x:

- each platform publication (`-jvm`, `-android`, `-iosarm64`, ...) from the resolved graph of the configuration its
  consumers get (`jvmRuntimeClasspath`, `androidRuntimeClasspath`, `<target>CompileKlibraries`): every component with
  its package URL, the SHA-256 of the external artifacts Gradle downloaded (already checked by dependency verification),
  and the dependency graph. The Kuicksilver modules carry no hash there; their digests are in the provenance;
- the root publication of each module (`kuicksilver-quic`, ...) aggregating its platform publications, and the BOM
  listing the seven modules;
- what Gradle cannot see: the `ksl` C shim (its ABI version, the commit) and **OpenSSL** (version, tarball SHA-256,
  download URL, CPE `cpe:2.3:a:openssl:openssl:<version>`, the configure flags, `fips-provider: not built`) with **zlib**
  and **brotli** inside it (version, tarball SHA-256, download URL, CPE, license; from `gradle/compression-libs.toml`), statically
  linked, under every publication that embeds `kuicksilver-native` or depends on it. Values come from
  `gradle/openssl.toml`, `tools/openssl/configure-flags.txt` and `ksl.h`; the timestamp is the commit's, so the same commit
  gives the same documents.

`validateSbom` checks every document against the CycloneDX 1.6 JSON schema with
[cyclonedx-core-java](https://github.com/CycloneDX/cyclonedx-core-java), the reference library that carries the schema;
it is a library in an isolated class loader, not a Gradle plugin, and is verified like every dependency
(`gradle/verification-metadata.xml`: by signature for cyclonedx-core-java, json-schema-validator, itu, stax2-api,
packageurl-java and snakeyaml, each new key trusted for that one version only; by checksum for the junit-bom 6.1.3 POM,
signed by a JUnit key the file already lists as ignored). No third-party
SBOM plugin is used: the CycloneDX Gradle plugin makes one document per Gradle project, not per publication, and cannot
add the statically linked OpenSSL.

**GitHub release, not Central.** Decided 2026-10-20 for 0.2.1, on this evidence:

- What libraries do. On Maven Central (checked 2026-10-20) none of ktor 3.6.0, OkHttp 5.5.0, Netty 4.2.19.Final,
  netty-tcnative 2.0.84.Final, kotlinx-coroutines 1.11.0, kotlinx-io 0.9.1, gRPC 1.85.0, Conscrypt 2.7.0, Bouncy Castle
  1.86, Jetty 12.1.14, Tomcat 11.0.27 or Spring 7.1.0-M2 publishes an SBOM next to its artifacts. Those that do are
  single-artifact Maven builds with the CycloneDX Maven plugin in their parent POM: Apache Commons Lang 3.21.0
  (`-cyclonedx.json`, `-cyclonedx.xml`, `.spdx.json`), Log4j (`-cyclonedx.xml`), Jackson 2.22.4
  (`-sbom-cyclonedx.json`, `-sbom-cyclonedx.xml`). No Kotlin Multiplatform library we know of does.
- What Central accepts. A file with a classifier (`<artifactId>-<version>-cyclonedx.json`) is an ordinary artifact to
  the portal; it validates with its `.asc`, `.md5` and `.sha1`. So each SBOM file costs **4 files** of the deployment.
- The limit. The 0.2.0 deployment was 1404 files against Sonatype's default of 1167 (30 days of grace while Sonatype
  reviewed the limits; the grant of 2026-10-20 gave the namespace 2620 files per month, which left room for only one
  release a month).
  On Central the SBOMs would add: JSON per publication 64 × 4 = **256** (1660 files); JSON and XML per publication
  **512** (1916); JSON on the eight root publications only **32** (1436); JSON and XML there **64** (1468). In October
  each of these grew a deployment that was already over the limit. On the GitHub release they cost **0** Central files;
  the count of step 5 is unchanged.

The grant of 2026-11-14 (3900 files a month) leaves room for any of these; the question is open again, and until it is
decided the SBOM stays on the GitHub release only. The cheapest useful form is one `-cyclonedx.json` on each root
publication (the aggregate document, 32 files), which tools that read SBOMs from Maven coordinates can find.

### Build provenance

`tools/release/provenance.py` writes an [in-toto Statement
v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) with a [SLSA provenance
v1](https://slsa.dev/spec/v1.0/provenance) predicate, and `tools/release/dsse.py` puts it into
`kuicksilver-<version>.intoto.jsonl`, an [in-toto attestation
bundle](https://github.com/in-toto/attestation/blob/main/spec/v1/bundle.md): JSON Lines with the `.intoto.jsonl` suffix
the bundle spec recommends, holding one line, a [DSSE envelope](https://github.com/secure-systems-lab/dsse/blob/master/envelope.md)
(payload type `application/vnd.in-toto+json`, the Statement as compact JSON) whose signature is an OpenPGP signature by
the release key over the envelope's pre-authentication encoding (`DSSEv1 <len> <type> <len> <payload>`). 0.2.1 attached
the bare Statement as `kuicksilver-0.2.1.intoto.json` instead; `verify-release.sh` reads both forms, by version.

- `subject`: the SHA-256 of every file of the local publication that the deployment uploads (jars, AARs, klibs, POMs,
  Gradle module files, sources and javadoc jars; not the `.asc`, `.md5`, `.sha1`), under its repository path
  (`io/kuicksilver/<artifactId>/<version>/<file>`), plus the SBOM archive and (from 0.3.0) `Kuicksilver.xcframework.zip`.
- `buildDefinition`: the source (repository and commit), the version and the command line; the toolchain pins of
  `gradle/toolchains.toml`, the OpenSSL pin of `gradle/openssl.toml`, the Kotlin version, and what the Mac actually
  had (the OS family and architecture, without its version or build, and Xcode, NDK, Docker); the local gate record; as `resolvedDependencies` the commit, the OpenSSL tarball
  (SHA-256, signing key fingerprint, the configure flags as the SBOM lists them, their file and its SHA-256), the
  Gradle distribution (its SHA-256 from the wrapper properties), `verification-metadata.xml`, the version catalog, the
  Windows JDK and the local Docker images.
- `runDetails`: the builder (this document, the maintainer's workstation), start and end, and as byproducts the five JNI
  libraries and the `libcrypto.a`/`libssl.a` of all twelve OpenSSL targets.

It is signed like the Maven artifacts: Gradle's signing plugin with the same key properties (`signReleaseFiles`),
twice: first the envelope's pre-authentication encoding (the armor removed, the signature goes into the envelope), then
the finished bundle file, a detached armored `.asc` like those of the SBOM archive and the xcframework zip. `tools/release/verify-signature.sh <file>...` checks a signature against the release key
(`22C1F2E4FCE94B28EB2C7DB0492ABD95C8D0EC68`, in `tools/release/kuicksilver-release-key.asc`, the key
`gradle/verification-metadata.xml` trusts for `io.kuicksilver`); `local-release.sh` runs it after
signing. A user checks a release the same way, then compares the subjects with the files from Central:

```
tools/release/verify-signature.sh kuicksilver-0.3.0.intoto.jsonl kuicksilver-0.3.0-sbom.zip Kuicksilver.xcframework.zip
python3 -c 'import base64,json,sys
for l in open(sys.argv[1]):
    e = json.loads(l)
    for s in json.loads(base64.b64decode(e["payload"]))["subject"]: print(s["digest"]["sha256"] + "  " + s["name"])' \
  kuicksilver-0.3.0.intoto.jsonl > sums.txt     # then, in a mirror of the io/kuicksilver paths: shasum -a 256 -c sums.txt
```

`verify-release.sh` also checks the envelope's own signature (the PAE written out, `gpg --verify` against it).

How a user checks all of this, and rebuilds the reproducible native libraries to compare them with the published
ones: [verifying.md](verifying.md) (`tools/verify/verify-release.sh <version>`).

**What this is worth.** This is **SLSA Build Level 1**: provenance exists and says how the artifacts were built, from
which source, with which inputs. It is not Level 2, which needs a hosted build platform that generates and signs the
provenance itself; here the same Mac and the same person build the artifacts, write the statement and hold the key, so
the signature shows who released it, not that the build followed the statement. It is not Level 3 (isolated,
ephemeral builds; signing material out of reach of the build) either. The envelope is signed with an OpenPGP key rather than through
Sigstore, so `slsa-verifier` (which expects GitHub's or Sigstore's builders) does not verify it; GnuPG with the release key
does. Two further limits: the subjects are the files of the local
publication, and the upload is a second Gradle invocation on the same commit and outputs (up to date, so identical
files; the `.asc` signatures are not covered); and nothing third-party witnesses the build, which is what the
`release` workflow below could add once it is used (GitHub's artifact attestations, SLSA Build L2).

### SwiftPM: the kuicksilver-swift repository

Swift apps take Kuicksilver from [kuicksilver/kuicksilver-swift](https://github.com/kuicksilver/kuicksilver-swift), a
repository with no source code: `Package.swift` with one binary target (the package and product `Kuicksilver`, iOS 15),
a README, the licence files. Its sources are `tools/release/swift-package/*.in` here; `tools/release/swift-package.sh`
renders them for a release. SwiftPM resolves a package by its tags (plain SemVer, `0.3.0`, `0.3.0-rc1`, as Swift
packages tag), reads `Package.swift` there, downloads the `binaryTarget` URL and accepts the zip only if its SHA-256 is
the `checksum` in that file.

Why a separate repository (owner decision, 2026-11-12): SwiftPM mirror-clones the repository of a package, every branch
and tag with their history; for this repository that includes `gh-pages`, which grows by about 30 MB per released
version of the documentation site. The package repository is a few kilobytes. And the checksum is known only once the
release has built the zip, after the release commit and its gate, so it cannot be in this repository's tagged commit
without building the zip before the commit; in the package repository it is simply the next commit.

The order at a release. With its preconditions, `local-release.sh` runs `swift-package.sh prepare`: the clone, no tag
`<version>` there yet, the manifest rendered and read back by `swift package dump-package`, so whatever could fail at
the end fails before hours of building. After building, signing and listing the zip in the provenance (reproducibly:
the same commit and Xcode give the same checksum in any checkout directory), `swift-package.sh finish` commits the
package on a fresh clone, unsigned and untagged; its failure is reported, not fatal. The GitHub release attaches the
zip; only then does the maintainer sign the commit, make the signed tag `<version>` with the release key and push, so
the zip's URL resolves from the first moment the tag exists.

Which branch: the newest line (the highest X.Y among the package's tags, or a higher one) moves `main`, so `main` always
names the newest version. A release of an older line (0.2.3 after 0.3.0) goes on `release/<X.Y>.x` of the package
repository (named like this repository's maintenance branches), created from that line's newest tag and continued by
its later patches; the first package release of a line that has no tag yet starts from the newest final version below
it, never from `main` (the newer line's history), and is refused if there is none. SwiftPM resolves tags wherever their commits are, and every tag stays on a branch. Nothing moves `main`
backwards or rewrites a tag, which the rulesets forbid anyway ([Once, step 8](#once-accounts-keys-dns)).

The tags and commits are signed with the release key, like this repository's tags (`git verify-tag <version>`). What
makes the zip itself trustworthy is still the release's signature and provenance, which `verify-release.sh` checks
together with the package's `Package.swift` at the tag ([verifying.md](verifying.md#the-swift-package)).

## Alternative: the `release` workflow (not used)

`.github/workflows/release.yml` does the same on GitHub-hosted runners. It is not used: releases are made locally
(above); this is the alternative to it. *Actions → release → Run workflow* on `main` with the version:
the `gate` job refuses a malformed or `-SNAPSHOT` version, a version not of this commit's line (its X.Y.Z other than
`tools/release/version.py base`, the line the Gradle fallback names), another branch, or a commit without a green `build` run (from
a push, the weekly schedule or a manual dispatch; a pull-request run builds the merge commit and does not count);
`publish`, on one macOS runner, downloads that run's `jni-*` and `openssl-mingw-x64` artifacts into `build/` (they live
7 days: re-run `build` first past that), checks every library against its job's `manifest.sha256`, builds and checks the
jar, then runs the `publishToMavenCentral` command above with the credentials and the in-memory signing key from the
repository secrets. Steps 4 to 6 are the same. The `build` workflow is the CI counterpart of `local-matrix.sh` (same
step names, same lists from `tools/ci/matrix.sh`); its `jvm-jar` job fails unless the jar lists all five libraries.

## Interop images on GHCR

`.github/workflows/interop-image.yml` (dispatch with the version, or `workflow_call`) builds the JVM and Kotlin/Native
endpoint images exactly as `build.yml`'s `interop-images` job does (`tools/interop/build-image.sh`, the manylinux
`libksl.so` built in the OpenSSL image), adds OCI labels (source, version, revision, licence) and pushes
`ghcr.io/kuicksilver/kuicksilver-interop:<version>` and `ghcr.io/kuicksilver/kuicksilver-interop-native:<version>`, plus
`:latest` for a final version not older than the highest final version already published (a patch of an older line leaves
`:latest` where it is). linux/amd64 only, the platform the online runner uses. Its `gate` job
(`tools/ci/interop-image-gate.sh`, run again right before the push; cases in `tools/ci/interop-image-gate-test.sh`) builds a
final version from its tag `v<version>` only, a prerelease also from `main` or `release/<X.Y>.x`; refuses a version whose
image is in the registry already (GHCR tags are mutable, a second push would replace the released image) and a checkout
whose Gradle version fallback is not `<X.Y.Z>-SNAPSHOT` of the version. The `force` input lifts the first two: a final
version from `main` or `release/<X.Y>.x`, a replaced tag. Once, after the first push: set both packages' visibility to *Public*
(organization *Packages* → the package → *Package settings*), or the runner cannot pull them. The images carry no build
provenance attestation yet.

The push sends both `:<version>` tags first and both `:latest` tags last, so a push that fails halfway leaves `:latest` on
the previous version for both images. A re-run after such a partial push finds `:<version>` published and is refused:
dispatch it again with `force`.

The first publish is not verified yet. The gate reads "no package" from an HTTP 404 at `tags/list`, which is what the
OCI distribution spec prescribes for an unknown repository (`NAME_UNKNOWN`), but GHCR may already refuse the pull token
for a package that does not exist (anonymously it answers HTTP 403 at `/token`; with the job's `GITHUB_TOKEN` this has not
been observed). In that case the gate refuses the run because the tags are unknown. Dispatch it with `force`: the images
are pushed but `:latest` does not move, because without the tags a newer published version cannot be ruled out. Then
dispatch once more with `force`: now the tags can be read, the version is the highest one published, and `:latest` moves
to it. Write down here what GHCR answered on the first publish.

## Checks before publishing

- `-Pkuicksilver.sign=false` publishes unsigned (to count files, or on a machine without the key); a release never uses
  it, and `local-release.sh` refuses when a `gradle.properties` sets it.
- `tools/check/consumer-smoke.sh <version>` builds `samples/realtime-telemetry` from a local publication, and
  `tools/check/consumer-smoke.sh --android <version>` the Compose demo's Android app (`ANDROID_HOME` set;
  `--central --android <version>` from Maven Central after a release);
  `KSL_MAVEN_REPO=build/release/m2` points it at the dry run's repository instead of `~/.m2`.
- The published jars and AARs carry `META-INF/LICENSE`, `META-INF/NOTICE` and the OpenSSL license under
  `META-INF/licenses/<module>/`; the native jar's manifest names the OpenSSL version and its SHA-256.
- `./gradlew checkKotlinAbi` is green (part of the gate): the ABI dumps in `*/api/` are the contract of the version.
