<!--
Copyright 2026 The Kuicksilver Authors
SPDX-License-Identifier: Apache-2.0
-->

# Verifying a release

How to check, without trusting the maintainer's machine, that the Kuicksilver artifacts you download are the ones the
project released and, for the native libraries, that they are what the tagged sources build. Each check below says what
it proves and what it does not.

A release is built, signed and uploaded from one maintainer's Mac ([release.md](release.md)); no hosted build service
witnesses it. The signature shows who released a file, the SBOM and provenance say what went into it, and the rebuild is
the part an outsider can repeat: for the native libraries it covers, a byte-for-byte match ties the shipped binary to
the tagged sources and the pinned OpenSSL.

## In one command

From a clone of this repository (any commit; the script rebuilds from the tag, not from your checkout):

```
tools/verify/verify-release.sh 0.3.0-rc1
```

The script and the release key file it checks against (`tools/release/kuicksilver-release-key.asc`) come from your
checkout, so whoever controls your checkout controls the verdict. Before trusting the result, compare the fingerprint
the script prints (`-- release key 22C1...`) with the one in [README.md](../README.md#security-model-in-one-line),
[SECURITY.md](../SECURITY.md#openssl) and on a key server ([Signatures](#signatures)), and read the script: it is one
file of shell and Python.

It downloads every file of every `io.kuicksilver` publication of that version from Maven Central (`repo1.maven.org`)
into `build/verify/<version>/`, then reports one line per check: `OK`, `DIFF`, `SKIPPED` (with the reason) or `FAIL` (a
bad or missing signature, a missing file, a build that failed). It exits 1 on any `DIFF` or `FAIL`. The steps:

0. **Tag.** `v<version>` (fetched from GitHub when your clone lacks it) must carry a good signature by the release key.
   Only a verified tag is compared with the provenance or built from; a tag signed otherwise is a `FAIL`.
1. **Signatures.** Every file (jars, AARs, klibs, POMs, Gradle module files, sources and javadoc jars) must have a good
   `.asc` by the release key, and Central's `.sha1` must be there and match. A file that Central lists but that does not
   download is a `FAIL`, as is any name from the server (an artifact id in the BOM, a module file's URL, a file in a
   directory listing) that is not a plain name: it is never downloaded.
2. **SBOM and provenance.** Both on the GitHub release and signed by the release key; every subject digest of the
   provenance equal to the file from Central or the GitHub release, no Central file missing from the subjects, and the
   source commit equal to the commit of the verified tag. From 0.3.0 the provenance is an in-toto bundle whose DSSE
   envelope must carry its own good signature by the release key, and `Kuicksilver.xcframework.zip` must be on the
   release, signed, a subject of the provenance, and the file whose URL and checksum the Swift package's `Package.swift`
   names at its tag `<version>` ([The Swift package](#the-swift-package); a mismatch is a `DIFF`, a missing tag a
   `FAIL`). Every release from 0.2.1 has them, so their absence is a `FAIL`; for 0.2.0 and older
   the step is `SKIPPED`. No answer from GitHub (as opposed to a 404) is a `FAIL` for any version. When the provenance's
   own signature fails, its subjects are not read.
3. **Rebuild.** The verified tag's `tools`, `gradle` and `kuicksilver-native/src` are exported with `git archive`, the
   pinned OpenSSL tarball is downloaded and checked (signature and SHA-256, `tools/openssl/fetch.sh` of the tag; from
   0.3.0 also the zlib and brotli tarballs of `gradle/compression-libs.toml`, built into OpenSSL's libcrypto), the
   patches the tag carries on it, if any, are checked against their pinned SHA-256 and applied exactly, in order
   (`tools/openssl/apply-patch.pl`; [ADR-0019](adr/0019-openssl-4-and-ech.md)), and the libraries of [the table below](#which-native-libraries-are-reproducible) are built with the tag's own scripts and
   the pinned NDK's LLVM tools (`LLVM_OBJCOPY` and the like are ignored), and compared with the copies inside the
   published jar, AAR and klibs.

Options: `--no-rebuild` (steps 0 to 2 only, minutes instead of tens of minutes), `--targets macos-arm64,android-arm64`
(rebuild only those OpenSSL targets), `--rebuilt <dir>` (compare against libraries you built elsewhere),
`--allow-toolchain-drift` (build targets whose Xcode or NDK differs from the pin; a difference is then expected),
`--offline <dir>` (read a local Maven repository instead of Central, see `--help`). It never uploads anything.
`tools/verify/verify-release-test.sh` exercises it on fixtures without network (a good release, a tampered byte, a
signature by another key, a tag signed by another key, missing files and downloads, missing GitHub release files, a
provenance naming another commit, names that try to leave the download directory, a library that differs from the
rebuild), through a stand-in for Maven Central and GitHub for the download cases; the local gate runs it.

## Signatures

The release key is RSA 4096, `Kuicksilver <hello@kuicksilver.io>`, fingerprint

```
22C1 F2E4 FCE9 4B28 EB2C  7DB0 492A BD95 C8D0 EC68
```

It is in this repository as `tools/release/kuicksilver-release-key.asc` and on `keys.openpgp.org` and
`keyserver.ubuntu.com`. Compare the fingerprint from at least two of these sources (and this page as rendered on
GitHub) before trusting it; a check that takes the key from the same place as the artifacts proves little. Release tags
(`git tag -s`) are signed with the same key: `git verify-tag v0.3.0-rc1` after importing it.

The key expires on 2029-10-07. GnuPG reports a signature by an expired or revoked key as not good, and the script then
says `FAIL` for every file, also for releases signed while the key was valid. Before it expires the project will extend
the expiry date and publish the updated key (same fingerprint) in this repository and on the key servers; if the key is
ever replaced, the new one will be announced in `SECURITY.md` and the release notes and signed by the old key, and
the fingerprint pinned in `tools/verify/verify-release.sh`, `tools/release/verify-signature.sh` and
`gradle/verification-metadata.xml` changes with it. A revoked key means: stop trusting it, and read the advisory.

One file by hand, with the GnuPG you have:

```
gpg --import tools/release/kuicksilver-release-key.asc
gpg --verify kuicksilver-native-jvm-0.3.0-rc1.jar.asc kuicksilver-native-jvm-0.3.0-rc1.jar   # "Good signature", primary key fingerprint 22C1...EC68
```

`tools/release/verify-signature.sh <file>...` does the same in a throwaway keyring and accepts only a good signature
made by exactly that primary fingerprint.

### In your build: Gradle dependency verification

Gradle can check the signature of every Kuicksilver artifact it resolves. In `gradle/verification-metadata.xml` of your
project, trust the release key for the `io.kuicksilver` group (this repository's own file has the same line):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<verification-metadata xmlns="https://schema.gradle.org/dependency-verification"
      xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
      xsi:schemaLocation="https://schema.gradle.org/dependency-verification https://schema.gradle.org/dependency-verification/dependency-verification-1.4.xsd">
   <configuration>
      <verify-metadata>true</verify-metadata>
      <verify-signatures>true</verify-signatures>
      <trusted-keys>
         <trusted-key id="22C1F2E4FCE94B28EB2C7DB0492ABD95C8D0EC68" group="io.kuicksilver"/>
      </trusted-keys>
   </configuration>
   <components/>
</verification-metadata>
```

Gradle then downloads the key on first use (or reads it from `gradle/verification-keyring.keys`, written by
`./gradlew --write-verification-metadata pgp,sha256 --export-keys`) and fails the build when a Kuicksilver artifact is
unsigned or signed by another key. To pin exact files instead of a key, `--write-verification-metadata sha256` writes
a checksum per artifact; you then review the new checksums on every upgrade, which is what pins a version to the bytes
you checked once (for example with the script above).

## SBOM and provenance

From 0.2.1, each GitHub release carries `kuicksilver-<version>-sbom.zip` (CycloneDX 1.6, one document per publication,
with the statically linked OpenSSL and the `ksl` shim as components) and the build provenance (an in-toto statement
with a SLSA provenance v1 predicate: the source commit, the toolchain and OpenSSL pins, the SHA-256 of every file of the
deployment), each with an `.asc` by the release key. From 0.3.0 the provenance is `kuicksilver-<version>.intoto.jsonl`,
an in-toto attestation bundle (JSON Lines) with one DSSE envelope, itself signed by the release key, and its subjects
include `Kuicksilver.xcframework.zip`, the Swift package's binary, also on the release with an `.asc`; 0.2.1 has the bare
statement `kuicksilver-0.2.1.intoto.json`. What they contain and how they are made is in
[release.md, Supply chain](release.md#supply-chain-sbom-and-provenance).

`verify-release.sh` checks the signatures (the envelope's too) and every subject. What the provenance is worth: SLSA Build Level 1. The
same machine and the same person build the artifacts, write the statement and hold the key, so the statement records
what the maintainer says was built; the rebuild is what checks a part of it independently.

## The Swift package

Swift apps take the xcframework through [kuicksilver/kuicksilver-swift](https://github.com/kuicksilver/kuicksilver-swift)
([iOS guide](guide/ios.md#swift-only-kuicksilverxcframework-and-swiftpm)). SwiftPM itself only checks that the zip's
SHA-256 is the `checksum` of that repository's `Package.swift`; that the zip is the one the project released comes from
the release. `verify-release.sh` (from 0.3.0) checks the chain: the zip on the GitHub release has a good signature by
the release key and is a subject of the provenance with the same SHA-256, and `Package.swift` at the package's tag
`<version>` names exactly that release asset and that SHA-256. By hand:

```
curl -sLO https://github.com/kuicksilver/kuicksilver/releases/download/v0.3.0/Kuicksilver.xcframework.zip
curl -sLO https://github.com/kuicksilver/kuicksilver/releases/download/v0.3.0/Kuicksilver.xcframework.zip.asc
tools/release/verify-signature.sh Kuicksilver.xcframework.zip                      # good, by 22C1...EC68
shasum -a 256 Kuicksilver.xcframework.zip
curl -sL https://raw.githubusercontent.com/kuicksilver/kuicksilver-swift/refs/tags/0.3.0/Package.swift | grep -E 'url:|checksum:'
```

The `checksum:` line must be the `shasum` output, the `url:` line the release asset above, and the same SHA-256 must be
the provenance's subject `Kuicksilver.xcframework.zip` ([SBOM and provenance](#sbom-and-provenance)). The package's tags
and commits are signed with the release key (in a clone of it: `git verify-tag 0.3.0`), and its rulesets forbid moving
or deleting a tag; but the check above does not rely on them: a changed `Package.swift` either names a zip with another
SHA-256, which no longer matches the signed asset, or SwiftPM refuses the download.

### The code signature of the xcframework

Xcode checks the code signature of an xcframework it embeds (since Xcode 15) and shows who signed it. From 0.3.0
`Kuicksilver.xcframework` is signed with `codesign` by the project's own, self-signed code signing certificate
(`tools/release/xcframework.sh`, with the identity in `KSL_CODESIGN_IDENTITY`); it is not an Apple Developer ID, so Xcode
lists the signature as self-signed and your app's own signature still covers the framework once it is embedded. The
certificate's SHA-256 fingerprint (of its DER encoding):

```
SHA-256 of the xcframework signing certificate: not published yet (it comes with the first signed release)
```

`verify-release.sh` checks, on macOS, that the signature seals every file of the xcframework and that its certificate
has this fingerprint; until the fingerprint is published the check reports `SKIPPED`. By hand:

```
unzip -q Kuicksilver.xcframework.zip
codesign --verify --strict --verbose Kuicksilver.xcframework             # "valid on disk", "satisfies its Designated Requirement"
codesign -d --extract-certificates=cert. Kuicksilver.xcframework        # cert.0 is the signing certificate
shasum -a 256 cert.0                                                     # the fingerprint above
```

A signature carries the time it was made, and the signed zip is written again, so compare a rebuild of the tag
(`tools/release/xcframework.sh <version>`, unsigned) with the release by its unpacked files, leaving
`Kuicksilver.xcframework/_CodeSignature/` out: the zip bytes differ.

## Which native libraries are reproducible

Every published artifact carries native code built from `kuicksilver-native/src/c` (the `ksl` shim) and a static
OpenSSL. The builds hide the checkout path (`-ffile-prefix-map`), fix timestamps (`SOURCE_DATE_EPOCH`, `ZERO_AR_DATE`,
no PE link timestamp), and `tools/check/double-build.sh <target>` builds OpenSSL, `libksl.a`, the prefixed archives and
the JNI library twice from two checkout paths and compares them; the local gate runs it for `macos-arm64` on every
commit. `tools/release/local-release.sh --repro` builds the five JNI libraries and the jar a second time during a
release and compares them (a report, never fatal). Neither compares with a published artifact; `verify-release.sh` does.

| Library | Where it ships | Rebuild host and pinned toolchain | Rebuilt by `verify-release.sh` | 0.2.0 on Maven Central |
|---|---|---|---|---|
| `libksl_<abi>_osx_aarch_64.dylib` | `kuicksilver-native-jvm` jar, `META-INF/native/` | macOS, Xcode of `gradle/toolchains.toml` | yes | identical |
| `libksl_<abi>_osx_x86_64.dylib` | same jar | macOS, same Xcode (cross-built with `-arch x86_64`) | yes | identical |
| `libksl.a`, `libssl.a`, `libcrypto.a` of `macosarm64`, `iosarm64`, `iossimulatorarm64` | `kuicksilver-native-<target>-cinterop-ksl.klib`, `default/targets/<target>/included/` | macOS, Xcode, and the NDK's `llvm-objcopy` (it renames OpenSSL's symbols to `ksl_ossl_` and writes the shipped archives; the intermediate ones it reads are written by the NDK's `llvm-ar`, as Xcode's `ranlib` leaves uninitialised padding in an archive's index, which changes no shipped byte) | yes | identical (all three targets) |
| the same archives of `linuxx64`, `linuxarm64` | the `linuxx64`, `linuxarm64` cinterop klibs | macOS, the Kotlin/Native LLVM and sysroot in `~/.konan/dependencies`, the NDK's `llvm-objcopy` | yes, when those are installed | identical |
| `libksl.so` for `arm64-v8a`, `x86_64`, `armeabi-v7a` | `kuicksilver-native-android` AAR, `jni/<abi>/` | macOS (the release host) with the NDK of `gradle/toolchains.toml` | yes | identical (all three ABIs) |
| `libksl_<abi>_linux_x86_64.so`, `libksl_<abi>_linux_aarch_64.so` | `kuicksilver-native-jvm` jar | the manylinux2014 Docker images of `tools/openssl/docker` | no (`SKIPPED`) | not checked |
| `libksl_<abi>_windows_x86_64.dll` and the `mingwx64` archives | the jar; the `mingwx64` cinterop klib | the mingw-w64 Docker image | no (`SKIPPED`) | not checked |

0.2.0 was checked on 2026-10-22 on an Apple Silicon Mac with Xcode 27.0 and NDK 28.2.13676358 (the pins of its tag):
all 20 files the script rebuilds (the two dylibs, the 15 archives of the five klibs, the three `libksl.so`) are
byte-identical to the ones on Maven Central, and all 351 files carry a good signature by the release key. That run was
on the maintainer's Mac, the machine that built 0.2.0, from a fresh `git archive` of the tag in another directory and
with OpenSSL rebuilt from the verified tarball; it shows the build does not depend on the checkout or on leftover state.
A match on a second, independent machine is what this page asks for and has not been recorded yet; please report
yours, matching or not.

What a match shows: those bytes come from the tag's C sources, the tag's build scripts and the OpenSSL tarball whose
signature and hash were checked (with the tag's carried patches, whose hashes were checked), compiled by the pinned
toolchain; nothing else was linked in. It does not show that the
toolchain itself is honest (Xcode, the NDK and the Kotlin/Native LLVM are binaries from Apple, Google and JetBrains), and
it says nothing about the files below.

### Not reproducible yet, and why

- **Linux and Windows JNI libraries, `mingwx64` archives.** They are built inside Docker images that
  `tools/openssl/docker` builds locally. The base images are pinned by digest, but the images install packages at build
  time (`yum` on manylinux2014; `apt-get install mingw-w64` on Ubuntu, whose mingw-w64 version is not pinned), so two
  people building the image on different days may get different compilers. The release's image IDs are recorded in the
  provenance, but those images are not published. `verify-release.sh` reports them `SKIPPED`; making them reproducible
  needs published (or fully pinned) build images.
- **Kotlin and Gradle outputs**: class files in the jars, the klib IR and `cstubs.bc` of the cinterop klibs, the AAR's
  classes, POMs, Gradle module files, sources and javadoc jars. Nothing compares them with an independent build today:
  the jars are written with fixed timestamps (Gradle 9 defaults) and `local-release.sh --repro` rebuilds the native jar on
  the same machine, but no tool or record shows that a second machine produces the same bytes. They are covered by the
  signatures and, from 0.2.1, the provenance digests only. You can still rebuild the Kotlin code from the tag and compare
  behaviour, but not bytes. `Kuicksilver.xcframework.zip` (from 0.3.0) is one of them: two clean builds of one commit
  in two checkout directories gave the same bytes, and `tools/release/xcframework.sh <version>` rebuilds it from a
  checkout of the tag, but no independent machine has been compared with it yet, and its Kotlin code depends on the
  Kotlin/Native compiler as well as on Xcode.
- **Toolchain drift.** The macOS and iOS libraries depend on the Xcode version (it is written into the Mach-O load
  commands), the Android ones on the NDK. With another Xcode or NDK installed, the script skips those targets unless you
  pass `--allow-toolchain-drift`, and then a `DIFF` is expected, not a finding. The Kotlin/Native LLVM is not pinned in
  `gradle/toolchains.toml`; it is the one the tag's Kotlin version downloads.

## How certificates are verified at run time

Verifying the release proves where the library came from; what it then does with certificates is in
[the TLS guide, Platform trust](guide/tls.md#platform-trust). In short: with `TrustConfig.Platform` the chain goes to the
platform's own verifier (the JDK `X509TrustManager`, the Android `TrustManager` with the app's Network Security Config,
`SecTrust` on Apple, CryptoAPI on Windows, OpenSSL with the system CA bundle on Linux Native), and `ksl` checks the host
name with its own RFC 9525 matcher afterwards on every platform, so a platform can only make the decision stricter. Host
names are always checked; pins are compared against the chain the platform built, never instead of it.

## Reporting a mismatch

A `FAIL` on a signature or a `DIFF` with the pinned toolchain installed is a security report: send it privately as
[SECURITY.md](../SECURITY.md) describes, with the script's output and `build/verify/<version>/logs/`.
