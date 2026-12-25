# Kuicksilver on iOS

**What this page is for.** It is for an iOS app developer who considers Kuicksilver: whether you need it at all, how to
add it through Kotlin Multiplatform, what Apple's privacy manifest and networking rules mean for it, what happens when
iOS suspends the app, and how to check the size and the build.

## Do you need Kuicksilver on iOS?

Decide this first:

- **Only an HTTP client, and no wish to ship OpenSSL in the app or to answer App Store export questions for it:** use
  what Apple provides. Ktor's Darwin engine (`HttpClient(Darwin)`) runs on `URLSession`, which negotiates HTTP/3 by
  itself when the server advertises it (iOS 15 and later), with the system's encryption
  ([App Store: Do you need your own crypto at all?](app-store.md#5-do-you-need-your-own-crypto-at-all)). Be clear about
  what that path is: Apple's stack, outside Kuicksilver's control and outside its test matrix. Do not expect the
  guarantees Kuicksilver documents (RFC-strict behaviour, the same errors, timeouts and trust settings as on the other
  platforms). What Kuicksilver checks of Apple's stack is one manual run, nothing more: Safari's WebTransport over HTTP/3
  against the Ktor server (the Safari row of [interop.md](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/docs/spec/interop.md#interop-webtransport-browsers-2026-10-22-and-2026-10-23)).
  No test runs `URLSession` or Ktor's Darwin engine against a Kuicksilver server.
- **WebTransport, CONNECT-UDP, raw QUIC, a server inside the app, Encrypted Client Hello, or the same behaviour on every
  platform:** use Kuicksilver through Kotlin Multiplatform, as this page describes, together with the OpenSSL and App
  Store steps of [app-store.md](app-store.md).

**Before you start**

- A Kotlin Multiplatform app (a `shared` module that builds the app's one Kotlin framework) with the targets `iosArm64`
  and `iosSimulatorArm64`, on Kotlin 2.4.x (Kotlin/Native needs it, [Kotlin version](stability.md#kotlin-version));
  iOS 15 or newer. Swift calls your Kotlin code, never Kuicksilver directly ([Swift only](#swift-only-kuicksilverxcframework-and-swiftpm)).
- Kuicksilver's binaries are built with Xcode 27.0; apps on Kotlin 2.4.20 may build with Xcode 26.4 or 27.0
  ([Platforms](platforms.md)).
- Dependencies: the BOMs and modules of [Install](install.md): `io.kuicksilver:kuicksilver-ktor-client` for HTTP
  requests (`HttpClient(Kuicksilver)`), `-http3` or `-quic` for HTTP/3-only protocols and raw QUIC.

**Minimal example.** The Gradle setup is in [Kotlin Multiplatform: klibs and one framework](#kotlin-multiplatform-klibs-and-one-framework),
and a running app in [`samples/ios`](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/samples/ios/README.md).

Kuicksilver runs on iOS through Kotlin/Native (`iosArm64`, `iosSimulatorArm64`). OpenSSL 4.1 and the `ksl` C shim are
linked statically into your app with every OpenSSL symbol renamed to `ksl_ossl_*` (ADR-0007), so another OpenSSL or
BoringSSL in the same app does not clash with it. The QUIC socket is the accelerated `ksl` socket (ECN, DF; no GSO/GRO
on Darwin). Certificates are checked by SecTrust when you use `TrustConfig.Platform`.

The working example is [`samples/ios`](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/samples/ios/README.md): a SwiftUI app over a small Kotlin facade, with
GET through one shared `HttpClient(Kuicksilver)` (HTTP/3 first, TCP when it fails) or, for comparison, on a raw
`Http3Endpoint`, a raw QUIC echo with an RTT and path-event log, and a server mode advertised over Bonjour.

## Choosing how to consume it

| Your app | Use | What you ship |
|---|---|---|
| Kotlin Multiplatform (a `shared` module) | the klibs, through the BOM: `implementation("io.kuicksilver:kuicksilver-ktor-client")` (or `-http3`, `-quic`) | one Kotlin framework (yours), Kuicksilver inside it |
| Swift only | not supported in 0.3.0: add a small KMP module as your facade ([Swift only](#swift-only-kuicksilverxcframework-and-swiftpm)) | |

Which module: an app that makes HTTP requests uses `kuicksilver-ktor-client` (`HttpClient(Kuicksilver)`: a connection
pool, Alt-Svc, TCP fallback when UDP is blocked, connection migration, the same configuration as on Android and the JVM,
[Client](client.md)); `kuicksilver-http3` is for protocols that only exist over HTTP/3 (WebTransport, CONNECT-UDP) and
an HTTP/3 server, `kuicksilver-quic` for your own protocol over QUIC.

### Kotlin Multiplatform: klibs and one framework

Depend on the Kuicksilver modules from your shared module like any KMP library. The klibs carry the prefixed OpenSSL
and `libksl` as static libraries; Kotlin/Native links them into the framework your app already builds:

```kotlin
kotlin {
    listOf(iosArm64(), iosSimulatorArm64()).forEach {
        it.binaries.framework { baseName = "Shared"; isStatic = true }
    }
    sourceSets.commonMain.dependencies {
        implementation(project.dependencies.platform("io.kuicksilver:kuicksilver-bom:0.3.0-rc1"))
        implementation(project.dependencies.platform("io.ktor:ktor-bom:3.6.1"))  // with -ktor-client: Ktor 3.6.x
        implementation("io.kuicksilver:kuicksilver-ktor-client")   // or -http3, -quic
    }
}
```

Hook the framework into Xcode the KMP way (direct integration): a Run Script phase before Compile Sources that runs
`./gradlew :shared:embedAndSignAppleFrameworkForXcode`, User Script Sandboxing off (`ENABLE_USER_SCRIPT_SANDBOXING =
NO`), and `FRAMEWORK_SEARCH_PATHS = $(SRCROOT)/shared/build/xcode-frameworks/$(CONFIGURATION)/$(SDK_NAME)` with
`OTHER_LDFLAGS = -framework Shared`. `samples/ios/Config/Project.xcconfig` and `build-kotlin-framework.sh` show the
complete setup.

> **One Kotlin/Native framework per app.** Every Kotlin/Native framework carries its own Kotlin runtime, stdlib and
> copies of every library it uses: two frameworks mean two garbage collectors, two copies of Kuicksilver (and of
> OpenSSL) and types that do not cross between them (a `QuicConnection` from one is not one in the other). Put
> everything Kotlin into one umbrella framework. In particular do not combine your own KMP framework with
> `Kuicksilver.xcframework`: depend on the klibs instead.

Expose a thin facade to Swift rather than the library API: Kotlin `suspend` functions become Swift `async` functions or
completion handlers in the generated header, but `Flow`, `ByteReadChannel` and Kotlin generics translate poorly. The
sample's `SampleFacade` runs every operation on a background dispatcher and calls back on the main thread with
`(result, error)`, with no SKIE or other compiler plugin. Catch the exceptions in Kotlin, inside the facade: a Kotlin
exception that reaches Swift through a function without `@Throws` ends the app. Keep one `HttpClient(Kuicksilver)` for
the whole process in the facade (it holds the connection pool, the TLS sessions and the Alt-Svc memory) and close it
only when the app ends; the sample's `HttpClients` is that.

### Swift only: Kuicksilver.xcframework and SwiftPM

**Not a supported way to build an app in 0.3.0.** Use Kuicksilver from Swift through a Kotlin module of your own (the
section above): even a Swift-only app adds one small KMP module as its facade, as `samples/ios` does. The
`Kuicksilver.xcframework` that each release attaches exports the low-level `kuicksilver-tls`, `-quic` and `-http3` API
as Kotlin/Native generates it, and that API is not usable from Swift as it stands:

- no function declares `@Throws`, so a network, TLS or certificate error that reaches Swift ends the app instead of
  becoming a Swift `Error`;
- the configuration builders (`tlsConfig { }`, `http3Settings { }`, `quicEndpointConfig { }`) are `inline` and do not
  exist in the generated header;
- a response body is a Ktor `ByteReadChannel`, whose read functions are not exported;
- it has no `HttpClient`: no connection pool, no Alt-Svc and no TCP fallback.

A Swift-friendly API is planned for 0.4.0. Until then the xcframework and its Swift package
serve to try the low-level API and to check what a release ships; the rest of this section describes them for that.

The Swift package is [kuicksilver/kuicksilver-swift](https://github.com/kuicksilver/kuicksilver-swift), a small
repository with no source code: its `Package.swift` declares one binary target, `Kuicksilver.xcframework.zip` of this
repository's GitHub release, with its checksum, and each of its tags (`0.3.0`, ...) is made by the release of that
version. It is added like any package (the URL `https://github.com/kuicksilver/kuicksilver-swift`, *Up to Next Minor
Version* from a final release, *Exact Version* for a release candidate: before 1.0 a minor version may break the
API, [Stability levels](stability.md#stability-levels)):

```swift
dependencies: [
    .package(url: "https://github.com/kuicksilver/kuicksilver-swift", exact: "0.3.0-rc1"),
],
targets: [
    .target(name: "App", dependencies: [.product(name: "Kuicksilver", package: "kuicksilver-swift")]),
]
```

SwiftPM resolves the tag of that version in that repository, reads its `Package.swift` and downloads
`https://github.com/kuicksilver/kuicksilver/releases/download/v0.3.0-rc1/Kuicksilver.xcframework.zip`, which it accepts only
if its SHA-256 is the checksum there. The release signs the zip with the release key (`.asc` next to it) and lists it in
the build provenance; `tools/verify/verify-release.sh` checks both and that the Swift package's `Package.swift` names
exactly that zip ([Verifying a release](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/docs/verifying.md#the-swift-package)). A release candidate is tagged too
(`0.3.0-rc1`); SwiftPM never picks a prerelease for a version range, so name it with `exact: "0.3.0-rc1"`. In Swift
(`import Kuicksilver`), `KuicksilverInfo.shared.VERSION` names the version you got.

The framework is dynamic, so its dSYMs travel with it and Apple finds its privacy manifest in its own bundle; the
licences (Kuicksilver's and OpenSSL's, both Apache-2.0) are in the framework too, so they ship with your app:

```
Kuicksilver.xcframework
  ios-arm64/Kuicksilver.framework (+ PrivacyInfo.xcprivacy, LICENSE, NOTICE, licenses/)   ios-arm64/dSYMs/…
  ios-arm64-simulator/…                                                                ios-arm64-simulator/dSYMs/…
```

It is the small umbrella module `samples/ios/kuicksilver-swift`, which exports the public API of `kuicksilver-tls`,
`kuicksilver-quic` and `kuicksilver-http3` through the Kotlin `XCFramework` DSL. To build it yourself (an unreleased
commit, or to compare with the release asset), from a checkout:

```sh
tools/release/xcframework.sh 0.3.0
#   build/release/Kuicksilver.xcframework.zip and its SwiftPM checksum (what `swift package compute-checksum` prints)
```

The dSYMs hold the framework's symbol table and no DWARF debug information: a crash report symbolicated with them
names the Kotlin function of each frame (`kfun:io.kuicksilver.quic…`), not its source file and line. Debug information
would carry the compilation directories and source paths of the Kotlin/Native distribution and of every dependency,
which the release does not ship.

The zip is reproducible on the same toolchain: the klibs name the sources relative to the checkout, the dSYMs name
the framework binary relative to it, the zip has fixed
timestamps and order, and the slices are listed in a fixed order, so the same commit and Xcode give the same checksum
in any checkout directory. Only the native libraries inside are compared with an independent rebuild by
`verify-release.sh` ([Which native libraries are reproducible](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/docs/verifying.md#which-native-libraries-are-reproducible));
the Kotlin code is not.

## Privacy manifest

Apple requires a privacy manifest that declares every "required reason" API an app or SDK uses. Kuicksilver's is
[`kuicksilver-native/apple/PrivacyInfo.xcprivacy`](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/kuicksilver-native/apple/PrivacyInfo.xcprivacy): no tracking,
no collected data, one API category.

| Category | Symbols in a Release arm64 link | Where from | Reason |
|---|---|---|---|
| File timestamp | `stat`, `fstat`, `lstat` | OpenSSL's file loaders (`X509_STORE_load_file/path`, which `libksl` links for a file-based trust store; `conf_def.c`, `ssl_cert.c`, `file_store.c`), the `/dev/urandom` fallback of `rand_unix.c`, and `fstat` in the key log file check when you enable `keylog` | `C617.1`: metadata of files inside the app container that the app points Kuicksilver at; Kuicksilver reads the file type, owner and link count, never sends anything |
| System boot time | none | Kotlin/Native measures time with libc++ `steady_clock` and `gettimeofday`, not `mach_absolute_time` or `systemUptime` | not declared |
| Disk space, active keyboards, user defaults | none | | not declared |

`sysctlbyname` (OpenSSL reads the `hw.optional.arm.*` CPU features) is not on Apple's list. Check your own build with
`tools/check/ios-private-api.py` ([Checks](#checks)): it prints a `required-reason` line per category it finds. Debug builds of a
Kotlin framework import far more (`getattrlist`, `clock_gettime`, …) because they link the per-library caches with
every platform binding; only the Release link is what you ship.

How to include it:

- **Kuicksilver.xcframework** (the Swift package) carries the file in each framework; nothing to do.
- **A KMP app** (Kuicksilver is linked statically into your framework, and a static framework has no bundle of its
  own): merge the entries into your app's `PrivacyInfo.xcprivacy`. The Maven artifacts (klibs) do not carry the file,
  so you need nothing from this repository: the complete manifest, with the same entries, is
  [App Store: Templates, 6. Privacy manifest](app-store.md#6-privacy-manifest), ready to paste; the repository's file
  at the tag of the version you use (`v0.3.0`, ...) is the reference. If your app has no manifest, save that template as
  `PrivacyInfo.xcprivacy` in the app target (Copy Bundle Resources), as the sample does with Kuicksilver's file. If you have one, add the `NSPrivacyAccessedAPICategoryFileTimestamp`
  entry with `C617.1` (keep your own reasons next to it).
- If your app persists TOFU pins in user defaults or reads timestamps for its own purposes, that is your code's use:
  declare it with your own reason.

## Export compliance

Kuicksilver contains encryption (OpenSSL: TLS 1.3, AES-GCM, ChaCha20-Poly1305, X25519, ML-KEM) and implements it in
the app rather than using the operating system's. Apple's guidance is that encryption built into the OS (for example
HTTPS through `URLSession`) is typically exempt from export documentation, and other encryption is not. The sample
therefore sets `ITSAppUsesNonExemptEncryption` to `true`:

- Under the U.S. Export Administration Regulations, an app that uses standard cryptography to secure its own
  communication is usually a mass-market item exported under License Exception ENC, 15 CFR 740.17(b)(1), and
  classified 5D992.c after self-classification. Since the 2021 amendment, the annual self-classification report of
  740.17(e)(3) covers mass-market *components* and certain executable software rather than end-user apps, but the
  recordkeeping of part 762 applies.
- App Store Connect asks about encryption for every build unless the Info.plist answers it, and may ask for
  documentation (then add `ITSEncryptionExportComplianceCode`), including a declaration for distribution in France.
- The step-by-step version, with the App Store Connect questions, Info.plist and review-note templates, is
  [app-store.md](app-store.md).
- **The classification and the answers are the app owner's decision and responsibility**, not the library's, and this
  section is not legal advice. Changing what the app encrypts (for example adding end-to-end encryption of user data
  on top) can change the answer.

## Networking rules on iOS

- **App Transport Security does not apply.** ATS governs `URLSession` and other URL-loading APIs. Kuicksilver opens its
  own UDP and TCP sockets, so `NSAppTransportSecurity` settings neither allow nor block it. Your TLS policy is
  Kuicksilver's: `TrustConfig.Platform` (SecTrust, the system and MDM roots), pins, or a private CA; host names are
  always checked.
- **Local network permission.** Talking to a device on the LAN (a server on another phone, an echo peer, a printer)
  triggers the iOS local network prompt. Declare `NSLocalNetworkUsageDescription`, and `NSBonjourServices` for every
  service type you browse or advertise (`_kuicksilver._udp` in the sample). Loopback and Internet traffic need neither.
- **Servers are foreground only.** A QUIC server on iOS works (bind `::` for dual-stack), but the system suspends the
  app, and with it the socket, shortly after it leaves the screen. One endpoint loop (`loops = 1`, the default) is
  enough for an app's server.
- **IPv6-only networks.** App Review tests on a NAT64 network. Bind `::` and connect by host name: the endpoint
  resolves the name once, and on NAT64 the system resolver synthesises an IPv6 address for an IPv4-only host. Do not
  hard-code IPv4 literals.
- **Network changes.** A QUIC connection survives a move to another socket (`QuicConnection.migrate`, `rebind`).
  `QuicConnection.followDefaultNetwork(scope)` (experimental) follows the default network automatically (Wi-Fi to
  cellular and back) through one shared `NWPathMonitor`, and also replaces a socket iOS reclaimed while the app was
  suspended ([QUIC: Network changes](quic-transport.md#network-changes)). The sample's echo screen has a "Follow the default
  network" toggle for it and a manual Rebind button. For `HttpClient(Kuicksilver)`,
  `http3 { migration = Http3ConnectionMigration.followDefaultNetwork() }` (experimental, off by default) does
  the same for every pooled HTTP/3 connection ([Connection migration](client-http3.md#connection-migration)).

## App lifecycle

iOS suspends an app shortly after it leaves the screen, and may take away the sockets of a suspended app. What that
means for `HttpClient(Kuicksilver)`:

- **Calls in flight** stop with the app. A call that must finish (an upload, a payment) asks for time before the app
  is suspended: wrap it in `UIApplication.beginBackgroundTask` / `endBackgroundTask`, which gives it a short grace
  period, not an unlimited one. A call still running when the app comes back fails if its connection ended meanwhile
  (QUIC's idle timeout, `http3 { quic { maxIdleTimeout } }`, 30 s by default), and at once if iOS took the connection's
  socket away and no migration (below) replaces it; retry it like any failed call.
- **Pooled connections** that idled out during a longer suspension are gone; the next request opens a new one.
- **The engine's own UDP socket**, when iOS took it away, is replaced: the next HTTP/3 connection binds a new one and
  tries again once (since 0.3.0). The pooled connections on the old one, after a pause shorter than the idle timeout, take
  no new request. Nothing is needed on the return to the foreground, and the client keeps using HTTP/3.
  With `http3 { migration = Http3ConnectionMigration.followDefaultNetwork() }`, connections still alive also move to a
  new socket ([Connection migration](client-http3.md#connection-migration)).
- **A server** inside the app stops serving while the app is suspended ([Networking rules on iOS](#networking-rules-on-ios)).

## Trust and the Alt-Svc file on iOS

- **Trust.** `TrustConfig.Platform` (the default) checks certificates with SecTrust: the system and MDM
  roots. ATS settings do not apply ([Networking rules on iOS](#networking-rules-on-ios)).
  A private CA shipped in the app bundle (Copy Bundle Resources) is read with
  `TrustConfig.fromPemFile(NSBundle.mainBundle.pathForResource("ca", "pem")!!)` ([Your own CA](engine-tls.md#your-own-ca));
  pins go on top as on any platform.
- **The Alt-Svc file.** `FileAltSvcStore` takes a `kotlinx.io.files.Path`; on iOS put it in the app's Caches directory,
  `Path(NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, true).first() as String, "altsvc.tsv")`
  (the system may purge Caches, which costs only a first request over TCP), or in Application Support to keep it. It
  reads the file at its first use, on the engine's dispatcher, not when the client is built.

## Checks

The project runs these scripts on `samples/ios` before a release, so they need a checkout of this repository; their
results are below. For your own app you need only `tools/check/ios-private-api.py`, a single Python 3 file that needs a full
Xcode (the iOS SDK and `nm`; the Command Line Tools alone have no iOS SDK): take it from the tag of the version you use
(`https://raw.githubusercontent.com/kuicksilver/kuicksilver/v<version>/tools/check/ios-private-api.py`) and run it on
your Release binary, `python3 ios-private-api.py "$(xcrun --sdk iphoneos --show-sdk-path)" <your app's executable>`. It
lists any symbol that no public SDK library exports and the required-reason API categories it finds, which the privacy
manifest must declare. Your app's own size impact comes from its linker map (`LD_GENERATE_MAP_FILE = YES`), as in
[Size](#size).

| Script | What it proves |
|---|---|
| `tools/check/ios-sample-smoke.sh` | the sample builds for the simulator, `-smoke` launch passes (server, echo, HTTP/3 over loopback), and the XCTest bundle calling the facade from Swift passes |
| `tools/check/ios-symbols.sh` | no global symbol is defined both by the Kotlin framework and by an unprefixed OpenSSL of the same release (7148 would be without the prefix); both copies are linked into one executable and both complete a TLS 1.3 handshake on the simulator |
| `tools/check/ios-private-api.py <sdk> <binary>` | every undefined symbol is exported by a public `.tbd` of the SDK (no private API), plus the required-reason report |
| `tools/check/ios-size.sh` | the size budget below, from the linker map of a Release arm64 build |

Results of 2026-10-13 (Xcode 27.0, iOS 27.0 SDK and simulator), **on the 0.2.0 code**: all pass. Size and imports
re-measured on 2026-10-14, also on the 0.2.0 code (`ios-size.sh`, `ios-private-api.py`): the Release arm64 app imports
647 symbols, all from public SDK libraries; the Release Kotlin framework 354, likewise. These numbers have not been
measured again for 0.3.0; the release gate of 0.3.0 runs the scripts again, and this page will name that version once
it has.

## Size

Linked bytes of `samples/ios` (Release, arm64, `-dead_strip`), from the linker map:

| Part | MB |
|---|---|
| OpenSSL (libssl + libcrypto, prefixed) | 1.98 |
| `ksl` C shim | 0.03 |
| Kotlin: Kuicksilver | 1.43 |
| Kotlin: stdlib | 0.73 |
| Kotlin/Native runtime, glue and data | 0.72 |
| kotlinx-coroutines | 0.48 |
| ktor-io / ktor-network | 0.18 |
| kotlinx-io, atomicfu, platform interop | 0.06 |
| **Kuicksilver's contribution** | **5.60** |
| the sample's Swift code and the rest | 0.10 |

Measured on 2026-10-14 **on the 0.2.0 code** (Xcode 27.0; not measured again for 0.3.0 yet). The whole executable is 8316 KiB (8.1 MiB) before stripping and
5955 KiB (5.8 MiB) after (`strip -x`, as an App Store build does). A KMP app that already ships Kotlin pays only for the
OpenSSL, `ksl` and Kuicksilver rows (about 3.4 MB); the runtime, stdlib and coroutines are shared with the rest of its
Kotlin code. The App Store applies app thinning and compression on top.

## Device checklist

The simulator shares the Mac's network stack, so these need an iPhone. Open `samples/ios/KuicksilverSample.xcodeproj`,
select your team in Signing & Capabilities (a free Apple ID works; if the bundle ID is taken, change
`KUICKSILVER_BUNDLE_PREFIX` in `samples/ios/Config/Project.xcconfig`), pick the phone and press Run. For a server and a
client, run the app on two devices, or point the echo screen at `samples/realtime-telemetry`-style peers on a Mac.

1. **Wi-Fi and cellular, separately**: HTTP/3 GET of a public site with System trust; echo to a server on the LAN
   (Wi-Fi only).
2. **Handover under load**: an echo session with 300 rounds every 250 ms, then walk out of Wi-Fi range (or turn Wi-Fi
   off), once with "Follow the default network" on and once with Rebind by hand; the log must show `path changed`
   without a new handshake.
3. **Backgrounding**: start an echo session, background the app for 5 s, 60 s and 5 min, return; note whether the
   session survives (the idle timeout is 30 s) and that a new one works.
4. **Low Power Mode**: repeat 1 and 2.
5. **IPv6-only through NAT64**: share the Mac's connection over Wi-Fi with "Create NAT64 Network" (System Settings >
   General > Sharing > Internet Sharing, Option-click for the NAT64 choice); HTTP/3 GET of an IPv4-only host name must
   work.
6. **Captive portal**: join a network before signing in; requests must fail cleanly (a handshake timeout, no hang).
7. **VPN**: with a VPN on, HTTP/3 and echo; the smaller MTU must not stall the transfer (PMTUD falls back to 1200).
8. **iCloud Private Relay**: on; Private Relay covers Safari, DNS and unencrypted HTTP, not an app's own QUIC, so
   the results must match 1 (name resolution may take a different route).
9. **LAN server**: Server tab, Start; accept the local network prompt; from another phone, echo to the shown address
   with Sample CA trust, and open the `https://` address with the HTTP/3 screen. The service is visible as
   `_kuicksilver._udp` to a Bonjour browser.

Before relying on a release on devices, run at least items 1, 2, 3 and 5.

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
