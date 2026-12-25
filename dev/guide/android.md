# Kuicksilver on Android

**What this page is for.** The Android setup on one screen: dependencies, toolchain, where the client lives, the Network
Security Config, code shrinking, ABIs, Android 7 and how to see that HTTP/3 is used. Each item links to the page with
the details.

**Before you start**

- `minSdk` 24 or higher; JVM 17 bytecode; Kotlin 2.3 or newer ([Platforms](platforms.md)). No core library
  desugaring is needed.
- Dependencies, with both BOMs so every Kuicksilver and every Ktor module agree (the versions are those of
  [Install](install.md)):

```kotlin
dependencies {
    implementation(platform("io.kuicksilver:kuicksilver-bom:0.3.0-rc1"))
    implementation(platform("io.ktor:ktor-bom:3.6.1"))
    implementation("io.kuicksilver:kuicksilver-ktor-client")
}
```

**A runnable app.** [samples/compose-demo](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/samples/compose-demo/README.md) is a Compose Multiplatform app (Android
and iOS) built on the client engine, with a minified release build type.

## Ktor 3.6.x, held in the build

The engines support Ktor 3.6.x only. On the JVM a wrong Ktor fails when the engine is created; on Android that check
cannot read a version and never fires, so a library that pulls a newer Ktor shows up later as `NoSuchMethodError` or
`AbstractMethodError`. Use `enforcedPlatform("io.ktor:ktor-bom:3.6.1")` in place of `platform(...)` when another
dependency pulls Ktor, and check what the APK gets with `./gradlew :app:dependencies --configuration
releaseRuntimeClasspath` ([Ktor: Supported Ktor versions](ktor.md#supported-ktor-versions)).

## One client for the process

- Build one `HttpClient(Kuicksilver)` for the whole process, in your `Application` or in your DI container's singleton
  scope, never per Activity or per screen: it holds the connection pool, the TLS sessions and what it learned about
  HTTP/3. Close it only when the process no longer needs it.
- Take system services from the **application** context:
  `context.applicationContext.getSystemService(ConnectivityManager::class.java)` for
  `http3 { migration = Http3ConnectionMigration.followDefaultNetwork(connectivity) }`. An Activity's context would be
  kept alive by the client.
- Keep the Alt-Svc memory in `filesDir`: `FileAltSvcStore(File(context.filesDir, "altsvc.tsv"))`. `cacheDir` works too,
  but the system may purge it. The store reads its file at its first use, on the engine's dispatcher, so building the
  client on the main thread reads nothing from disk. The file holds host names and ports the app talked to: leave it
  out of Auto Backup (`<exclude domain="file" path="altsvc.tsv"/>` in your backup rules) if those should not leave the
  device.
- The whole mobile setup (timeouts, hints for your own API, the Alt-Svc store, a remote kill switch, migration, a
  logger) is the client guide's [mobile first screen](client.md#first-screen).

## Permissions, Network Security Config and trust

- `INTERNET` and `ACCESS_NETWORK_STATE` come with the AARs and are merged into your manifest.
- **Cleartext.** An `http://` request follows the app's cleartext policy
  (`NetworkSecurityPolicy.isCleartextTrafficPermitted`), as OkHttp does: with `targetSdk` 28 and up it is refused unless
  the Network Security Config permits that host.
- **Trust.** With the default `TrustConfig.Platform` the client verifies through the platform's `TrustManager`, so the
  Network Security Config's trust anchors, `<debug-overrides>` (user-installed CAs in debug builds) and `<pin-set>` apply,
  over TCP and over QUIC alike. Another `TrustConfig` (`AnchoredCa`, `fromPemFile`, TOFU) does not read the Network
  Security Config ([TLS: Platform trust](tls.md#platform-trust); a CA from a raw resource:
  [Your own CA](engine-tls.md#your-own-ca)).
- **Debugging proxies** (Charles, mitmproxy, a proxy set on the Wi-Fi network). The client takes the active network's
  proxy as Android reports it ([Proxies](client-proxies.md)), and HTTP/3 is never used through a proxy: requests then
  go over TCP through it, which is what the proxy can see. Trusting its CA is the Network Security Config's job, in
  `<debug-overrides>`.

## Code shrinking (R8)

Nothing to add. The AARs carry their keep rules as consumer rules (`proguard.txt`), which R8 applies by itself: the JNI
names `libksl` looks up, the class `HttpClient()` finds through `ServiceLoader`, and a few helpers kept out of R8's
inlining for Android 7 (below). A build that ignores consumer rules copies every `proguard.txt` of the
`io.kuicksilver` AARs, verbatim ([troubleshooting: Android](troubleshooting-platforms.md#android)).

## ABIs

The AAR carries `libksl.so` for `arm64-v8a`, `armeabi-v7a` and `x86_64`. There is none for 32-bit `x86`: on an emulator
use an `x86_64` or `arm64` system image. An `abiFilters` or ABI split that drops a shipped ABI leaves the APK without
the library for those devices; the first connection then fails with `KslException.NativeLoad`
([troubleshooting](troubleshooting-platforms.md#kslexceptionnativeload-or-kslloaderavailability-is-unavailable)).

## Android 7.0 and 7.1 (API 24 and 25)

Supported, with one caveat for testing: ART 7 can abort in its garbage collector when it deoptimizes certain loops, and
a debug build (`D8 --debug`, what Run in Android Studio installs) contains such loops where a release build does not.
The library's release dex, minified or not, is checked for such loops site by site (`tools/check/art7-loops.sh`, every
remaining site judged harmless), and the AARs' consumer rules keep R8 from creating new ones; its debug dex has known
sites. Test API 24 and 25 with a release build (`isMinifyEnabled = true`, or a
non-debuggable build) before you blame the app for an abort that reads `Tried to mark ... not contained by any spaces`
([ART 7 loops](https://github.com/kuicksilver/kuicksilver/blob/6f0667bf6051b897ec0b3e98bbdd43e128c0bd4a/docs/spec/art7-deopt-loops.md)).

## Is HTTP/3 used?

`response.version` is `HTTP_3_0` for a response over HTTP/3, and `response.kuicksilverDiagnostics` (experimental) says
which protocol served the call and why the others did not. With `KuicksilverLogger.platform(LogLevel.Info)` the engine
logs one line to Logcat for a call HTTP/3 could have served but did not
([Why did this request not use HTTP/3?](observability.md#why-did-this-request-not-use-http3)). The first request to an
origin goes over TCP unless the origin is in `http3 { hints }`; from the next one on, the origin's `Alt-Svc` decides
([Discovery and Alt-Svc](client-http3.md#discovery-and-alt-svc)).

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
