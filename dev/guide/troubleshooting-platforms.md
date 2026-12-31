# Troubleshooting platforms and the native library

Part of [Troubleshooting](troubleshooting.md).

## Platforms

### The accelerated socket is not used

The accelerated `ksl` socket brings batching, ECN, DF (so PMTUD) and, on Linux, GSO/GRO. When it cannot open, an endpoint
on the JVM or Android uses the portable NIO socket: MTU 1200, no ECN marks read, one datagram per call. Kotlin/Native has
no such second socket: QUIC is not used there ([below](#quic-is-not-used-dontfragmentunavailable)).

- When a bind of the accelerated socket is refused, the logger says once per process at `Warn`: "accelerated UDP socket
  refused on <address> (<reason>); using the portable socket". The reason is the failing system call and its error
  ("<step>: <strerror>", on Windows "<step>: WSA error <n>"). A port that is in use is no such refusal: the bind fails
  with it, and a server on port 0 tries another pair of ports.
- When the one-time loopback probe fails, for example because a sandbox refuses every `bind`, the same once-per-process
  warning reads "accelerated UDP socket unavailable (<reason>); using the portable socket". Without a logger line (a
  `KuicksilverLogger.None` endpoint), tell by `QuicConnection.stats.pathMtu` staying at 1200 and `ecnState` never
  reaching `Capable`.
- A QUIC server on Kotlin/Native needs the accelerated socket; without it `bind` with a `server` throws
  `UnsupportedOperationException` ("a QUIC server on Kotlin/Native needs the accelerated ksl socket (Linux, Apple,
  Windows), which is unavailable here"), not `DontFragmentUnavailable`: the portable socket, client-only there (and
  without Don't Fragment), is not tried; the once-per-process warning then ends in "no QUIC server without it". An
  accelerated socket the system gave no DF (a seccomp filter) fails it with `QuicException.DontFragmentUnavailable`. In
  both cases the Ktor server serves HTTP/1.1 and HTTP/2 only, logging "HTTP/3 is not served on port <port>: <reason>"
  (`http3Status` names the exception). A UDP port in use fails the bind with the bind's own `IOException`, as on the
  JVM: a Ktor server on a fixed port fails its start, one on port 0 tries another TCP and UDP pair.

### QUIC is not used (`DontFragmentUnavailable`)

QUIC is used only on a UDP socket that sets the Don't Fragment bit (RFC 9000 section 14). Where it cannot,
`DatagramIo.open` and `QuicEndpoint.bind` throw `QuicException.DontFragmentUnavailable` ("QUIC not used: the UDP socket
cannot set Don't Fragment (RFC 9000 section 14) <on any traffic>: <why>"), a Ktor server serves HTTP/1.1 and HTTP/2 only
(`KuicksilverApplicationEngine.http3Status` says why), and the Ktor client sends the call over TCP at once
(`fallback = QuicUnavailable`). Where only one address family lacks it, nothing is sent to that family: the connection
ends with `TransportClosed` (NO_VIABLE_PATH) caused by the error, a server drops that family's Initials and a Ktor server
sends no `Alt-Svc` to its clients (`http3Status` names `notServedFamily`; `QuicEndpoint.noDontFragmentFamily`).

- The JVM without the `ksl` native library below JDK 19 (no `IP_DONTFRAGMENT`): load `ksl`
  ([native library](#kslexceptionnativeload-or-kslloaderavailability-is-unavailable)) or use JDK 19 or later. QUIC with
  kuicksilver's TLS needs `ksl` anyway.
- The system refuses both DF modes (probe and DO), for example a seccomp filter or a sandboxed network stack: allow
  `setsockopt` of `IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER`.
- Kotlin/Native when the accelerated socket cannot open: the portable `ktor-network` socket cannot set DF.
- Without `ksl` on Linux and Windows, an IPv6-bound dual-stack socket has no DF for IPv4-mapped traffic: IPv4
  destinations are refused, IPv6 works.

### A QUIC-LB configuration is refused

`QuicEndpointConfig.Builder.build()` refuses a `loadBalancer` whose `1 + serverId + nonceLength` differs from
`connectionIdLength` ("loadBalancer connection IDs are N bytes…"), a `connectionIdLength` below 8, an endpoint without a
server, and a plaintext configuration (no `key`) next to a `preferredAddress`. `updateLoadBalancer` throws
`IllegalStateException` on an endpoint built without `loadBalancer` (the Ktor engine: without `http3 { endpoint { loadBalancer } }`), and
`IllegalArgumentException` for another length, for a server ID this endpoint used in clear that is now encrypted, or the
other way round (draft-ietf-quic-load-balancers-21 section 9.7: give the encrypted configuration other server IDs), and for
a `configId` the current or previous configuration still holds with another key, server ID or nonce length ("configId N
still names the configuration before it": use another codepoint, or wait one more change). `EndpointStats.loadBalancerNoncesExhausted`
above 0, with the `Warn` line "QUIC-LB: the nonces of configuration … are spent", means the endpoint issues unroutable IDs:
roll out a configuration with a new key. `loadBalancerReservationFailures` above 0, with the `Warn` line "QUIC-LB: the nonce
reservation could not be stored", means `QuicLbNonceReservation.load` or `advance` threw (a full disk, say), or other processes moved the mark at every try:
fix the store; it is retried after a back-off. An `advance` that always answers false (a `load` that gives an old mark, say) ends
here too. `IllegalArgumentException` "every configuration with this key … must bring the same
nonceReservation" means two configurations of one key (or, in clear, one nonce length) disagree about the reservation. "this nonceReservation already keeps the nonce counter of another key or nonce length" means
the opposite, one reservation for two of them: give each key and nonce length its own instance and store. "QuicLbNonceReservation.load() gave …"
means the store answered a mark below 0, which was never stored: it is damaged, so repair it, or roll out a new key with a new store. "a plaintext configuration needs a nonceReservation" and "an encrypted configuration needs a nonceReservation too" mean a `QuicLbConfig` without a reservation:
no nonce may repeat across restarts (draft section 9.6), so give it a `QuicLbNonceReservation`. See [QUIC: Behind a load balancer](quic-servers.md#behind-a-load-balancer).

### `UnsupportedOperationException` for `loops > 1`

Since 0.3.0 `loops > 1` runs on every platform: where the kernel does not balance `SO_REUSEPORT` sockets (macOS, iOS,
Windows) or with a custom `io`, the loops share one socket ([QUIC: Several loops on one port](quic-servers.md#several-loops-on-one-port)).
`bind` still throws "loops > 1 needs the accelerated transport, which cannot serve ..." where the accelerated socket cannot
be used and no `io` is given; the message ends with the reason: the socket is unavailable in this process (a sandbox that
refuses `bind`, a platform without `ksl_udp`), the system grants it no Don't Fragment, or an older `libksl`
(`kuicksilver.native.path`) cannot open a Ktor connector's `0.0.0.0` for IPv4 alone (load the matching one). Otherwise use `loops = 1` there (Ktor server:
`http3 { endpoint { loops = 1 } }`), or several processes behind a QUIC-aware load balancer (a QUIC-LB one: [QUIC: Behind a load balancer](quic-servers.md#behind-a-load-balancer))
([Deploying the HTTP/3 server: Connection IDs and several instances](deployment.md#connection-ids-and-several-instances)).

### Datagrams lost with `loops > 1` on macOS or Windows

`EndpointStats.datagramsDispatchDropped` above 0: a loop fell more than 512 datagrams behind the socket's receiver (more
loops than cores, a blocking call on the loop, a flood of one loop's connection IDs). Its peers retransmit; the other
loops are not held up. Use fewer loops than cores and keep blocking work off the endpoint's dispatchers.

### Windows

- The accelerated socket is Winsock with `SO_EXCLUSIVEADDRUSE`: a port another socket holds is refused, and one socket serves the
  port: `loops` above 1 share it ([Several loops on one port](quic-servers.md#several-loops-on-one-port)). ECN needs a Windows that accepts `IP_ECN` (probed when the socket opens, verified on Windows 11); USO/URO are used where Windows grants them
  (`DatagramIo.capabilities` tells).
- A wildcard bind of a QUIC endpoint (`0.0.0.0` or `::`) is dual-stack; on a host without IPv6, `0.0.0.0` falls back to an
  IPv4 socket. A Ktor server connector on `0.0.0.0` takes IPv4 clients alone.
- `TrustConfig.Platform` verifies with CryptoAPI and the Windows root store, fetching missing intermediates through
  AIA; a revoked leaf is `Revoked`, an unknown revocation status is ignored.
- A server must be allowed through the Windows firewall for inbound UDP and TCP on its port
  ([Deploying the HTTP/3 server](deployment.md#firewalls-and-security-groups)).
- `keylogFile` on the JVM is refused (Windows has no POSIX permission view); on Kotlin/Native the file is only
  created ([key logging is refused](troubleshooting-reference.md#key-logging-is-refused)).

### macOS and iOS

- **App Sandbox (macOS)**: a client needs `com.apple.security.network.client`, an app that accepts connections (a
  QUIC endpoint with `server`, the Ktor server) also `com.apple.security.network.server`. Test the signed, sandboxed
  build: a refused bind may only show as the [portable-socket symptoms](#the-accelerated-socket-is-not-used).
  [Publishing on the App Store](app-store.md#4-infoplist-and-entitlements) has the entitlement templates.
- **Local network (iOS 14+, macOS 15+)**: talking to LAN devices needs `NSLocalNetworkUsageDescription` (and
  `NSBonjourServices` for Bonjour); without it the system blocks the traffic. Loopback and Internet traffic need
  neither.
- **App Transport Security** does not apply to Kuicksilver's own sockets.
- One socket per port (several loops share it); no GSO/GRO on Darwin.
- See [iOS](ios.md#networking-rules-on-ios) for NAT64, backgrounding and the device checklist.

### Android

`INTERNET` (declared by the `kuicksilver-native` AAR) and `ACCESS_NETWORK_STATE` (by `kuicksilver-quic`, for
`followDefaultNetwork`) come with the libraries. Doze and app standby cut network access whatever Kuicksilver does; a
frozen background process reconnects when it runs again.

Code shrinking (R8, `isMinifyEnabled` or `optimization { enable = true }`): `libksl`'s `JNI_OnLoad` finds the natives
of `io.kuicksilver.native.KslNative` and the field `PacketBuffer.buffer` by name, so R8 must neither remove nor rename
them. The `kuicksilver-native` AAR carries these rules as `proguard.txt`, and R8 applies them without any setup (since
0.2.1; with 0.2.0 a minified release build failed to load the library, `KslLoader.availability()` answered
`Unavailable` with `LoadFailed`, while debug builds worked). A build that ignores consumer rules from dependencies
copies the `proguard.txt` of every `io.kuicksilver` AAR into its own rules, verbatim. As of 0.3.0 they are the two
blocks below (`kuicksilver-native`: the JNI names), the `ServiceLoader` rule further down (`kuicksilver-ktor-client`),
and four blocks that keep helpers out of R8's inlining, so that no loop Android 7 (API 24 and 25) can deoptimize into
a GC abort comes back ([ART 7 loops](https://github.com/kuicksilver/kuicksilver/blob/918da4e6ba55e92403ca5877b604d50af4ba33a3/docs/spec/art7-deopt-loops.md); they matter only there, not on the JVM):

```proguard
-keep,includedescriptorclasses class io.kuicksilver.native.KslNative {
    native <methods>;
}
-keep class io.kuicksilver.native.PacketBuffer {
    java.nio.ByteBuffer buffer;
}
```

The four Android 7 blocks (`kuicksilver-quic`, then `kuicksilver-ktor-client`):

```proguard
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.quic.qlog.AsyncQlogSink {
    private void perform(...);
    private void closeLive(...);
}
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.ktor.client.KuicksilverEngine {
    private *** takeAltSvcFrames();
    private *** learnAltSvcFrameBatch(...);
    private *** finishAltSvcFrames(...);
}
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.ktor.client.EngineEvents {
    *** deliver(...);
}
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.ktor.client.h3.H3PoolKt {
    *** h3FailureFacts(...);
    *** h3RequestMark(...);
}
```

A JVM application that shrinks its jar (ProGuard in a Compose Desktop release build, R8 for a server) needs the JNI and
`ServiceLoader` rules, not the Android 7 blocks. The `kuicksilver-native` jar carries them as `META-INF/proguard/kuicksilver-native.pro`, which R8 reads by
itself; with ProGuard, add the lines above to its configuration unless your setup applies rules embedded in jars.

The Ktor client engine is found by `HttpClient()` (without an engine argument) through `ServiceLoader`, which creates
`io.kuicksilver.ktor.client.KuicksilverEngineContainer` by name. The `kuicksilver-ktor-client` AAR and jar carry its keep
rule in the same way (`proguard.txt`, `META-INF/proguard/kuicksilver-ktor-client.pro`; since 0.2.1). Without it, a
shrunk JVM application lost the class and its `META-INF/services` entry, and `HttpClient()` picked another engine or
none. With ProGuard, or a build that ignores embedded rules, add:

```proguard
-keep class io.kuicksilver.ktor.client.KuicksilverEngineContainer {
    public <init>();
}
```

Other Android failures ([Android](android.md) has the setup):

- **`KslException.NativeLoad` because the system loader cannot find `libksl.so`** (`NoLibraryForPlatform`): the APK has no `libksl.so` for the
  device's ABI. The AAR ships `arm64-v8a`, `armeabi-v7a` and `x86_64`; there is none for 32-bit `x86` (use an `x86_64`
  or `arm64` emulator image), and an `abiFilters` or ABI split can drop a shipped one. `LoadFailed` on Android is any
  other `dlopen` failure, with its text (a library that needs another one that is missing, a damaged file).
- **An `http://` request fails** although the server answers: the app's Network Security Config does not permit
  cleartext to that host (with `targetSdk` 28 and up nothing is permitted by default). Permit the host in the Network
  Security Config, or use `https://`.
- **A user-installed CA (a debugging proxy's) is not trusted:** Android trusts user CAs only where the Network Security
  Config says so, typically in `<debug-overrides>`, and only with the default `TrustConfig.Platform`; another
  `TrustConfig` ignores the Network Security Config.
- **A native abort in the GC on Android 7.0 or 7.1** (ART's log says it tried to mark an object not contained by any
  space) in a debug build:
  ART 7 deoptimizes loops of the debug dex that the release dex does not have. Test API 24 and 25 with a release build
  ([Android: Android 7.0 and 7.1](android.md#android-70-and-71-api-24-and-25)); report an abort that a release build
  shows.

## Native library

### The native library does not load on Alpine or another musl Linux

The JVM jar's Linux libraries are built against glibc 2.17 (manylinux2014); musl is not supported, so on Alpine the
library is not found or does not load (`NoLibraryForPlatform`, or `NativeLoad` with a linker error). Use a glibc base
image (Debian or Ubuntu slim, Red Hat UBI, distroless `java` images) ([Platforms](platforms.md)).

### `KslException.NativeLoad` or `KslLoader.availability()` is `Unavailable`

Check once at startup with `KslLoader.isAvailable()` / `availability()` (experimental) instead of catching the
exception from the first connection. `NativeUnavailableReason`:

| Reason | Message (in `KslException.NativeLoad`, "cannot load libksl for <platform>/<classifier>: <reason>") | Fix |
|---|---|---|
| `NoLibraryForPlatform` | "resource META-INF/native/<name> not on the classpath" | the JVM jar has no library for this OS and CPU (see [stability: Platforms](platforms.md)); musl (Alpine) is not supported |
| `LoadFailed` | the `UnsatisfiedLinkError` text "…; if the work directory is mounted noexec set -Dkuicksilver.native.workdir" | the extraction directory (`<java.io.tmpdir>/kuicksilver-native-<user>`) is `noexec`: point `-Dkuicksilver.native.workdir` at an executable directory you own |
| `LoadFailed` | "Native Library <file> already loaded in another classloader" | two class loaders of one JVM (two web applications, two plugins) load the same file through `-Dkuicksilver.native.path` or `-Dkuicksilver.native.system=true`, which the JVM allows one of them only: leave the property out, then each takes a copy of its own from the jar, or put `kuicksilver-native` in a class loader they share |
| `IntegrityMismatch` | "work directory <dir> is a symbolic link / is not a directory / is owned by <owner>, not by this user / keeps group/other permissions … / cannot be read: …; set -Dkuicksilver.native.workdir to a directory only you own" (a `-Dkuicksilver.native.workdir`; the default directory is replaced by a new private one instead, with a warning), or "sha256 mismatch for <file>: resource was tampered with or corrupted", "duplicate native resources with different content on the classpath" | use a private directory; remove the second, different copy of `kuicksilver-native` from the classpath (two Kuicksilver versions) |
| `AbiMismatch` | `KslException.AbiMismatch` "ksl ABI <n> in the native library, <m> expected" | the native library belongs to another Kuicksilver release, usually through `-Dkuicksilver.native.path` or `-Dkuicksilver.native.system=true`; use the library of the same version ([stability](stability.md#the-native-library-abi-ksl)) |

`KslException.Version` ("OpenSSL <found> found, OpenSSL 3.5+ (not 4.x) required") and `KslException.MissingSymbol`
appear only with a library built against a system OpenSSL, as does `KslException.NativeLoad` "SSLKEYLOGFILE is set and
the system libssl may honour it; unset it (keylog)": such a library refuses to load while `SSLKEYLOGFILE` is set. The outcome of the first load attempt is cached for the
process: fix the cause and restart.

The loader also logs warnings, and loads anyway. They go to the `System.Logger` named `io.kuicksilver.native` at
`WARNING`: with no logging setup that is `java.util.logging`, which prints them on standard error; an application whose
logging framework provides a `System.LoggerFinder` (for example through an SLF4J or Log4j bridge) gets them there:

- "native library work directory <dir>: <parent> is writable by others without the sticky bit / is writable by its
  group without the sticky bit / belongs to <owner>, not to this user or root, so another user could replace the library
  before it is loaded": a directory above `<java.io.tmpdir>/kuicksilver-native-<user>` lets another user rename the work
  directory, and neither `$XDG_RUNTIME_DIR` nor the user's cache directory could be used instead (a Kubernetes `emptyDir`
  mounted at `/tmp` is world-writable without the sticky bit). Set `-Dkuicksilver.native.workdir` to a directory below
  ones only you or root can write to; on a volume no other user's process can reach the warning is harmless.
- "work directory <dir> is a symbolic link … ; this process uses the new private directory <dir> instead": the default
  directory exists but is not usable (another user created it, or it is a link); a new private directory for this
  process is used. It is removed at exit, or on Windows, where a loaded library cannot be deleted, by a later start
  (directories `kuicksilver-native-<user>-*` of this user untouched for ten minutes; never below a directory
  another user could rename them in, and on Linux without following a link). Remove the old directory if you
  created it yourself.
- "work directory <dir> is owned by <owner>, not by this user; another user may be able to replace the library" (or "is a
  junction", "keeps group/other permissions for <names>"): Windows, a `-Dkuicksilver.native.workdir` that is not private
  to this user. Point it at a directory of your own.

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
