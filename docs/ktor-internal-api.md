# Ktor internals the engines depend on

This is the list of the Ktor 3.6.3 APIs the engines use although Ktor marks them internal or does not
publish them, kept because each is a compatibility risk on a Ktor upgrade. Re-check every entry when the Ktor version moves,
then move `KtorVersionPolicy.SUPPORTED` (`kuicksilver-ktor-network`), the major.minor the engines check at startup
(docs/guide/ktor.md, "Supported Ktor versions").

## Server engine (`kuicksilver-ktor-server`)

| What | Where | Why | Risk |
|---|---|---|---|
| `EnginePipeline.Call`, `handleFailure`, `logError`, `routingCallKey` | `ktor-server-core`; the first three public, `routingCallKey` internal to Kotlin (read by its name, "RoutingHandler"; `PluginEnd.kt` takes the route's send pipeline from it) | `h1/H1CallPhase.kt` runs the application for HTTP/1.1 and HTTP/2 calls in a phase before Ktor's default one and follows it (failures through `handleFailure` with the routing call, a `ChannelIOException` only through `logError`, which does the MDC block itself), ends with `finish()` (so other interceptors of `EnginePipeline.Call` do not run for HTTP/1.1 and HTTP/2 calls), so that a request body that timed out is answered 408 per call and an unread body is left to the pipeline's 256 KiB cap instead of Ktor's unbounded discard | Ktor's default phase gaining behaviour this one then lacks: compare `defaultEnginePipeline` on Ktor upgrades |
| the order of the interceptors in `ApplicationSendPipeline.Engine`: the engine's own send first (`BaseApplicationResponse.setupSendPipeline`, merged when the application starts), the plugins' after it; and that it leaves a committed response alone (`isHandled`) | `ktor-server-core`, public API, order undocumented | `PluginEnd.kt`: Ktor's `ResponseSent` hook, `CallLogging`'s own and the metrics plugins' run there after the send, so never for a call that ended without a response or whose send failed. The engine marks that they ran by an interceptor right behind the send, and runs that phase itself, on a response committed without sending it, for a call they did not hear of | the send no longer first, or a hook moved to another phase: `ServerPluginEndTest` fails (it holds the hooks of the plugins, not the plugins: compare `MicrometerMetrics` and `CallLogging` on Ktor upgrades) |
| `startServerConnectionPipeline` | `ktor-server-cio`, `io.ktor.server.cio.backend`, `@InternalAPI` | vendored as `h1/ServerPipeline.kt` (keep-alive, pipelining and upgrades over our TLS channels) with a deadline (408) and a 64 KiB size limit (431) per request head, request framing per RFC 9112 section 6 (Content-Length with Transfer-Encoding refused with 400 and close, no framing means no body, chunked trailers accepted — `kuicksilver-ktor-network`'s `http1/ChunkedBody.kt`, vendored from `ktor-http-cio`'s `decodeChunked`, the one decoder of both engines) and its own connection and request scope types (`ServerRequestScope`'s constructor is internal); `ktor-server-cio` is no longer a dependency | upstream fixes must be merged by hand on Ktor upgrades |
| `withEmptyStringForValuelessKeys` | `ktor-http`, `io.ktor.http`, `@InternalAPI` | the server's `queryParameters` in `H1Request`, `H2Request` and `H3Call`: a query key without a value reads as an empty string, as in Ktor's engines | low |
| `parseRequest`, `Request`, `RequestResponseBuilder` | `ktor-http-cio`, public | the HTTP/1.1 request parser and response writer (a conscious compromise: reusing the parser beats maintaining our own) | low |
| `CIOApplicationCall`, `CIOApplicationRequest`, `CIOApplicationResponse` | `ktor-server-cio`, `internal` | vendored as `h1/H1Call.kt`, `H1Request.kt`, `H1Response.kt` (Apache-2.0, JetBrains copyright kept) with the TLS scheme, peer certificates and `Alt-Svc` added | fixes upstream do not reach us automatically: diff them on every Ktor upgrade |
| `BaseApplicationCall.putResponseAttribute()` | `ktor-server-core`, `protected` | wiring the response into the call, as CIO does | low |
| `ByteChannel.awaitContent` moving flushed bytes without suspending | `ktor-io`, public behaviour of `ByteChannel` (3.6.3: `awaitContent` returns at once, after moving the writer's flush buffer into the read buffer, when enough bytes were flushed) | `hasAtOnce` (`H2c.kt`) looks at the bytes ktor has read without waiting, by starting `awaitContent` undispatched: the h2c preface check and `serveH2` take a preface that came as the server stopped | a version that suspends there makes such a preface look absent: `H2PrefaceDrainRaceTest` fails |
| `ByteChannel.flushBufferSize` | `ktor-io`, `private` (read by reflection, tests only) | `H2PrefaceDrainRaceTest.flushedNotRead` waits until bytes were flushed into the channel but not read, to force a preface split across reads | renamed or retyped: the test fails to find it |
| `encodeParameters(Parameters)` | `ktor-server-core`, `io.ktor.server.request`, `@InternalAPI` | query parameters of HTTP/1.1, HTTP/2 and HTTP/3 requests decoded exactly as the CIO request does (`?auto` gives `""`; found by the vendored `ContentTestSuite`) | renamed or moved |
| the coroutine names `ws-reader`, `ws-writer`, `ws-ponger`, `ws-pinger`, `raw-ws` and `raw-ws-handler`, and that a raw session starts its relay before the handler | `ktor-websockets` and `ktor-server-websockets`, private | `UpgradeDispatcher.kt`: `WebSocketUpgrade` runs a session's frame loops and the application's handler on one context; the engine tells them apart and keeps the loops off the threads handlers may block | renamed: the loops run on the calls' threads again, and `ServerBlockedHandlersTest.framesReachWebSocketHandlersThatBlockEveryThread` fails |
| `HttpRequestCloseHandlerKey` | `ktor-server-core`, `io.ktor.server.http`, `@InternalAPI` | the hook the `HttpRequestLifecycle { cancelCallOnClose }` plugin leaves in a call: `TcpListener.kt` runs it when an HTTP/1.1 client closes its side in order (`h1/ServerPipeline.kt`, `ClientClosed`); a client that is gone cancels the call without it, over HTTP/2 and HTTP/3, too | renamed or moved, or set later than the plugin's `CallSetup`: `ServerH1ClientGoneTest` fails |

## Client engine (`kuicksilver-ktor-client`)

| What | Where | Why | Risk |
|---|---|---|---|
| `writeHeaders`, `writeBody`, `readResponse`, `startTunnel` of `utils.kt` | `ktor-client-cio`, `internal` | vendored as `h1/H1Exchange.kt` (keep-alive release hook added, Unix sockets removed, the response head read by our own `h1/ResponseHead.kt` instead of `parseResponse`) | upstream fixes must be merged by hand on Ktor upgrades |
| `WEBSOCKETS_KEY` | `ktor-client-core`, `@InternalAPI` | the WebSocket plugin's channel configuration for the session of a 101 | renamed or moved |
| `ResponseAdapterAttributeKey`, `ResponseAdapter` | `ktor-client-core`, `@InternalAPI` | SSE bodies (the plugin installs an adapter the engine must call) | without it SSE does not work |
| `engines.append(...)` with `@EagerInitialization` | `ktor-client-core` (Native), `@InternalAPI` | engine registration for `HttpClient()` on Kotlin/Native | API change breaks default-engine lookup on Native only |
| `HttpClientEngineBase`, `callContext()` | `ktor-client-core`, public | the engine base class, as every Ktor engine | low |
| `ByteReadChannel.readBuffer` | `ktor-io`, `@InternalAPI` member of a public interface | `SocketTimeoutChannel` wraps a body channel to put the socket timeout on every wait for data and delegates reads to the wrapped buffer; the server's `h1/HeadLimitedInput` implements the interface over its own buffer to cap each request head at 64 KiB before Ktor's parser sees it | the `ByteReadChannel` interface changing shape |

## Both engines (`kuicksilver-ktor-network`)

| What | Where | Why | Risk |
|---|---|---|---|
| `SelectorManager`, `Selectable.descriptor`, `SelectInterest`, implemented by Kuicksilver on Kotlin/Native | `ktor-network` (Native), public | `engineSelector()` returns a selector of our own there (`PollSelector`, over `poll` and `WSAPoll`): it takes a descriptor of any number, and a failure of its loop is reported and fails the waits on it, as on the JVM | the interface only; ktor-network's own sockets are never put on it |
| `Selectable`, `InterestSuspensionsMap`, `SelectorManager.select` on a selectable of our own | `ktor-network` (JVM), public but meant for Ktor's own sockets | `engineSelector()` keeps a pipe registered on the engines' `SelectorManager` so it never goes idle: an idle `ActorSelectorManager` never deregisters the key of a closed socket and NIO then never closes its descriptor (reported to Ktor as [KTOR-10016](https://youtrack.jetbrains.com/issue/KTOR-10016)) | relies on `ActorSelectorManager` selecting while an interest is pending and resuming suspensions with an error when it closes; `EngineSelectorTest` checks the effect, and the workaround goes once Ktor is fixed |

The vendored engine contract tests (`src/*Test/.../contract` of both engine modules, in their common, JVM, Android and Native
test source sets; `NOTICE`) are re-vendored on every upgrade to a new Ktor minor, and a patch release brings in the suites it adds; their exclusions are listed in
`docs/guide/ktor.md`, "Compatibility".

## Kotlin internals the test harness depends on

Not Ktor, and not shipped: the leak sentinel of the test harness ([process.md, "The leak sentinel"](process.md#the-leak-sentinel))
uses Kotlin/Native's test launcher, which kotlin.test does not make public API. Re-check it when the Kotlin version moves,
as the entries above when Ktor's does.

| What | Where | Why | Risk |
|---|---|---|---|
| `GeneratedSuites`, `testLauncherEntryPoint`, `TestSuite`, `TestCase` | Kotlin/Native stdlib, `kotlin.native.internal.test`, `@ExperimentalNativeApi` (public, documented as not stable, KT-47915) | `kuicksilver-testing/sentinel/native/.../LeakSentinelMain.kt` is every native test executable's entry point (`-e`): it wraps the suites the compiler generated, to check after each test and each class | a changed launcher fails the test executables' link or their start; `LeakSentinelInstalledTest` fails when the sentinel no longer runs |
