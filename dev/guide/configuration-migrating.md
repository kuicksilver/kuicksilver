# Migrating the configuration from 0.2.x

Part of [Configuration reference](configuration.md).

## Migrating from 0.2.x

0.3.0 puts the configuration in blocks (ADR-0026). There are **no deprecated aliases**: an old Kotlin name does not
compile, and an old configuration-file key stops the start with the key that replaced it. `tools/migrate/config-0.3.py`
rewrites most Kotlin assignments into their blocks (`python3 tools/migrate/config-0.3.py <file or directory>`, `--check`
to only list them) and reports the ones that need a decision (a `Duration.ZERO`, `Duration.INFINITE` or `0` that meant
"off" is `null` now). An option the 0.3.0 engines derive and refuse, or that the client's `tls { }` no longer has, is
commented out and reported; groups it writes twice in one block are merged. The tables list the options 0.2.x released; options added in 0.3.0 snapshots are in their sections
above under the new name only. Behaviour that changed with the defaults is in the CHANGELOG.

### Kotlin: Ktor client

| 0.2.x `engine { }` | 0.3.0 `engine { }` | Note |
|---|---|---|
| `trust = …`, `identity = …` | `tls { trust = …; identity = … }` | |
| `tls { … }` (a `TlsConfig.Builder` lambda) | `tls { … }` (`ClientTlsConfig`: `versions`, `cipherSuites`, `keyExchangeGroups`, `revocation`, `certificateCompression`, `keylog`, `ech { }`) | ALPN, the server name and the handshake deadline are derived |
| `tls { handshakeTimeout }` | `connectTimeout` | it bounds the TLS handshake with the rest of the connection's setup |
| `tls { sessionTickets }`, `tls { genericAlerts }` | no replacement | ticket keys are a server's; the client sends the specific alert (`tlsConfig(role) { expert { genericAlerts } }` stays for the low-level API) |
| `tls { echConfigList }` | `tls { ech { configLists = mapOf(host to list) } }` | per host, before the HTTPS record's |
| `quic = quicConfig { … }` | `http3 { quic { … } }` | `handshakeTimeout` (= `connectTimeout`), `expert { resetStreamAt; cancelErrorCode }` are derived |
| `quic = quicConfig { handshakeTimeout }` | `connectTimeout` | `http3 { quic { handshakeTimeout } }` is refused |
| `maxConnectionsCount` | `pool { maxConnections }` | |
| `maxConnectionsPerRoute`, `maxIdleConnectionsPerRoute`, `idleTimeout` | `pool { maxConnectionsPerRoute; maxIdleConnectionsPerRoute; idleTimeout }` | |
| `maxConnectionLifetime = Duration.INFINITE` | `pool { maxConnectionLifetime = null }` | `null` is the default |
| `connectTimeout` | `connectTimeout` | unchanged |
| `logger: KuicksilverLogger?` | `observability { logger }` | not nullable; default `KuicksilverLogger.Default`, the platform's logger |
| `eventListener` | `observability { eventListener }` | |
| `http3 { discovery = Http3DiscoveryMode.H1Only }` | `http3 { enabled = false }` | |
| `http3 { discovery = Http3DiscoveryMode.Auto / Preferred / H3Only }` | `http3 { discovery = Http3Discovery.Auto / Preferred / H3Only }` | the enum is renamed |
| `http3 { quicHints }` | `http3 { hints }` | |
| `http3 { altSvcStore }` | `http3 { altSvcStore }` | unchanged |
| `http3 { clearOnNetworkChange }` | `http3 { expert { clearAltSvcOnNetworkChange } }` | |
| `http3 { hardDelay = null / d / Duration.INFINITE }` | `http3 { expert { raceHeadStart = RaceHeadStart.Adaptive / Fixed(d) / NoRace } }` | |
| `http3 { networkId = { … } }` | `network { networkId = { … } }` | `null` (not set) is the default |
| `http3 { settings = http3Settings { … } }` | `http3 { settings { … } }` | `enableConnectProtocol`, `h3Datagram`, `webTransport { enabled; maxSessions }`, `earlyData` are derived |
| `http3 { settings = http3Settings { webTransportMaxSessions } }` | `http3 { webTransport { maxSessionsPerConnection } }` | |
| `http3 { endpoint = quicEndpointConfig { … } }` | `http3 { expert { connectionIdLength; dispatcher } }`, `observability { logger; connectionListener }` | the other endpoint options are a server's or tests' |
| `http3 { earlyData = true }` | `http3 { earlyData { enabled = true } }` | |
| `http3 { qlog }` | `observability { qlog }` | |
| `http3 { connectionListener }` | `observability { connectionListener }` | |

### Kotlin: Ktor server

| 0.2.x `configure { }` | 0.3.0 `configure { }` | Note |
|---|---|---|
| `identity = …` | `tls { identity = … }`, or `tls { pemFiles(chain, key) }` | Ktor's own connectors serve TLS once `tls { }` has an identity, as before |
| `tlsConnector(identity) { … }` | `tls { identity = identity }` and `tlsConnector { … }` | the connector takes no argument; `tlsConnector { tls { identity = … } }` for one of its own |
| `tlsConnector { host = "0.0.0.0" }` (the default) | `tlsConnector { }` | the default is `null`: every interface, IPv6 and IPv4; `host = "0.0.0.0"` keeps IPv4 alone |
| `tlsConnector { port }` | `tlsConnector { port }` | unchanged |
| `tlsConnector { clientAuth; trust; cipherSuites; sniSelector }` | `tls { clientAuth; clientTrust; cipherSuites; sniSelector }` | also per connector in `tlsConnector { tls { } }` |
| `connectionIdleTimeoutSeconds: Int` | `tcp { idleTimeout: Duration }` | |
| `requestHeaderTimeoutSeconds: Int` | `requestHeaderTimeout: Duration` | |
| `http3 = false` | `http3 { enabled = false }` | |
| `altSvc` | `http3 { altSvc }` | |
| `quic = quicConfig { … }` | `http3 { quic { … } }` | `expert { resetStreamAt; cancelErrorCode }` are derived |
| `quic = quicConfig { connectionIdLength = n }` | `http3 { endpoint { expert { connectionIdLength = n } } }` | the endpoint is its one place; refused next to `loadBalancer`, which dictates it |
| `quicMaxIdleTimeout` | `http3 { quic { maxIdleTimeout } }` | the second way to set it is gone |
| `udpSocketCount` | `http3 { endpoint { loops } }` | |
| `quicAdmission` (null: the default) | `http3 { endpoint { admission } }` | not nullable; default `ConnectionAdmission.default()` |
| `http3Settings = http3Settings { … }` | `http3 { settings { … } }` | `enableConnectProtocol`, `h3Datagram`, `webTransport`, `earlyData` are derived |
| `http3Settings { webTransport; webTransportMaxSessions; webTransportInitialMaxStreamsBidi; webTransportInitialMaxStreamsUni; webTransportInitialMaxData }` | `http3 { webTransport { enabled; maxSessionsPerConnection; initialMaxStreamsBidi; initialMaxStreamsUni; initialMaxData } }` | |
| `webSocketsOverHttp3` | `webSockets { overHttp3 }` | |
| `quicEarlyData` and `http3Settings.earlyData` | `http3 { earlyData { enabled; policy } }` | |
| `logger` (null: standard error) | `observability { logger }` | not nullable; default `ServerObservability.ApplicationLog`, Ktor's `environment.log`, for every engine line |
| `qlog`, `connectionListener`, `eventListener` | `observability { qlog; connectionListener; eventListener }` | |
| HTTP/2 off | `http2 { enabled = true }` by default | `http2 { enabled = false }` keeps 0.2's HTTP/1.1 over TLS |

### Kotlin: low level

| 0.2.x | 0.3.0 | Note |
|---|---|---|
| `quicConfig { maxIdleTimeout = Duration.ZERO }` | `quicConfig { maxIdleTimeout = null }` | `Duration.ZERO` is refused |
| `quicConfig { initialStreamWindow; initialConnectionWindow; maxStreamWindow; maxConnectionWindow; maxSendBuffer }` | `quicConfig { flowControl { … } }` | same names |
| `quicConfig { maxUdpPayloadSize }` | `quicConfig { pathMtu { maxReceive } }` | |
| `quicConfig { pmtud }` | `quicConfig { pathMtu { discovery } }` | |
| `quicConfig { maxDatagramFrameSize = 0 }` | `quicConfig { datagrams { maxFrameSize = null } }` | `0` is refused |
| `quicConfig { datagramReceiveQueue; datagramSendQueue; datagramSendQueueBytes }` | `quicConfig { datagrams { receiveQueue; sendQueue; sendQueueBytes } }` | |
| `quicConfig { allowMigration; allowMigrationToLoopback }` | `quicConfig { migration { allow; allowToLoopback } }` | `allowToLoopback` is delicate |
| `quicConfig { maxUniStreams; maxAckDelay; ackDelayExponent; activeConnectionIdLimit; initialVersion; initialRtt; greaseQuicBit; glitchProtection }` | `quicConfig { expert { … } }` | experimental; `glitchProtection` delicate |
| `quicConfig { defaultStreamErrorCode }` | `quicConfig { expert { cancelErrorCode } }` | |
| `quicConfig { connectionIdLength }` | `quicEndpointConfig { connectionIdLength }` | the endpoint applies it to every connection |
| `quicConfig { qlog }` | `quicEndpointConfig { observability { qlog } }` | no per-connection override |
| `quicConfig { handshakeTimeout; keepAlive; maxBidiStreams; versions; congestionController }` | the same | unchanged |
| `quicServerConfig(tls) { earlyData }` | `quicServerConfig(tls) { acceptEarlyData }` | |
| `quicEndpointConfig { crypto; dispatcher; io }` | `quicEndpointConfig { runtime { crypto; dispatcher; io } }` | |
| `quicEndpointConfig { initialQueueCap }` | `quicEndpointConfig { expert { initialAdmissionQueue } }` | |
| `quicEndpointConfig { rejectInitialFromReflectivePorts; statelessPerAddressPerSecond; statelessTotalPerSecond }` | `quicEndpointConfig { expert { … } }` | `rejectInitialFromReflectivePorts` is delicate |
| `quicEndpointConfig { logger }` (default `KuicksilverLogger.Stderr`) | `quicEndpointConfig { observability { logger } }` | default `KuicksilverLogger.Default` |
| `quicEndpointConfig { listener }` | `quicEndpointConfig { observability { connectionListener } }` | |
| `quicEndpointConfig { server; maxConnections; acceptQueue; admission; maxConnectionsPerIp; maxConnectionLifetime; loops }` | the same | unchanged |
| `tlsConfig(role) { genericAlerts }` | `tlsConfig(role) { expert { genericAlerts } }` | |
| `http3Settings { qpackMaxTableCapacity; qpackBlockedStreams; encoderMaxTableCapacity }` | `http3Settings { qpack { maxTableCapacity; blockedStreams; encoderMaxTableCapacity } }` | |
| `http3Settings { enableQpackDynamicTable() }` | `http3Settings { qpack { enableDynamicTable() } }` | |
| `http3Settings { grease; maxEarlyPriorityUpdates; glitchProtection }` | `http3Settings { expert { … } }` | experimental; `glitchProtection` delicate |
| `http3Settings { maxInformationalResponses }` | removed | removed in 0.3.0: interim responses are bounded by `maxFieldSectionSize` |
| `config.maxIdleTimeout` (reading a `QuicConfig`, `QuicEndpointConfig`, `QuicClientConfig`, `QuicServerConfig`, `Http3Settings`) | `config.toBuilder()` | the readers are internal |

### `application.conf` keys

Every old key fails the start with `<old key> was replaced in 0.3.0 by <new key>` and is never read; the 0.2.x scalar
`kuicksilver.http3 = true` gets `kuicksilver.http3 = true|false was replaced in 0.3.0 by kuicksilver.http3.enabled`. A
file that holds both the scalar and the block keeps only the last definition (HOCON's rule), so remove the scalar.

| Old key | 0.3.0 key | From |
|---|---|---|
| `kuicksilver.http3` | `kuicksilver.http3.enabled` | 0.2.x |
| `kuicksilver.altSvc` | `kuicksilver.http3.altSvc` | 0.2.x |
| `kuicksilver.udpSocketCount` | `kuicksilver.http3.endpoint.loops` | 0.2.x |
| `kuicksilver.webSocketsOverHttp3` | `kuicksilver.webSockets.overHttp3` | 0.2.x |
| `kuicksilver.tls.certificateChain` | unchanged | 0.2.x |
| `kuicksilver.tls.privateKey` | unchanged | 0.2.x |
| `ktor.deployment.connectionIdleTimeoutSeconds` | unchanged (sets `tcp { idleTimeout }`) | 0.2.x |
| `kuicksilver.tls.trustedGateway` | `kuicksilver.connector.allowMisdirectedHosts` | 0.3.0 snapshot |
| `kuicksilver.http2` | `kuicksilver.http2.enabled` | 0.3.0 snapshot |
| `kuicksilver.h2c` | `kuicksilver.connector.h2c` | 0.3.0 snapshot |
| `kuicksilver.http2RepeatOffenderPenalty` | `kuicksilver.http2.repeatOffenderPenalty` | 0.3.0 snapshot (`0` is `off` now) |
| `kuicksilver.maxTcpConnections` | `kuicksilver.tcp.maxConnections` | 0.3.0 snapshot |
| `kuicksilver.maxTcpConnectionsPerIp` | `kuicksilver.tcp.maxConnectionsPerIp` | 0.3.0 snapshot (`0` is `off` now) |
| `kuicksilver.quicMaxConnections` | `kuicksilver.http3.endpoint.maxConnections` | 0.3.0 snapshot |
| `kuicksilver.quicMaxConnectionsPerIp` | `kuicksilver.http3.endpoint.maxConnectionsPerIp` | 0.3.0 snapshot (`0` is `off` now) |
| `kuicksilver.quicAcceptQueue` | `kuicksilver.http3.endpoint.acceptQueue` | 0.3.0 snapshot |
| `kuicksilver.webSocketsOverHttp2` | `kuicksilver.webSockets.overHttp2` | 0.3.0 snapshot |
| `kuicksilver.h1AllowBareLf` | `kuicksilver.http1.allowBareLf` | 0.3.0 snapshot |
| `kuicksilver.proxyProtocol.trustedSources` | `kuicksilver.connector.proxyProtocol.trustedSources` | 0.3.0 snapshot |
| `kuicksilver.proxyProtocol.headerTimeout` | `kuicksilver.connector.proxyProtocol.headerTimeout` | 0.3.0 snapshot |
| `kuicksilver.proxyProtocol.maxHeaderSize` | `kuicksilver.connector.proxyProtocol.maxHeaderSize` | 0.3.0 snapshot |
| `kuicksilver.quic.initialUdpPayloadSize` | `kuicksilver.http3.quic.pathMtu.initial` | 0.3.0 snapshot |
| `kuicksilver.quic.maxSendUdpPayloadSize` | `kuicksilver.http3.quic.pathMtu.maxSend` | 0.3.0 snapshot |
| `kuicksilver.quic.maxUdpPayloadSize` | `kuicksilver.http3.quic.pathMtu.maxReceive` | 0.3.0 snapshot |
| `kuicksilver.quic.pmtud` | `kuicksilver.http3.quic.pathMtu.discovery` | 0.3.0 snapshot |
| `kuicksilver.quic.maxIdleTimeout` | `kuicksilver.http3.quic.maxIdleTimeout` | 0.3.0 snapshot (`0` is `off` now) |
| `kuicksilver.quic.handshakeTimeout` | `kuicksilver.http3.quic.handshakeTimeout` | 0.3.0 snapshot |
| `kuicksilver.quic.keepAlive` | `kuicksilver.http3.quic.keepAlive` | 0.3.0 snapshot (`0` is `off` now) |
| `kuicksilver.quic.maxBidiStreams` | `kuicksilver.http3.quic.maxBidiStreams` | 0.3.0 snapshot |
| `kuicksilver.quic.allowMigration` | `kuicksilver.http3.quic.migration.allow` | 0.3.0 snapshot |
| `kuicksilver.quic.maxUniStreams` | `kuicksilver.http3.quic.expert.maxUniStreams` | 0.3.0 snapshot |

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
