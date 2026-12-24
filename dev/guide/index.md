# Kuicksilver 0.3.0-SNAPSHOT guide

A development build: its artifacts are not on Maven Central.

## Get started

- [Quickstart](quickstart.md): Run an HTTP/3 server and a client on your machine.
- [Install](install.md): Gradle files for the JVM, Android, iOS and Kotlin/Native, and which versions exist.
- [Which module](modules.md): What each artifact is, and which one to depend on.
- [Samples](samples.md): Six projects to run, and what each one shows.
- [Status and stability](stability.md): What is stable, what is experimental, and the supported Kotlin, Ktor and OpenSSL versions.

## Ktor client

- [Ktor engines](ktor.md): The client and the server engine at a glance: first settings, imports, supported Ktor versions.
- [Ktor client engine](client.md): Timeouts, the connection pool, HTTP/2, name resolution.
- [HTTP/3 in the Ktor client](client-http3.md): How a client finds HTTP/3, when it falls back to TCP, and how to turn HTTP/3 off.
- [Proxies in the Ktor client](client-proxies.md): System proxies, PAC, HTTP and SOCKS proxies, HTTP/3 through a CONNECT-UDP proxy.

## Ktor server

- [Ktor server engine](server.md): The TLS connector, limits, HTTP/3 and HTTP/2 on one port, stopping without cutting requests.
- [Configuration file (EngineMain)](server-config-file.md): The application.conf keys of EngineMain.
- [Behind a proxy or load balancer](server-proxies.md): Client addresses behind a load balancer (PROXY protocol) and misdirected requests.

## Platforms

- [Platforms](platforms.md): Minimum versions, how each platform was tested, and its limits.
- [Kuicksilver on Android](android.md): Permissions, trust, code shrinking, one client per process.
- [Kuicksilver on iOS](ios.md): The shared framework, and when Apple's own HTTP/3 is enough.
- [Publishing an app that uses Kuicksilver (App Store, Mac App Store, notarized macOS)](app-store.md): Privacy manifest, encryption export questions, notarization.

## Protocols

- [WebSockets, server-sent events, WebTransport and priorities](realtime.md): WebSockets, server-sent events, WebTransport sessions, request priorities.
- [HTTP/3 with Kuicksilver](http3.md): HTTP/3 without Ktor.
- [QUIC with Kuicksilver](quic.md): Your own protocol over QUIC: streams, datagrams, connection migration.
  - [QUIC connections and streams](quic-connections.md)
  - [QUIC transport: congestion, paths and resets](quic-transport.md)
  - [QUIC servers: ports, load balancers and limits](quic-servers.md)
  - [QUIC reliable reset and datagrams](quic-extensions.md)
  - [QUIC testing, errors, shutdown and qlog](quic-operations.md)
- [TLS with Kuicksilver](tls.md): Trust, pins and key logging, and TLS over any socket.
- [TLS in the Ktor engines](engine-tls.md): Certificates, pins, mutual TLS, reload and Encrypted Client Hello in the Ktor engines.
- [0-RTT](zero-rtt.md): When 0-RTT helps, what must not run early, and how to turn it on.

## Operations

- [Deploying the HTTP/3 server](deployment.md): UDP and TCP on port 443, certificates, containers, load balancers, checking the result.
- [Observability and diagnostics](observability.md): Logs, events, qlog and metrics; why a request did not use HTTP/3.

## Migrating

- [Migrating from another Ktor engine](migrating-ktor-engines.md): From CIO, OkHttp, Android, Darwin, Netty or Jetty.
- [Migrating from OkHttp and Retrofit](migrating-from-okhttp.md): OkHttp and Retrofit settings, and what takes their place.

## Reference

- [Configuration reference](configuration.md): Every option with its type, default and status.
  - [Configuring the Ktor client and server](configuration-ktor.md)
  - [Low-level options, properties and fixed limits](configuration-low-level.md)
  - [Migrating the configuration from 0.2.x](configuration-migrating.md)
- [Troubleshooting](troubleshooting.md): By symptom and by the text of the error.
  - [Troubleshooting connections](troubleshooting-connections.md)
  - [Troubleshooting platforms and the native library](troubleshooting-platforms.md)
  - [Exceptions, Ktor engines and key logging](troubleshooting-reference.md)
- [Glossary](glossary.md): The terms these pages use.
- [Building from source](building.md): Native build scripts, your own compiler and flags.
- [Changelog](changelog.md): What changed in each release.
  - [Changes: Unreleased](changelog-unreleased.md)
  - [Changes: 0.3.0-rc1 (2026-12-09)](changelog-0-3-0-rc1.md)
  - [Changes: 0.2.1 (2026-11-04)](changelog-0-2-1.md)
  - [Changes: 0.2.0 (2026-10-18)](changelog-0-2-0.md)
  - [Changes: 0.1.0 candidate (never published)](changelog-0-1-0.md)
