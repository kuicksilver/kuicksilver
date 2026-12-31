# Deploying the HTTP/3 server

**What this page is for.** It is for the person who runs `embeddedServer(Kuicksilver)` in production and needs HTTP/3 to
work: ports, firewalls, containers, load balancers, certificates, host settings and how to check from both ends.

**Before you start**

- Words such as origin, alternative, route or race: the [glossary](glossary.md).
- A server built with `io.kuicksilver:kuicksilver-ktor-server` (version `0.3.0-rc1` or newer) and Ktor 3.6.x, on JVM 17 or
  newer or as a Kotlin/Native server on Linux, macOS or Windows ([Platforms](platforms.md)).
- A certificate chain and private key (PEM) for the host name clients use. HTTP/3 uses the same certificate as TLS over TCP.
- Control over the network path: you can open the same port number on TCP and on UDP.

**Minimal example.** The server that this page deploys is the one in [Ktor engines: Minimal example](ktor.md#minimal-example) (a
`tlsConnector` with an identity; it serves HTTP/2 and HTTP/1.1 on TCP and HTTP/3 on UDP, same port). What has to reach it is in
[Ports and Alt-Svc](#ports-and-alt-svc), and [Checking a deployment](#checking-a-deployment) shows how to test it.

**Imports.** The Kotlin blocks on this page use these imports (the rest of the server's imports are in
[Ktor engines: Imports](ktor.md#imports)):

```kotlin
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.engine.embeddedServer
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.ktor.server.Http3Advertising
import io.kuicksilver.ktor.server.Kuicksilver
import io.kuicksilver.ktor.server.KuicksilverApplicationEngine
```

This guide is for running `embeddedServer(Kuicksilver)` in production with HTTP/3 working: what has to reach the server,
what the host and the network in front of it need, and how to check from both ends why a client does or does not use
HTTP/3. The engine's options are in [Server](server.md) and the
[configuration reference](configuration-ktor.md#ktor-server); error messages are in
[troubleshooting](troubleshooting.md). This page links there instead of repeating them.

Statements about other products (Docker, Kubernetes, cloud load balancers, proxies) were checked against their
documentation on 2026-11-05 and link to it. Products and details this page does not name were not checked: read their
documentation before you rely on them.

## How a client gets to HTTP/3

1. The client connects over TCP and TLS, ALPN `h2` or `http/1.1`: HTTP/2 to a client that offers it (browsers, curl,
   OkHttp, the JDK's and Kuicksilver's clients), HTTP/1.1 to one that does not. The server's HTTP/2 is on by default
   since 0.3.0; `http2 { enabled = false }` (`kuicksilver.http2.enabled = false`) offers `http/1.1` alone.
2. The response carries `Alt-Svc: h3=":<port>"; ma=86400` (RFC 7838): HTTP/3 is on UDP, on that port of the same host,
   for 24 hours.
3. The client opens QUIC to that UDP port. The TLS handshake there uses the origin's host name (SNI) and checks the
   same certificate, with ALPN `h3`.
4. The client caches the alternative. If UDP does not get through it falls back to TCP; the Kuicksilver client then
   marks the alternative broken for a while ([Racing and fallback](client-http3.md#racing-and-fallback)).

So the TCP port, the UDP port, the `Alt-Svc` header and the certificate all have to work for HTTP/3. When one of them
is missing, clients quietly stay on HTTP/2 or HTTP/1.1.

## Ports and Alt-Svc

Every `tlsConnector` serves HTTP/2 and HTTP/1.1 on TCP and HTTP/3 on UDP **with the same port number** and the same
`host`, and so does a Ktor connector (`port = ...`, `connector { }`, the deployment port) when the engine's `tls { }` has an
identity (with `EngineMain`, the `kuicksilver.tls.*` keys). A Kuicksilver connector without a `host` (the default since
0.3.0; 0.2 bound `0.0.0.0`) binds every interface of both families: one dual-stack socket per protocol on `::`, IPv4
clients arriving as IPv4-mapped addresses, or `0.0.0.0` on a host without IPv6, which the start logs at Info ("no IPv6 on
this host, so every interface is every IPv4 one (0.0.0.0)"); `host = "0.0.0.0"` keeps IPv4 alone, for TCP and UDP
alike and on every platform (on Android an IPv6 client's TCP connection is accepted and closed at once). The deployment port of
`EngineMain` without `ktor.deployment.host` does the same as no `host`; Ktor's own `connector { }` keeps Ktor's default,
`0.0.0.0`, so IPv6 clients do not reach it: use a Kuicksilver connector, or `host = "::"`. The engine binds both as a pair: a fixed port whose UDP side is taken fails the start
([HTTP/3 on the server](server.md#http3-on-the-server)). Open, forward and publish **both** `<port>/tcp` and
`<port>/udp` everywhere on the way.

The engine's `Alt-Svc` names the port it bound, `h3=":<bound port>"` (no host: the same host as the request).
That is right only when clients reach the UDP port under the same number. When a NAT, a container port mapping or a
load balancer exposes another number, clients would try the wrong port. Two fixes:

- Map the same number on both sides (`443` outside to `443` inside), so the engine's header is right as it is.
- Or let the application send its own `Alt-Svc`. The engine never replaces an `Alt-Svc` the application set, so the
  application then also follows the run-time switch `engine.http3Advertising` ([Turning HTTP/3 off without a restart](#turning-http3-off-without-a-restart)) itself. Use it only on
  connectors that do serve HTTP/3: not on a plain connector without TLS, and not when
  the start logged "HTTP/3 is not served ..." (a UDP bind failure, a platform without a QUIC server,
  `http3 { endpoint { loops } }` above 1 without the accelerated socket); there the header would send clients to a port where nothing answers:

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
// identity: your certificate, io.kuicksilver.tls.TlsIdentity.fromPem(chainPem, keyPem.toCharArray())
val publicPort = 443   // the UDP port clients reach (the load balancer's or the NAT's), not the one bound here
lateinit var engine: KuicksilverApplicationEngine
val server = embeddedServer(Kuicksilver, configure = {
    tlsConnector {
        tls { this.identity = identity }
        port = 8443
    }
}) {
    intercept(ApplicationCallPipeline.Plugins) {
        // an Alt-Svc the application sets is never replaced, so it follows engine.http3Advertising itself
        val h3 = engine.http3Advertising == Http3Advertising.On
        call.response.header("Alt-Svc", if (h3) "h3=\":$publicPort\"; ma=86400" else "clear")
    }
}
engine = server.engine
```

The sample also sends its header on HTTP/3 responses, where the engine sends none under `On`; that only repeats what the
client already uses.

The client side has its own rule: the Kuicksilver client ignores an alternative on an unprivileged port (1024 and up) for
an origin on a privileged one, as Chromium does ([Discovery and Alt-Svc](client-http3.md#discovery-and-alt-svc)).
So for an origin on `https://host/` (port 443), HTTP/3 must also be reachable on a port below 1024, in practice UDP 443.

`ma=86400` means clients remember the alternative for a day. To withdraw HTTP/3, use `Clear` or `Drain` ([Turning HTTP/3 off without a restart](#turning-http3-off-without-a-restart)), which
send `Alt-Svc: clear`, rather than closing the UDP port, and keep that mode for at least 24 hours: `clear` only reaches
clients that come back over TCP, so a client that cached the alternative and returns within its `ma` still tries QUIC.
Clients that find the UDP port closed wait for their QUIC attempt to time out before they fall back; that is why the start
logs, for each advertised port, "HTTP/3 advertised for udp/<port> (Alt-Svc ma=86400); make sure the port is open" at Info.
`http3 { altSvc = false }` (`kuicksilver.http3.altSvc = false` with `EngineMain`) stops the
engine's header entirely: then only clients that try HTTP/3 without being told (the Kuicksilver client's `Preferred`
mode or `http3 { hints }`, `curl --http3`) use it.

The engine does not publish DNS HTTPS records (RFC 9460); publishing one in your DNS zone is up to you. A record such as
`example.com. 300 IN HTTPS 1 . alpn=h3,h2` lets clients that look them up (browsers, and the Kuicksilver client with
`network { httpsRecords = ... }`, see [HTTPS records](client-http3.md#https-records-experimental)) use HTTP/3 from the first
request; for a port other than 443 the name is `_<port>._https.<host>`.

## Firewalls and security groups

- Allow inbound **UDP** on the port, next to TCP: in the host firewall (`ufw`, `firewalld`, `nftables`; Windows
  Defender Firewall, see [troubleshooting: Windows](troubleshooting-platforms.md#windows)) and in the cloud's security group or
  network ACL. A rule for TCP 443 alone is the most common reason a server serves HTTP/2 and HTTP/1.1 but no client ever arrives over
  QUIC.
- Answers leave from the same UDP port, and from the address the kernel's route picks (the address the client sent to
  only on a host with one address; see [Reply addresses](#reply-addresses)). A stateful firewall allows them once the
  inbound flow is allowed. A stateless
  network ACL needs an outbound rule for UDP from the port to the clients' ports.
- Many corporate and guest networks block UDP 443 on the client side. You cannot fix that from the server. Clients
  fall back to TCP: the Kuicksilver client reports `FallbackReason.HandshakeTimeout` and then `BrokenAlternative`
  ([Why did this request not use HTTP/3?](observability.md#why-did-this-request-not-use-http3)).

## Containers

### Docker

Docker publishes TCP unless a mapping says `/udp`; publish both protocols on the same number
([Docker: port publishing](https://docs.docker.com/engine/network/port-publishing/): "`-p 8080:80/udp` Map port `8080` on
the Docker host to UDP port `80` in the container"):

```sh
docker run -p 443:443/tcp -p 443:443/udp my-server-image
```

```dockerfile
EXPOSE 443/tcp 443/udp
```

`EXPOSE` only documents ports; the `-p` mappings publish them. With `-p 8443:443/udp` (another host port) the engine's
`Alt-Svc` names 443, which is wrong outside: map the same number or send your own header ([Ports and Alt-Svc](#ports-and-alt-svc)).
On Linux, `--network host` skips Docker's port mapping, and the engine binds the host's ports directly.

The UDP buffer limits are kernel settings of the host ([UDP socket buffers](#udp-socket-buffers)). Set them on the host (the
Kubernetes node), not in the image.

### The image

- **A glibc base image.** The native library inside the JVM jar is built for glibc 2.17 or newer and needs
  `libresolv.so.2` (part of glibc) since 0.3.0. musl is not supported: on an Alpine image (or any `-alpine` tag) the
  library does not load, `KslLoader.availability()` is `Unavailable` and the server cannot start its TLS connectors. Use an
  image built on a glibc distribution (Debian, Ubuntu, RHEL and its derivatives). A Kotlin/Native server on Linux needs
  glibc too (2.19 on x64, 2.25 on arm64), plus the system zlib (`libz.so.1`) and `libresolv.so.2`, so `scratch` and
  images without a C library do not work; a Native client that verifies with `TrustConfig.Platform` also needs a CA
  bundle (`ca-certificates`; [TLS: Linux trust store](tls.md#linux-trust-store)). [Platforms](platforms.md)
  has every floor.
- **A read-only root file system, or a `noexec` temporary directory.** On the JVM the native library is extracted on
  first use into `<java.io.tmpdir>/kuicksilver-native-<user>` and loaded from there ([TLS: Native library
  availability](tls.md#native-library-availability)). With `readOnlyRootFilesystem: true` that write fails, and with a
  `noexec` `/tmp` the load fails ("... if the work directory is mounted noexec set -Dkuicksilver.native.workdir"). Set
  `-Dkuicksilver.native.workdir` to a directory on a writable volume that allows executables, such as an `emptyDir`.
  Name a directory *below* the volume's mount point: the loader creates it with owner-only permissions and refuses a
  directory that another user owns or can write to, as the root of a volume often is. The loader does not check the
  directories above a `-Dkuicksilver.native.workdir` (the volume root among them): whoever else can
  write to one of them could rename the work directory, so keep processes of other users off that volume.
  An `emptyDir` mounted at `/tmp` instead is world-writable without the sticky bit: the library then goes to the user's
  cache directory when it is writable, else it stays in `/tmp` and every start logs the warning "native
  library work directory … is writable by others without the sticky bit". Setting `-Dkuicksilver.native.workdir` to a
  directory below the mount point, as above, avoids both.
- **Port 443 without root.** On Linux, binding a port below 1024, TCP and UDP alike, needs `CAP_NET_BIND_SERVICE`, or a
  network namespace whose `net.ipv4.ip_unprivileged_port_start` is at or below the port. In Kubernetes that sysctl is a
  "safe" one since 1.22, so a pod may set it without node changes (not together with `hostNetwork`;
  [Kubernetes: sysctls](https://kubernetes.io/docs/tasks/administer-cluster/sysctl-cluster/)); with Docker,
  `docker run --sysctl net.ipv4.ip_unprivileged_port_start=443 ...` does the same. Docker's own documentation says
  non-root containers cannot bind ports below 1024 "especially in Kubernetes and Docker Engine < 20.10"
  ([Docker: Hardened Images, troubleshooting](https://docs.docker.com/dhi/how-to/troubleshoot/)), so a newer engine may
  already allow it: `docker run --rm my-server-image cat /proc/sys/net/ipv4/ip_unprivileged_port_start` prints the value
  your containers get. On a host with systemd,
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` next to `User=` in the unit grants the capability to the server process
  alone. Or bind an unprivileged port (8443) and map 443 to it in front: then the engine's `Alt-Svc` names 8443, so send
  your own header ([Ports and Alt-Svc](#ports-and-alt-svc)).

A pod spec with all three (a non-root user, a read-only root file system, port 443):

```yaml
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001                 # a non-root user ID
    sysctls:
      - name: net.ipv4.ip_unprivileged_port_start
        value: "443"
  containers:
    - name: my-server
      image: my-server-image          # a glibc base, not Alpine
      securityContext:
        readOnlyRootFilesystem: true
      env:
        - name: JAVA_TOOL_OPTIONS
          value: "-Dkuicksilver.native.workdir=/var/lib/ksl/native"
      ports:
        - { containerPort: 443, protocol: TCP }
        - { containerPort: 443, protocol: UDP }
      volumeMounts:
        - { name: ksl, mountPath: /var/lib/ksl }
  volumes:
    - { name: ksl, emptyDir: {} }
```

### Kubernetes

A `Service` carries the TCP and the UDP port as two entries with the same number:

```yaml
apiVersion: v1
kind: Service
metadata:
  name: my-server
spec:
  type: LoadBalancer
  externalTrafficPolicy: Local   # keeps the client's address; see "The client's address" below the manifest
  selector:
    app: my-server
  ports:
    - name: https
      protocol: TCP
      port: 443
      targetPort: 443
    - name: h3
      protocol: UDP
      port: 443
      targetPort: 443
```

The pod spec should declare `containerPort: 443` with `protocol: TCP` and another with `protocol: UDP` as well
(`containerPort` is informational: the Service's `targetPort` decides where traffic goes).

- **Mixed protocols in one `LoadBalancer` Service** are stable since Kubernetes 1.26 (the `MixedProtocolLBService` gate
  is removed), but "The set of protocols that can be used for load balanced Services is defined by your cloud provider;
  they may impose restrictions beyond what the Kubernetes API enforces"
  ([Kubernetes: Service, load balancers with mixed protocol types](https://kubernetes.io/docs/concepts/services-networking/service/#load-balancers-with-mixed-protocol-types)).
  Check that your provider's load balancer controller supports TCP and UDP on one port. Where it does not, use two
  Services (one TCP, one UDP) behind the same address if the provider can share one, or a load balancer you configure
  yourself.
- **The client's address.** With the default `externalTrafficPolicy: Cluster`, packets may be source-NATed to a
  node's address. "If you set `service.spec.externalTrafficPolicy` to the value `Local`, kube-proxy only proxies proxy
  requests to local endpoints, and does not forward traffic to other nodes. This approach preserves the original source
  IP address" ([Kubernetes: Using Source IP](https://kubernetes.io/docs/tutorials/services/source-ip/)). This matters more
  for QUIC than for TCP. The QUIC endpoint limits connections **per client IP address** (`http3 { endpoint { maxConnectionsPerIp } }`, 256):
  behind a source NAT raise it or turn it off ([QUIC connection limits](#quic-connection-limits)); the TCP connectors'
  per-address limit, `tcp { maxConnectionsPerIp }`, is off by default and should stay off behind a source NAT. Behind a source NAT, every
  client counts against the node's address, and so does the stateless answer limit (8 per second per address): Retry
  packets and refusals beyond it are dropped, and those clients see a handshake timeout instead. Address validation
  tokens are also bound to the address the server sees.
- **Rolling updates.** A graceful stop already does what an HTTP/3 client needs ([Graceful stop](server.md#graceful-stop)):
  GOAWAY to every live HTTP/3 connection, and new QUIC clients refused with CONNECTION_REFUSED (under the stateless rate
  limit) instead of timing out. Set Ktor's `shutdownGracePeriod` and `shutdownTimeout` (keep the timeout above the grace
  period) for the time the process may take to end, which is longer than `shutdownTimeout`: on the JVM up to 2 ×
  `shutdownTimeout` + 1 s, on Kotlin/Native the time the application's own coroutines take, which nothing bounds, plus
  `shutdownTimeout` + 1 s ([Stopping on SIGTERM](server.md#stopping-on-sigterm)). That and the `preStop` delay have to fit in the pod's
  `terminationGracePeriodSeconds` (30 s): 10000 and 11000 do on the JVM, with a `preStop` delay of 5 s. For `docker stop` and
  its 10 s, 3000 and 4000 do; Ktor's defaults, 1000 and 5000, can take 11 s.
  Clients like the Kuicksilver client recover quickly: it treats `CONNECTION_REFUSED` as transient, and a connection
  the pod closes with H3_NO_ERROR after its GOAWAY (at the end of the grace period) as an orderly end; either way the affected call falls
  back to TCP once (when it may be repeated) and the next one tries HTTP/3 again, which another pod may take. Neither
  marks the alternative broken ([Racing and fallback](client-http3.md#racing-and-fallback); before 0.3.0 both did, for 5
  minutes doubling up to 2 days). Switching a pod to `Http3Advertising.Drain` before it stops has a cost: its responses send
  `Alt-Svc: clear` for the whole origin, not just that pod, so clients that get one drop the alternative until another
  response announces it again. Use `Drain` to take HTTP/3 out of service, not for routine restarts.

### Health checks

The kubelet probes a container with `exec`, `grpc`, `httpGet` or `tcpSocket`
([Kubernetes: probes](https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/)): none of
them speaks UDP, so the probes check the TCP side and the HTTP/3 side is watched from outside.

- **Readiness and liveness** go to an HTTP route over TLS: `httpGet` with `scheme: HTTPS` ("the kubelet sends an HTTPS
  request skipping the certificate verification", same page), on the TLS connector's port.
- **The HTTP/3 side** is checked by a canary outside the cluster (`curl --http3-only`, as in [Checking a
  deployment](#checking-a-deployment), or a Kuicksilver client with `discovery = Http3Discovery.H3Only`) and by the endpoint counters as metrics:
  `datagramsReceived` that stops growing while TCP traffic goes on means UDP no longer reaches the pod;
  `connectionsRefusedLimits` growing means clients hit `http3 { endpoint { maxConnections } }` or `maxConnectionsPerIp`
  ([QUIC connection limits](#quic-connection-limits)); `handshakesFailedTimeout` growing means clients start handshakes
  that never finish (lost answers, [Reply addresses](#reply-addresses)).
- **`Drain` is not unreadiness.** Under `Clear` or `Drain` the pod still serves HTTP/1.1 and HTTP/2, so keep its probes
  passing; `http3Advertising` is part of the metrics instead. A [graceful stop](server.md#graceful-stop) stops accepting
  TCP connections, so the probes fail during it on their own; a `preStop` delay lets the Service drop the pod before that.

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
// identity: your certificate, io.kuicksilver.tls.TlsIdentity.fromPem(chainPem, keyPem.toCharArray())
lateinit var engine: KuicksilverApplicationEngine
val server = embeddedServer(Kuicksilver, configure = {
    tlsConnector {
        tls { this.identity = identity }
        port = 443
    }
}) {
    routing {
        // for the readiness and liveness probes: the kubelet probes over TCP (httpGet with scheme HTTPS)
        get("/healthz") { call.respondText("ok") }
        // for a metrics scraper: is QUIC arriving, and is it refused?
        get("/metrics/quic") {
            val s = engine.http3Stats
            call.respondText(
                "datagrams_received ${s.sumOf { it.datagramsReceived }}\n" +
                    "connections_active ${s.sumOf { it.connectionsActive }}\n" +
                    "refused_limits ${s.sumOf { it.connectionsRefusedLimits }}\n" +
                    "handshakes_failed_timeout ${s.sumOf { it.handshakesFailedTimeout }}\n" +
                    "http3_advertising ${engine.http3Advertising}\n",
            )
        }
    }
}
engine = server.engine
```

```yaml
      readinessProbe:
        httpGet: { path: /healthz, port: 443, scheme: HTTPS }
        periodSeconds: 10
      livenessProbe:
        httpGet: { path: /healthz, port: 443, scheme: HTTPS }
        periodSeconds: 20
        failureThreshold: 3
```

Keep `/metrics/quic` off the public internet (a separate connector or port, or a network policy); the counters say
nothing secret, but they are not for clients.

## Load balancers and proxies

### What can sit in front of the server

| In front | HTTP/3 reaches Kuicksilver? | Notes |
|---|---|---|
| Nothing (public address on the host) | yes | the simplest setup |
| An L4 load balancer that passes UDP through (cloud network load balancer, `kube-proxy`, IPVS, nginx `stream`) | yes | per-flow routing, see [connection IDs](#connection-ids-and-several-instances); with direct server return (IPVS-DR, a VIP on `lo`) bind `host` to the VIP, see [reply addresses](#reply-addresses) |
| An L7 proxy that terminates HTTP/3 itself (CDN, nginx `http`, other reverse proxies) | **no** | the proxy speaks HTTP/3 to clients and HTTP/1.1 (or HTTP/2) to the server; Kuicksilver then serves only that TCP side. Set `http3 { altSvc = false }` (or strip the header at the proxy): the engine's `h3=":<bound port>"` would otherwise pass through and point clients at that port on the proxy's host |

Notes on specific products (checked 2026-11-05):

- **AWS Network Load Balancer.** Listeners support "TCP, TLS, UDP, TCP\_UDP, QUIC, TCP\_QUIC"; "To support both TCP and
  UDP on the same port, create a TCP\_UDP listener", and its target groups must use TCP\_UDP
  ([AWS: NLB listeners](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-listeners.html)).
  Client IP preservation "can't be disabled for UDP, TCP\_UDP, QUIC, and TCP\_QUIC target groups"
  ([AWS: NLB target groups](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-target-groups.html)),
  so the per-IP limit sees real clients. Use TCP\_UDP with Kuicksilver. The QUIC and TCP\_QUIC listeners route by
  QUIC connection ID: **not verified** with Kuicksilver's QUIC-LB connection IDs ([Connection IDs and several instances](#connection-ids-and-several-instances)).
- **Cloudflare** (proxied hostname): HTTP/3 ends at Cloudflare's edge; "HTTP/3 connection to the origin is not yet
  supported" ([Cloudflare: HTTP/3](https://developers.cloudflare.com/speed/optimization/protocol/http3/)). Cloudflare then
  reaches a Kuicksilver origin over TCP, and the origin's UDP port only serves clients that reach it directly. Set
  `http3 { altSvc = false }` on the origin, so its `Alt-Svc` does not reach clients through Cloudflare.
- **nginx** as an L7 proxy terminates HTTP/3 itself and talks to the upstream with `proxy_http_version 1.0 | 1.1 | 2`
  (HTTP/2 since 1.29.4, HTTP/1.1 the default since 1.29.7;
  [nginx: proxy_http_version](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_http_version)). A
  Kuicksilver upstream serves both; set `http3 { altSvc = false }` on it, or drop the header with `proxy_hide_header Alt-Svc`.
  For UDP passthrough, the `stream` module's `listen ... udp`
  "configures a listening socket for working with datagrams", with `reuseport` "to handle packets from the same address
  and port in the same session"
  ([nginx: stream listen](https://nginx.org/en/docs/stream/ngx_stream_core_module.html#listen)). By default nginx connects
  to the upstream from its own address, so every client shares nginx's address against the per-IP limit
  ([QUIC connection limits](#quic-connection-limits)).
- **Google Cloud (GKE) and Azure:** whether their load balancers take TCP and UDP on one port in one Service was **not
  verified** for this page; see their documentation.
- **HAProxy, Envoy, Caddy, other CDNs:** **not verified**. The table above still applies: find out whether the product
  passes QUIC through at layer 4 or terminates HTTP/3.

### Behind a TLS-terminating L7 proxy

When a proxy or CDN terminates TLS (and HTTP/3, if it speaks it) and forwards plain HTTP to the server, Kuicksilver only
serves the proxy's TCP side. The simplest backend is a cleartext connector:

```kotlin
embeddedServer(Kuicksilver, configure = {
    plainConnector { port = 8080 } // cleartext HTTP/1.1 from the proxy: no TLS here, so no HTTP/3 and no Alt-Svc
}, module = Application::module).start(wait = true)
```

- **HTTP/2 to the backend.** A proxy that speaks HTTP/2 to its upstream without TLS needs h2c on the connector:
  `plainConnector { h2c = H2cMode.WithHttp11 }` (experimental; HTTP/1.1 and h2c on one port, told apart by the
  preface: [h2c on the server](server.md#h2c-on-the-server)). Keep the hop on a trusted network.
- **The client's address and scheme** come in the proxy's headers, `Forwarded` (RFC 7239) or `X-Forwarded-For`,
  `-Proto` and `-Host`. Install Ktor's `ForwardedHeaders` or `XForwardedHeaders` plugin (`ktor-server-forwarded-header`)
  so `call.request.origin` reports them, and let the proxy overwrite the headers, never pass a client's own through.
- **No `Alt-Svc` from the backend.** A cleartext connector sends none. A backend that the proxy reaches over TLS (a
  `tlsConnector`) sets `http3 { altSvc = false }`: its `Alt-Svc` would send clients to a UDP port they cannot reach. The
  proxy announces HTTP/3 itself when it speaks it to clients.
- A proxy that sends absolute-form `https://` targets on the cleartext port is answered `421` unless the connector
  trusts it with `allowMisdirectedHosts` ([Misdirected requests](server-proxies.md#misdirected-requests)).

### NATs and idle connections

A QUIC connection with no packets for the idle timeout ends (`maxIdleTimeout`, 30 s by default, the smaller of both
sides'). A NAT, a stateful firewall or the node's connection tracking can forget an idle UDP flow sooner. RFC 9000
section 10.1.2: "Though REQ-5 in [RFC4787] recommends a 2-minute timeout interval, experience shows that sending packets
every 30 seconds is necessary to prevent the majority of middleboxes from losing state for UDP flows". What happens then:

- The client sends next: its packet gets a new mapping, often a new port, and the server sees a NAT rebinding. The
  connection survives (path validation, [QUIC: Migration and paths](quic-transport.md#migration-and-paths)), unless a 4-tuple
  hashing load balancer sends the new flow to another instance ([Connection IDs and several
  instances](#connection-ids-and-several-instances)).
- The server sends next (a response the client waits for, a WebSocket message): its packets go to the forgotten mapping
  and are lost until the client sends something.

`quicConfig { keepAlive }` sends a PING often enough to keep the path warm, at least every half of the effective idle
timeout, at most 3/4 of `maxIdleTimeout`. Set it on the side that keeps a quiet connection it cares about, usually the
client: on the Ktor client `engine { http3 { quic { keepAlive = 15.seconds } } }`, on the Ktor server
`http3 { quic { keepAlive = 15.seconds } }` (`kuicksilver.http3.quic.keepAlive = 15s`; every connection of the listener then sends a PING that often, which a
server with many idle clients pays for). The Ktor client closes HTTP/3 connections that carry no request after its own
`pool { idleTimeout }` (5 minutes) whatever `keepAlive` says. TCP has the same problem with longer timers (`tcp { idleTimeout }`, 45 s,
`ktor.deployment.connectionIdleTimeoutSeconds` with `EngineMain`, closes idle HTTP/1.1 connections first).

A process that was frozen (an Android app frozen in the background or in Doze, a laptop that slept, a debugger stopped
at a breakpoint) wakes with its idle timers overdue: they count the time the device slept too (on the JVM through
`libksl`, since the JDK's clock may stand still meanwhile). Before an idle timer closes a connection, the endpoint reads what
its sockets hold, without waiting, and processes it: a packet the peer sent meanwhile keeps the connection, and only a
connection none of whose packets arrived closes (RFC 9000 section 10.1). Such a close can come up to about 100 ms after
the deadline on the accelerated socket, which ends its receive in flight with its current wait. A `DatagramIo` of your own
is not read this way. After a long freeze the peer has usually closed its side by its own idle timer, so keep-alive
still decides whether a quiet connection survives. A request of the Ktor client that finds its connection ended so goes
on a new one.

### Reply addresses

A client drops QUIC packets from an address it did not send to (RFC 9000 section 9), so every answer must leave from the
address the client used. With a wildcard host (the default, no `host`, which binds `::`; or `host = "0.0.0.0"`) the engine's accelerated UDP socket (Linux,
Android, macOS, iOS, Windows; 0.3.0) learns the destination of every datagram (`IP_PKTINFO` / `IPV6_PKTINFO`) and
sends that connection's packets, and any stateless answer to it, from that address. This covers a host with several
addresses, a secondary IP, a floating or virtual IP (keepalived) and a VIP on `lo` for IPVS direct routing or similar
direct server return. A connection keeps the server address its client first reached: packets of the same client that
later arrive at another of the server's addresses are processed, and the answers still leave from the first one (only a
client migrates, and it does so by changing its own address).

So a server address that goes away takes its connections with it. After a container was renumbered, a floating IP moved to
another host or a DNAT target changed, the system refuses to send from the old address: `datagramsDroppedSocket` rises (per
connection and in the endpoint's stats), the log says once per errno and socket "the system refused to send a datagram on the UDP
socket ...", and each connection ends by its idle timeout, after which its client connects to the address it finds then.
(macOS lets some datagrams from an address that is gone out, so there the count can stay low.) To take an address out of
service, stop accepting on it and drain its connections first.

Before 0.3.0, and still with the portable socket (`IoPreference.Portable`, the JVM without the native library, a
Kotlin/Native target without `ksl_udp`; the log says "using the portable socket" when it falls back), the kernel picks
the source from the route to the client: on such hosts the answers leave from the wrong address and QUIC never
connects while TCP works. There, bind the connector's `host` to the address clients send to (one connector per address
when there are several).

A client that sends to the host's IPv6 link-local address (`fe80::...`), from its own, gets no answer over QUIC: the accelerated socket
drops such datagrams (`EndpointStats.datagramsDroppedStateless` counts them). Give the host a global or unique local address.

### Connection IDs and several instances

A QUIC connection is identified by connection IDs, not by the 4-tuple, so it survives a client's change of address (NAT
rebinding, Wi-Fi to cellular; [QUIC: Migration and paths](quic-transport.md#migration-and-paths)). An L4 load balancer that hashes
the 4-tuple does not know this:

- While the client's address and port stay the same, all its packets reach the same instance, and everything works.
- When they change, the packets may hash to another instance. That instance has no state for the connection and
  cannot end it either: Stateless Reset tokens come from a key of the endpoint that issued the connection
  ([QUIC: Stateless reset](quic-transport.md#stateless-reset)). The connection then stalls until the client's idle timeout and
  the client reconnects. With a single instance behind the load balancer this cannot happen.
- Retry tokens and NEW_TOKEN address tokens are sealed with keys of one server process. A Retry token is valid for
  10 s and bound to the client's address and port; one that another instance issued does not open, so the attempt is
  refused with a stateless CONNECTION_CLOSE carrying INVALID_TOKEN (RFC 9000 section 8.1.3) and that connection attempt
  fails. Under per-flow routing the Initial after a Retry comes from the same 4-tuple and reaches the same instance, so
  this happens only when the flow moves within those seconds. A NEW_TOKEN token from another instance counts as no
  token ([QUIC: Admission and endpoint limits](quic-servers.md#admission-and-endpoint-limits)): the client may be asked for a
  Retry again, at the cost of a round trip.

QUIC-LB (draft-ietf-quic-load-balancers-21) lets a load balancer route by a server ID encoded in the connection ID. Since
0.3.0 the engine offers it, experimentally: `http3 { endpoint { loadBalancer = QuicLbConfig(...) } }` with the values your load balancer's
configuration agent assigned each instance and a `nonceReservation` (a durable counter, required with a key as well as in clear), and `engine.updateLoadBalancer(next)` to roll out a new configuration
([QUIC: Behind a load balancer](quic-servers.md#behind-a-load-balancer)). Without a QUIC-LB load balancer, put one instance behind
each address, or accept that a client that changes address while connected to a multi-instance pool reconnects. The engine does not offer a QUIC
preferred address (`QuicServerConfig.preferredAddress`, [QUIC: Migration and paths](quic-transport.md#migration-and-paths)) either;
that needs the QUIC API directly.

## Several servers behind one name

By default instances share nothing but the certificate, and nothing breaks: a client that reaches another instance, or the
same one after a restart, pays one full handshake. This is what to share, and in which order to change it. How packets find
their instance is [above](#connection-ids-and-several-instances).

### Session tickets

Every process makes its own ticket keys. To resume across instances, give all of them the same
`tls { sessionTickets = SessionTicketConfig(keys = …) }`:

- A key is 80 random bytes: 16 of name, 32 for AES, 32 for HMAC. The names must differ. Whoever has a key can forge and read
  tickets, so keep it in the secret store that keeps the private key.
- The arrays are zeroed when the configuration is built. Share one `SessionTicketConfig` object between connectors, or read
  the key again for each; an array used before is refused.
- A ticket resumes only under the certificate it was issued under (the same leaf, not only the same name), and on a
  connector with client certificates only with the same `clientAuth`, client CAs and CRLs. Anything else is a full handshake,
  so expect those while half of the instances have a new certificate.
- Tickets of 0.2.x resume nothing on 0.3.0.

The first key encrypts, every key decrypts, and the library does not rotate explicit keys. The configuration is read at the
start, so changing a key takes three rollouts:

1. Add the new key as the last one on every instance.
2. Make it the first one on every instance.
3. Remove the old key once `ticketLifetime` (12 hours by default) has passed since the second rollout ended.

With the new key first from the beginning, the tickets of the updated instances mean a full handshake on the others until the
rollout ends.

### 0-RTT

With shared ticket keys and `http3 { earlyData { enabled = true } }`:

- A recorded early request can run once more on every other instance that runs at the time
  ([How the server limits replays](zero-rtt.md#how-the-server-limits-replays)).
- Every instance refuses 0-RTT for the first 20 seconds after its start and goes on in 1-RTT.
- Keep the instances' clocks within a second of each other. The 10 seconds in which a recorded flight can be used are counted
  on the clock of the instance that receives it, and one whose clock is far off refuses genuine 0-RTT as well.
- Instances with other `http3 { quic { } }` limits or HTTP/3 settings refuse each other's 0-RTT and resume in 1-RTT, so a
  rollout that changes those has less 0-RTT until it ends.

### Turning HTTP/3 on or off

`Alt-Svc` speaks for the whole name. When half of the instances announce HTTP/3 and the balancer sends a QUIC packet to one
that does not listen on UDP, the attempt times out, the call goes over TCP, and the client leaves HTTP/3 alone for minutes.
So first roll out HTTP/3 with `http3 { altSvc = false }` and the UDP port open, then turn `altSvc` on in a second rollout. To
take HTTP/3 away, first set every instance to `Http3Advertising.Clear`
([Turning HTTP/3 off without a restart](#turning-http3-off-without-a-restart)), and remove the listener at least 24 hours later.

### Encrypted Client Hello

Give every instance the same ECH keys. With different ones, the client's one retry can reach an instance that rejects it
again, and the call can fail. To change the key ([Encrypted Client Hello on the
server](engine-tls.md#encrypted-client-hello-on-the-server)):

1. Add the new key with `inRetryConfigs = false` on every instance.
2. Publish the new configuration in DNS, and make the new key the one with `inRetryConfigs = true` on every instance.
3. Remove the old key when the DNS TTL of the old record has run out.

### QUIC-LB connection IDs

Every server of the pool has the same key, a server ID of its own and a `nonceReservation` store of its own. The store goes
with the server ID and key: move it when the server ID moves to another host. An empty store under a server ID and key that
were in use before repeats old connection IDs, so when a store is lost, use a new key. The old and the new process of a rolling
update may share the store: its `advance` must be one atomic step ([QUIC: Behind a load balancer](quic-servers.md#behind-a-load-balancer)).

### What is never shared

Address tokens (Retry, NEW_TOKEN) and Stateless Reset keys stay in one process. An instance therefore cannot end a connection
of another one, and clients of an instance that crashed notice it by their idle timeout.

## The host

### UDP socket buffers

A QUIC server receives everything through one UDP socket per loop. A burst that does not fit into the socket's receive
buffer is dropped by the kernel, and QUIC sees it as loss. Kuicksilver asks for large buffers itself; the OS caps what
it gets:

| Platform (socket) | What Kuicksilver asks for | What limits it |
|---|---|---|
| Linux, Android (accelerated `ksl` socket) | `SO_RCVBUF` and `SO_SNDBUF` of 7 MiB | `net.core.rmem_max` and `net.core.wmem_max`: Linux silently caps a larger request to them (`socket(7)`). The default is distribution-dependent and often about 208 KiB |
| macOS, iOS (accelerated `ksl` socket) | 7 MiB, halved until the kernel accepts it (the last try is 448 KiB; after that the OS default stays) | `kern.ipc.maxsockbuf` (on macOS 8 MiB by default, less overhead; iOS not checked) |
| Windows (accelerated `ksl` socket) | 7 MiB, once | Windows' own limits |
| JVM portable socket (when `ksl` is not used) | 8 MiB | the same OS limits |

Kuicksilver does not read the size back, does not log it, and does not use `SO_RCVBUFFORCE`. The engine has no option
for it ("UDP socket buffer sizes are not configurable yet", [HTTP/3 on the server](server.md#http3-on-the-server)).
On Linux, raise the limits so the request is granted in full (values in bytes; 8 MiB, 8 388 608, covers the 7 MiB of
the `ksl` socket and the 8 MiB of the JVM portable socket):

```sh
sysctl net.core.rmem_max net.core.wmem_max          # what the host allows now
sudo sysctl -w net.core.rmem_max=8388608 net.core.wmem_max=8388608
# keep it across reboots
printf 'net.core.rmem_max=8388608\nnet.core.wmem_max=8388608\n' | sudo tee /etc/sysctl.d/90-quic.conf
```

Signs that the buffer is too small: receive errors growing under load (`netstat -su`, "receive buffer errors", or
`RcvbufErrors` in `/proc/net/snmp`) and losses in a qlog trace that the network does not explain. These counters are
per network namespace: for a server in a container, read them inside it (or with `nsenter -t <pid> -n`).

### GSO, GRO and several loops

On Linux and Android the accelerated socket sends runs of equal-sized datagrams with one `sendmsg` and `UDP_SEGMENT`
(GSO), and receives coalesced datagrams with `UDP_GRO`. It probes both when the socket opens, and turns GSO off by itself
if the kernel or the driver refuses GSO on a send. A batched send that fails for another reason (a firewall rule, an
interface that is down for a moment) goes out datagram by datagram, and the next one uses GSO again. Darwin has neither
(one datagram per call). Windows uses USO and URO where the system grants them, with the same rule for USO. Nothing needs to be set, but older kernels lack the options: UDP GSO arrived in Linux 4.18
and UDP GRO in 5.0. The engine does not log whether they were granted; `DatagramIo.open(...).capabilities`
(`gsoMaxSegments`, `gro`) shows it for a socket you open yourself on the same host
([QUIC: Binding an endpoint and connecting](quic-connections.md#binding-an-endpoint-and-connecting)).

`http3 { endpoint { loops } }` (`kuicksilver.http3.endpoint.loops`, default 1) runs that many endpoint loops on the port. On Linux and
Android each has its own socket on `SO_REUSEPORT`, and the kernel spreads client flows over them; a connection whose
packets the kernel hashes onto another loop's socket (after a NAT rebinding) is forwarded inside the process. On macOS,
iOS and Windows the loops share one socket, whose receiver hands each datagram to the loop its connection ID names, so a
rebound client needs no forwarding at all. Either way several loops have none of the load balancer problems above, and
one connection is no faster with more loops ([QUIC: Several loops on one port](quic-servers.md#several-loops-on-one-port)).
Only a JVM that fell back to the portable socket cannot run more than one: there the start does not fail, the engine
logs "HTTP/3 is not served on port <port>: ..." and serves TCP alone (HTTP/2 and HTTP/1.1), without `Alt-Svc`
([troubleshooting](troubleshooting-platforms.md#unsupportedoperationexception-for-loops--1)).

If the accelerated socket cannot open, the JVM falls back to a portable socket without these features, with a warning
in the log; a Kotlin/Native server then serves TCP only (HTTP/2 and HTTP/1.1)
([troubleshooting: The accelerated socket is not used](troubleshooting-platforms.md#the-accelerated-socket-is-not-used)).

### MTU

QUIC starts at 1200-byte packets and raises them with DPLPMTUD. Tunnels with a small MTU (VPNs, some overlay networks)
are covered by black-hole detection ([QUIC: Path MTU](quic-transport.md#path-mtu),
[troubleshooting](troubleshooting-connections.md#transfers-stall-over-a-vpn-or-tunnel-mtu-black-hole)).

## Certificates

- One identity serves both sides: the same chain and key over TCP and over QUIC. The certificate must cover the host
  name clients use for the origin. The alternative in `Alt-Svc` has no host of its own, so the name is the same.
- **certbot.** Its `fullchain.pem` and `privkey.pem` go into `tls { pemFiles(…) }` as they are, but `privkey.pem` is
  readable by root only. Give the server's user read access (a group with read access to `/etc/letsencrypt/live` and
  `/etc/letsencrypt/archive`, or an ACL), or copy the files where it can read them from a certbot deploy hook;
  `tls { reloadInterval }` picks up each renewal.
- A `tlsConnector` with an `sniSelector` picks each name's identity on TCP and QUIC alike, so the `Alt-Svc` of a name's
  TCP responses leads to a QUIC handshake that presents that name's certificate ([Certificate per name](engine-tls.md#certificate-per-name-sni)).
- Renewed certificates can be put in place without a restart: a `TlsIdentity.Reloadable` and `reload(...)`, or `tls { pemFiles(chain, key); reloadInterval = 1.hours }`
  in code, or with `EngineMain` the key `kuicksilver.tls.reloadInterval` that watches the PEM files of `kuicksilver.tls.certificateChain` and
  `kuicksilver.tls.privateKey` ([Certificate rotation](engine-tls.md#certificate-rotation),
  [TLS: Rotating the server certificate](tls.md#rotating-the-server-certificate)). Handshakes whose ClientHello arrives
  after the reload, on TCP and QUIC, take the new certificate; open connections keep theirs.
- The CA bundle that verifies client certificates (mTLS) rotates the same way: a `TrustConfig.ReloadableCa` as
  `tls { clientTrust }` and `reload(...)`, `tls { clientCaFile(path) }` with `reloadInterval`, or with `EngineMain` the keys `kuicksilver.tls.clientAuth` and
  `kuicksilver.tls.clientCa`, whose file `kuicksilver.tls.reloadInterval` also watches ([TLS: Rotating the client
  CA](tls.md#rotating-the-client-ca)). Once the reload returns no handshake accepts a client certificate that only a
  dropped CA vouches for (one in progress is checked again when it completes), a session ticket does not get such a client
  back in, and connections it already holds go on until they close.

## Turning HTTP/3 off without a restart

On the server, `engine.http3Advertising` (experimental) is read per response and per new QUIC client
([Turning HTTP/3 off on the server](server.md#turning-http3-off-on-the-server)):

| Value | Use it when |
|---|---|
| `On` | normal operation |
| `Clear` | HTTP/3 should stop being offered, but connections that use it may finish in their own time |
| `Drain` | HTTP/3 must go now: GOAWAY to live connections, new QUIC clients refused with CONNECTION_REFUSED (within the stateless rate limit; beyond it they time out), so they fall back at once; a Kuicksilver client does not mark the alternative broken for the refusal and is back on HTTP/3 as soon as the server announces it again |

The UDP socket stays bound in every mode. To block UDP for good, use the firewall, after at least 24 hours (`ma=86400`)
in `Drain` or `Clear`, so that returning clients have dropped the cached alternative first; clients that do not come
back within that time have let it expire. The value is per engine and starts at `On`. Behind a load balancer,
set it on every instance.

On the client, an application can switch HTTP/3 off from its remote configuration with `http3 { allowed }` and take
open connections out of use with `client.closeHttp3Connections()`
([Turning HTTP/3 off remotely](client-http3.md#turning-http3-off-remotely)).

## Security limits

The HTTP/3 listener runs the QUIC endpoint's protections ([QUIC: Admission and endpoint limits](quic-servers.md#admission-and-endpoint-limits),
[threat model 3.1](https://github.com/kuicksilver/kuicksilver/blob/918da4e6ba55e92403ca5877b604d50af4ba33a3/docs/spec/threat-model.md#31-amplification) and [3.2](https://github.com/kuicksilver/kuicksilver/blob/918da4e6ba55e92403ca5877b604d50af4ba33a3/docs/spec/threat-model.md#32-resource-exhaustion)):

- **Amplification.** Before a client's address is validated, the server sends at most three times what it received
  (RFC 9000 section 8.1).
- **Retry.** `http3 { endpoint { admission } }` (a `ConnectionAdmission`) decides per new client. The default asks unvalidated clients for a
  Retry under handshake load; `ConnectionAdmission.AlwaysRetry` always does. Clients that bring a valid address token skip
  it.
- **Hard limits.** `http3 { endpoint { maxConnections } }` 10 000, `maxConnectionsPerIp` 256 and `acceptQueue` 128 per
  listener ([QUIC connection limits](#quic-connection-limits)), and stateless answers (Retry, refusals, Version Negotiation; Stateless Reset apart, under the same limits) rate-limited to 8 per second per
  address and 1000 in total (`http3 { endpoint { expert { statelessPerAddressPerSecond, statelessTotalPerSecond } } }`,
  experimental). A client beyond a hard limit is refused at once with CONNECTION_REFUSED; past the rate limits it gets no
  answer and sees a handshake timeout. This is why a source NAT in front
  of the server matters ([Kubernetes](#kubernetes)): every client behind it shares both per-address limits.
- **TCP connection limits.** `tcp { maxConnections }` (10 000 per connector: at the limit the connector stops accepting and
  the OS backlog holds new clients; keep it below `ulimit -n`) and `tcp { maxConnectionsPerIp }` (off by default: behind a
  proxy, load balancer, SNAT or NAT every client shares one address; enable it, e.g. 256, only when the server faces
  clients directly; one more from that address is reset at accept, which a proxy reports as 502/503), HTTP/1.1 and
  HTTP/2 alike ([Connection limits](server.md#connection-limits)).
- **Transport and HTTP/3 settings.** `http3 { quic { } }` (idle timeout, windows, congestion control), `http3 { settings { } }`,
  `http2 { settings { } }`, and `requestHeaderTimeout` (every protocol) and `tcp { idleTimeout }` against slow clients
  ([Server](server.md)).

### QUIC connection limits

Three options of `http3 { endpoint { } }` (stable since 0.3.0) set the QUIC endpoint limits of every HTTP/3 listener.
Each bounds the listener as a whole, over all its `loops`, whatever loop a connection lands on
([configuration](configuration-ktor.md#ktor-server); with `EngineMain` the keys `kuicksilver.http3.endpoint.maxConnections`,
`kuicksilver.http3.endpoint.maxConnectionsPerIp`, `off` for no limit, and `kuicksilver.http3.endpoint.acceptQueue`):

| Option | Default | Over the limit |
|---|---|---|
| `maxConnections` | 10 000 | a new client is refused with CONNECTION_REFUSED; counted in `connectionsRefusedLimits` |
| `maxConnectionsPerIp` | 256 (`null` is off) | the same, per client IP address (ports ignored) |
| `acceptQueue` | 128 | handshaken connections the accept loop has not taken yet; a new client is refused with CONNECTION_REFUSED (`connectionsRefusedAcceptQueue`) |

The last quarter of the places of `maxConnections` and of `maxConnectionsPerIp` (at least one, at most 256) goes only to clients
whose address is proven: a client without a token gets a Retry first (one more round trip), whatever the admission policy
says. An Initial's source address proves nothing, so handshakes in flight alone never fill either limit.

The per-address limit counts the address the server sees. Raise it (up to `maxConnections`) or set it to `null` (`kuicksilver.http3.endpoint.maxConnectionsPerIp = off`)
when many clients reach the server from one address:

- a NAT or carrier-grade NAT in front of many users (an office, a campus, a mobile network);
- Kubernetes `kube-proxy` with `externalTrafficPolicy: Cluster`, which may source-NAT packets to a node's address
  ([Kubernetes](#kubernetes)); with `Local` the client's address is kept and the default fits;
- a UDP load balancer or proxy that sends from its own address (nginx `stream` by default,
  [What can sit in front of the server](#what-can-sit-in-front-of-the-server)). The engine reads no PROXY protocol header on UDP, so such a proxy cannot
  pass the client's address on.

A client over either limit is refused at once with CONNECTION_REFUSED (RFC 9000 section 5.2.2), as for a full accept
queue; a Kuicksilver client then falls back to TCP and tries HTTP/3 again later. The refusals count toward the stateless
answer limit: past it a client gets no answer and fails at its handshake timeout. The first refusal by the per-address limit, and then at most one every 5 minutes per endpoint,
logs a warning: "QUIC per-IP limit (256) reached for <address>; behind NAT or kube-proxy set http3 { endpoint {
maxConnectionsPerIp = null } }". Keep `maxConnections` as the overall bound, and keep the limit where
the server sees real client addresses: it is what stops one address from taking every connection slot. It is on by default, unlike
`tcp { maxConnectionsPerIp }`, because QUIC Initials come from unvalidated addresses and cost more state, and a proxy in
front of QUIC is rare. The stateless
answer limit (8 per second per address) still applies to everyone behind a shared address.

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
// identity: your certificate, io.kuicksilver.tls.TlsIdentity.fromPem(chainPem, keyPem.toCharArray())
val server = embeddedServer(Kuicksilver, configure = {
    tlsConnector {
        tls { this.identity = identity }
        port = 443
    }
    // behind kube-proxy (externalTrafficPolicy: Cluster): clients share node addresses
    http3 { endpoint { maxConnectionsPerIp = 4_096 } }
}) {
    routing { get("/") { call.respondText("ok") } }
}
server.start(wait = false)
// for a metrics gauge: clients refused by maxConnections or maxConnectionsPerIp since the start
val refusedByLimits = server.engine.http3Stats.sumOf { it.connectionsRefusedLimits }
```

With `EngineMain` the same limit is a key of `application.conf` ([HOCON keys](configuration-ktor.md#hocon-keys)), where
`off` turns it off and `0` is refused ("use off instead of 0"):

```hocon
kuicksilver.http3.endpoint {
    maxConnectionsPerIp = off      # or a number, e.g. 4096, behind kube-proxy (externalTrafficPolicy: Cluster)
}
```

## Observability

- The application's log (`environment.log`) gets the engine's own messages, such as "HTTP/3 is not served on port ...",
  and the QUIC endpoints' diagnostics, such as the fallback to the portable socket, unless `observability { logger }`
  names another logger (since 0.3.0), which then takes all of them; `observability { logger = KuicksilverLogger.stderr(LogLevel.Debug) }` adds
  each QUIC connection's lifecycle.
- `observability { eventListener }` (`KuicksilverServerEventListener`, experimental) hears connections per protocol (`connectionOpened` with
  `HTTP/3.0`), failed TLS handshakes and requests, which you can count; `observability { connectionListener }` hears every QUIC connection with its close reason.
- `observability { qlog = AsyncQlogSink(DirectoryQlogSink(dir), sampleEvery = 100) }` writes a trace per sampled connection, for
  [qvis](https://qvis.quictools.info/).

- `engine.http3Stats` (*experimental*, 0.3.0) returns the QUIC endpoint counters (`EndpointStats`) of every HTTP/3
  listener, one per connector serving HTTP/3; each read is a fresh snapshot, safe from any thread, for a metrics gauge.
  `datagramsReceived` answers "does any QUIC arrive at all?"; `connectionsRefusedLimits` growing means clients hit
  `maxConnections` or `maxConnectionsPerIp` ([QUIC connection limits](#quic-connection-limits)),
  `connectionsRefusedAcceptQueue` the accept queue, `connectionsRefusedAdmission` the admission policy.

See [Observability](observability.md) for a sample of the listeners. A debug log or a packet
capture answers the same question without code.

## Checking a deployment

From a machine outside your network:

```sh
# 1. TCP side: the Alt-Svc header (h3 with the public port; "clear" under Clear or Drain)
curl -sI https://example.com/ | grep -i '^alt-svc'

# 2. UDP side: HTTP/3 only, no fallback (needs a curl built with HTTP/3: `curl -V` lists HTTP3)
curl --http3-only -sI https://example.com/

# 3. On the server: does UDP arrive at all?
sudo tcpdump -ni any udp port 443
```

`curl --http3-only` tries QUIC on the URL's port. When `Alt-Svc` advertises another port, test that one
(`https://example.com:<advertised port>/`). Run `tcpdump` on the port the engine bound; for a container, inside its
network namespace (`nsenter -t <pid> -n tcpdump ...`) or on the host's published port.

`curl --http3-only` fails when QUIC does not get through, so it tells a blocked UDP path apart from a client that just
chose TCP ([curl: HTTP/3](https://curl.se/docs/http3.html)). The repository runs this block as it stands against the
engine in a container (`tools/check/deployment-guide.sh`), so the commands stay current.

From a Kuicksilver client, every response says how it was served and, if not over HTTP/3, why:
`response.kuicksilverDiagnostics?.fallback`. With `engine { observability { logger = KuicksilverLogger.platform(LogLevel.Info) } }`
the engine also logs one line per call that HTTP/3 could have served and did not (a lost race, a fallback, a broken
alternative, a proxy), and one line per origin whose responses advertise no HTTP/3
([Why did this request not use HTTP/3?](observability.md#why-did-this-request-not-use-http3)). So: `<origin>: no usable HTTP/3
alternative, using HTTP/2.0` is a server that sends no `Alt-Svc` (check it with the curl lines above); a line
with `fallback=HandshakeTimeout` or `marked broken` is a server that announces HTTP/3 that the client cannot reach. In `Auto` mode the first call to an origin goes over TCP, HTTP/2 or HTTP/1.1 (`NoAlternative`) unless a
`FileAltSvcStore` remembers the alternative from an earlier run.

## Troubleshooting checklist

| Symptom | Check |
|---|---|
| No `Alt-Svc` in responses | the server log ("HTTP/3 is not served ...": the UDP bind, no QUIC server on the platform, `http3 { endpoint { loops } }` above 1 without the accelerated socket); `http3 { enabled }` and `altSvc` on; a proxy in front that strips the header ([troubleshooting](troubleshooting-reference.md#the-server-serves-http11-or-http2-but-no-http3)) |
| `Alt-Svc: clear` | `engine.http3Advertising` is `Clear` or `Drain` |
| `Alt-Svc` names the wrong port | a port mapping or load balancer with another number: map the same number or send your own header ([Ports and Alt-Svc](#ports-and-alt-svc)) |
| `curl --http3-only` times out, `tcpdump` shows nothing | UDP is blocked before the server: firewall, security group, `-p .../udp` missing, the Service has no UDP port, the load balancer has no UDP listener |
| `tcpdump` shows Initials, no answer | the host firewall drops them; the stateless rate limit or the admission policy drops them (all clients behind one NAT address: `engine.http3Stats` shows `connectionsRefusedLimits` and `statelessRateLimited` growing, [QUIC connection limits](#quic-connection-limits)); answers leave from another source address ([reply addresses](#reply-addresses)) |
| `curl --http3-only` fails with a TLS error | the certificate does not cover the name; with an `sniSelector`, a name it answers `null` for (`unrecognized_name`, CRYPTO_ERROR 0x170) |
| Client `fallback = HandshakeTimeout`, then `BrokenAlternative` | UDP blocked on the client's network or in front of the server |
| Client `fallback = Refused` | the server is in `Drain`, stopping, or its accept queue is full (`h3Failure` code 0x2, CONNECTION_REFUSED: transient, the next call tries HTTP/3 again), or could not open its Retry token (0xb, INVALID_TOKEN: transient too); another code: the server's QUIC listener |
| Client `fallback = TlsFailure` | the certificate on the UDP side, its `h3` ALPN |
| Client `fallback = NoAlternative` on every call | the client never saw `Alt-Svc` (a proxy strips it), or the alternative's port is unprivileged for a privileged origin |
| Connections drop when clients change networks | an L4 load balancer with several instances ([Connection IDs](#connection-ids-and-several-instances)) |
| Throughput low, loss under load | UDP buffer limits ([UDP socket buffers](#udp-socket-buffers)), GSO missing on an old kernel |

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
