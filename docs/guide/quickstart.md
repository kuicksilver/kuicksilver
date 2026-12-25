<!--
Copyright 2026 The Kuicksilver Authors
SPDX-License-Identifier: Apache-2.0
-->

# Quickstart

Run an HTTP/3 server and a client on your machine, and see the client move from HTTP/2 to HTTP/3 by itself.

You need JVM 17 or newer, Kotlin 2.3 or newer and the OpenSSL 3 command line. Kuicksilver 0.x is experimental: do not use
it in production yet ([stability](../stability.md)).

## 1. Add the dependencies

In a Kotlin/JVM project built with Gradle:

<!-- guide-sync: not compiled (a Gradle build script) -->
```kotlin
// build.gradle.kts
plugins {
    kotlin("jvm") version "2.4.20"
    application // the "run" task
}
repositories { mavenCentral() }
dependencies {
    implementation(platform("io.kuicksilver:kuicksilver-bom:0.3.0-rc1"))
    implementation(platform("io.ktor:ktor-bom:3.6.3")) // Kuicksilver needs Ktor 3.6.x
    implementation("io.kuicksilver:kuicksilver-ktor-server")
    implementation("io.kuicksilver:kuicksilver-ktor-client")
    implementation("io.ktor:ktor-server-core")
    runtimeOnly("org.slf4j:slf4j-simple:2.0.17") // prints the server's log
}
// ./gradlew run starts the server, ./gradlew run -Pmain=ClientKt the client
application { mainClass.set(providers.gradleProperty("main").orElse("ServerKt")) }
```

For Android, iOS and Kotlin/Native, see [Install](../install.md#gradle).

## 2. Make a test certificate

<a id="2-a-server"></a>
HTTP/3 always runs over TLS. In the project's directory, make a certificate authority of your own and a certificate for
`localhost`:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -keyout ca.key -out ca.pem -subj "/CN=Local test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout privkey.pem -out server.csr -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1" \
  -addext "extendedKeyUsage=serverAuth"
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -days 30 \
  -copy_extensions copy -out fullchain.pem
```

On macOS, use Homebrew's `openssl`: the system's is LibreSSL, which cannot run the last command.

## 3. Run the server

```kotlin
// src/main/kotlin/Server.kt
// guide:quickstart:server-imports
import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.httpVersion
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.ktor.server.Kuicksilver

// guide:quickstart:server
fun main() {
    embeddedServer(Kuicksilver, configure = {
        tls { pemFiles("fullchain.pem", "privkey.pem") }
        tlsConnector { port = 8443 } // TCP: HTTP/2 and HTTP/1.1, UDP: HTTP/3
    }) {
        routing {
            get("/") { call.respondText("Hello over ${call.request.httpVersion}\n") }
        }
    }.start(wait = true)
}
```

Start it in the project's directory, where the certificate is:

```sh
./gradlew run
```

It runs until you press Ctrl+C. Ask it from another terminal, in the same directory:

```sh
curl --cacert ca.pem https://localhost:8443/
curl --cacert ca.pem --http3-only https://localhost:8443/
```

```text
Hello over HTTP/2
Hello over HTTP/3
```

The second command needs a curl built with HTTP/3 (`curl --version` lists `HTTP3`). Without one, skip it: the client
below speaks HTTP/3 itself.

## 4. Run the client

<a id="3-a-client"></a>
With the server still running, add the client:

```kotlin
// src/main/kotlin/Client.kt
// guide:quickstart:client-imports
import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.kuicksilver.ktor.client.Kuicksilver
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.delay
import kotlin.time.Duration.Companion.seconds

// guide:quickstart:client
suspend fun main() {
    val client = HttpClient(Kuicksilver) {
        engine { tls { trust = TrustConfig.fromPemFile("ca.pem") } }
    }
    repeat(3) {
        println(client.get("https://localhost:8443/").version)
        delay(1.seconds)
    }
    client.close()
}
```

Run it in the second terminal:

```sh
./gradlew -q run -Pmain=ClientKt
```

```text
HTTP/2.0
HTTP/2.0
HTTP/3.0
```

The first response announces HTTP/3 in its `Alt-Svc` header. The client then opens an HTTP/3 connection and moves to it
once it is up, usually by the third request.

## If it did not work

- The client prints only `HTTP/2.0`: UDP does not get through, or the server does not announce HTTP/3. See
  [The Ktor client never uses HTTP/3](troubleshooting.md#the-ktor-client-never-uses-http3-or-stops-using-it).
- The server stops with "expected exactly one PKCS#8 PRIVATE KEY block": the key has another format. See
  [The server's private key is refused](troubleshooting.md#the-servers-private-key-is-refused).
- In your own app, calls never use HTTP/3 and nothing is logged: `HttpClient()` without `Kuicksilver` picked another
  engine. See [`HttpClient()` uses another engine](troubleshooting.md#httpclient-uses-another-engine).

## Next steps

- [Android](android.md): permissions, trust and code shrinking.
- [iOS](ios.md): the shared framework, and whether you need Kuicksilver there at all.
- [A server on a real host](deployment.md): port 443 on TCP and UDP, certbot, containers and load balancers.
- [The options most applications set](configuration.md#first-screen), with their defaults.
