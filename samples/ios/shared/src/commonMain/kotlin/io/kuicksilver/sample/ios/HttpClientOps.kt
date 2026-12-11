// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.sample.ios

import io.ktor.client.HttpClient
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.bodyAsChannel
import io.ktor.utils.io.readAvailable
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.ktor.client.FileAltSvcStore
import io.kuicksilver.ktor.client.Http3ConnectionMigration
import io.kuicksilver.ktor.client.Http3Discovery
import io.kuicksilver.ktor.client.Kuicksilver
import io.kuicksilver.ktor.client.QuicConnectionSnapshot
import io.kuicksilver.ktor.client.followDefaultNetwork
import io.kuicksilver.ktor.client.kuicksilverDiagnostics
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TofuStore
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.files.Path
import platform.Foundation.NSCachesDirectory
import platform.Foundation.NSSearchPathForDirectoriesInDomains
import platform.Foundation.NSUserDomainMask
import kotlin.time.DurationUnit
import kotlin.time.TimeSource

/**
 * How an app makes HTTP requests: one `HttpClient(Kuicksilver)` for the whole process (one per trust setting here,
 * since the sample lets the user switch it), kept for the app's life and closed with it. Unlike the raw
 * `Http3Endpoint` GET in ClientOps.kt, it pools connections and TLS sessions, remembers which origins speak HTTP/3
 * (Alt-Svc, kept in Caches across launches), falls back to TCP when UDP is blocked (`Preferred`), follows the default
 * network, and after a suspension that cost the app its sockets binds a new one by itself (docs/guide/ios.md, "App
 * lifecycle").
 */
internal class HttpClients(
    private val tofu: TofuStore,
) {
    private val lock = Mutex()
    private val clients = HashMap<TrustMode, HttpClient>()

    suspend fun get(mode: TrustMode): HttpClient = lock.withLock { clients.getOrPut(mode) { build(mode) } }

    fun close() {
        clients.values.forEach { it.close() }
        clients.clear()
    }

    private fun build(mode: TrustMode): HttpClient =
        HttpClient(Kuicksilver) {
            engine {
                http3 {
                    discovery = Http3Discovery.Preferred // HTTP/3 first, TCP when it fails (the in-app server is UDP only)
                    altSvcStore = FileAltSvcStore(Path(cachesDirectory(), "altsvc-${mode.name.lowercase()}.tsv"))
                    migration = Http3ConnectionMigration.followDefaultNetwork() // Wi-Fi <-> cellular without a reset
                }
                tls {
                    trust =
                        when (mode) {
                            TrustMode.PLATFORM -> TrustConfig.Platform
                            TrustMode.SAMPLE_CA -> TrustConfig.AnchoredCa(Certificate.parsePem(SampleCerts.caPem))
                            TrustMode.TOFU -> TrustConfig.Tofu(tofu)
                        }
                }
            }
        }
}

/** The app's Caches directory (the system may purge it: the Alt-Svc memory is a cache, nothing is lost but a hint). */
internal fun cachesDirectory(): String = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, true).first() as String

/** A GET through [client]: the same [HttpResult] as the raw [http3Get], with the protocol that served it. */
internal suspend fun clientGet(
    client: HttpClient,
    url: String,
): HttpResult {
    val start = TimeSource.Monotonic.markNow()
    return client.prepareGet(url).execute { response ->
        val preview = ByteArray(4096)
        var kept = 0
        var total = 0L
        val buf = ByteArray(16 * 1024)
        val body = response.bodyAsChannel()
        while (true) {
            val n = body.readAvailable(buf, 0, buf.size)
            if (n <= 0) break
            val take = minOf(n, preview.size - kept)
            buf.copyInto(preview, kept, 0, take)
            kept += take
            total += n
        }
        val connection = response.kuicksilverDiagnostics?.connection
        HttpResult(
            status = response.status.value,
            remote = connection?.remoteAddress.show(),
            headers = response.headers.entries().joinToString("\n") { (k, v) -> "$k: ${v.joinToString(", ")}" },
            bodyBytes = total,
            bodyPreview = preview.decodeToString(0, kept),
            elapsedMs = start.elapsedNow().inWholeMilliseconds,
            smoothedRttMs = (connection as? QuicConnectionSnapshot)?.smoothedRtt?.toDouble(DurationUnit.MILLISECONDS) ?: Double.NaN,
            servedBy = response.version.toString(),
        )
    }
}
