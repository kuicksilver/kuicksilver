// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.ktor.client.dns.DnsAnswer
import io.kuicksilver.ktor.client.dns.DnsException
import io.kuicksilver.ktor.client.dns.DnsMessage
import io.kuicksilver.ktor.client.dns.SvcbMalformedException
import io.kuicksilver.ktor.client.dns.SvcbRecord
import io.kuicksilver.ktor.network.isLocalhostName
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlin.time.Duration

/**
 * Where the client engine looks up HTTPS resource records (RFC 9460) for an origin in [Http3Discovery.Auto]
 * ([ClientNetworkConfig.httpsRecords]; docs/guide/client-http3.md, "HTTPS records"). A record that names `h3` in its `alpn` lets the
 * first request to the origin race HTTP/3 against TCP at once, without waiting for an `Alt-Svc` header. The engine is an
 * SVCB-optional client (RFC 9460 section 3): a lookup that fails or answers late leaves the request on the path it would
 * have taken without records.
 */
@ExperimentalKuicksilverApi
public sealed interface HttpsRecordSource {
    /** No lookups (the default): HTTP/3 is learned from `Alt-Svc` only, as before 0.3.0. */
    public data object Off : HttpsRecordSource

    /**
     * The operating system's resolver, so the lookups follow the system's DNS settings (Private DNS on Android, the
     * scoped resolvers of macOS and iOS). Android asks `DnsResolver.rawQuery` from API 29; below API 29 the system resolver
     * cannot be asked for HTTPS records, so nothing is looked up and requests behave as with [Off].
     */
    public data object System : HttpsRecordSource

    /**
     * The operating system's resolver, as [System], whose answers are cryptographically protected whenever [isProtected][HttpsRecordSource.ProtectedSystem.isProtected]
     * says so: then a failed lookup abandons the request (RFC 9460 section 3.1), as with `Exchange(secure = true)`.
     * Called once per request, on the call's coroutine; it must be quick, and one that throws counts as false. On Android
     * `HttpsRecordSource.followingPrivateDns(connectivity)` builds one that reports Android's strict Private DNS (DNS over
     * TLS with a configured server); below API 29, where [System] looks nothing up, there is nothing to protect either: the
     * check is not called and no request is abandoned. On Apple platforms, Linux and Windows no public API tells whether the system's DNS is
     * encrypted: give a check of your own (an MDM profile you deploy, say) or use [System].
     */
    public class ProtectedSystem(
        /** Whether the system resolver's answers are cryptographically protected now. */
        public val isProtected: () -> Boolean,
    ) : HttpsRecordSource

    /**
     * Lookups through [exchange][HttpsRecordSource.Exchange.exchange]: it gets a DNS query in wire format (RFC 1035 section 4.1, ID 0 and RD set, as RFC 8484
     * section 4.1 asks for DNS over HTTPS) and returns the response in wire format, for example the body of a POST to a
     * DoH server with `Content-Type: application/dns-message`. The engine has no DoH client of its own. An exchange that
     * throws, or returns something that is not the response to the query, counts as a failed lookup; so does a response
     * over 65535 bytes (RFC 8484 section 6: "This media type restricts the maximum size of the DNS message to 65535
     * bytes").
     *
     * The engine checks that the response answers the question it asked, but not its ID: every query has ID 0, so the
     * exchange must tie a response to its query itself, which is what the ID is for: it "can be used by the requester to
     * match up replies to outstanding queries" (RFC 1035 section 4.1.1). DNS over HTTPS does (the response is the one to its HTTP
     * request), and so does DNS over TLS that matches responses to queries. An exchange over plain UDP or TCP must not
     * send ID 0 as is: it sets a random ID of its own in the query (bytes 0 and 1), accepts only a response with that
     * ID from the server it asked, and may hand it back with either ID; otherwise an off-path attacker who guesses the
     * question can forge the answer.
     */
    public class Exchange(
        /**
         * Whether the exchange's answers are cryptographically protected (DNS over HTTPS or TLS, or DNSSEC-validated): their
         * integrity, RFC 9460 section 3.1, not who sees the queries ([private][HttpsRecordSource.Exchange.private]). Then a resolution that fails (an error answer such as SERVFAIL, a transport error, a timeout) abandons the request
         * instead of going on without records, as RFC 9460 section 3.1 asks, so an active attacker who drops the answers
         * cannot downgrade the connection; the request also waits for the answer (up to the connect timeout, 30 s at most)
         * instead of `network { httpsRecordWait }`. False (the default) treats failures as "no records".
         */
        public val secure: Boolean = false,
        /**
         * Whether the queries are private: they reach a resolver the application trusts with the names it connects to
         * without crossing the local network in clear (DNS over HTTPS or TLS to such a resolver). Only such an exchange is
         * asked for HTTPS records while a proxy is in use (RFC 9460 section 3.2: a separate SVCB resolution "with
         * appropriate privacy properties", or none at all, MUST); the endpoints then go to the proxy by their TargetName and
         * port. DNSSEC over plain UDP or TCP is never private, however validated ([secure][HttpsRecordSource.Exchange.secure]). False (the default): no
         * HTTPS records through a proxy.
         */
        public val private: Boolean = false,
        /** Sends one DNS query and returns its response. */
        public val exchange: suspend (query: ByteArray) -> ByteArray,
    ) : HttpsRecordSource

    /** Builders of sources; on Android also `followingPrivateDns`. */
    public companion object
}

/** Tests: lookups answered by [fn] (null for a failed lookup, empty for none). */
@OptIn(ExperimentalKuicksilverApi::class)
internal class HttpsRecordsForTest(
    /** Its answers count as cryptographically protected, as `Exchange(secure = true)`'s. */
    val secure: Boolean = false,
    /** Its queries count as private, as `Exchange(private = true)`'s: asked through a proxy too. */
    val private: Boolean = false,
    val fn: suspend (name: String) -> List<SvcbRecord>?,
) : HttpsRecordSource

/**
 * The HTTPS records of [name] from the system resolver within [timeout]: empty when there are none (NXDOMAIN, NODATA),
 * null when the lookup failed or this platform cannot ask for them.
 */
internal expect suspend fun platformHttpsQuery(
    name: String,
    timeout: Duration,
): DnsAnswer?

/**
 * Whether this platform has a way to ask the system resolver for HTTPS records at all: false only on Android below API 29.
 * Without one there is no lookup, which is not a lookup that failed ([lookup]).
 */
internal expect val platformAsksHttpsRecords: Boolean

/**
 * Whether this source's queries are private (RFC 9460 section 3.2, "appropriate privacy properties"): only then are HTTPS
 * records asked for while a proxy is in use. Only an [HttpsRecordSource.Exchange] that says so: the system resolver, even
 * [HttpsRecordSource.ProtectedSystem]'s encrypted one, gets the names outside the proxy.
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal fun HttpsRecordSource.isPrivate(): Boolean =
    when (this) {
        is HttpsRecordSource.Exchange -> private
        is HttpsRecordsForTest -> private
        else -> false
    }

/** Whether this source's answers are cryptographically protected now (RFC 9460 section 3.1); read once per request. */
@OptIn(ExperimentalKuicksilverApi::class)
internal fun HttpsRecordSource.isSecure(): Boolean =
    when (this) {
        is HttpsRecordSource.Exchange -> {
            secure
        }

        is HttpsRecordsForTest -> {
            secure
        }

        is HttpsRecordSource.ProtectedSystem -> {
            try {
                isProtected()
            } catch (_: Exception) {
                false // a CancellationException too: it is the check's own, which does not run in the request's coroutine
            }
        }

        else -> {
            false
        }
    }

/**
 * The lookup function of this source, or null when there is none: null from the function is a failed lookup.
 *
 * There is none for [HttpsRecordSource.Off], nor for the system's resolver where the platform cannot ask it for HTTPS
 * records ([systemAsks]). RFC 9460 section 3.1 has a client with protected DNS abandon a service whose "SVCB resolution
 * fails due to an authentication error, SERVFAIL response, transport error, or timeout"; a query nobody can make is none of
 * these, and counted as one it would abandon every request of [HttpsRecordSource.ProtectedSystem].
 *
 * A localhost name (`localhost`, a name under it, `_8443._https.localhost`) is answered "no records" here and never sent
 * to the system's resolver or the exchange. RFC 6761 section 6.3: name resolution APIs and libraries "SHOULD always
 * return the IP loopback address for address queries and negative responses for all other query types", and "SHOULD NOT
 * send queries for localhost names to their configured caching DNS server(s)"; the engine's address lookups do the same
 * (`resolveFamily`).
 */
@OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)
internal fun HttpsRecordSource.lookup(
    timeout: Duration,
    systemAsks: Boolean = platformAsksHttpsRecords,
): (suspend (String) -> DnsAnswer?)? =
    when (this) {
        HttpsRecordSource.Off -> {
            null
        }

        HttpsRecordSource.System, is HttpsRecordSource.ProtectedSystem -> {
            if (systemAsks) {
                { name -> if (isLocalhostName(name)) DnsAnswer(emptyList()) else platformHttpsQuery(name, timeout) }
            } else {
                null
            }
        }

        is HttpsRecordSource.Exchange -> {
            { name ->
                if (isLocalhostName(name)) {
                    DnsAnswer(emptyList())
                } else {
                    try {
                        val response = exchange(DnsMessage.query(name))
                        // the read checks the coroutine: the lookup's timeout stops it, however long the answer
                        val context = currentCoroutineContext()
                        DnsMessage.read(response, name) { context.ensureActive() }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: SvcbMalformedException) {
                        DnsAnswer(emptyList()) // RFC 9460 section 2.2: the RRset is rejected, the connection goes on without SVCB
                    } catch (_: DnsException) {
                        null
                    } catch (_: Exception) {
                        null // the application's exchange failed: a failed lookup, as a resolver error would be
                    }
                }
            }
        }

        is HttpsRecordsForTest -> {
            { name -> fn(name)?.let { DnsAnswer(it) } }
        }
    }
