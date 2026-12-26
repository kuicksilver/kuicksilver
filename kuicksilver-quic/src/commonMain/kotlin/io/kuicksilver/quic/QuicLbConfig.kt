// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.tls.LoadBalancerKey

/**
 * A QUIC-LB configuration (draft-ietf-quic-load-balancers-21, experimental: the draft is not an RFC yet and may change): the
 * server connection IDs this endpoint issues carry [serverId][QuicLbConfig.serverId], so a QUIC-LB load balancer in front of a pool of servers routes
 * every packet of a connection to the server that holds it, also after the client's address changed (docs/guide/quic.md,
 * "Behind a load balancer").
 *
 * A connection ID is `first octet || server ID || nonce`, [connectionIdLength] = 1 + server ID + [nonceLength][QuicLbConfig.nonceLength] bytes, which
 * must equal `QuicEndpointConfig.connectionIdLength`. The first octet holds [configId][QuicLbConfig.configId] in its three high bits and the length
 * of the rest in its five low bits (draft section 3: config rotation, length self-description). With a [key][QuicLbConfig.key] the server ID
 * and nonce are encrypted with AES-128 (one pass when they are 16 bytes together, else a four-pass Feistel network, draft
 * section 5.4), so only the load balancer can read the server ID; without one they travel in clear and anyone can tell which
 * server a connection is on.
 *
 * The configuration agent of the pool assigns [configId][QuicLbConfig.configId], [serverId][QuicLbConfig.serverId], [nonceLength][QuicLbConfig.nonceLength] and the key; the load balancers must have
 * the same values before the servers issue connection IDs with them (draft section 3.1).
 *
 * @param configId The config rotation codepoint, 0..6 (7 marks unroutable connection IDs and is never a configuration).
 * @param serverId This server's ID, 1..15 bytes; copied.
 * @param nonceLength Nonce bytes, at least 4; `serverId` and the nonce are at most 19 bytes together.
 * @param key The AES-128 key, made with `QuicCrypto.newLoadBalancerKey(bytes)` (which wipes `bytes`; the key material then
 * lives in the native layer only), or null for plaintext connection IDs. The caller owns it; an endpoint takes its own copy
 * when it is given this configuration (at build or [QuicEndpoint.updateLoadBalancer]), so the caller may close it after
 * that. Draft section 9.6: "the server MUST NOT reuse a nonce until it switches to a configuration with new keys". Within
 * a process no nonce of a key and nonce length (in clear: of a nonce length) is ever used twice, whatever the endpoints
 * and server IDs that share them. Across processes that holds through [nonceReservation][QuicLbConfig.nonceReservation],
 * which every configuration must have, with a key or in clear: IllegalArgumentException otherwise.
 * @param nonceReservation Where the nonce counter of this key and nonce length (in clear: of this nonce length, with a
 * stored permutation secret) survives a restart; see [QuicLbNonceReservation]. Required: a configuration without one is
 * refused with IllegalArgumentException (the parameter keeps its default so that the refusal names the reason). Every
 * configuration that shares the nonce space must bring the same instance, and no configuration of another nonce space may:
 * an endpoint refuses an instance that the counter of another key or nonce length uses in this process.
 */
@ExperimentalKuicksilverApi
public class QuicLbConfig(
    public val configId: Int,
    serverId: ByteArray,
    public val nonceLength: Int,
    public val key: LoadBalancerKey?,
    public val nonceReservation: QuicLbNonceReservation? = null,
) {
    private val sid: ByteArray = serverId.copyOf()

    init {
        require(configId in 0..6) { "configId must be 0..6 (0b111 marks unroutable connection IDs), was $configId" }
        require(sid.size >= 1) { "serverId must be at least 1 byte" }
        require(nonceLength >= 4) { "nonceLength must be at least 4, was $nonceLength" }
        require(sid.size + nonceLength <= 19) {
            "serverId (${sid.size}) and nonceLength ($nonceLength) must sum to 19 bytes or less (QUIC v1 connection IDs are at most 20)"
        }
        require(key != null || nonceReservation != null) {
            "a plaintext configuration needs a nonceReservation: its nonces are in clear, and without a stored counter a restart " +
                "could repeat them (draft-ietf-quic-load-balancers-21 section 9.6)"
        }
        require(nonceReservation != null) {
            "an encrypted configuration needs a nonceReservation too: without a stored counter a restart could repeat the " +
                "nonces of its key (draft-ietf-quic-load-balancers-21 section 9.6)"
        }
    }

    /**
     * A keyed fingerprint of [key][QuicLbConfig.key] (its encryption of a block no connection ID or Feistel pass ever encrypts), never the key:
     * configurations with the same key share one nonce space. Null without a key.
     */
    internal val keyFingerprint: String? =
        key?.let { k ->
            val b =
                io.kuicksilver.quic.endpoint.QuicLbDerivation
                    .label(io.kuicksilver.quic.endpoint.QuicLbDerivation.FINGERPRINT, 0)
            k.encrypt(b, 0, b, 0)
            b.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
        }

    /** This server's ID (a copy). */
    public val serverId: ByteArray get() = sid.copyOf()

    /** True when the server ID and nonce are encrypted. */
    public val encrypted: Boolean get() = key != null

    /** The length of every connection ID under this configuration: 1 + server ID + [nonceLength][QuicLbConfig.nonceLength]. */
    public val connectionIdLength: Int get() = 1 + sid.size + nonceLength

    internal val serverIdLength: Int get() = sid.size

    internal fun serverIdAt(i: Int): Byte = sid[i]

    /** The same codepoint, server ID, nonce length and key: one configuration given twice. */
    internal fun sameAs(other: QuicLbConfig): Boolean =
        configId == other.configId && sid.contentEquals(other.sid) && nonceLength == other.nonceLength &&
            keyFingerprint == other.keyFingerprint

    /** Never the key. */
    override fun toString(): String =
        "QuicLbConfig(configId=$configId, serverIdLength=${sid.size}, nonceLength=$nonceLength, encrypted=$encrypted)"
}

/**
 * Keeps the nonce counter of one QUIC-LB nonce space across process restarts, so no restart reuses a nonce
 * (draft-ietf-quic-load-balancers-21 section 9.6). With it, the nonce sequence is fixed (derived from the configuration key,
 * or in clear from [secret]), and the endpoint reserves nonces in blocks of [BLOCK]: it uses nonces only below the mark it
 * stored last, and stores the end of the next block once half of the current one is drawn; a new process starts at [load].
 * A crash skips the rest of a block, never reuses one. A nonce space is one key and one nonce length (in clear, one nonce
 * length), and each has its own instance and its own store: one file per key and nonce length, say. A store shared by two
 * spaces keeps one mark for two counters, so the lower one would take the mark of the other down.
 *
 * **One store per server ID.** The servers of a pool share the key and differ in their server IDs, so each has a store of its
 * own: equal nonces make different connection IDs there. Every process that runs under one server ID and key must use the
 * same store. Those that overlap (the new process of a rolling update starts before the old one ended) reserve different
 * blocks, as each reads the mark again before it stores one; [advance] says what a store needs for two that do so at the
 * same moment.
 *
 * **The store belongs to the server ID and key.** The nonces follow from the key alone, so an empty store under a server ID and
 * key that were in use before repeats the connection IDs of then, one by one: an endpoint cannot see that. When a server ID
 * moves to another host, move its store too; when the store is lost, use a new key or a server ID never used with this key.
 */
@ExperimentalKuicksilverApi
public interface QuicLbNonceReservation {
    /**
     * The mark stored last, or 0 when nothing was ever stored: nonces below it may be in use already. Called when the
     * space is made and before each block is stored; it must read the store each time, not a value kept from before. A store
     * that cannot be read must throw, never answer 0: the endpoint's build, or the
     * [QuicEndpoint.updateLoadBalancer], then fails with that exception instead of using nonces again. A mark below 0 is
     * refused with IllegalArgumentException.
     */
    public fun load(): Long

    /**
     * Stores [mark] durably before returning (an fsync'd file, say): nonces below it are about to be used. Called on an
     * endpoint loop's thread, outside any lock, once per [BLOCK] nonces and ahead of need (the first one when an update
     * builds the configuration, off the loops). It must return or throw in bounded time: a store that hangs stalls that
     * loop and holds `QuicEndpoint.updateLoadBalancer`, which cannot be cancelled while it waits; [load] likewise. A throw
     * is counted in `EndpointStats.loadBalancerReservationFailures` and logged; it is retried after a back-off counted in
     * receive batches (one, doubling to 1,024, times the loops; about one store a round, nothing drawn meanwhile), and
     * once the reserved nonces are used up the requests in between get unroutable IDs.
     */
    public fun store(mark: Long)

    /**
     * Stores [to] as [store] does, but only while the stored mark still is [from]; false, and nothing stored, when it is
     * another one: another process that shares the store reserved a block meanwhile. The endpoint then reserves past that one.
     *
     * The default compares [load] and calls [store], which two processes can do at the same moment. A store that
     * overlapping processes share (a rolling update that starts the new process before the old one ended) should override
     * it with one atomic step: a file lock held around both, or the database's conditional update. A failure throws, as
     * [store]'s does.
     */
    public fun advance(
        from: Long,
        to: Long,
    ): Boolean {
        if (load() != from) return false
        store(to)
        return true
    }

    /**
     * A 16-byte secret made once (random) and stored with the mark, the same in every later process: in clear it keys the
     * permutation that makes nonces unpredictable (draft section 5.4), so the stored mark means the same nonces after a
     * restart. Called once per process, for a plaintext configuration only.
     */
    public fun secret(): ByteArray

    /** Holds [BLOCK]. */
    public companion object {
        /** Nonces reserved per [store]. */
        public const val BLOCK: Long = 65_536
    }
}
