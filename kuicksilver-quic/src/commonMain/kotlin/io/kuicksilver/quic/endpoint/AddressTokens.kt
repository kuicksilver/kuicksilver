// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic.endpoint

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.core.AddressClass
import io.kuicksilver.quic.wire.ConnectionId
import io.kuicksilver.tls.QuicCrypto
import io.kuicksilver.tls.TokenKey
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.decrementAndFetch
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds

/** What a token in a client Initial turned out to be. */
internal sealed interface TokenCheck {
    object Absent : TokenCheck

    /** Neither a Retry nor a NEW_TOKEN token of ours (another type byte): ignored, the address stays unvalidated (RFC 9000 section 8.1.3). */
    object NotRetry : TokenCheck

    /**
     * A Retry-type token that does not open: forged or damaged, of a key two rotations gone or of another process, or another server's
     * whose first byte matches our Retry type. Admission decides by the Initial's DCID: one in our format (an answer to our Retry)
     * gets INVALID_TOKEN (RFC 9000 section 8.1.2), any other is treated as absent (section 8.1.3).
     */
    object Unauthenticated : TokenCheck

    /** A Retry token of ours (it opened) that does not parse, or presented from another address or for another version: refused with INVALID_TOKEN (section 8.1.2). */
    object Invalid : TokenCheck

    /** A Retry token older than its lifetime: refused with INVALID_TOKEN. */
    object Expired : TokenCheck

    /**
     * Our token: the client's original Destination Connection ID and the Source Connection ID of the Retry that carried it. Its
     * [nonce] still has to pass the register of used ones ([AddressTokens.admitRetryToken]): it makes one connection.
     */
    class Valid(
        val odcid: ConnectionId,
        val retryScid: ConnectionId,
        val nonce: Long,
    ) : TokenCheck

    /**
     * A NEW_TOKEN token of ours, for this client's IP and within its lifetime; its [nonce] still has to pass the replay register
     * ([AddressTokens.admitNewToken]) before the address counts as validated.
     */
    class NewTokenValid(
        val nonce: Long,
    ) : TokenCheck

    /**
     * A NEW_TOKEN-type token that does not validate (forged, truncated, expired, minted for another IP, or replayed): treated as no
     * token at all, never answered with INVALID_TOKEN (RFC 9000 section 8.1.3: the client may hold a stale one).
     */
    object NewTokenRejected : TokenCheck
}

/**
 * The server's address-validation tokens (RFC 9000 section 8.1), each kind under its own [TokenKey]s that live inside ksl:
 *
 * - Retry tokens (section 8.1.2): `0x01 | nonce(8) | AEAD(issuedAt(8) | odcidLen(1) | odcid | scidLen(1) | scid)` with the
 *   client's address, port and the QUIC version as associated data. The Retry SCID binds the token to the one Initial that may
 *   carry it (section 8.1.3: the server checks it against the Destination Connection ID). They live [retryLifetime] and open
 *   under the current or the previous key. One makes one connection ([admitRetryToken]): its Retry SCID is that connection's ID,
 *   which no other one may use (section 10.3.2).
 * - NEW_TOKEN tokens (section 8.1.3): `0x02 | nonce(8) | AEAD(issuedAt(8))` with `0x02 | client IP` as associated data, as
 *   quic-go and ngtcp2 bind them: no port (a NAT picks a new one per flow) and no connection ID, so the token says nothing that
 *   links the connection it was issued on to the one that presents it. They live [newTokenLifetime] and pass the replay register
 *   once ([admitNewToken]; section 8.1.4), which holds at least [replayCapacity] of them per lifetime.
 *
 * The nonce is `generation(8 bits) | counter(56 bits)`: the top byte names the key generation that sealed the token, so a token
 * costs one AEAD open, forged or not. Each kind has its own key per generation and its own counter under it, starting at a
 * random point below 2^55 and never wrapping (at 2^56 nothing more of that kind is minted under that key): AES-GCM never sees a
 * nonce twice under one key, which a random nonce only makes likely (56 random bits pass NIST's 2^-32 collision bound at about
 * 6000 tokens per key, and a repeat gives away the GHASH key, that is forged tokens for any address). Two tokens of one kind tell
 * a client how many of that kind the server minted in between (Retry: Retries sent; NEW_TOKEN: about the confirmed handshakes),
 * never the other kind's volume; the generation byte tells roughly when a token was issued.
 *
 * Keys rotate every [rotateEvery] (both kinds at once); the keys of the last `newTokenLifetime / rotateEvery + 1` generations are kept so a NEW_TOKEN
 * token opens for its whole lifetime, while a Retry token only opens under the two newest. A token is checked by the process that
 * minted it (process time, keys only in memory).
 *
 * One instance serves every loop of a [io.kuicksilver.quic.runtime.LoopGroup] ([owners] of them): a client the kernel hashes onto
 * another loop next time still holds a token that loop can check. Every call takes a short lock (`ksl_seal` mutates the key's EVP
 * context, and [random] is not thread-safe); the keys are freed when the last owner calls [close].
 */
@OptIn(ExperimentalAtomicApi::class)
internal class AddressTokens(
    private val crypto: QuicCrypto,
    private val random: Random,
    private val retryLifetime: Duration = 10.seconds,
    /** Null: this server issues no NEW_TOKEN tokens, and any it is shown are rejected. */
    val newTokenLifetime: Duration? = DEFAULT_NEW_TOKEN_LIFETIME,
    private val rotateEvery: Duration = 1.hours,
    owners: Int = 1,
    /** NEW_TOKEN tokens the replay register holds per lifetime at least (`QuicServerConfig.newTokenReplayCapacity`); see [replayLayout]. */
    private val replayCapacity: Int = DEFAULT_REPLAY_CAPACITY,
    /** The NEW_TOKEN replay register (keyed from [random]); tests shrink it. */
    register: ZeroRttReplayRegister? = null,
) : AutoCloseable {
    init {
        require(owners >= 1)
        require(replayCapacity in 1..MAX_REPLAY_CAPACITY) { "replayCapacity must be 1..$MAX_REPLAY_CAPACITY" }
        require(rotateEvery.isPositive())
        newTokenLifetime?.let { require(it.isPositive() && it <= MAX_NEW_TOKEN_LIFETIME) { "newTokenLifetime must be in (0, 7 days]" } }
    }

    private val lock = SpinLock()
    private val owners = AtomicInt(owners)

    /** Generations kept: enough for a NEW_TOKEN token sealed just before a rotation to open until it expires; never more than the generation byte tells apart. */
    private val ring: Int =
        newTokenLifetime
            ?.let { ((it.inWholeNanoseconds + rotateEvery.inWholeNanoseconds - 1) / rotateEvery.inWholeNanoseconds).toInt() + 1 }
            ?.coerceAtLeast(2) ?: 2

    init {
        require(ring <= 256) { "newTokenLifetime / rotateEvery must stay below 256 key generations" }
    }

    /** Per kind ([RETRY_KIND], [NEW_TOKEN_KIND]) and generation slot; NEW_TOKEN keys only when this server issues them. */
    private val keys = Array(2) { arrayOfNulls<TokenKey>(ring) }
    private val generations = LongArray(ring) { -1L }
    private var current = 0L
    private var epoch: TimeMark = TimeMark.NEVER
    private var closed = false

    /** Per kind: the next nonce counter of generation [counterGeneration] (-1: none minted yet in [current]). */
    private val counter = LongArray(2)
    private val counterGeneration = LongArray(2) { -1L }

    /**
     * One fingerprint per accepted NEW_TOKEN nonce for as long as the token lives (entries last between one and two lifetimes); made
     * on the first token shown, outside the lock (1 MiB), so a server nobody returns to holds no memory for it.
     */
    private val replay = AtomicReference<ZeroRttReplayRegister?>(register)

    /** The nonces of the Retry tokens that made a connection, for as long as each could be shown again; made on the first one. */
    private val usedRetry = AtomicReference<ZeroRttReplayRegister?>(null)

    init {
        keys[RETRY_KIND][0] = crypto.newTokenKey()
        try {
            if (newTokenLifetime != null) keys[NEW_TOKEN_KIND][0] = crypto.newTokenKey()
        } catch (e: Throwable) {
            // nothing else would close the Retry key: this object never comes into existence
            io.kuicksilver.quic
                .Releaser(e)
                .release { keys[RETRY_KIND][0]?.close() }
            throw e
        }
        generations[0] = 0
    }

    private inline fun <T> locked(block: () -> T): T {
        // held for one AEAD seal or open (a microsecond) and a few array writes, never across a suspension or a key setup, and
        // contended by at most `loops` threads (one per core or fewer, docs/guide/quic.md "Several loops on one port"): a
        // blocking lock would cost more than the wait
        return lock.withLock {
            check(!closed) { "address tokens closed" }
            block()
        }
    }

    /** The key generation of [now], or -1 when the current one covers it (the loops' clocks may differ by microseconds: never backwards). */
    private fun generationToMake(now: TimeMark): Long {
        if (epoch == TimeMark.NEVER) {
            epoch = now
            return -1
        }
        val elapsed = now - epoch
        if (!elapsed.isPositive()) return -1
        val g = elapsed.inWholeNanoseconds / rotateEvery.inWholeNanoseconds
        return if (g <= current) -1 else g
    }

    /**
     * Moves to the key generation of [now]. The new key is made, and the one it replaces freed, outside the lock: the lock only
     * ever covers an AEAD seal or open and a few array writes, never an OpenSSL key setup.
     */
    private fun rotate(now: TimeMark) {
        val g = locked { generationToMake(now) }
        if (g < 0) return
        val made = arrayOfNulls<TokenKey>(2)
        val unused = arrayOfNulls<TokenKey>(2)
        try {
            made[RETRY_KIND] = crypto.newTokenKey()
            if (newTokenLifetime != null) made[NEW_TOKEN_KIND] = crypto.newTokenKey()
            locked {
                if (g <= current) {
                    made.copyInto(unused) // another loop moved there first
                } else {
                    current = g
                    val slot = (g % ring).toInt()
                    for (kind in 0..1) {
                        unused[kind] = keys[kind][slot] // out of reach now: every use of a key happens under the lock
                        keys[kind][slot] = made[kind]
                    }
                    generations[slot] = g
                }
            }
        } catch (e: Throwable) {
            for (k in made) k?.close() // closed meanwhile: the keys never got in
            throw e
        }
        for (k in unused) k?.close()
    }

    /** The next nonce of [kind]'s key in [current], or null when its counter is spent; under the lock. */
    private fun nextNonce(kind: Int): Long? {
        if (counterGeneration[kind] != current) {
            counterGeneration[kind] = current
            counter[kind] = random.nextLong() ushr 9 // a random start below 2^55: the absolute count stays private
        }
        if (counter[kind] >= COUNTER_LIMIT) return null
        return ((current and 0xff) shl 56) or counter[kind]++
    }

    /** Test hook: sets the next counter value of [kind] in the current generation. */
    internal fun setCounterForTest(
        kind: Int,
        v: Long,
    ) {
        locked {
            counterGeneration[kind] = current
            counter[kind] = v
        }
    }

    /** The generation a nonce's top byte names: the newest one with that low byte. */
    private fun generationOf(nonce: Long): Long = current - ((current - (nonce ushr 56)) and 0xff)

    private fun key(
        kind: Int,
        generation: Long,
    ): TokenKey? {
        if (generation < 0 || generation > current || current - generation >= ring) return null
        val slot = (generation % ring).toInt()
        return if (generations[slot] == generation) keys[kind][slot] else null
    }

    /** What a Retry token is bound to (RFC 9000 section 8.1.4): the length, the client's IP, port and the QUIC version. */
    private fun retryBinding(
        client: InetSocketAddress,
        version: Int,
    ): ByteArray {
        val ip = AddressClass.ipBytes(client)
        val out = ByteArray(1 + ip.size + 2 + 4)
        out[0] = (ip.size + 6).toByte()
        ip.copyInto(out, 1)
        out[1 + ip.size] = (client.port ushr 8).toByte()
        out[2 + ip.size] = client.port.toByte()
        for (i in 0 until 4) out[3 + ip.size + i] = (version ushr (8 * (3 - i))).toByte()
        return out
    }

    /**
     * What a NEW_TOKEN token is bound to: the client's IP (RFC 9000 section 8.1.3) and the QUIC version of the connection
     * that issued it (RFC 9369 section 5: "Servers MUST validate the originating version of any session ticket or token and
     * not accept one issued from a different version"). Both are the AEAD's associated data, so a token shown from another
     * address or in an Initial of another version does not open, and is treated as no token.
     */
    private fun newTokenAad(
        client: InetSocketAddress,
        version: Int,
    ): ByteArray {
        val ip = AddressClass.ipBytes(client)
        val out = ByteArray(1 + 4 + ip.size)
        out[0] = NEW_TOKEN
        for (i in 0 until 4) out[1 + i] = (version ushr (8 * (3 - i))).toByte()
        ip.copyInto(out, 5)
        return out
    }

    private fun token(
        type: Byte,
        nonce: Long,
        sealed: ByteArray,
    ): ByteArray {
        val token = ByteArray(1 + 8 + sealed.size)
        token[0] = type
        for (i in 0 until 8) token[1 + i] = (nonce ushr (8 * (7 - i))).toByte()
        sealed.copyInto(token, 9)
        return token
    }

    private fun issuedAt(now: TimeMark): ByteArray =
        ByteArray(8).also {
            for (i in 0 until 8) {
                it[i] =
                    (now.nanos ushr (8 * (7 - i))).toByte()
            }
        }

    /** A Retry token for the Initial from [client] whose DCID was [odcid], answered by a Retry with SCID [retryScid]; null when the key's nonces are spent. */
    fun mint(
        odcid: ConnectionId,
        retryScid: ConnectionId,
        client: InetSocketAddress,
        version: Int,
        now: TimeMark,
    ): ByteArray? {
        rotate(now)
        return locked {
            val nonce = nextNonce(RETRY_KIND) ?: return@locked null
            // the client's address and the version go inside, not into the AAD: a token of ours presented from another address
            // still opens, so it is known for ours and refused with INVALID_TOKEN (RFC 9000 section 8.1.2), while one that does not
            // open is someone else's (section 8.1.3)
            val binding = retryBinding(client, version)
            val plain = ByteArray(8 + 1 + odcid.length + 1 + retryScid.length + binding.size)
            issuedAt(now).copyInto(plain, 0)
            plain[8] = odcid.length.toByte()
            odcid.copyToArray(plain, 9)
            plain[9 + odcid.length] = retryScid.length.toByte()
            retryScid.copyToArray(plain, 10 + odcid.length)
            binding.copyInto(plain, 10 + odcid.length + retryScid.length)
            token(RETRY, nonce, key(RETRY_KIND, current)!!.seal(nonce, RETRY_AAD, plain))
        }
    }

    /**
     * A NEW_TOKEN token for [client]'s IP (RFC 9000 section 19.7) issued by a connection of QUIC [version], its negotiated
     * one (RFC 9369 section 5: "any issued server tokens are considered to originate from the negotiated version, not the
     * original one"); null when the key's nonces are spent. Only when [newTokenLifetime] is set.
     */
    fun mintNewToken(
        client: InetSocketAddress,
        version: Int,
        now: TimeMark,
    ): ByteArray? {
        checkNotNull(newTokenLifetime) { "this server issues no NEW_TOKEN tokens" }
        rotate(now)
        return locked {
            val nonce = nextNonce(NEW_TOKEN_KIND) ?: return@locked null
            token(NEW_TOKEN, nonce, key(NEW_TOKEN_KIND, current)!!.seal(nonce, newTokenAad(client, version), issuedAt(now)))
        }
    }

    fun check(
        token: PacketBuffer,
        off: Int,
        len: Int,
        client: InetSocketAddress,
        version: Int,
        now: TimeMark,
    ): TokenCheck {
        if (len == 0) return TokenCheck.Absent
        return when (token[off]) {
            RETRY -> checkRetry(token, off, len, client, version, now)
            NEW_TOKEN -> checkNewToken(token, off, len, client, version, now)
            else -> TokenCheck.NotRetry
        }
    }

    private fun nonceOf(
        token: PacketBuffer,
        off: Int,
    ): Long {
        var nonce = 0L
        for (i in 0 until 8) nonce = (nonce shl 8) or (token[off + 1 + i].toLong() and 0xff)
        return nonce
    }

    private fun checkRetry(
        token: PacketBuffer,
        off: Int,
        len: Int,
        client: InetSocketAddress,
        version: Int,
        now: TimeMark,
    ): TokenCheck {
        if (len < 1 + 8 + 16 + 10) return TokenCheck.Unauthenticated
        val nonce = nonceOf(token, off)
        val sealed = ByteArray(len - 9)
        token.copyTo(sealed, off + 9, 0, sealed.size)
        rotate(now)
        val plain =
            locked {
                // only the two newest generations: a Retry token lives seconds
                val generation = generationOf(nonce)
                if (generation < current - 1) null else key(RETRY_KIND, generation)?.open(nonce, RETRY_AAD, sealed)
            } ?: return TokenCheck.Unauthenticated
        if (plain.size < 10) return TokenCheck.Invalid
        val issued = readLong(plain)
        val odcidLen = plain[8].toInt() and 0xff
        if (odcidLen > 20 || plain.size < 10 + odcidLen) return TokenCheck.Invalid
        val scidLen = plain[9 + odcidLen].toInt() and 0xff
        if (scidLen > 20 || plain.size < 10 + odcidLen + scidLen) return TokenCheck.Invalid
        // ours, presented from another address or for another version (a client whose port changed after the Retry): INVALID_TOKEN
        val binding = retryBinding(client, version)
        val at = 10 + odcidLen + scidLen
        if (plain.size != at + binding.size || !binding.contentEquals(plain.copyOfRange(at, plain.size))) return TokenCheck.Invalid
        if (now.nanos - issued > retryLifetime.inWholeNanoseconds || now.nanos < issued - CLOCK_SLACK_NANOS) return TokenCheck.Expired
        val scidOff = 10 + odcidLen
        return TokenCheck.Valid(
            ConnectionId(plain.copyOfRange(9, 9 + odcidLen)),
            ConnectionId(plain.copyOfRange(scidOff, scidOff + scidLen)),
            nonce,
        )
    }

    private fun checkNewToken(
        token: PacketBuffer,
        off: Int,
        len: Int,
        client: InetSocketAddress,
        version: Int,
        now: TimeMark,
    ): TokenCheck {
        val lifetime = newTokenLifetime ?: return TokenCheck.NewTokenRejected
        if (len != NEW_TOKEN_SIZE) return TokenCheck.NewTokenRejected
        val nonce = nonceOf(token, off)
        val sealed = ByteArray(len - 9)
        token.copyTo(sealed, off + 9, 0, sealed.size)
        rotate(now)
        val plain =
            locked {
                key(NEW_TOKEN_KIND, generationOf(nonce))?.open(nonce, newTokenAad(client, version), sealed)
            } ?: return TokenCheck.NewTokenRejected
        if (plain.size != 8) return TokenCheck.NewTokenRejected
        val issued = readLong(plain)
        if (now.nanos - issued > lifetime.inWholeNanoseconds || now.nanos < issued - CLOCK_SLACK_NANOS) return TokenCheck.NewTokenRejected
        return TokenCheck.NewTokenValid(nonce)
    }

    private fun readLong(b: ByteArray): Long {
        var v = 0L
        for (i in 0 until 8) v = (v shl 8) or (b[i].toLong() and 0xff)
        return v
    }

    private fun nonceBytes(nonce: Long) = ByteArray(8).also { for (i in 0 until 8) it[i] = (nonce ushr (8 * (7 - i))).toByte() }

    /**
     * True the first time a valid NEW_TOKEN token's [nonce] is shown within its lifetime: the address counts as validated. False for a
     * replay, or when the register is full (fails closed: the client is treated as one without a token, at worst a Retry).
     */
    fun admitNewToken(
        nonce: Long,
        now: TimeMark,
    ): Boolean {
        val lifetime = newTokenLifetime ?: return false
        return register(replay, replayCapacity, lifetime).admit(nonceBytes(nonce), now)
    }

    /** The register in [at], made now if none is: it holds [capacity] nonces per [lifetime] at least. */
    private fun register(
        at: AtomicReference<ZeroRttReplayRegister?>,
        capacity: Int,
        lifetime: Duration,
    ): ZeroRttReplayRegister =
        at.load() ?: run {
            val k0 = locked { random.nextLong() } // the SipHash keys: [random] is shared, the rest happens unlocked
            val k1 = locked { random.nextLong() }
            val (stripes, slots) = replayLayout(capacity)
            val made = ZeroRttReplayRegister(k0, k1, stripes, slots, halfSpan = lifetime)
            if (at.compareAndSet(null, made)) made else at.load()!!
        }

    /**
     * True the first time a valid Retry token's [nonce] is shown: its Initial may make the connection. False for a copy of an
     * Initial whose connection was made already, on whatever loop, also after that one is gone: the Retry SCID was its ID,
     * and "the combination of connection ID and static key MUST NOT be used for another connection" (RFC 9000 section
     * 10.3.2). False too when the register is full (more than [DEFAULT_REPLAY_CAPACITY] of these connections per lifetime).
     */
    fun admitRetryToken(
        nonce: Long,
        now: TimeMark,
    ): Boolean =
        // a token's issue time may lie a little ahead of the mark it is first checked at: remembered that much longer
        register(usedRetry, DEFAULT_REPLAY_CAPACITY, retryLifetime + CLOCK_SLACK_NANOS.nanoseconds).admit(nonceBytes(nonce), now)

    /** Forgets [nonce]: the Initial that carried the Retry token created no connection, so the client's next one may. */
    fun releaseRetryToken(nonce: Long) {
        usedRetry.load()?.release(nonceBytes(nonce))
    }

    /** Forgets [nonce]: the Initial that carried it created no connection, so the client may show it again. */
    fun releaseNewToken(nonce: Long) {
        replay.load()?.release(nonceBytes(nonce))
    }

    /** Bytes of the replay register, 0 before the first token was shown; tests. */
    internal val replayMemoryBytesForTest: Long get() = replay.load()?.memoryBytes ?: 0

    /** One more owner (an endpoint core of the group); false once the keys are freed. */
    fun retain(): Boolean {
        while (true) {
            val n = owners.load()
            if (n == 0) return false
            if (owners.compareAndSet(n, n + 1)) return true
        }
    }

    /** Called once by every owner (each loop's endpoint core, and the group while it builds them); the last one frees the keys. */
    override fun close() {
        if (owners.decrementAndFetch() != 0) return
        locked {
            for (perKind in keys) {
                for (i in perKind.indices) {
                    perKind[i]?.close()
                    perKind[i] = null
                }
            }
            closed = true
        }
    }

    companion object {
        /** Index of the Retry keys and counter. */
        const val RETRY_KIND = 0

        /** Index of the NEW_TOKEN keys and counter. */
        const val NEW_TOKEN_KIND = 1

        private const val RETRY: Byte = 0x01
        private const val NEW_TOKEN: Byte = 0x02

        /** The AAD of a Retry token: its type (the address and version it is bound to are inside, [retryBinding]). */
        private val RETRY_AAD = byteArrayOf(RETRY)

        /** `0x02 | nonce(8) | issuedAt(8) | tag(16)`. */
        const val NEW_TOKEN_SIZE = 1 + 8 + 8 + 16

        /**
         * How far a token's issue time may lie ahead of the check's mark. The loops of a group count from one origin
         * ([io.kuicksilver.quic.runtime.LoopGroup.clockOrigin]), so a token minted on one loop and checked on another ages by
         * the same clock (RFC 9000 section 8.1.3: its lifetime holds wherever it comes back); this only absorbs marks taken
         * a little apart on two threads.
         */
        private const val CLOCK_SLACK_NANOS = 1_000_000_000L

        val DEFAULT_NEW_TOKEN_LIFETIME: Duration = 24.hours

        /** A generation's nonces end here (the counter part of the nonce is 56 bits). */
        const val COUNTER_LIMIT: Long = 1L shl 56

        /** Default NEW_TOKEN replay capacity: 1,048,576 tokens per lifetime in at most 32 MiB ([replayLayout]), grown on demand. */
        const val DEFAULT_REPLAY_CAPACITY: Int = 1 shl 20
        const val MAX_REPLAY_CAPACITY: Int = 1 shl 24

        private const val REPLAY_STRIPES = 64

        /**
         * Stripes and slots per half of a replay register that holds [capacity] tokens per lifetime: each stripe takes 3/4 of its
         * slots, sized for its even share plus 10 % (a stripe holds a random share; the SipHash key keeps an attacker from
         * aiming at one), rounded up to a power of two. Memory: stripes x slots x 2 halves x 8 bytes.
         */
        fun replayLayout(capacity: Int): Pair<Int, Int> {
            val perStripe = (capacity.toLong() * 11 / 10 + REPLAY_STRIPES - 1) / REPLAY_STRIPES
            val need = (perStripe * 4 + 2) / 3
            var slots = 4L
            while (slots < need) slots = slots shl 1
            return REPLAY_STRIPES to slots.toInt()
        }

        val MAX_NEW_TOKEN_LIFETIME: Duration = 7.days
    }
}
