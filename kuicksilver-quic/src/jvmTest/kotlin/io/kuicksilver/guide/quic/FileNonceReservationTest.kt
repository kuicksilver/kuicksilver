// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.guide.quic

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.QuicLbNonceReservation
import java.io.EOFException
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import kotlin.random.Random
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// guide:quic:load-balancer-store
// 24 bytes on a local disk: the mark (8), then the secret (16). Whoever sets the server up makes the file, once.
class FileNonceReservation(
    private val file: Path,
) : QuicLbNonceReservation {
    // no CREATE: a file that is gone is an error, not a mark of 0
    @Synchronized
    private fun <T> open(use: (FileChannel) -> T): T = FileChannel.open(file, READ, WRITE).use(use)

    private fun FileChannel.bytes(
        at: Long,
        size: Int,
    ): ByteBuffer {
        val b = ByteBuffer.allocate(size)
        while (b.hasRemaining()) if (read(b, at + b.position()) < 0) throw EOFException("$file is cut short")
        return b.flip()
    }

    override fun load(): Long = open { it.bytes(0, 8).getLong() }

    override fun advance(
        from: Long,
        to: Long,
    ): Boolean =
        open { ch ->
            // tryLock, not lock: the call must end in bounded time; a failed one is tried again
            val lock = ch.tryLock() ?: throw IOException("another process has $file locked")
            lock.use {
                if (ch.bytes(0, 8).getLong() != from) return@open false
                val b = ByteBuffer.allocate(8).putLong(to).flip()
                while (b.hasRemaining()) ch.write(b, b.position().toLong())
                ch.force(true) // on disk before the nonces are used
                true
            }
        }

    override fun secret(): ByteArray = open { ch -> ByteArray(16).also { ch.bytes(8, 16).get(it) } }
}

/** The file store of docs/guide/quic.md, "Behind a load balancer". */
class FileNonceReservationTest {
    private lateinit var file: Path
    private val secret = Random(1).nextBytes(16)

    @BeforeTest fun make() {
        file = Files.createTempFile("ksl-lb", ".mark")
        Files.write(file, ByteArray(8) + secret)
    }

    @AfterTest fun delete() {
        Files.deleteIfExists(file)
    }

    @Test fun storesTheMarkAndKeepsTheSecret() {
        val store = FileNonceReservation(file)
        assertEquals(0, store.load())
        assertTrue(store.advance(0, 65_536))
        val next = FileNonceReservation(file) // the next process
        assertEquals(65_536, next.load())
        assertContentEquals(secret, next.secret())
        assertEquals(24, Files.size(file))
    }

    @Test fun negative_storesNothingOverAnotherMark() {
        val a = FileNonceReservation(file)
        val b = FileNonceReservation(file)
        assertTrue(a.advance(0, 65_536))
        assertFalse(b.advance(0, 65_536), "a has that block")
        assertEquals(65_536, b.load())
        assertTrue(b.advance(65_536, 131_072))
        assertEquals(131_072, a.load())
    }

    @Test fun negative_aFileThatIsGoneOrCutShortIsNoMarkOfZero() {
        val store = FileNonceReservation(file)
        Files.write(file, ByteArray(5))
        assertFailsWith<EOFException> { store.load() }
        assertFailsWith<EOFException> { store.advance(0, 65_536) }
        Files.delete(file)
        assertFailsWith<NoSuchFileException> { store.load() }
        assertFailsWith<NoSuchFileException> { store.advance(0, 65_536) }
        assertFalse(Files.exists(file), "not made anew")
    }

    /** While the lock is held elsewhere the call ends with an exception and nothing is stored. */
    @Test fun negative_aLockedFileFailsTheCall() {
        val store = FileNonceReservation(file)
        FileChannel.open(file, READ, WRITE).use { other ->
            other.lock().use { assertFailsWith<Exception> { store.advance(0, 65_536) } }
        }
        assertEquals(0, store.load())
        assertTrue(store.advance(0, 65_536))
    }
}
