// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.publich3

import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.ktor.client.ClientFixtures
import io.kuicksilver.ktor.client.h3Test
import io.kuicksilver.ktor.client.testServer
import io.kuicksilver.ktor.network.TcpAddress
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.file.Files
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** The checks of the public HTTP/3 run against local servers whose QUIC side does not work. */
class PublicH3ProbeTest {
    /** An Initial of the server's for the client Initial [d] (RFC 9000 section 17.2.2) whose protected part is noise. */
    private fun unreadableInitial(d: ByteArray): ByteArray {
        val dcid = d[5].toInt()
        val scid = d[6 + dcid].toInt()
        val out = ByteArray(1200) { 0x5a }
        out[0] = 0xc3.toByte()
        d.copyInto(out, 1, 1, 5) // the version
        out[5] = scid.toByte()
        d.copyInto(out, 6, 7 + dcid, 7 + dcid + scid)
        out[6 + scid] = 8 // the server's connection ID, eight bytes of the filler
        var o = 7 + scid + 8
        out[o++] = 0 // no token
        val left = out.size - o - 2
        out[o++] = (0x40 or (left shr 8)).toByte()
        out[o] = left.toByte()
        return out
    }

    /** Runs [check] against a UDP socket that sends [answer] (null: nothing) and, for Alt-Svc, a TCP server that names it. */
    private fun judged(
        check: Check,
        answer: ((ByteArray) -> ByteArray)?,
        connectTimeout: Duration = 1.seconds,
        handshakeTimeout: Duration = 15.seconds,
        ipv6: Boolean = false,
        verify: (Judged) -> Unit,
    ) = h3Test {
        val udp = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val out = Files.createTempDirectory("public-h3")
        thread(isDaemon = true) {
            runCatching {
                val p = DatagramPacket(ByteArray(2000), 2000)
                while (true) {
                    udp.receive(p)
                    answer?.invoke(p.data)?.let { udp.send(DatagramPacket(it, it.size, p.socketAddress)) }
                }
            }
        }
        val (server, tcp) =
            testServer(configure = { http3 { enabled = false } }) {
                routing {
                    get("/") {
                        call.response.header("Alt-Svc", "h3=\":${udp.localPort}\"")
                        call.respondText("ok")
                    }
                }
            }
        try {
            val probe =
                PublicH3Probe(out, handshakeWait = 2.seconds) {
                    this.connectTimeout = connectTimeout
                    quicHandshakeTimeoutForTest = handshakeTimeout
                    tls { trust = ClientFixtures.trust }
                    familyResolverForTest = { _, six ->
                        when {
                            !six -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), 0))

                            ipv6 -> listOf(TcpAddress(ByteArray(16).also { it[15] = 1 }, 0))

                            // nothing answers there
                            else -> emptyList()
                        }
                    }
                }
            val port = if (check == Check.AltSvc) tcp else udp.localPort
            verify(probe.attempt(Target("local", "server.test:$port", stack = "none"), check, 1))
        } finally {
            udp.close()
            server.stop(100, 500)
            out.toFile().deleteRecursively()
        }
    }

    private fun fails(j: Judged) {
        assertEquals(Verdict.Fail, j.verdict, j.reason)
        assertTrue("answered" in j.reason, j.reason)
    }

    private fun warns(j: Judged) {
        assertEquals(Verdict.Warn, j.verdict, j.reason)
        assertTrue("no QUIC packet from the server" in j.reason, j.reason)
    }

    /** A server that answers what our client cannot open is no silent one: our keys may be wrong. */
    @Test fun negative_anUnreadableAnswerFailsTheHttp3Check() = judged(Check.Http3, ::unreadableInitial, verify = ::fails)

    @Test fun negative_anUnreadableAnswerFailsTheAltSvcCheck() = judged(Check.AltSvc, ::unreadableInitial, verify = ::fails)

    /** The same behind another address of the name that is silent, whose connection ends first. */
    @Test fun negative_anUnreadableAnswerFailsBesideASilentAddress() {
        judged(Check.Http3, ::unreadableInitial, ipv6 = true, verify = ::fails)
        judged(Check.AltSvc, ::unreadableInitial, ipv6 = true, verify = ::fails)
    }

    /** The same when the QUIC handshake timer ends the connection, not the connect timeout. */
    @Test fun negative_anUnreadableAnswerFailsAtTheHandshakeTimeout() {
        judged(Check.Http3, ::unreadableInitial, 5.seconds, 700.milliseconds, verify = ::fails)
        judged(Check.AltSvc, ::unreadableInitial, 5.seconds, 700.milliseconds, verify = ::fails)
    }

    @Test fun silenceIsAWarningInBothChecks() {
        judged(Check.Http3, null, verify = ::warns)
        judged(Check.AltSvc, null, verify = ::warns)
        judged(Check.Http3, null, 5.seconds, 700.milliseconds, verify = ::warns)
        judged(Check.AltSvc, null, 5.seconds, 700.milliseconds, verify = ::warns)
    }
}
