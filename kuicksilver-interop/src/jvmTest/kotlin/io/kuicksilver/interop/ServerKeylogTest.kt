// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.interop

import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import java.io.File
import java.nio.file.Files
import java.util.Base64
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Each server role writes the key log the runner names in SSLKEYLOGFILE, as its clients do: when a client leaves none (mvfst's), the
 * runner reads the server's. Both ends of a connection derive the same secrets, so the server's file has to hold the lines of its clients' files.
 */
class ServerKeylogTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()
    private fun dir(name: String): File = Files.createTempDirectory(name).toFile()
    private fun pem(what: String, der: ByteArray) = "-----BEGIN $what-----\n${Base64.getMimeEncoder(64, byteArrayOf(10)).encodeToString(der)}\n-----END $what-----\n"

    private val www = dir("www"); private val keys = File(dir("logs"), "keys.log")
    /** What the runner sets for a server container. */
    private val env by lazy {
        val certs = dir("certs"); File(certs, "cert.pem").writeText(pem("CERTIFICATE", TestCerts.server)); File(certs, "priv.key").writeText(pem("PRIVATE KEY", TestCerts.serverKey))
        mapOf("CERTS" to certs.path, "WWW" to www.path, "DOWNLOADS" to dir("sdl").path, "SSLKEYLOGFILE" to keys.path)
    }
    private val line = Regex("[A-Z0-9_]+ [0-9a-f]{64} [0-9a-f]{64,96}")

    /** Runs [clients] clients at once; the lines of the server's file, each of them whole, all of them the clients'. */
    private fun sameSecrets(server: InteropServer, port: Int, testcase: String, paths: List<String>, clients: Int = 1, more: Map<String, String> = emptyMap()): List<String> = runBlocking {
        val logs = List(clients) { File(dir("cl"), "keys.log") }
        try {
            val codes = logs.map { log -> async(Dispatchers.IO) {
                Interop.run(mapOf("ROLE" to "client", "TESTCASE" to testcase, "REQUESTS" to paths.joinToString(" ") { "https://127.0.0.1:$port/$it" }, "DOWNLOADS" to dir("dl").path, "SSLKEYLOGFILE" to log.path) + more)
            } }.awaitAll()
            assertEquals(List(clients) { 0 }, codes)
        } finally { server.closeAndJoin() }
        assertTrue(keys.isFile, "the server wrote no key log")
        val got = keys.readLines()
        assertEquals(emptyList(), got.filterNot(line::matches), "torn lines")
        assertEquals(logs.flatMap { it.readLines() }.toSet(), got.toSet())
        // what the runner looks for before it uses the file
        assertTrue(got.any { it.startsWith("SERVER_HANDSHAKE_TRAFFIC_SECRET ") })
        got
    }
    private fun hq(testcase: String, files: Int, clients: Int = 1): List<String> {
        val names = List(files) { "f$it" }.onEach { File(www, it).writeBytes(ByteArray(32)) }
        val server = runBlocking { Interop.server(Testcases.server(testcase)!!, env, "127.0.0.1", 0) } as HqInteropServer
        return sameSecrets(server, server.port, testcase, names, clients)
    }
    /** The connections of [lines]: a TLS handshake each, told by its client random. */
    private fun connections(lines: List<String>) = lines.map { it.split(' ')[1] }.toSet().size

    @Test fun theHqServerLogsEveryConnectionWhole() { assertEquals(24, connections(hq("multiconnect", files = 3, clients = 8))) }
    @Test fun theHqServerLogsAfterARetry() { assertEquals(1, connections(hq("retry", files = 1))) }
    @Test fun theHqServerLogsAResumedConnection() { assertEquals(2, connections(hq("resumption", files = 2))) }
    @Test fun theHqServerLogsTheZeroRttSecret() {
        val lines = hq("zerortt", files = 4)
        assertEquals(2, connections(lines)); assertEquals(1, lines.count { it.startsWith("CLIENT_EARLY_TRAFFIC_SECRET ") })
    }
    @Test fun theH3ServerLogs() {
        File(www, "f").writeBytes(ByteArray(32))
        val server = runBlocking { Interop.server(Testcases.server("http3")!!, env, "127.0.0.1", 0) } as H3InteropServer
        assertEquals(4, connections(sameSecrets(server, server.port, "http3", listOf("f"), clients = 4)))
    }
    @Test fun theWebTransportServerLogs() {
        File(www, "ep").mkdirs(); File(www, "ep/f").writeBytes(ByteArray(32))
        val case = assertNotNull(WebTransportCase.of("transfer", WebTransportCase.Role.Server))
        val server = assertNotNull(runBlocking { Interop.webTransportServer(case, listOf("p"), env, "127.0.0.1", 0) })
        assertEquals(4, connections(sameSecrets(server, server.port, "transfer-bidirectional-receive", listOf("ep/f"), clients = 4, more = mapOf("PROTOCOLS" to "p"))))
    }
}
