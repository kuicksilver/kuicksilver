// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.kuicksilver.tls.SpkiSha256
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * `tls { pins { } }` is read by every connection the engine sets up, on whatever thread its setup runs, so a reader must find
 * the map's views made ([io.kuicksilver.native.sharedSnapshot]): on Kotlin/Native two threads that ask a map for its first
 * view at once can end the process. The checks of the engine's creation ([ClientTlsConfig.checkPins]) take the pins through
 * [HostPinsConfig.share], which makes them.
 */
class HostPinsSharingTest {
    private val leaf = SpkiSha256(ByteArray(32) { 1 })
    private val backup = SpkiSha256(ByteArray(32) { 2 })

    /** A map that records which of its views were asked for: Kotlin/Native makes a view when it is first asked for. */
    private class Views<K, V>(
        private val map: MutableMap<K, V> = LinkedHashMap(),
    ) : MutableMap<K, V> by map {
        val made = LinkedHashSet<String>()
        override val entries get() = map.entries.also { made += "entries" }
        override val keys get() = map.keys.also { made += "keys" }
        override val values get() = map.values.also { made += "values" }
    }

    @Test fun negative_aConnectionFindsEveryViewOfThePinsMade() {
        val map = Views<String, MutableSet<SpkiSha256>>()
        val pins = HostPinsConfig(map)
        pins.add("api.test", leaf)
        pins.add("*.test", backup)
        assertEquals(setOf(leaf), pins.share())
        val made = map.made.toSet()
        assertEquals(setOf("entries", "keys", "values"), made, "made before the pins are shared")
        assertEquals(setOf(leaf, backup), pins.pinsFor("api.test"))
        assertEquals(made, map.made, "a reader makes none")
    }

    /** Sharing changes nothing a connection reads, however often the checks run; without pins there is nothing to check. */
    @Test fun theChecksLeaveThePinsAsTheyWere() {
        val tls = ClientTlsConfig()
        tls.checkPins()
        assertNull(tls.pins.share())
        assertEquals(emptySet(), tls.pins.pinsFor("api.test"))
        tls.pins {
            add("api.test", leaf)
            add("*.test", backup)
        }
        repeat(2) { tls.checkPins() }
        assertEquals(setOf(leaf, backup), tls.pins.pinsFor("api.test"))
        assertEquals(setOf(backup), tls.pins.pinsFor("other.test"))
        assertEquals(emptySet(), tls.pins.pinsFor("api.example"))
    }
}
