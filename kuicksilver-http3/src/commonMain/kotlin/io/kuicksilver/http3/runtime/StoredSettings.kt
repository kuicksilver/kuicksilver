// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.webtransport.WtSettings
import io.kuicksilver.native.sharedSnapshot

/**
 * The server SETTINGS a client keeps with its session tickets and complies with in 0-RTT (RFC 9114 section 7.2.4.2:
 * "Clients SHOULD store the settings the server provided in the HTTP/3 connection where resumption information was
 * provided"; "A client MUST comply with stored settings ... when attempting 0-RTT").
 */
internal object StoredSettings {
    /**
     * The settings this client understands, each with its default; MAX_FIELD_SECTION_SIZE has none (absent: unlimited).
     * Read by the loop of every resumed connection, so its views are made here, once (io.kuicksilver.native.SharedMap says why).
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private val DEFAULTS: Map<Long, Long?> =
        mapOf(
            SettingsId.QPACK_MAX_TABLE_CAPACITY to 0L,
            SettingsId.QPACK_BLOCKED_STREAMS to 0L,
            SettingsId.MAX_FIELD_SECTION_SIZE to null,
            SettingsId.ENABLE_CONNECT_PROTOCOL to 0L,
            SettingsId.H3_DATAGRAM to 0L,
        ).plus(WtSettings.ALL.associateWith { 0L }).sharedSnapshot()

    /** What is stored: the server's SETTINGS without reserved (GREASE) identifiers, which carry no meaning. */
    fun kept(received: Map<Long, Long>): List<Pair<Long, Long>> = received.filterKeys { !FrameType.isGrease(it) }.toList()

    /** Why SETTINGS after an accepted 0-RTT are not compatible, and the connection error [code] they are. */
    class Incompatible(
        val code: Long,
        val reason: String,
    )

    /**
     * Why the SETTINGS a server sent after accepting 0-RTT are not compatible with the [stored] ones, or null. Section
     * 7.2.4.2: settings "not compatible with the previously specified settings", and a SETTINGS frame "that omits a setting
     * value that the client understands (apart from reserved setting identifiers) that was previously specified to have a
     * non-default value", are a connection error of type H3_SETTINGS_ERROR. Compatible: a client that complied with the
     * stored values complies with the new ones, so no limit is lower and no feature turned off.
     *
     * SETTINGS_QPACK_MAX_TABLE_CAPACITY has its own, more specific rule (RFC 9204 section 3.2.3): "If the remembered value
     * is non-zero, the server MUST send the same non-zero value in its SETTINGS frame. If it specifies any other value, or
     * omits SETTINGS_QPACK_MAX_TABLE_CAPACITY from SETTINGS, the encoder must treat this as a connection error of type
     * QPACK_DECODER_STREAM_ERROR": a larger value too, and with that code rather than H3_SETTINGS_ERROR.
     *
     * The settings of [WtSettings.discardedOnResumption] are not compared: draft-ietf-webtrans-http3-17 section 3.2 has
     * the client discard what it kept of them and take what the resumed connection sends.
     */
    fun incompatibility(
        stored: Map<Long, Long>,
        now: Map<Long, Long>,
    ): Incompatible? {
        val discarded = WtSettings.discardedOnResumption(now)
        // every setting we understand, stored or not: one stored with its default (or not stored at all) binds too, so a
        // server that now sends a lower value than the default it had (an unlimited SETTINGS_MAX_FIELD_SECTION_SIZE
        // now limited) is incompatible as well
        for (id in DEFAULTS.keys) {
            if (id in discarded) continue
            val name = "0x${id.toString(16)}"
            val was = if (id in stored) stored[id] else DEFAULTS[id] // null: unlimited (MAX_FIELD_SECTION_SIZE)
            val v = now[id]
            val code =
                if (id ==
                    SettingsId.QPACK_MAX_TABLE_CAPACITY
                ) {
                    Http3ErrorCode.QPACK_DECODER_STREAM_ERROR
                } else {
                    Http3ErrorCode.SETTINGS_ERROR
                }
            if (v == null) {
                if (id in stored && DEFAULTS[id] != was) return Incompatible(code, "setting $name ($was in 0-RTT) omitted")
                continue
            }
            if (id == SettingsId.QPACK_MAX_TABLE_CAPACITY) {
                if (was != 0L && v != was) return Incompatible(code, "QPACK table capacity $v instead of $was used in 0-RTT")
            } else if (was == null || v < was) {
                return Incompatible(code, "setting $name lowered from ${was ?: "unlimited"} to $v after 0-RTT")
            }
        }
        return null
    }
}
