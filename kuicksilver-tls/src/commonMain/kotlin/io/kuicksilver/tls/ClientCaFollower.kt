// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import kotlin.concurrent.Volatile

/**
 * Server over TCP: keeps a handshake's client CA current. The context was built with the bundle a `TrustConfig.ReloadableCa`
 * gave at the ClientHello; [follow], before each drive, gives the session a context of the bundle that replaced it since, and
 * `ksl` then holds the client's certificate to both ([Ksl.sslSetClientCa]). So a client of a CA removed before its certificate
 * came is refused with the certificate, by an alert, also under TLS 1.2, where OpenSSL can send none once the handshake
 * completed. Once the certificate was judged nothing is followed any more: a bundle that comes later is
 * [KslContext.recheckClientChain]'s, which starts from the one [finish] names.
 *
 * Every call is made under the session's lock; [close] once the session is freed.
 */
internal class ClientCaFollower {
    /** The context the handshake ran under at the last [follow]; an SNI override replaces the server's own. */
    private var running: KslContext? = null

    /** The context of the bundle that replaced [running]'s, null while that one is current. */
    private var replaced: KslContext.Lease? = null

    /** Before a drive of [ssl], whose handshake runs under [active]. */
    fun follow(
        ssl: Long,
        active: KslContext,
    ) {
        if (active !== running) {
            // what replaced the bundle of the server's own context says nothing of an override's
            drop(ssl)
            running = active
        }
        val taken = active.trustSnapshot ?: return
        val now = KslContext.clientCaSnapshot(active.config) ?: return
        if (sameBundle(now, replaced?.ctx?.trustSnapshot ?: taken)) return
        // the certificate is in (or the leaf of a resumed session): ksl judges none after this, so what [finish] names must stay
        if (Ksl.sslPeerChain(ssl, KslConst.CHAIN_PRESENTED).isNotEmpty()) return
        if (sameBundle(now, taken)) return drop(ssl) // put back
        val next =
            try {
                // of its own, never registered: a rare replacement must not push the shared contexts out of their registry
                KslContext.create(active.config, active.quic, active.quicTickets, active.earlyData)
            } catch (_: IllegalStateException) {
                return // the identity was closed: the check after the handshake refuses the client then
            }
        Ksl.sslSetClientCa(ssl, next.ctx.handle)
        replaced?.close()
        replaced = next
        followedForTest?.invoke(next.ctx)
    }

    /**
     * The handshake completed: [ssl] needs the context no more. The bundle the client's certificate was judged under last,
     * null when the client CA is no [TrustConfig.ReloadableCa].
     */
    fun finish(ssl: Long): TrustConfig.AnchoredCa? {
        val judgedUnder = (replaced?.ctx ?: running)?.trustSnapshot
        drop(ssl)
        return judgedUnder
    }

    private fun drop(ssl: Long) {
        val old = replaced ?: return
        Ksl.sslSetClientCa(ssl, 0L)
        replaced = null
        old.close()
    }

    /** The session is freed. */
    fun close() {
        replaced?.close()
        replaced = null
    }

    internal companion object {
        /** Tests: every context [follow] gives a session. */
        @Volatile var followedForTest: ((KslContext) -> Unit)? = null
    }
}
