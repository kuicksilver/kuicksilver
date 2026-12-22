// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.MigrationEvent
import io.kuicksilver.quic.NetworkMigrator
import io.kuicksilver.quic.QuicConnection
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow

/**
 * How the client engine's HTTP/3 connections follow the device's network (connection migration, RFC 9000 section 9;
 * docs/guide/client-http3.md, "Connection migration"): set it with `engine { http3 { migration = ... } }`. Off (null) by
 * default, as in 0.2: a connection then stays on its first socket, which is bound to no network, so it lives on only if
 * the system routes that socket over the new network and the server follows the new address as a NAT rebinding; it
 * may also die at its idle timeout.
 *
 * The engine calls [start] for every pooled HTTP/3 connection once its handshake has completed (a 0-RTT connection is
 * handed to requests earlier, its migration waits), collects the migrator's [NetworkMigrator.events] into
 * [KuicksilverEventListener.connectionMigrated] (a [MigrationEvent.Failed] and a [MigrationEvent.SourceFailed] are also
 * logged, at `Info`; the transport's refusal of a server that does not allow migration at `Debug`), starts it unless
 * [start] already did, and closes it when the connection ends or the client is closed.
 * The QUIC rules hold whatever the hook does: the transport refuses a new path before the handshake is confirmed, towards a
 * server that sent `disable_active_migration` or uses zero-length connection IDs (a [MigrationEvent.Failed] then, no packet
 * leaves the new socket), validates every new path before the connection sends on it, and keeps the connection on its
 * path when validation fails. A connection whose socket is gone and that did not move takes no new request; it ends at once
 * when the hook's migrator cannot move it any more (or knows no network yet). A migration itself neither marks an alternative broken nor clears marks; the network the hook
 * follows does ([networks]).
 *
 * The factories `Http3ConnectionMigration.followDefaultNetwork(connectivity)` (Android, `ConnectivityManager`) and
 * `Http3ConnectionMigration.followDefaultNetwork()` (iOS and macOS, `NWPathMonitor`) follow the system's default network.
 * Other platforms have no factory: build a [NetworkMigrator] over a source of your own, for example
 * `Http3ConnectionMigration { c, scope -> NetworkMigrator(c, myNetworks, { DatagramIo.open(myAddressOn(it)) }, scope) }`.
 *
 * Only HTTP/3 survives a network change: HTTP/1.1, HTTP/2 and WebSockets over HTTP/1.1 run over TCP, which cannot move,
 * and the extra connections a server's WebTransport session limit makes (beyond the pooled one) do not follow either.
 */
@ExperimentalKuicksilverApi
public fun interface Http3ConnectionMigration {
    /**
     * Sets up following networks for the new client [connection]: returns its [NetworkMigrator], whose jobs run in [scope]
     * (cancelled when the connection ends). Return it without starting it: the engine starts it once it listens to its
     * events, so none is missed (one already started is used as is). A hook that throws leaves the connection where it
     * is; the engine logs the failure at `Info`.
     */
    public fun start(
        connection: QuicConnection,
        scope: CoroutineScope,
    ): NetworkMigrator<*>

    /**
     * The networks this hook follows, as the engine's network when [ClientNetworkConfig.networkId] is not set: the engine
     * collects it while the client is open; every value flushes the HTTPS record cache (RFC 9460 section 12), and each value
     * different from the last (by `toString()`) is a network change, which also resets broken marks and QUIC confirmation
     * and drops the `Alt-Svc` alternatives without `persist=1` (RFC 7838 section 2.2, [Http3ClientExpert.clearAltSvcOnNetworkChange]);
     * null is "no network". The factories
     * (`followDefaultNetwork`) return their system source; null (the default, for a hook of your own) leaves the engine
     * without network information unless `networkId` is set. A source that fails or ends is logged at `Info` and no longer
     * followed: the engine then sees no network change, and drops and stops keeping HTTPS records (RFC 9460 section 12).
     *
     * The values are compared in memory and never stored with the alternatives ([AltSvcStore.networkId]), since none is an
     * identity that survives a restart: on Android the factory's value is the `Network`, a number the system gives each new
     * connection (every switch is seen; the number is reused after a reboot); on iOS and macOS it is the default path's
     * interface, gateways and the interface's addresses (a move between two Wi-Fi networks on one interface is seen; a path
     * that tells neither gateways nor addresses counts as a change at each update). At its first value after a start the
     * engine takes the network as changed, and what it learned before that value came is treated the same way; requests
     * wait for that first value until 200 ms after the client was created, not longer and not each. Give `networkId` an
     * identity of your own for detection across restarts.
     */
    public val networks: Flow<Any?>? get() = null

    /** Holds the platform factories (`followDefaultNetwork`). */
    public companion object
}
