// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlin.coroutines.CoroutineContext

/**
 * The engines' ktor-network `SelectorManager`: a socket closed on it is released at once, also when nothing else waits on
 * the selector. On the JVM and Android, ktor-network 3.6.0 left such a socket open: NIO defers the close of a channel
 * registered with a selector until that selector's next select, and an `ActorSelectorManager` with no interest pending
 * waits for a new interest instead of selecting, so the descriptor stayed open, half-closed, with its unread data, until
 * some other socket of the selector did something; the peer, writing into a zero window, never saw the connection end
 * (Ktor issue KTOR-10016). Here the selector always has one interest pending (a pipe nobody
 * writes to), so it keeps selecting and every select flushes the deferred closes. Kotlin/Native's selector closes the
 * descriptor itself: nothing is added there.
 *
 * The selection loop runs on threads of the selector's own ([TcpThreads.ofOneSelector]), whatever dispatcher [context] has:
 * it blocks one, and work that blocks the threads of [context]'s dispatcher does not hold the sockets up.
 *
 * [onDeath] is told when the selector's selection loop ended by itself, with what ended it (JVM and Android): ktor-network's
 * `ActorSelectorManager` catches any failure of its loop, closes the selector and hands the failure only to the waits
 * registered then, so without it the cause was lost and every later wait saw a bare `ClosedSelectorException`. Such a
 * selector never selects again: the sockets on it fail, and a listener on it closes. A close or a cancellation of the
 * selector's scope is no death. [onDeath] runs on ktor's selector thread; whatever it throws is dropped (a virtual machine
 * error excepted).
 */
@InternalKuicksilverApi
public fun engineSelector(
    context: CoroutineContext,
    onDeath: ((Throwable) -> Unit)? = null,
): SelectorManager = SelectorManager(context + TcpThreads.ofOneSelector()).also { keepSelecting(it, onDeath) }

/** Keeps [selector] selecting for as long as it is open (see [engineSelector]); [onDeath] as there. */
internal expect fun keepSelecting(
    selector: SelectorManager,
    onDeath: ((Throwable) -> Unit)?,
)
