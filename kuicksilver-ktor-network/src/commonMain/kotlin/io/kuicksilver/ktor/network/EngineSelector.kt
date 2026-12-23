// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlin.coroutines.CoroutineContext

/**
 * The engines' ktor-network `SelectorManager`: a socket closed on it is released at once, also when nothing else waits on
 * the selector, and any socket is served, whatever the number of its descriptor and however many there are.
 *
 * On the JVM and Android it is Ktor's, kept selecting. ktor-network 3.6.0 left a closed socket open there: NIO defers the
 * close of a channel registered with a selector until that selector's next select, and an `ActorSelectorManager` with no
 * interest pending waits for a new interest instead of selecting, so the descriptor stayed open, half-closed, with its
 * unread data, until some other socket of the selector did something; the peer, writing into a zero window, never saw the
 * connection end (Ktor issue KTOR-10016). Here the selector always has one interest pending (a pipe nobody writes to), so
 * it keeps selecting and every select flushes the deferred closes.
 *
 * On Kotlin/Native it is Kuicksilver's own, over `poll` (`WSAPoll` on Windows; `PollSelector`), which takes a descriptor of
 * any number. macOS takes 10239 waiting sockets per selector; one past that fails alone.
 *
 * The selection loop runs on threads of the selector's own ([TcpThreads.ofOneSelector]), whatever dispatcher [context] has:
 * it blocks one, and work that blocks the threads of [context]'s dispatcher does not hold the sockets up.
 *
 * [onDeath] is told when the selector's selection loop ended by itself, with what ended it. On the JVM ktor-network's
 * `ActorSelectorManager` catches any failure of its loop, closes the selector and hands the failure only to the waits
 * registered then, so without it the cause was lost and every later wait saw a bare `ClosedSelectorException`. Such a
 * selector never selects again: the sockets on it fail, and a listener on it closes. A close or a cancellation of the
 * selector's scope is no death. [onDeath] runs on the selector's thread; whatever it throws is dropped (a virtual machine
 * error excepted).
 */
@InternalKuicksilverApi
public fun engineSelector(
    context: CoroutineContext,
    onDeath: ((Throwable) -> Unit)? = null,
): SelectorManager = platformSelector(context + TcpThreads.ofOneSelector(), onDeath)

/** [engineSelector] of the platform. */
internal expect fun platformSelector(
    context: CoroutineContext,
    onDeath: ((Throwable) -> Unit)?,
): SelectorManager
