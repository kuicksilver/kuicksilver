// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * The library's lock for short sections of common code that never suspend, block or call out: a few field or collection
 * operations, one call of a sans-IO core, one AEAD operation. Common code has no monitor, and such sections are also
 * entered where nothing can suspend (completion handlers, `finally` blocks of cancelled coroutines), so a waiter spins;
 * a holder leaves after a few instructions.
 *
 * The rules every section keeps:
 * - nothing inside suspends, blocks, does I/O or sets up a key;
 * - nothing inside takes the lock again: it is not reentrant, and a second [withLock] on the same thread never returns.
 *   Code handed in from outside runs after the section where it can call back into the lock's owner; code that runs
 *   inside (the HTTP/2 server's priority parser) is quick and never calls back;
 * - an exception leaves the section and releases the lock.
 *
 * One implementation for every module, so that a change of how the library waits (a backoff, a holder check in tests) is
 * made in one place.
 */
@InternalKuicksilverApi
@OptIn(ExperimentalAtomicApi::class)
public class SpinLock {
    private val held = AtomicInt(0)

    /** Takes the lock, spinning while another thread holds it. Pair every call with [unlock]; prefer [withLock]. */
    public fun lock() {
        while (!held.compareAndSet(0, 1)) {
            // the holder runs a few instructions and leaves; nothing in a section suspends or blocks
        }
    }

    /** Releases the lock taken with [lock]. */
    public fun unlock() {
        held.store(0)
    }

    /** Runs [block] under the lock and returns its result; the lock is released also when [block] throws. */
    public inline fun <T> withLock(block: () -> T): T {
        lock()
        try {
            return block()
        } finally {
            unlock()
        }
    }
}
