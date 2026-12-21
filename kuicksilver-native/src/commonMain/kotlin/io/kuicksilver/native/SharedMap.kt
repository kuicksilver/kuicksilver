// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * The library's map that several threads read and replace: an immutable snapshot, copied on write and published through an
 * atomic, so a reader never waits ([load] is one atomic read).
 *
 * Every snapshot is made shareable ([sharedSnapshot]) before it is published. Kotlin/Native's `HashMap`, which
 * `LinkedHashMap`, `mapOf`, `buildMap`, `+`, `-` and `toMap` all make, creates its `entries`, `keys` and `values` views the
 * first time they are asked for and stores them without synchronisation (kotlin-stdlib nativeWasmMain `HashMap.kt`,
 * `entriesView`). A copy of a shared snapshot (`LinkedHashMap(m)` and `m + pair` read `m.entries`), a loop over it or
 * `filter` on it from several threads at once could then find the view another thread had just stored with its map still
 * unset, and the process crashed (SIGSEGV in `HashMapEntrySetBase.isEmpty`, run on linux-arm64 and reproduced on
 * macosArm64: `MemoryNetwork.open` under concurrent opens). A map nobody mutates after publication is thus not safe to
 * share on Kotlin/Native unless its views were made before. On the JVM and Android the views are made lazily too, but their
 * final fields publish them safely; making them here changes nothing there.
 *
 * The rules: what [compareAndSet], [exchange] and [update] are given is a map this thread made (a copy, `m + pair`,
 * `m - key`, `emptyMap()`) or a snapshot of this holder, never a map another thread may read meanwhile; a reader may copy,
 * iterate and filter a snapshot freely. A HashSet needs none of this (it iterates its map's keys without a view).
 */
@InternalKuicksilverApi
@OptIn(ExperimentalAtomicApi::class)
public class SharedMap<K, V>(
    initial: Map<K, V> = emptyMap(),
) {
    private val ref = AtomicReference(initial.sharedSnapshot())

    /** The current snapshot: never changed, safe to copy and iterate on any thread. */
    public fun load(): Map<K, V> = ref.load()

    /** Publishes [new] (made shareable first) when the snapshot is still [expected]; whether it did. */
    public fun compareAndSet(
        expected: Map<K, V>,
        new: Map<K, V>,
    ): Boolean = ref.compareAndSet(expected, new.sharedSnapshot())

    /** Publishes [new] (made shareable first) and returns the snapshot it replaced. */
    public fun exchange(new: Map<K, V>): Map<K, V> = ref.exchange(new.sharedSnapshot())

    /** Replaces the snapshot with [transform]'s result for it, retrying when another thread replaced it meanwhile. */
    public inline fun update(transform: (Map<K, V>) -> Map<K, V>) {
        while (true) {
            val now = load()
            if (compareAndSet(now, transform(now))) return
        }
    }
}

/**
 * This map, its `entries`, `keys` and `values` views made now, so that threads that read it later only read (see
 * [SharedMap]): for a map this thread just made and is about to share, a constant held in an `object` or at the top level
 * among them. Returns the map itself.
 */
@InternalKuicksilverApi
public fun <K, V> Map<K, V>.sharedSnapshot(): Map<K, V> {
    // each getter stores its view in the map (Kotlin/Native); the reads are what this function is for
    entries
    keys
    values
    return this
}
