// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.recovery

/**
 * Dense ids `0 until size` for (int key, object) pairs, the object compared by identity: open addressing with linear probing,
 * kept at most half full, cleared in O(size) (only the slots it used). Loss detection groups the lost packets of one detection by
 * path and congestion controller with it, the connection's listener its controllers of one ACK frame, ECN its paths: a peer that
 * keeps changing its address makes any number of controllers and paths (RFC 9000 section 9.4), so a scan of the ones seen so far
 * per packet would cost the square of them. Nothing is allocated once the arrays hold the most pairs seen.
 *
 * The object's identity hash ([identityHash]) spreads the pairs of one key, never its `hashCode`: an application's controller
 * may base that on state its events change between two lookups of one ACK frame (it would get a second id), compute it slowly or
 * throw from it. Colliding identity hashes only make the probes longer, never a wrong id.
 */
internal class GroupTable(
    initialIds: Int = 8,
) {
    // id + 1 of the pair in each slot, 0: empty; none for no ids ([NO_GROUPS]): every idOf then goes to grow, which refuses
    private var slots = if (initialIds == 0) IntArray(0) else IntArray(slotsFor(initialIds))
    private var keys = IntArray(initialIds)
    private var objects = arrayOfNulls<Any>(initialIds)
    private var slotOf = IntArray(initialIds)

    /** The pairs given an id since the last [clear]. */
    var size: Int = 0
        private set

    /** Whether the last [idOf] gave a new id. */
    var lastWasNew: Boolean = false
        private set

    /** Slots examined by [idOf] since the table was made, for the complexity tests. */
    internal var probesForTest: Long = 0

    /** The id of ([key], [obj]): the existing one, or the next one (then [lastWasNew]). */
    fun idOf(
        key: Int,
        obj: Any?,
    ): Int {
        if (2 * (size + 1) > slots.size) grow()
        val mask = slots.size - 1
        var i = hash(key, obj) and mask
        while (true) {
            probesForTest++
            val s = slots[i]
            if (s == 0) break
            val id = s - 1
            if (keys[id] == key && objects[id] === obj) {
                lastWasNew = false
                return id
            }
            i = (i + 1) and mask
        }
        val id = size++
        if (id == keys.size) {
            val n = maxOf(4, id * 2)
            keys = keys.copyOf(n)
            objects = objects.copyOf(n)
            slotOf = slotOf.copyOf(n)
        }
        keys[id] = key
        objects[id] = obj
        slotOf[id] = i
        slots[i] = id + 1
        lastWasNew = true
        return id
    }

    /** The id of ([key], [obj]), or -1 when the pair has none (none is given). */
    fun find(
        key: Int,
        obj: Any?,
    ): Int {
        check(slots.isNotEmpty()) { SHARED }
        val mask = slots.size - 1
        var i = hash(key, obj) and mask
        while (true) {
            probesForTest++
            val s = slots[i]
            if (s == 0) return -1
            val id = s - 1
            if (keys[id] == key && objects[id] === obj) return id
            i = (i + 1) and mask
        }
    }

    fun key(id: Int): Int = keys[id]

    fun obj(id: Int): Any? = objects[id]

    /** Forgets every pair (and the references to their objects); writes nothing when there is none ([NO_GROUPS]). */
    fun clear() {
        if (size == 0) return
        for (id in 0 until size) {
            slots[slotOf[id]] = 0
            objects[id] = null
        }
        size = 0
    }

    private fun grow() {
        check(slots.isNotEmpty()) { SHARED }
        slots = IntArray(slots.size * 2)
        val mask = slots.size - 1
        for (id in 0 until size) {
            var i = hash(keys[id], objects[id]) and mask
            while (slots[i] != 0) i = (i + 1) and mask
            slots[i] = id + 1
            slotOf[id] = i
        }
    }

    private companion object {
        const val SHARED = "NO_GROUPS is shared by every connection, never written"

        fun slotsFor(ids: Int): Int {
            var n = 16
            while (n < 2 * ids) n *= 2
            return n
        }

        /** murmur3's 32-bit finalizer over the key and the object's identity hash. */
        fun hash(
            key: Int,
            obj: Any?,
        ): Int {
            var h = key * -0x61c88647 + (if (obj == null) 0 else identityHash(obj))
            h = h xor (h ushr 16)
            h *= -0x7a143595
            h = h xor (h ushr 13)
            h *= -0x3d4d51cb
            h = h xor (h ushr 16)
            return h
        }
    }
}

/**
 * The table of a user that needs none yet (the loss grouping, ECN's paths, the controllers of an ACK frame before their first
 * crowd): one shared by every connection and never written, so a connection holds no room for it. Its users replace it with a
 * table of their own before the first [GroupTable.idOf] and test for it by identity; it has no slots, so a [GroupTable.idOf] or
 * [GroupTable.find] on it throws instead of letting connections write one table at once. Made on the JVM with the first
 * connection (the first access to this file's class), it also loads the class before any steady state: a class first loaded at
 * a compiled loop's trap allocates there (about 18 KB, CoreAllocationTest), at a moment only the JIT decides.
 */
internal val NO_GROUPS = GroupTable(0)
