// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.dns

import io.kuicksilver.ktor.client.ExpiryClock
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.Test
import kotlin.time.Duration.Companion.seconds

/**
 * One lookup per name at a time: requests on several threads that ask for the same name wait for one answer and each reads
 * its related RRsets and addresses. With caching off (no network change seen, or after `stopCaching`) nothing read those
 * maps before the answer was handed out, and on Kotlin/Native the first reads of a fresh map's views on several threads at
 * once crashed the process (SIGSEGV in `HashMapEntrySetBase`): the answer's maps are made shareable when it is built.
 */
@OptIn(ExperimentalAtomicApi::class)
class HttpsRecordsConcurrencyTest {
    private fun rec(owner: String) = SvcbRecord(1, ".", listOf("h3"), false, null, emptyList(), emptyList(), 300, owner)

    private fun answer(name: String): DnsAnswer {
        val alias = "svc.$name"
        return DnsAnswer(
            listOf(rec(name)),
            related = LinkedHashMap<String, List<SvcbRecord>>().apply { put(alias, listOf(rec(alias))) },
            addresses =
                LinkedHashMap<String, Pair<List<ByteArray>, Long>>().apply {
                    put(
                        alias,
                        listOf(byteArrayOf(192.toByte(), 0, 2, 1)) to 300L,
                    )
                },
            chain = setOf(name),
            cnames = LinkedHashMap<String, List<String>>().apply { put(alias, emptyList()) },
        )
    }

    @Test fun oneAnswerReadOnEightThreadsAtOnceWithCachingOff() =
        runBlocking<Unit> {
            val arrived = Array(NAMES) { AtomicInt(0) }
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                val records =
                    HttpsRecords({ name ->
                        // the lookup answers once every request for the name waits for it, so they all get this answer
                        val i = name.removePrefix("h").substringBefore('.').toInt()
                        while (arrived[i].load() < THREADS) yield()
                        answer(name)
                    }, scope, 30.seconds, ExpiryClock { 0L }, caching = false)
                withContext(Dispatchers.Default) {
                    val go = CompletableDeferred<Unit>()
                    coroutineScope {
                        repeat(THREADS) {
                            launch {
                                go.await()
                                for (i in 0 until NAMES) {
                                    arrived[i].incrementAndFetch()
                                    val r = records.resolve("h$i.example", 443, setOf("h3"))
                                    check(r is HttpsResolution.Endpoints) { "h$i.example: $r" }
                                }
                            }
                        }
                        go.complete(Unit)
                    }
                }
            } finally {
                scope.cancel()
            }
        }

    private companion object {
        const val THREADS = 8

        /** Names asked, each by every worker: a few seconds on the slowest CI runner. */
        const val NAMES = 5_000
    }
}
