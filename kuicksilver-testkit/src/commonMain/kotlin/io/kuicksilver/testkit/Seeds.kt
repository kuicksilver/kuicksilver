// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

/**
 * The seed a run was asked to repeat, or null: `-Pkuicksilver.test.seed=<n>` for the JVM and Kotlin/Native test tasks (the
 * system property of that name, the environment variable `KSL_TEST_SEED`).
 */
public expect fun givenSeed(): Long?

/**
 * Runs [test] with each of the seeds 1 to [count], or only with the one the run was given ([givenSeed]). A failure names its
 * seed and how to repeat it.
 */
public inline fun forEachSeed(
    count: Int,
    test: (seed: Long) -> Unit,
) {
    for (seed in givenSeed()?.let { it..it } ?: 1L..count) withSeed(seed) { test(seed) }
}

/** Runs [test]; a failure of it names [seed] and how to repeat it. */
public inline fun <T> withSeed(
    seed: Long,
    test: () -> T,
): T =
    try {
        test()
    } catch (e: Throwable) {
        throw AssertionError("seed $seed (repeat it with -Pkuicksilver.test.seed=$seed): ${e.message ?: e}", e)
    }
