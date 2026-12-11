// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * Repository paths (files or directories, relative to the root) that a project's JVM tests read at run time besides their
 * sources, their resources and the fuzz inputs kuicksilver.kmp declares: the guides whose code blocks and configuration
 * samples GuideSamplesTest and EngineMainTest check against the code. kuicksilver.kmp makes them inputs of the project's
 * JVM test tasks, so a change to a guide alone runs those tests again instead of reusing an up-to-date or cached result.
 * tools/check/test-reads.py fails on a test that reads a repository path not covered here, and on a path here that is gone.
 */
val testReads: Map<String, List<String>> =
    mapOf(
        ":kuicksilver-http3" to listOf("docs/guide"),
        ":kuicksilver-ktor-client" to listOf("docs/guide"),
        ":kuicksilver-ktor-server" to listOf("docs/guide"),
    )
