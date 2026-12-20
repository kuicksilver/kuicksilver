// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/**
 * The final statuses after which the engine sends a request once more on its own, one table for HTTP/1.1, HTTP/2 and
 * HTTP/3. Each protocol still decides whether the body can go again (over HTTP/1.1 it was never sent after a 417; over
 * HTTP/2 and HTTP/3 the stream may have taken some of it), and the repeat's cause in the `retry` event is the
 * [StatusRepeat] this returns, whatever the protocol.
 *
 * - 417 (Expectation Failed) to a request sent with `Expect: 100-continue`: RFC 9110 section 10.1.1, "A client that
 *   receives a 417 (Expectation Failed) status code in response to a request containing a 100-continue expectation SHOULD
 *   repeat that request without a 100-continue expectation". Once: the repeat expects nothing, so its 417 is the answer.
 * - 421 (Misdirected Request) to a request sent on a connection of another origin (coalescing, ADR-0018): RFC 9110
 *   section 15.5.20, "A client that receives a 421 (Misdirected Request) response MAY retry the request, whether or not
 *   the request method is idempotent, over a different connection". Over HTTP/1.1 no request is coalesced, so a 421 is
 *   always the answer there; a 421 on a connection of the request's own origin is the answer on every protocol.
 */
internal fun statusRepeatOf(
    status: Int,
    expectsContinue: Boolean,
    coalesced: Boolean,
): StatusRepeat.Kind? =
    when {
        status == 421 && coalesced -> StatusRepeat.Kind.Misdirected
        status == 417 && expectsContinue -> StatusRepeat.Kind.ExpectationFailed
        else -> null
    }

/**
 * A final status of [statusRepeatOf]'s table answered the request, and the engine sends it again: the attempt's response
 * was dropped and its stream or connection given back first. The cause of the `retry` event on every protocol; thrown at
 * the application only as the cause of a [RequestBodyConsumedException], when the body could not go again.
 */
internal sealed class StatusRepeat(
    val kind: Kind,
    message: String,
) : Exception(message) {
    /** The rows of [statusRepeatOf]'s table. */
    enum class Kind(
        val status: Int,
    ) {
        ExpectationFailed(417),
        Misdirected(421),
    }
}

/** A 417 to `Expect: 100-continue`: the request goes once more without the expectation (RFC 9110 section 10.1.1). */
internal class ExpectationFailedRepeat : StatusRepeat(Kind.ExpectationFailed, "417 Expectation Failed to Expect: 100-continue")

/**
 * A 421 to a request on a connection of another origin (coalescing, ADR-0018): it goes once more on a connection of its
 * own origin (RFC 9110 section 15.5.20) unless [bodyConsumed].
 */
internal class MisdirectedRepeat(
    /** A body that cannot be produced again was (partly) taken: the request cannot go again. */
    val bodyConsumed: Boolean,
) : StatusRepeat(Kind.Misdirected, "421 Misdirected Request on a connection of another origin") {
    /** The failure of a call whose 421 cannot be repeated because its streamed body was taken. */
    fun consumed(): RequestBodyConsumedException =
        RequestBodyConsumedException(
            "421 Misdirected Request on a connection of another origin (connection coalescing), and the request's streamed " +
                "body was already consumed",
            this,
        )
}
