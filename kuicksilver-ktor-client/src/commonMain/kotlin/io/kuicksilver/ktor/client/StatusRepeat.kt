// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.http.HttpStatusCode

/**
 * The status of an HTTP/2 or HTTP/3 response as Ktor sees it. An invalid code, three digits outside 100..599, was read as a
 * 500 (RFC 9110 section 15); the code the server sent ([received]) is then its description, as over HTTP/1.1, whose status
 * line has a reason phrase after it.
 */
internal fun responseStatusOf(
    status: Int,
    received: Int,
): HttpStatusCode =
    if (received == status) HttpStatusCode.fromValue(status) else HttpStatusCode(status, received.toString().padStart(3, '0'))

/**
 * The final statuses after which the engine sends a request once more on its own, one table for HTTP/1.1, HTTP/2 and
 * HTTP/3, with one body rule ([bodyGoesAgain]) for every row and protocol; the repeat's cause in the `retry` event is the
 * [StatusRepeat] of the row, whatever the protocol.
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
 * The body rule of [statusRepeatOf]'s table, every row and protocol: the request goes again only when its body can be
 * sent whole once more, because it is [replayable] (absent, bytes, or a writer that runs afresh) or [untouched] (none
 * of a streamed body was taken yet: over HTTP/1.1 it was never sent, the 417 came before the 100 Continue or the wait
 * for it ended; over HTTP/2 the stream had not started it; over HTTP/3 the one atomic keep against the sender's first
 * take won). [untouched] is asked only for a body that is not [replayable], since over HTTP/3 asking keeps the body.
 * When the body cannot go again, a 417 is the call's answer and a 421 the call's failure ([MisdirectedRepeat.consumed]).
 */
internal inline fun bodyGoesAgain(
    replayable: Boolean,
    untouched: () -> Boolean,
): Boolean = replayable || untouched()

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
