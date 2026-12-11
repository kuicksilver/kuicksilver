// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

// Stable options of the QUIC layer whose types come from another declaration (docs/guide/quic.md, "Congestion control";
// docs/guide/configuration.md): this source set opts in to nothing and its warnings are errors, so a stable option whose
// type is experimental fails the build here, as it would in an application (ADR-0026).
package io.kuicksilver.guide.quic

import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.Cubic
import io.kuicksilver.quic.NewReno
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.quicConfig

internal fun stableCongestionControllers(): List<QuicConfig> =
    listOf(
        quicConfig { congestionController = { NewReno() } },
        quicConfig { congestionController = { Cubic() } },
    )

/** Reading the option back is as stable as setting it: the factory's type is the interface itself. */
internal fun stableControllerFactory(): () -> CongestionController = { NewReno() }
