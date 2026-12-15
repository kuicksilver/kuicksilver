// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.events.Events
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationEnvironment
import io.ktor.server.engine.ApplicationEngineFactory

/**
 * `embeddedServer(Kuicksilver) { ... }`: HTTP/2 and HTTP/1.1 over TLS on TCP and HTTP/3 on UDP, on the same port
 * (docs/guide/ktor.md).
 *
 * @sample io.kuicksilver.ktor.server.samples.serveHello
 */
public object Kuicksilver : ApplicationEngineFactory<KuicksilverApplicationEngine, KuicksilverApplicationEngine.Configuration> {
    /** A new [KuicksilverApplicationEngine.Configuration] with [configure] applied. */
    override fun configuration(
        configure: KuicksilverApplicationEngine.Configuration.() -> Unit,
    ): KuicksilverApplicationEngine.Configuration = KuicksilverApplicationEngine.Configuration().apply(configure)

    /** A new [KuicksilverApplicationEngine] for [environment]; it does not listen before it is started. */
    override fun create(
        environment: ApplicationEnvironment,
        monitor: Events,
        developmentMode: Boolean,
        configuration: KuicksilverApplicationEngine.Configuration,
        applicationProvider: () -> Application,
    ): KuicksilverApplicationEngine =
        KuicksilverApplicationEngine(environment, monitor, developmentMode, configuration, applicationProvider)
}
