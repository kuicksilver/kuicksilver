// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

import Shared
import SwiftUI

/// GET of a configurable URL: through the app's `HttpClient(Kuicksilver)` (what an app uses), or on a raw `Http3Endpoint`.
struct Http3View: View {
    @EnvironmentObject private var model: AppModel
    @State private var url = "https://cloudflare-quic.com/"
    @State private var raw = false
    @State private var running: SampleTask?
    @State private var result: HttpResult?
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Request") {
                    TextField("https://host[:port]/path", text: $url)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Picker("Client", selection: $raw) {
                        Text("HttpClient").tag(false)
                        Text("Raw HTTP/3").tag(true)
                    }
                    .pickerStyle(.segmented)
                    Button(running == nil ? "GET" : "Cancel") { running == nil ? get() : cancel() }
                }
                if let result {
                    Section("Response") {
                        LabeledContent("Status", value: "\(result.status)")
                        LabeledContent("Protocol", value: result.servedBy)
                        LabeledContent("Server", value: result.remote)
                        LabeledContent("Time", value: "\(result.elapsedMs) ms")
                        LabeledContent("Smoothed RTT", value: String(format: "%.1f ms", result.smoothedRttMs))
                        LabeledContent("Body", value: "\(result.bodyBytes) bytes")
                    }
                    Section("Headers") { Text(result.headers).font(.caption.monospaced()).textSelection(.enabled) }
                    Section("Body (first 4 KiB)") { Text(result.bodyPreview).font(.caption.monospaced()).textSelection(.enabled) }
                }
                if let error { Section("Error") { Text(error).foregroundStyle(.red).textSelection(.enabled) } }
            }
            .navigationTitle("HTTP/3")
        }
    }

    private func get() {
        result = nil; error = nil
        let done: (HttpResult?, String?) -> Void = { r, e in result = r; error = e; running = nil }
        running = raw ? model.facade.http3Get(url: url, trust: model.trust, onResult: done)
            : model.facade.httpGet(url: url, trust: model.trust, onResult: done)
    }

    private func cancel() { running?.cancel(); running = nil }
}
