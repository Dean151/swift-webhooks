//
//  MIT License
//
//  Copyright (c) 2026 Thomas Durand
//
//  Permission is hereby granted, free of charge, to any person obtaining a copy
//  of this software and associated documentation files (the "Software"), to deal
//  in the Software without restriction, including without limitation the rights
//  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//  copies of the Software, and to permit persons to whom the Software is
//  furnished to do so, subject to the following conditions:
//
//  The above copyright notice and this permission notice shall be included in all
//  copies or substantial portions of the Software.
//
//  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//  SOFTWARE.
//

#if Vapor
import Foundation
import Testing
import VaporTesting
import WebhooksVapor

private struct TestEvent: Content {
    var test: Int
}

@Suite struct WebhooksVaporTests {
    private static let secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
    /// The spacing would not survive decoding and encoding again.
    private static let body = #"{ "test" :  1 }"#

    private func headers(body: String = body, timestamp: Date = .now) throws -> HTTPHeaders {
        let signed = try StandardWebhookSigner(secret: Self.secret)
            .sign(id: "msg_1", timestamp: timestamp, body: Data(body.utf8))
        var headers = HTTPHeaders(signed.map { ($0.key, $0.value) })
        headers.contentType = .json
        return headers
    }

    private func routes(_ app: Application) throws {
        let verifier = try StandardWebhookVerifier(secret: Self.secret)
        app.post("function") { try await $0.verifyWebhook(with: verifier, as: TestEvent.self) }
        app.on(.POST, "streamed", body: .stream) {
            try await $0.verifyWebhook(with: verifier, as: TestEvent.self, maxSize: 64)
        }
        app.grouped(WebhookMiddleware(verifier)).post("middleware") { try $0.content.decode(TestEvent.self) }
        app.grouped(WebhookMiddleware(verifier)).on(.POST, "streamed-middleware", body: .stream) {
            try $0.content.decode(TestEvent.self)
        }
    }

    @Test(arguments: ["function", "streamed", "middleware", "streamed-middleware"])
    func verifiesBeforeDecoding(path: String) async throws {
        try await withApp(configure: routes) { app in
            let authentic = try headers()
            try await app.testing().test(.POST, path, headers: authentic, body: ByteBuffer(string: Self.body)) {
                #expect($0.status == .ok)
                #expect($0.body.string == #"{"test":1}"#)
            }
            // Same JSON, other bytes.
            try await app.testing().test(.POST, path, headers: authentic, body: ByteBuffer(string: #"{"test":1}"#)) {
                #expect($0.status == .unauthorized)
            }
            let old = try headers(timestamp: .now - 3600)
            try await app.testing().test(.POST, path, headers: old, body: ByteBuffer(string: Self.body)) {
                #expect($0.status == .unauthorized)
            }
            try await app.testing().test(.POST, path, body: ByteBuffer(string: Self.body)) {
                #expect($0.status == .badRequest)
            }
        }
    }

    @Test func refusesLargeStreamedBody() async throws {
        try await withApp(configure: routes) { app in
            let body = #"{"test":1}"# + String(repeating: " ", count: 100)
            let headers = try headers(body: body)
            try await app.testing(method: .running(port: 0))
                .test(.POST, "streamed", headers: headers, body: ByteBuffer(string: body)) {
                    #expect($0.status == .payloadTooLarge)
                }
        }
    }
}
#endif
