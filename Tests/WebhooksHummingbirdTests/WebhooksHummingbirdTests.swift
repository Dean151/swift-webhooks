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

#if Hummingbird
import Foundation
import HTTPTypes
import Hummingbird
import HummingbirdTesting
import Testing
import WebhooksHummingbird

private struct TestEvent: ResponseCodable {
    var test: Int
}

@Suite struct WebhooksHummingbirdTests {
    private static let secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
    /// The spacing would not survive decoding and encoding again.
    private static let body = #"{ "test" :  1 }"#

    private func headers(body: String = body, timestamp: Date = .now) throws -> HTTPFields {
        let signed = try StandardWebhookSigner(secret: Self.secret)
            .sign(id: "msg_1", timestamp: timestamp, body: Data(body.utf8))
        var fields = HTTPFields()
        for (name, value) in signed {
            fields[try #require(HTTPField.Name(name))] = value
        }
        return fields
    }

    private func application() throws -> some ApplicationProtocol {
        let verifier = try StandardWebhookVerifier(secret: Self.secret)
        let router = Router()
        router.post("function") { request, _ in
            var request = request
            return try await request.verifyWebhook(with: verifier, as: TestEvent.self, maxSize: 64)
        }
        router.group("middleware")
            .add(middleware: WebhookMiddleware(verifier, maxSize: 64))
            .post { try await $0.decode(as: TestEvent.self, context: $1) }
        return Application(router: router)
    }

    @Test(arguments: ["/function", "/middleware"])
    func verifiesBeforeDecoding(uri: String) async throws {
        try await application().test(.router) { client in
            let authentic = try headers()
            try await client.execute(uri: uri, method: .post, headers: authentic, body: ByteBuffer(string: Self.body)) {
                #expect($0.status == .ok)
                #expect(String(buffer: $0.body) == #"{"test":1}"#)
            }
            // Same JSON, other bytes.
            try await client.execute(
                uri: uri, method: .post, headers: authentic, body: ByteBuffer(string: #"{"test":1}"#)
            ) {
                #expect($0.status == .unauthorized)
            }
            let old = try headers(timestamp: .now - 3600)
            try await client.execute(uri: uri, method: .post, headers: old, body: ByteBuffer(string: Self.body)) {
                #expect($0.status == .unauthorized)
            }
            try await client.execute(uri: uri, method: .post, body: ByteBuffer(string: Self.body)) {
                #expect($0.status == .badRequest)
            }
            let large = Self.body + String(repeating: " ", count: 100)
            try await client.execute(
                uri: uri, method: .post, headers: try headers(body: large), body: ByteBuffer(string: large)
            ) {
                #expect($0.status == .contentTooLarge)
            }
        }
    }
}
#endif
