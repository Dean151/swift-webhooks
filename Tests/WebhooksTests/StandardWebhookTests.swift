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

import Foundation
import Testing
import Webhooks

/// The vectors of the reference libraries.
private enum Reference {
    static let secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
    static let id = "msg_p5jXN8AQM9LWM0D4loKWxJek"
    static let timestamp = "1614265330"
    static let date = Date(timeIntervalSince1970: 1_614_265_330)
    static let body = Data(#"{"test": 2432232314}"#.utf8)
    static let signature = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="

    static func headers(
        id: String? = id,
        timestamp: String? = timestamp,
        signature: String? = signature
    ) -> [String: String] {
        var headers: [String: String] = [:]
        headers["webhook-id"] = id
        headers["webhook-timestamp"] = timestamp
        headers["webhook-signature"] = signature
        return headers
    }
}

private let otherSecret = "whsec_C2FVsBQIhrscChlQIMV+b5sSYspob7oD"

private struct TestEvent: Decodable, Equatable {
    var test: Int
}

@Suite struct StandardWebhookVerifierTests {
    @Test(arguments: [Reference.secret, "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"])
    func acceptsReferenceVector(secret: String) throws {
        let verifier = try StandardWebhookVerifier(secret: secret)
        let event = try verifier.verify(
            Reference.body, headers: Reference.headers(), as: TestEvent.self, at: Reference.date
        )
        #expect(event == TestEvent(test: 2_432_232_314))
    }

    @Test func acceptsBinaryReferenceVector() throws {
        try StandardWebhookVerifier(secret: Reference.secret).verify(
            Array(UInt8.min...UInt8.max),
            headers: Reference.headers(signature: "v1,sEcZ042G8Crqgxbybb3y0eDxQR3TcfYsk11I1XULhSI="),
            at: Reference.date
        )
    }

    @Test func headerNamesIgnoreCase() throws {
        let headers = [
            "Webhook-Id": Reference.id,
            "WEBHOOK-TIMESTAMP": Reference.timestamp,
            "Webhook-Signature": Reference.signature,
        ]
        try StandardWebhookVerifier(secret: Reference.secret)
            .verify(Reference.body, headers: headers, at: Reference.date)
    }

    @Test func findsTheRightSignatureAmongOthers() throws {
        let signature = "v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc= v2a,AAAA nonsense v1, \(Reference.signature)"
        try StandardWebhookVerifier(secret: Reference.secret)
            .verify(Reference.body, headers: Reference.headers(signature: signature), at: Reference.date)
    }

    @Test(arguments: [
        "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OA=",
        "v2,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
        "g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
        "v1,g0hM9SsE",
        "v1,",
        "v1,not base64",
        " ",
    ])
    func refusesOtherSignatures(signature: String) throws {
        let verifier = try StandardWebhookVerifier(secret: Reference.secret)
        #expect(throws: WebhookError.invalidSignature) {
            try verifier.verify(
                Reference.body, headers: Reference.headers(signature: signature), at: Reference.date
            )
        }
    }

    @Test func refusesAlteredContent() throws {
        let verifier = try StandardWebhookVerifier(secret: Reference.secret)
        #expect(throws: WebhookError.invalidSignature) {
            try verifier.verify(
                Data(#"{"test":2432232314}"#.utf8), headers: Reference.headers(), at: Reference.date
            )
        }
        #expect(throws: WebhookError.invalidSignature) {
            try verifier.verify(Reference.body, headers: Reference.headers(id: "msg_other"), at: Reference.date)
        }
        #expect(throws: WebhookError.invalidSignature) {
            try verifier.verify(
                Reference.body, headers: Reference.headers(timestamp: "1614265331"), at: Reference.date
            )
        }
    }

    @Test(arguments: [-300.0, 300])
    func acceptsTimestampWithinTolerance(offset: TimeInterval) throws {
        try StandardWebhookVerifier(secret: Reference.secret)
            .verify(Reference.body, headers: Reference.headers(), at: Reference.date + offset)
    }

    @Test(arguments: [-301.0, 301])
    func refusesTimestampOutOfTolerance(offset: TimeInterval) throws {
        let verifier = try StandardWebhookVerifier(secret: Reference.secret)
        #expect(throws: WebhookError.timestampOutOfTolerance) {
            try verifier.verify(Reference.body, headers: Reference.headers(), at: Reference.date + offset)
        }
    }

    @Test func toleranceCanBeChanged() throws {
        let verifier = try StandardWebhookVerifier(secret: Reference.secret, tolerance: .seconds(10))
        #expect(throws: WebhookError.timestampOutOfTolerance) {
            try verifier.verify(Reference.body, headers: Reference.headers(), at: Reference.date + 11)
        }
    }

    @Test(arguments: [
        Reference.headers(id: nil),
        Reference.headers(timestamp: nil),
        Reference.headers(signature: nil),
        Reference.headers(id: ""),
        Reference.headers(signature: ""),
        Reference.headers(timestamp: "yesterday"),
        Reference.headers(timestamp: "-1614265330"),
        Reference.headers(timestamp: "1614265330.5"),
        Reference.headers(timestamp: "99999999999999999999999"),
        Reference.headers().merging(["Webhook-Id": "msg_other"]) { $1 },
    ])
    func refusesMalformedHeaders(headers: [String: String]) throws {
        let verifier = try StandardWebhookVerifier(secret: Reference.secret)
        let error = #expect(throws: WebhookError.self) {
            try verifier.verify(Reference.body, headers: headers, at: Reference.date)
        }
        guard case .malformed = error else {
            Issue.record("Unexpected error: \(String(describing: error))")
            return
        }
    }

    @Test func authenticButUndecodableIsADecodingError() throws {
        let verifier = try StandardWebhookVerifier(secret: Reference.secret)
        #expect(throws: DecodingError.self) {
            try verifier.verify(
                Reference.body, headers: Reference.headers(), as: [String].self, at: Reference.date
            )
        }
    }

    @Test(arguments: ["", "whsec_", "whsec_é", "not base64!", "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w="])
    func refusesInvalidSecrets(secret: String) {
        #expect(throws: WebhookError.invalidSecret) { try StandardWebhookVerifier(secret: secret) }
        #expect(throws: WebhookError.invalidSecret) { try StandardWebhookSigner(secret: secret) }
        #expect(throws: WebhookError.invalidSecret) {
            try StandardWebhookVerifier(secrets: [Reference.secret, secret])
        }
    }

    @Test func refusesNoSecretAtAll() {
        #expect(throws: WebhookError.invalidSecret) { try StandardWebhookVerifier(secrets: []) }
    }
}

@Suite struct StandardWebhookSignerTests {
    @Test func producesReferenceVector() throws {
        let headers = try StandardWebhookSigner(secret: Reference.secret)
            // Fractions of a second are dropped.
            .sign(id: Reference.id, timestamp: Reference.date + 0.9, body: Reference.body)
        #expect(headers == Reference.headers())
    }

    /// Each side may change its secret first.
    @Test func rotation() throws {
        let old = Reference.secret
        let new = otherSecret
        let both = try StandardWebhookSigner(secrets: [new, old])
            .sign(id: "msg_1", timestamp: .now, body: Reference.body)
        for secret in [old, new] {
            try StandardWebhookVerifier(secret: secret).verify(Reference.body, headers: both)
            let single = try StandardWebhookSigner(secret: secret)
                .sign(id: "msg_1", timestamp: .now, body: Reference.body)
            try StandardWebhookVerifier(secrets: [new, old]).verify(Reference.body, headers: single)
        }
    }

    @Test(arguments: ["", "msg.1", "msg 1", "msg\r\nX-Admin: 1", "msg_é"])
    func refusesUnsafeIDs(id: String) throws {
        let signer = try StandardWebhookSigner(secret: Reference.secret)
        #expect(throws: WebhookError.malformed("invalid message id")) {
            try signer.sign(id: id, timestamp: .now, body: Reference.body)
        }
    }

    @Test(arguments: [-1, .infinity, .nan, 1e300])
    func refusesImpossibleTimestamps(seconds: TimeInterval) throws {
        let signer = try StandardWebhookSigner(secret: Reference.secret)
        #expect(throws: WebhookError.malformed("invalid timestamp")) {
            try signer.sign(id: "msg_1", timestamp: Date(timeIntervalSince1970: seconds), body: Reference.body)
        }
    }

    @Test(arguments: ["MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaS", "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSwBr"])
    func acceptsUnpaddedSecrets(secret: String) throws {
        let padded = secret + String(repeating: "=", count: 4 - secret.count % 4)
        let headers = try StandardWebhookSigner(secret: secret).sign(id: "msg_1", timestamp: .now, body: Reference.body)
        try StandardWebhookVerifier(secret: padded).verify(Reference.body, headers: headers)
    }

    @Test func generatedSecretsAreUsable() throws {
        let secret = StandardWebhookSigner.generateSecret()
        #expect(secret.hasPrefix("whsec_"))
        #expect(Data(base64Encoded: String(secret.dropFirst(6)))?.count == 32)
        #expect(secret != StandardWebhookSigner.generateSecret())
        _ = try StandardWebhookVerifier(secret: secret)
    }
}
