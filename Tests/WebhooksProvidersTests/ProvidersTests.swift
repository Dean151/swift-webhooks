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
import WebhooksGitHub
import WebhooksShopify
import WebhooksSlack
import WebhooksStripe

private let json = Data(#"{"test": 2432232314}"#.utf8)

private func expectMalformed(
    sourceLocation: SourceLocation = #_sourceLocation,
    _ body: () throws -> Void
) {
    let error = #expect(throws: WebhookError.self, sourceLocation: sourceLocation, performing: body)
    guard case .malformed = error else {
        Issue.record("Unexpected error: \(String(describing: error))", sourceLocation: sourceLocation)
        return
    }
}

/// Stripe publishes no vector: this one was computed with OpenSSL.
@Suite struct StripeVerifierTests {
    let secret = "whsec_test_secret"
    let date = Date(timeIntervalSince1970: 1_614_265_330)
    let signature = "10c96c6fd3f320fcfc264cdc4f476c15060ede8e8a08404cea2ddf3b72544a9c"

    @Test func acceptsSignature() throws {
        let headers = ["Stripe-Signature": "t=1614265330,v1=\(signature),v0=00"]
        try StripeVerifier(secret: secret).verify(json, headers: headers, at: date)
        try StripeVerifier(secrets: ["whsec_new", secret]).verify(json, headers: headers, at: date)
    }

    @Test func acceptsAnySignatureDuringRotation() throws {
        let other = String(repeating: "0", count: 64)
        try StripeVerifier(secret: secret).verify(
            json, headers: ["Stripe-Signature": "t=1614265330,v1=\(other),v1=\(signature)"], at: date
        )
    }

    @Test func ignoresTestSignatures() throws {
        #expect(throws: WebhookError.invalidSignature) {
            try StripeVerifier(secret: secret).verify(
                json, headers: ["Stripe-Signature": "t=1614265330,v0=\(signature)"], at: date
            )
        }
    }

    @Test func refusesReplayedAndAltered() throws {
        let verifier = try StripeVerifier(secret: secret)
        let headers = ["Stripe-Signature": "t=1614265330,v1=\(signature)"]
        #expect(throws: WebhookError.timestampOutOfTolerance) {
            try verifier.verify(json, headers: headers, at: date + 301)
        }
        #expect(throws: WebhookError.invalidSignature) {
            try verifier.verify(Data("{}".utf8), headers: headers, at: date)
        }
    }

    @Test(arguments: ["", "v1=00", "t=,v1=00", "t=now,v1=00", "t=1,t=2,v1=00", "garbage"])
    func refusesMalformedHeader(header: String) {
        expectMalformed {
            try StripeVerifier(secret: secret).verify(json, headers: ["Stripe-Signature": header], at: date)
        }
    }
}

@Suite struct GitHubVerifierTests {
    let secret = "It's a Secret to Everybody"
    let body = Data("Hello, World!".utf8)
    let headers = [
        "X-Hub-Signature-256": "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
    ]

    @Test func acceptsPublishedVector() throws {
        try GitHubVerifier(secret: secret).verify(body, headers: headers)
        try GitHubVerifier(secrets: ["new", secret]).verify(body, headers: headers)
    }

    @Test func refusesAlteredBodyAndOtherSecret() {
        #expect(throws: WebhookError.invalidSignature) {
            try GitHubVerifier(secret: secret).verify(json, headers: headers)
        }
        #expect(throws: WebhookError.invalidSignature) {
            try GitHubVerifier(secret: "other").verify(body, headers: headers)
        }
    }

    @Test(arguments: ["sha1=00", "sha256=xyz", "sha256=0", "757107ea"])
    func refusesMalformedHeader(header: String) {
        expectMalformed {
            try GitHubVerifier(secret: secret).verify(body, headers: ["X-Hub-Signature-256": header])
        }
    }

    @Test func refusesMissingHeader() {
        expectMalformed { try GitHubVerifier(secret: secret).verify(body, headers: [:]) }
    }
}

/// Shopify publishes no vector: this one was computed with OpenSSL.
@Suite struct ShopifyVerifierTests {
    let headers = ["X-Shopify-Hmac-Sha256": "sgOXwXPOyslkURfecoVLcbHplqQiXk7w7UVdviKcWLM="]

    @Test func acceptsSignature() throws {
        try ShopifyVerifier(secret: "shopify_secret").verify(json, headers: headers)
        try ShopifyVerifier(secrets: ["new", "shopify_secret"]).verify(json, headers: headers)
    }

    @Test func refusesAlteredBody() {
        #expect(throws: WebhookError.invalidSignature) {
            try ShopifyVerifier(secret: "shopify_secret").verify(Data("{}".utf8), headers: headers)
        }
    }

    @Test func refusesMalformedHeader() {
        expectMalformed {
            try ShopifyVerifier(secret: "shopify_secret").verify(json, headers: ["X-Shopify-Hmac-Sha256": "*"])
        }
    }
}

@Suite struct SlackVerifierTests {
    let secret = "8f742231b10e8888abcd99yyyzzz85a5"
    let date = Date(timeIntervalSince1970: 1_531_420_618)
    let body = Data(
        """
        token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V\
        &channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=\
        &response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN\
        &trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c
        """.utf8
    )
    let headers = [
        "X-Slack-Request-Timestamp": "1531420618",
        "X-Slack-Signature": "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503",
    ]

    @Test func acceptsPublishedVector() throws {
        try SlackVerifier(secret: secret).verify(body, headers: headers, at: date)
    }

    @Test func refusesReplayedAndAltered() throws {
        let verifier = try SlackVerifier(secret: secret)
        #expect(throws: WebhookError.timestampOutOfTolerance) {
            try verifier.verify(body, headers: headers, at: date + 301)
        }
        #expect(throws: WebhookError.invalidSignature) {
            try verifier.verify(json, headers: headers, at: date)
        }
    }

    @Test func refusesMalformedHeaders() {
        for (name, value) in [("X-Slack-Signature", "v1=00"), ("X-Slack-Request-Timestamp", "now")] {
            expectMalformed {
                try SlackVerifier(secret: secret)
                    .verify(body, headers: headers.merging([name: value]) { $1 }, at: date)
            }
        }
    }
}

/// Anybody can sign with an empty key.
@Test func emptySecretsAreRefused() {
    #expect(throws: WebhookError.invalidSecret) { try StripeVerifier(secret: "") }
    #expect(throws: WebhookError.invalidSecret) { try GitHubVerifier(secret: "") }
    #expect(throws: WebhookError.invalidSecret) { try ShopifyVerifier(secret: "") }
    #expect(throws: WebhookError.invalidSecret) { try SlackVerifier(secrets: []) }
}
