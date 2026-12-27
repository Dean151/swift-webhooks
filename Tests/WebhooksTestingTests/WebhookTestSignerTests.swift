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
import WebhooksTesting

@Suite struct WebhookTestSignerTests {
    static let secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
    static let body = Data(#"{ "test" :  1 }"#.utf8)

    static func pairs() throws -> [(signer: WebhookTestSigner, verifier: any WebhookVerifier, isTimed: Bool)] {
        [
            (try .standard(secret: secret), try StandardWebhookVerifier(secret: secret), true),
            (try .stripe(secret: secret), try StripeVerifier(secret: secret), true),
            (try .gitHub(secret: secret), try GitHubVerifier(secret: secret), false),
            (try .shopify(secret: secret), try ShopifyVerifier(secret: secret), false),
            (try .slack(secret: secret), try SlackVerifier(secret: secret), true),
        ]
    }

    @Test func verifiersAcceptSignatures() throws {
        for (signer, verifier, _) in try Self.pairs() {
            let headers = try signer.sign(Self.body)
            try verifier.verify(Self.body, headers: headers)
            #expect(throws: WebhookError.invalidSignature) {
                try verifier.verify(Data("{}".utf8), headers: headers)
            }
        }
    }

    @Test func oldDatesAreRefusedWhenSigned() throws {
        for (signer, verifier, isTimed) in try Self.pairs() {
            let headers = try signer.sign(Self.body, at: Date() - 3600)
            if isTimed {
                #expect(throws: WebhookError.timestampOutOfTolerance) {
                    try verifier.verify(Self.body, headers: headers)
                }
            } else {
                try verifier.verify(Self.body, headers: headers)
            }
        }
    }

    /// Computed apart from the package, so that a mistake shared by a signer
    /// and its verifier cannot hide.
    @Test func matchesKnownSignatures() throws {
        let json = Data(#"{"test": 2432232314}"#.utf8)
        #expect(
            try WebhookTestSigner.stripe(secret: "whsec_test_secret")
                .sign(json, at: Date(timeIntervalSince1970: 1_614_265_330)) == [
                    "Stripe-Signature":
                        "t=1614265330,v1=10c96c6fd3f320fcfc264cdc4f476c15060ede8e8a08404cea2ddf3b72544a9c"
                ]
        )
        #expect(
            try WebhookTestSigner.gitHub(secret: "It's a Secret to Everybody").sign(Data("Hello, World!".utf8)) == [
                "X-Hub-Signature-256": "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
            ]
        )
        #expect(
            try WebhookTestSigner.shopify(secret: "shopify_secret").sign(json)
                == ["X-Shopify-Hmac-Sha256": "sgOXwXPOyslkURfecoVLcbHplqQiXk7w7UVdviKcWLM="]
        )
    }

    @Test func refusesEmptySecretsAndNegativeDates() throws {
        #expect(throws: WebhookError.invalidSecret) { try WebhookTestSigner.standard(secret: "") }
        #expect(throws: WebhookError.invalidSecret) { try WebhookTestSigner.stripe(secret: "") }
        #expect(throws: WebhookError.malformed("invalid timestamp")) {
            try WebhookTestSigner.slack(secret: "secret").sign(Self.body, at: Date(timeIntervalSince1970: -1))
        }
    }
}
