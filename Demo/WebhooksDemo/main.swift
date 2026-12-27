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
import Hummingbird
import WebhooksGitHub
import WebhooksHummingbird
import WebhooksShopify
import WebhooksSlack
import WebhooksStripe

// Receives webhooks from real senders, and prints if each one is authentic.
// Keep the secrets in a local, git-ignored `.env` file. Only the senders with a
// secret get a route:
//
//     STANDARD_WEBHOOK_SECRET='whsec_…'   # POST /standard
//     STRIPE_WEBHOOK_SECRET='whsec_…'     # POST /stripe
//     GITHUB_WEBHOOK_SECRET='…'           # POST /github
//     SHOPIFY_WEBHOOK_SECRET='…'          # POST /shopify
//     SLACK_SIGNING_SECRET='…'            # POST /slack
//     PORT=8080                           # optional
//
// then run `set -a; source .env; set +a; swift run --enable-all-traits WebhooksDemo`.
//
// The server only listens on this machine. `stripe listen --forward-to
// localhost:8080/stripe` reaches it directly and prints the secret to use. The
// other senders need a tunnel to it.

let environment = ProcessInfo.processInfo.environment

func secret(_ name: String) -> String? {
    environment[name].flatMap { $0.isEmpty ? nil : $0 }
}

/// Slack sends it once, and expects the challenge back before any event.
struct SlackChallenge: Decodable {
    var challenge: String
}

do {
    var verifiers: [(name: String, verifier: any WebhookVerifier)] = []
    if let secret = secret("STANDARD_WEBHOOK_SECRET") {
        verifiers.append(("standard", try StandardWebhookVerifier(secret: secret)))
    }
    if let secret = secret("STRIPE_WEBHOOK_SECRET") {
        verifiers.append(("stripe", try StripeVerifier(secret: secret)))
    }
    if let secret = secret("GITHUB_WEBHOOK_SECRET") {
        verifiers.append(("github", try GitHubVerifier(secret: secret)))
    }
    if let secret = secret("SHOPIFY_WEBHOOK_SECRET") {
        verifiers.append(("shopify", try ShopifyVerifier(secret: secret)))
    }
    if let secret = secret("SLACK_SIGNING_SECRET") {
        verifiers.append(("slack", try SlackVerifier(secret: secret)))
    }
    guard !verifiers.isEmpty else {
        print("Set the secret of at least one sender, see Demo/WebhooksDemo/main.swift")
        exit(1)
    }

    let port = environment["PORT"].flatMap { Int($0) } ?? 8080
    let router = Router()
    for (name, verifier) in verifiers {
        router.post("\(name)") { request, _ -> String in
            var request = request
            do {
                let body = try await request.verifyWebhook(with: verifier)
                print("\(name): authentic, \(body.readableBytes) bytes")
                let challenge = try? JSONDecoder().decode(SlackChallenge.self, from: Data(buffer: body))
                return name == "slack" ? challenge?.challenge ?? "" : ""
            } catch let error as WebhookError {
                print("\(name): refused. \(error)")
                throw error
            }
        }
        print("Waiting for webhooks on http://localhost:\(port)/\(name)")
    }
    try await Application(
        router: router,
        configuration: .init(address: .hostname("127.0.0.1", port: port))
    ).runService()
} catch {
    print("Failed: \(error)")
    exit(1)
}
#else
print("Run the demo with: swift run --enable-all-traits WebhooksDemo")
#endif
