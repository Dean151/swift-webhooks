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

import Crypto
@_exported import Webhooks

#if canImport(FoundationEssentials)
public import FoundationEssentials
#else
public import Foundation
#endif

/// Signs webhooks as their sender would, to test the code that receives them.
///
/// ```swift
/// let signer = try WebhookTestSigner.stripe(secret: "whsec_test")
/// let headers = try signer.sign(body)
/// // Send `body` to your route with these headers.
/// ```
///
/// Give it the same secret as the verifier under test. The headers contain what
/// the verifier reads, and not the others a sender may add, such as
/// `X-GitHub-Event`.
///
/// To send webhooks for real, use `StandardWebhookSigner`.
public struct WebhookTestSigner: Sendable {
    private enum Scheme {
        case standard(StandardWebhookSigner)
        case stripe(WebhookKeys)
        case gitHub(WebhookKeys)
        case shopify(WebhookKeys)
        case slack(WebhookKeys)
    }

    private let scheme: Scheme

    /// Signs for `StandardWebhookVerifier`, with a new `webhook-id` each time.
    ///
    /// - Parameter secret: The secret in base64, with or without its `whsec_`
    ///   prefix.
    /// - Throws: `WebhookError.invalidSecret`.
    public static func standard(secret: String) throws(WebhookError) -> Self {
        Self(scheme: .standard(try StandardWebhookSigner(secret: secret)))
    }

    /// Signs for `StripeVerifier`.
    ///
    /// - Throws: `WebhookError.invalidSecret` if the secret is empty.
    public static func stripe(secret: String) throws(WebhookError) -> Self {
        Self(scheme: .stripe(try WebhookKeys(utf8: [secret])))
    }

    /// Signs for `GitHubVerifier`.
    ///
    /// - Throws: `WebhookError.invalidSecret` if the secret is empty.
    public static func gitHub(secret: String) throws(WebhookError) -> Self {
        Self(scheme: .gitHub(try WebhookKeys(utf8: [secret])))
    }

    /// Signs for `ShopifyVerifier`.
    ///
    /// - Throws: `WebhookError.invalidSecret` if the secret is empty.
    public static func shopify(secret: String) throws(WebhookError) -> Self {
        Self(scheme: .shopify(try WebhookKeys(utf8: [secret])))
    }

    /// Signs for `SlackVerifier`.
    ///
    /// - Throws: `WebhookError.invalidSecret` if the secret is empty.
    public static func slack(secret: String) throws(WebhookError) -> Self {
        Self(scheme: .slack(try WebhookKeys(utf8: [secret])))
    }

    /// Returns the headers to send with the body.
    ///
    /// - Parameters:
    ///   - body: The exact bytes that will be sent.
    ///   - date: When the webhook is sent. Use an old date to test that it is
    ///     refused. GitHub and Shopify sign no timestamp, so it changes nothing
    ///     for them.
    /// - Throws: `WebhookError.malformed` if the date is before 1970.
    public func sign(_ body: some DataProtocol, at date: Date = Date()) throws(WebhookError) -> [String: String] {
        switch scheme {
        case .standard(let signer):
            return try signer.sign(id: "msg_\(UUID().uuidString)", timestamp: date, body: body)
        case .stripe(let keys):
            let timestamp = try date.webhookTimestamp()
            let signature = keys.authenticationCodes(prefix: "\(timestamp).", body: body)[0]
            return ["Stripe-Signature": "t=\(timestamp),v1=\(hexadecimal(signature))"]
        case .gitHub(let keys):
            let signature = keys.authenticationCodes(body: body)[0]
            return ["X-Hub-Signature-256": "sha256=\(hexadecimal(signature))"]
        case .shopify(let keys):
            let signature = keys.authenticationCodes(body: body)[0]
            return ["X-Shopify-Hmac-Sha256": Data(signature).base64EncodedString()]
        case .slack(let keys):
            let timestamp = try date.webhookTimestamp()
            let signature = keys.authenticationCodes(prefix: "v0:\(timestamp):", body: body)[0]
            return [
                "X-Slack-Request-Timestamp": String(timestamp),
                "X-Slack-Signature": "v0=\(hexadecimal(signature))",
            ]
        }
    }
}

private func hexadecimal(_ code: HMAC<SHA256>.MAC) -> String {
    code.map { byte in
        let digits = String(byte, radix: 16)
        return byte < 16 ? "0" + digits : digits
    }.joined()
}
