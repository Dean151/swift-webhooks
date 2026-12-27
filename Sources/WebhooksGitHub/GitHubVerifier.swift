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

@_exported import Webhooks

#if canImport(FoundationEssentials)
public import FoundationEssentials
#else
public import Foundation
#endif

/// Verifies the `X-Hub-Signature-256` header of
/// [GitHub webhooks](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries).
///
/// GitHub does not sign any timestamp, so an old request can be replayed. Its
/// `X-GitHub-Delivery` header is not signed either.
public struct GitHubVerifier: WebhookVerifier {
    private let keys: WebhookKeys

    /// - Parameter secret: The secret typed in the settings of the webhook.
    /// - Throws: ``WebhookError/invalidSecret`` if the secret is empty.
    public init(secret: String) throws(WebhookError) {
        try self.init(secrets: [secret])
    }

    /// Accepts several secrets, to replace one without refusing webhooks.
    public init(secrets: [String]) throws(WebhookError) {
        keys = try WebhookKeys(utf8: secrets)
    }

    public func verify(
        _ body: some DataProtocol,
        headers: some WebhookHeaders,
        at date: Date
    ) throws(WebhookError) {
        let header = try headers.requiredWebhookValue(for: "X-Hub-Signature-256")
        guard header.hasPrefix("sha256="), let signature = Data(hexadecimal: header.dropFirst(7)) else {
            throw .malformed("unreadable X-Hub-Signature-256")
        }
        try keys.verify([signature], body: body)
    }
}
