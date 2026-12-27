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

/// Verifies the `X-Shopify-Hmac-Sha256` header of
/// [Shopify webhooks](https://shopify.dev/docs/apps/build/webhooks/verify-deliveries).
///
/// Shopify does not sign any timestamp, so an old request can be replayed. The
/// other headers, such as the topic and the shop, are not signed either.
public struct ShopifyVerifier: WebhookVerifier {
    private let keys: WebhookKeys

    /// - Parameter secret: The client secret of the app.
    /// - Throws: ``WebhookError/invalidSecret`` if the secret is empty.
    public init(secret: String) throws(WebhookError) {
        try self.init(secrets: [secret])
    }

    /// Accepts several secrets. After a rotation, Shopify may keep using the
    /// old one for an hour.
    public init(secrets: [String]) throws(WebhookError) {
        keys = try WebhookKeys(utf8: secrets)
    }

    public func verify(
        _ body: some DataProtocol,
        headers: some WebhookHeaders,
        at date: Date
    ) throws(WebhookError) {
        let header = try headers.requiredWebhookValue(for: "X-Shopify-Hmac-Sha256")
        guard let signature = Data(base64Encoded: header) else {
            throw .malformed("unreadable X-Shopify-Hmac-Sha256")
        }
        try keys.verify([signature], body: body)
    }
}
