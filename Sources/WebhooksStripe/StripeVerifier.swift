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

/// Verifies the `Stripe-Signature` header of
/// [Stripe webhooks](https://docs.stripe.com/webhooks).
public struct StripeVerifier: WebhookVerifier {
    private let keys: WebhookKeys
    private let tolerance: TimestampTolerance

    /// - Parameters:
    ///   - secret: The signing secret of the endpoint, with its `whsec_` prefix.
    ///   - tolerance: The accepted difference with the current time.
    /// - Throws: ``WebhookError/invalidSecret`` if the secret is empty.
    public init(secret: String, tolerance: Duration = .seconds(300)) throws(WebhookError) {
        try self.init(secrets: [secret], tolerance: tolerance)
    }

    /// Accepts several secrets, for a rotation or for several endpoints.
    public init(secrets: [String], tolerance: Duration = .seconds(300)) throws(WebhookError) {
        // Unlike with Standard Webhooks, the key is the whole text of the
        // secret, `whsec_` included.
        keys = try WebhookKeys(utf8: secrets)
        self.tolerance = TimestampTolerance(tolerance)
    }

    public func verify(
        _ body: some DataProtocol,
        headers: some WebhookHeaders,
        at date: Date
    ) throws(WebhookError) {
        let header = try headers.requiredWebhookValue(for: "Stripe-Signature")
        var timestamps: [Substring] = []
        var signatures: [Data] = []
        for item in header.split(separator: ",") {
            let pair = item.split(separator: "=", maxSplits: 1)
            guard pair.count == 2 else { continue }
            switch pair[0] {
            case "t": timestamps.append(pair[1])
            // `v0` is a fake signature, sent with test events.
            case "v1": if let signature = Data(hexadecimal: pair[1]) { signatures.append(signature) }
            default: break
            }
        }
        guard let timestamp = timestamps.first, timestamps.count == 1 else {
            throw .malformed("no single timestamp in Stripe-Signature")
        }
        try tolerance.check(timestamp, at: date)
        try keys.verify(signatures, prefix: "\(timestamp).", body: body)
    }
}
