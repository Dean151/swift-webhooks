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

#if canImport(FoundationEssentials)
public import FoundationEssentials
#else
public import Foundation
#endif

/// Checks that a webhook comes from its sender and was not altered.
///
/// ``StandardWebhookVerifier`` covers every sender that follows Standard
/// Webhooks. The other products of the package cover senders with a scheme of
/// their own.
public protocol WebhookVerifier: Sendable {
    /// Returns if the webhook is authentic, throws otherwise.
    ///
    /// - Parameters:
    ///   - body: The bytes exactly as received. Decoding JSON and encoding it
    ///     again changes them, and the signature no longer matches.
    ///   - headers: The headers of the request.
    ///   - date: The current time, compared to the timestamp of the webhook
    ///     when the scheme has one.
    func verify(_ body: some DataProtocol, headers: some WebhookHeaders, at date: Date) throws(WebhookError)
}

extension WebhookVerifier {
    /// Returns if the webhook is authentic, throws otherwise.
    ///
    /// - Parameters:
    ///   - body: The bytes exactly as received.
    ///   - headers: The headers of the request.
    public func verify(_ body: some DataProtocol, headers: some WebhookHeaders) throws(WebhookError) {
        try verify(body, headers: headers, at: Date())
    }

    /// Verifies the webhook, then decodes its JSON body.
    ///
    /// - Throws: ``WebhookError`` if the webhook is refused. A `DecodingError`
    ///   means that it is authentic, but is not a `Payload`.
    public func verify<Payload: Decodable>(
        _ body: some DataProtocol,
        headers: some WebhookHeaders,
        as type: Payload.Type,
        decoder: JSONDecoder = JSONDecoder(),
        at date: Date = Date()
    ) throws -> Payload {
        try verify(body, headers: headers, at: date)
        return try decoder.decode(type, from: Data(body))
    }
}
