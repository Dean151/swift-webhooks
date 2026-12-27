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

/// Verifies the `X-Slack-Signature` header of
/// [requests from Slack](https://docs.slack.dev/authentication/verifying-requests-from-slack):
/// events, slash commands and interactions.
///
/// Slash commands and interactions are forms, not JSON: verify them without
/// `as:`, then decode the body yourself.
public struct SlackVerifier: WebhookVerifier {
    private let keys: WebhookKeys
    private let tolerance: TimestampTolerance

    /// - Parameters:
    ///   - secret: The signing secret of the app.
    ///   - tolerance: The accepted difference with the current time.
    /// - Throws: ``WebhookError/invalidSecret`` if the secret is empty.
    public init(secret: String, tolerance: Duration = .seconds(300)) throws(WebhookError) {
        try self.init(secrets: [secret], tolerance: tolerance)
    }

    /// Accepts several secrets, to replace one without refusing requests.
    public init(secrets: [String], tolerance: Duration = .seconds(300)) throws(WebhookError) {
        keys = try WebhookKeys(utf8: secrets)
        self.tolerance = TimestampTolerance(tolerance)
    }

    public func verify(
        _ body: some DataProtocol,
        headers: some WebhookHeaders,
        at date: Date
    ) throws(WebhookError) {
        let timestamp = try headers.requiredWebhookValue(for: "X-Slack-Request-Timestamp")
        let header = try headers.requiredWebhookValue(for: "X-Slack-Signature")
        guard header.hasPrefix("v0="), let signature = Data(hexadecimal: header.dropFirst(3)) else {
            throw .malformed("unreadable X-Slack-Signature")
        }
        try tolerance.check(timestamp, at: date)
        try keys.verify([signature], prefix: "v0:\(timestamp):", body: body)
    }
}
