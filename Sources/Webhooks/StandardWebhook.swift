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

#if canImport(FoundationEssentials)
public import FoundationEssentials
#else
public import Foundation
#endif

/// Verifies webhooks that follow
/// [Standard Webhooks](https://www.standardwebhooks.com), signed with
/// HMAC-SHA256 (`v1`).
///
/// ```swift
/// let verifier = try StandardWebhookVerifier(secret: "whsec_…")
/// let event = try verifier.verify(body, headers: headers, as: InvoicePaid.self)
/// ```
///
/// The same webhook may be delivered more than once. Its `webhook-id` header
/// stays the same, so use it to ignore the ones already handled.
public struct StandardWebhookVerifier: WebhookVerifier {
    private let keys: WebhookKeys
    private let tolerance: TimestampTolerance

    /// - Parameters:
    ///   - secret: The secret in base64, with or without its `whsec_` prefix.
    ///   - tolerance: The accepted difference with the current time.
    /// - Throws: ``WebhookError/invalidSecret``.
    public init(secret: String, tolerance: Duration = .seconds(300)) throws(WebhookError) {
        try self.init(secrets: [secret], tolerance: tolerance)
    }

    /// Accepts several secrets, to replace one without refusing webhooks.
    ///
    /// - Parameters:
    ///   - secrets: The secrets in base64, with or without their prefix.
    ///   - tolerance: The accepted difference with the current time.
    /// - Throws: ``WebhookError/invalidSecret``.
    public init(secrets: [String], tolerance: Duration = .seconds(300)) throws(WebhookError) {
        keys = try WebhookKeys(standardSecrets: secrets)
        self.tolerance = TimestampTolerance(tolerance)
    }

    public func verify(
        _ body: some DataProtocol,
        headers: some WebhookHeaders,
        at date: Date
    ) throws(WebhookError) {
        let id = try headers.requiredWebhookValue(for: StandardWebhookHeader.id)
        let timestamp = try headers.requiredWebhookValue(for: StandardWebhookHeader.timestamp)
        let signatures = headers.webhookValues(for: StandardWebhookHeader.signature)
        guard signatures.contains(where: { !$0.isEmpty }) else {
            throw .malformed("missing header \(StandardWebhookHeader.signature)")
        }
        try tolerance.check(timestamp, at: date)
        try keys.verify(
            // Other versions are skipped: a sender may add them next to `v1`.
            signatures.flatMap { $0.split(separator: " ") }
                .filter { $0.hasPrefix("v1,") }
                .compactMap { Data(base64Encoded: String($0.dropFirst(3))) },
            prefix: "\(id).\(timestamp).",
            body: body
        )
    }
}

/// Signs outgoing webhooks as described by
/// [Standard Webhooks](https://www.standardwebhooks.com), with HMAC-SHA256
/// (`v1`).
///
/// ```swift
/// let signer = try StandardWebhookSigner(secret: "whsec_…")
/// let headers = try signer.sign(id: "msg_1", timestamp: .now, body: payload)
/// // Send `payload` as is, with these headers.
/// ```
public struct StandardWebhookSigner: Sendable {
    private let keys: WebhookKeys

    /// - Parameter secret: The secret in base64, with or without its `whsec_`
    ///   prefix.
    /// - Throws: ``WebhookError/invalidSecret``.
    public init(secret: String) throws(WebhookError) {
        try self.init(secrets: [secret])
    }

    /// Signs with several secrets. During a rotation, receivers can then verify
    /// with either the old one or the new one.
    ///
    /// - Throws: ``WebhookError/invalidSecret``.
    public init(secrets: [String]) throws(WebhookError) {
        keys = try WebhookKeys(standardSecrets: secrets)
    }

    /// Returns the `webhook-id`, `webhook-timestamp` and `webhook-signature`
    /// headers to send with the body.
    ///
    /// - Parameters:
    ///   - id: Identifies the message. Keep the same one when sending it again.
    ///     It must be made of visible ASCII characters, without any `.`.
    ///   - timestamp: The time of this attempt, not of the event.
    ///   - body: The exact bytes that will be sent.
    /// - Throws: ``WebhookError/malformed(_:)`` if the id or the timestamp
    ///   cannot be used.
    public func sign(
        id: String,
        timestamp: Date,
        body: some DataProtocol
    ) throws(WebhookError) -> [String: String] {
        // A `.` would make the signed content ambiguous, and a line break would
        // let the id add headers.
        guard !id.isEmpty, id.utf8.allSatisfy({ (0x21...0x7E).contains($0) && $0 != 0x2E }) else {
            throw .malformed("invalid message id")
        }
        guard
            let seconds = Int64(exactly: timestamp.timeIntervalSince1970.rounded(.down)),
            seconds >= 0
        else {
            throw .malformed("invalid timestamp")
        }
        let signatures = keys.authenticationCodes(prefix: "\(id).\(seconds).", body: body)
            .map { "v1," + Data($0).base64EncodedString() }
        return [
            StandardWebhookHeader.id: id,
            StandardWebhookHeader.timestamp: String(seconds),
            StandardWebhookHeader.signature: signatures.joined(separator: " "),
        ]
    }

    /// Creates a random secret of 256 bits, to share with a new receiver.
    public static func generateSecret() -> String {
        secretPrefix + SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }.base64EncodedString()
    }
}

private let secretPrefix = "whsec_"

private enum StandardWebhookHeader {
    static let id = "webhook-id"
    static let timestamp = "webhook-timestamp"
    static let signature = "webhook-signature"
}

extension WebhookKeys {
    fileprivate init(standardSecrets: [String]) throws(WebhookError) {
        var keys: [Data] = []
        for secret in standardSecrets {
            var base64 = secret.hasPrefix(secretPrefix) ? String(secret.dropFirst(secretPrefix.count)) : secret
            // Some senders leave out the padding.
            base64 += String(repeating: "=", count: (4 - base64.utf8.count % 4) % 4)
            guard let key = Data(base64Encoded: base64) else { throw .invalidSecret }
            keys.append(key)
        }
        try self.init(keys)
    }
}
