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
import FoundationEssentials
#else
import Foundation
#endif

/// The secrets a webhook may be signed with. There is more than one during a
/// rotation.
package struct WebhookKeys: Sendable {
    private let keys: [SymmetricKey]

    /// - Throws: ``WebhookError/invalidSecret`` without any key, or if one is
    ///   empty: anybody can sign with an empty key.
    package init(_ keys: [Data]) throws(WebhookError) {
        guard !keys.isEmpty, keys.allSatisfy({ !$0.isEmpty }) else {
            throw .invalidSecret
        }
        self.keys = keys.map { SymmetricKey(data: $0) }
    }

    /// Uses the UTF-8 bytes of the secrets, as most providers do.
    package init(utf8 secrets: [String]) throws(WebhookError) {
        try self.init(secrets.map { Data($0.utf8) })
    }

    /// The HMAC-SHA256 of the prefix followed by the body, for each key.
    package func authenticationCodes(prefix: String = "", body: some DataProtocol) -> [HMAC<SHA256>.MAC] {
        keys.map { key in
            var hmac = HMAC<SHA256>(key: key)
            hmac.update(data: Data(prefix.utf8))
            hmac.update(data: body)
            return hmac.finalize()
        }
    }

    /// - Parameter signatures: The decoded signatures, of which one must match.
    package func verify(
        _ signatures: [Data],
        prefix: String = "",
        body: some DataProtocol
    ) throws(WebhookError) {
        guard !signatures.isEmpty else { throw .invalidSignature }
        for code in authenticationCodes(prefix: prefix, body: body) {
            // Comparing a MAC with data takes a constant time in swift-crypto.
            for signature in signatures where code == signature {
                return
            }
        }
        throw .invalidSignature
    }
}

/// The age a timestamp may have.
package struct TimestampTolerance: Sendable {
    private let seconds: Double

    package init(_ duration: Duration) {
        let (seconds, attoseconds) = duration.components
        self.seconds = Double(seconds) + Double(attoseconds) / 1e18
    }

    /// - Parameter timestamp: Unix time in seconds, with digits only.
    package func check(_ timestamp: some StringProtocol, at date: Date) throws(WebhookError) {
        guard timestamp.utf8.allSatisfy({ (0x30...0x39).contains($0) }), let value = Int64(timestamp) else {
            throw .malformed("unreadable timestamp")
        }
        guard abs(date.timeIntervalSince1970 - Double(value)) <= seconds else {
            throw .timestampOutOfTolerance
        }
    }
}

extension Date {
    /// Unix time in whole seconds, as signed next to the body.
    package func webhookTimestamp() throws(WebhookError) -> Int64 {
        guard let seconds = Int64(exactly: timeIntervalSince1970.rounded(.down)), seconds >= 0 else {
            throw .malformed("invalid timestamp")
        }
        return seconds
    }
}

extension Data {
    /// Decodes hexadecimal digits, or returns `nil` if there is anything else.
    package init?(hexadecimal string: some StringProtocol) {
        func nibble(_ digit: UInt8) -> UInt8? {
            switch digit {
            case 0x30...0x39: digit - 0x30
            case 0x41...0x46: digit - 0x41 + 10
            case 0x61...0x66: digit - 0x61 + 10
            default: nil
            }
        }
        let digits = Array(string.utf8)
        guard digits.count.isMultiple(of: 2) else { return nil }
        self.init(capacity: digits.count / 2)
        for index in stride(from: 0, to: digits.count, by: 2) {
            guard let high = nibble(digits[index]), let low = nibble(digits[index + 1]) else { return nil }
            append(high << 4 | low)
        }
    }
}
