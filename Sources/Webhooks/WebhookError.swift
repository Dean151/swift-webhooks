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

/// Why a webhook was refused, or could not be signed.
///
/// Descriptions never contain secrets, signatures or content, so they can be
/// logged.
public enum WebhookError: Error, Sendable, Equatable {
    /// No signature matches the body with any of the secrets.
    case invalidSignature
    /// The timestamp is too far from the current time, in the past or in the
    /// future. This may be a replayed request, or a clock that is off.
    case timestampOutOfTolerance
    /// A header is missing or unreadable, or a value cannot be signed.
    case malformed(String)
    /// The secret given to a verifier or signer is empty or not in the
    /// expected format. This is a configuration mistake, thrown on creation.
    case invalidSecret
}

extension WebhookError: CustomStringConvertible {
    public var description: String {
        switch self {
        case .invalidSignature: "The webhook signature is invalid"
        case .timestampOutOfTolerance: "The webhook timestamp is out of tolerance"
        case .malformed(let reason): "The webhook is malformed: \(reason)"
        case .invalidSecret: "The webhook secret is empty or invalid"
        }
    }
}
