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

/// The headers of a request, as a verifier reads them.
///
/// Dictionaries conform, and `WebhooksVapor` and `WebhooksHummingbird` add the
/// header types of their framework.
public protocol WebhookHeaders {
    /// Every value of the header, whose name is matched case-insensitively.
    func webhookValues(for name: String) -> [String]
}

extension Dictionary: WebhookHeaders where Key == String, Value == String {
    public func webhookValues(for name: String) -> [String] {
        let name = name.lowercased()
        return filter { $0.key.lowercased() == name }.map(\.value)
    }
}

extension WebhookHeaders {
    /// The value of a header that must be present exactly once.
    package func requiredWebhookValue(for name: String) throws(WebhookError) -> String {
        let values = webhookValues(for: name)
        guard let value = values.first, !value.isEmpty else {
            throw .malformed("missing header \(name)")
        }
        guard values.count == 1 else {
            throw .malformed("repeated header \(name)")
        }
        return value
    }
}
