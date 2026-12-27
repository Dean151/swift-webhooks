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

#if Hummingbird
public import Foundation
public import HTTPTypes
public import Hummingbird
import NIOFoundationCompat
@_exported import Webhooks

extension HTTPFields: WebhookHeaders {
    public func webhookValues(for name: String) -> [String] {
        HTTPField.Name(name).map { self[values: $0] } ?? []
    }
}

extension WebhookError: HTTPResponseError {
    /// 401 for a webhook that is not authentic, 400 for a malformed one, and
    /// 500 for a configuration mistake.
    public var status: HTTPResponse.Status {
        switch self {
        case .invalidSignature, .timestampOutOfTolerance: .unauthorized
        case .malformed: .badRequest
        case .invalidSecret: .internalServerError
        }
    }

    public func response(from request: Request, context: some RequestContext) throws -> Response {
        try HTTPError(status, message: description).response(from: request, context: context)
    }
}

extension Request {
    /// Verifies the raw body of the request, then decodes it from JSON.
    ///
    /// The body is kept, so it can be read again.
    ///
    /// - Parameters:
    ///   - verifier: The verifier for the sender.
    ///   - type: What to decode.
    ///   - decoder: Decodes the body.
    ///   - maxSize: The largest body to read, in bytes.
    /// - Throws: ``WebhookError`` if the webhook is refused, or a
    ///   `DecodingError` if it is authentic but is not a `Payload`.
    public mutating func verifyWebhook<Payload: Decodable>(
        with verifier: some WebhookVerifier,
        as type: Payload.Type,
        decoder: JSONDecoder = JSONDecoder(),
        maxSize: Int = 1 << 20
    ) async throws -> Payload {
        let body = try await verifyWebhook(with: verifier, maxSize: maxSize)
        return try decoder.decode(type, from: Data(buffer: body))
    }

    /// Verifies the raw body of the request, and returns it.
    ///
    /// The body is kept, so it can be read again.
    ///
    /// - Parameters:
    ///   - verifier: The verifier for the sender.
    ///   - maxSize: The largest body to read, in bytes.
    /// - Throws: ``WebhookError`` if the webhook is refused.
    @discardableResult
    public mutating func verifyWebhook(
        with verifier: some WebhookVerifier,
        maxSize: Int = 1 << 20
    ) async throws -> ByteBuffer {
        let body = try await collectBody(upTo: maxSize)
        try verifier.verify(body.readableBytesView, headers: headers)
        return body
    }
}

/// Only lets authentic webhooks reach the routes.
///
/// ```swift
/// router.group("webhooks")
///     .add(middleware: WebhookMiddleware(verifier))
///     .post { request, context in
///         let event = try await request.decode(as: InvoicePaid.self, context: context)
///         …
///     }
/// ```
public struct WebhookMiddleware<Verifier: WebhookVerifier, Context: RequestContext>: RouterMiddleware {
    private let verifier: Verifier
    private let maxSize: Int

    /// - Parameters:
    ///   - verifier: The verifier for the sender.
    ///   - maxSize: The largest body to read, in bytes.
    public init(_ verifier: Verifier, maxSize: Int = 1 << 20) {
        self.verifier = verifier
        self.maxSize = maxSize
    }

    public func handle(
        _ request: Request,
        context: Context,
        next: (Request, Context) async throws -> Response
    ) async throws -> Response {
        var request = request
        try await request.verifyWebhook(with: verifier, maxSize: maxSize)
        return try await next(request, context)
    }
}
#endif
