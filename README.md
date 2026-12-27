# swift-webhooks

[![](https://img.shields.io/endpoint?url=https%3A%2F%2Fswiftpackageindex.com%2Fapi%2Fpackages%2FDean151%2Fswift-webhooks%2Fbadge%3Ftype%3Dswift-versions)](https://swiftpackageindex.com/Dean151/swift-webhooks)
[![](https://img.shields.io/endpoint?url=https%3A%2F%2Fswiftpackageindex.com%2Fapi%2Fpackages%2FDean151%2Fswift-webhooks%2Fbadge%3Ftype%3Dplatforms)](https://swiftpackageindex.com/Dean151/swift-webhooks)

Verify incoming webhooks and sign outgoing ones, in Swift.

- **[Standard Webhooks](https://www.standardwebhooks.com)**: HMAC-SHA256
  signatures, constant-time comparison, five-minute tolerance and secret
  rotation, tested against the vectors of the reference libraries.
- **Stripe, GitHub, Shopify and Slack**: their own schemes, behind the same
  `WebhookVerifier` protocol.
- **Vapor and Hummingbird**: adapters that verify the raw body before anything
  decodes it.
- **Light**: only depends on swift-crypto, unless you enable an adapter.

## Products

| Product | Contains | Timestamp checked |
| --- | --- | --- |
| `Webhooks` | `StandardWebhookVerifier`, `StandardWebhookSigner` | Yes |
| `WebhooksStripe` | `StripeVerifier` | Yes |
| `WebhooksGitHub` | `GitHubVerifier` | Not sent by GitHub |
| `WebhooksShopify` | `ShopifyVerifier` | Not signed by Shopify |
| `WebhooksSlack` | `SlackVerifier` | Yes |
| `WebhooksTesting` | `WebhookTestSigner`, to test your handlers | |
| `WebhooksVapor` | `WebhookMiddleware`, `Request.verifyWebhook` for Vapor 4 | |
| `WebhooksHummingbird` | `WebhookMiddleware`, `Request.verifyWebhook` for Hummingbird 2 | |

## Requirements

- Swift **6.1** or later (Swift 6 language mode)
- Linux, macOS 14+, iOS 17+, tvOS 17+, visionOS 1+

## Installation

```swift
dependencies: [
    .package(url: "https://github.com/Dean151/swift-webhooks.git", from: "0.2.0", traits: ["Vapor"]),
],
targets: [
    .target(
        name: "MyServer",
        dependencies: [
            .product(name: "Webhooks", package: "swift-webhooks"),
            .product(name: "WebhooksVapor", package: "swift-webhooks"),
        ]
    ),
]
```

`WebhooksVapor` needs the `Vapor` trait, and `WebhooksHummingbird` the
`Hummingbird` one: without it, the module is empty. Leave out `traits` if you use
neither, and their frameworks are not even downloaded.

## Verifying

```swift
import Webhooks

let verifier = try StandardWebhookVerifier(secret: "whsec_…")

do {
    let event = try verifier.verify(rawBody, headers: headers, as: InvoicePaid.self)
} catch let error as WebhookError {
    // .invalidSignature, .timestampOutOfTolerance or .malformed: refuse it.
} catch {
    // A DecodingError: the webhook is authentic, but not an InvoicePaid.
}
```

Creating a verifier throws `.invalidSecret` when the secret is empty or
unreadable, so a configuration mistake shows up at launch.

`rawBody` must be the bytes exactly as received. Decoding JSON and encoding it
again changes them, and the signature no longer matches.

### Vapor

```swift
import WebhooksVapor

app.post("webhooks") { req in
    let event = try await req.verifyWebhook(with: verifier, as: InvoicePaid.self)
    return HTTPStatus.noContent
}

// Or for a group of routes:
let webhooks = app.grouped(WebhookMiddleware(verifier))
```

By default, Vapor refuses bodies over 16 KB before the verifier sees them. For
larger webhooks, stream the body and let `maxSize` (1 MB by default) limit it:

```swift
app.on(.POST, "webhooks", body: .stream) { req in
    let event = try await req.verifyWebhook(with: verifier, as: InvoicePaid.self)
    return HTTPStatus.noContent
}
```

### Hummingbird

```swift
import WebhooksHummingbird

router.post("webhooks") { request, context in
    var request = request
    let event = try await request.verifyWebhook(with: verifier, as: InvoicePaid.self)
    return HTTPResponse.Status.noContent
}

// Or for a group of routes:
router.group("webhooks").add(middleware: WebhookMiddleware(verifier))
```

Both answer 401 to a webhook that is not authentic, and 400 to a malformed one.
After the middleware, handlers can read and decode the body as usual.

### Providers

```swift
import WebhooksStripe

let verifier = try StripeVerifier(secret: stripeSecret)
```

For another sender, conform your own type to `WebhookVerifier`: the adapters
accept it too.

### Replays

The timestamp stops old requests from being sent again, but the same webhook can
still arrive twice within five minutes, and senders retry. Remember the
`webhook-id` header of those you handled, or the identifier in the body for the
providers. GitHub and Shopify sign no timestamp at all.

## Signing

```swift
let signer = try StandardWebhookSigner(secret: secret)
let headers = try signer.sign(id: messageID, timestamp: .now, body: payload)
// Send `payload` as is, with these headers.
```

`StandardWebhookSigner.generateSecret()` creates a secret for a new receiver.

## Rotating a secret

Verifiers and signers accept several secrets:

```swift
// Receiving: accept webhooks signed with any of them.
let verifier = try StandardWebhookVerifier(secrets: [newSecret, oldSecret])

// Sending: add a signature for each.
let signer = try StandardWebhookSigner(secrets: [newSecret, oldSecret])
```

## Testing your handlers

`WebhooksTesting` signs requests as each sender would. Add it to your test target
only, and use the same secret as your verifier:

```swift
import WebhooksTesting

let signer = try WebhookTestSigner.stripe(secret: "whsec_test")
let headers = try signer.sign(body)
// Send `body` to your route with these headers: it is accepted.

let old = try signer.sign(body, at: .now - 3600)
// Refused with .timestampOutOfTolerance.
```

There is also `.standard`, `.gitHub`, `.shopify` and `.slack`.

## Trying it with a real sender

The `WebhooksDemo` target is a server that prints if each webhook it receives is
authentic. Put the secrets in a git-ignored `.env` file (see
`Demo/WebhooksDemo/main.swift`), then:

```sh
set -a; source .env; set +a; swift run --enable-all-traits WebhooksDemo
```

The Stripe CLI can forward webhooks to it, and prints the secret to use:

```sh
stripe listen --forward-to localhost:8080/stripe
```

The server only listens on your machine, so the other senders need a tunnel.

## Limits

The asymmetric signatures of Standard Webhooks (`v2a`, ed25519) are not
supported. A webhook that carries only those is refused with
`.invalidSignature`.

## Contributions

Issues and PRs welcome. Run every test, adapters included, with:

```sh
swift test --enable-all-traits
```

## License

[MIT](LICENSE) © Thomas Durand.
