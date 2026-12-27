# ``Webhooks``

Verify incoming webhooks and sign outgoing ones.

## Overview

``StandardWebhookVerifier`` and ``StandardWebhookSigner`` follow [Standard Webhooks](https://www.standardwebhooks.com), with HMAC-SHA256 signatures. Senders with a scheme of their own have a verifier in the other products of the package, and all of them conform to ``WebhookVerifier``.

```swift
import Webhooks

let verifier = try StandardWebhookVerifier(secret: "whsec_…")
let event = try verifier.verify(rawBody, headers: headers, as: InvoicePaid.self)
```

Always verify the bytes exactly as received. Decoding JSON and encoding it again changes spaces and the order of keys, so the signature no longer matches.

## Topics

### Verifying

- ``WebhookVerifier``
- ``StandardWebhookVerifier``
- ``WebhookHeaders``
- ``WebhookError``

### Signing

- ``StandardWebhookSigner``
