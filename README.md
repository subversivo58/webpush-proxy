# Web Push Proxy

A Cloudflare Worker that provides a restricted HTTPS proxy for Web Push services and GitHub OAuth token exchange, alongside endpoints for creating and renewing Ed25519-signed JSON Web Tokens (JWTs).

The Worker is designed to be called by the Subversivo58 website. It accepts requests only from the configured website origin and forwards proxy traffic only to explicitly allowed hosts.

## Features

- HTTPS-only upstream proxy for supported Web Push services.
- CORS restricted to `https://subversivo58.github.io`.
- Allowlist-based upstream host validation.
- Forwarding of the request body and selected Web Push headers.
- GitHub OAuth access-token validation through the GitHub user API.
- Temporary injection of the GitHub OAuth client secret during the authorization-code token exchange.
- JWT creation and renewal using Ed25519 keys and the JOSE `EdDSA` algorithm.
- Private-key selection through Cloudflare Worker secrets named `K_<kid>`.
- Request-body size limits and upstream request timeouts.

## Repository contents

| File | Purpose |
| --- | --- |
| `ClaudflareWorkersWebpush.js` | Cloudflare Worker entry point, proxy handler, OAuth validation, JWT endpoints, and HTTP utilities. |
| `JWToken.mjs` | Ed25519 key management and JWT signing, decoding, verification, expiration checking, and renewal client. |
| `wrangler.jsonc` | Wrangler configuration, Worker entry point, compatibility date, and observability settings. |
| `LICENSE` | MIT License. |

## Architecture

The Worker first validates the request origin. It then handles CORS preflight requests, rejects methods other than POST, dispatches the two JWT routes, or treats the remaining path as an upstream HTTPS URL.

The JWT implementation is kept in the independent `JWToken.mjs` module. It uses the Web Crypto API directly and contains its own Base64URL and JSON encoding helpers. It does not depend on the browser blog's helper modules.

### Request flow

1. The browser sends a POST request to the Worker with the permitted website as its Origin.
2. The Worker checks the origin and request method.
3. Requests to `/jwt/create` or `/jwt/refresh` are handled by the JWT routes.
4. Other paths are interpreted as upstream HTTPS destinations and checked against the host allowlist.
5. The Worker forwards the permitted request and returns the upstream response with CORS headers.

## CORS and proxy restrictions

The only permitted origin is:

```text
https://subversivo58.github.io
```

The proxy accepts POST requests and OPTIONS preflight requests. The configured upstream host allowlist is:

- `fcm.googleapis.com`
- `updates.push.services.mozilla.com`
- `push.services.mozilla.com`
- `web.push.apple.com`
- `github.com`

A host is accepted when it exactly matches an allowlisted host or is a subdomain of one of those hosts. The destination protocol must be HTTPS.

The proxy forwards these request headers when present:

- `authorization`
- `content-encoding`
- `content-type`
- `accept`
- `ttl`
- `urgency`
- `topic`

The request body is forwarded unchanged by default. The maximum accepted body size is 4,096 bytes. The upstream request uses a five-second timeout. The response preserves the upstream status, status text, and body, and exposes `Location`, `TTL`, `Urgency`, and `Topic` response headers to the browser.

### Proxy URL format

Append the complete HTTPS destination URL to the Worker URL after the first slash. For example:

```text
https://<worker-host>/https://fcm.googleapis.com/<upstream-path>
```

The destination URL is parsed and validated by the Worker before any upstream request is made.

## GitHub OAuth integration

The JWT routes require a GitHub OAuth access token in the request header:

```http
X-GitHub-Access-Token: <github-oauth-access-token>
```

The Worker validates this token by requesting `https://api.github.com/user`. Missing, expired, or rejected OAuth credentials produce an authentication error response.

For requests proxied to `github.com/login/oauth/access_token`, the Worker injects the `GITHUB_CLIENT_SECRET` environment secret into the form-urlencoded request body. This injection is limited to that exact GitHub token-exchange endpoint. The incoming content type must be `application/x-www-form-urlencoded`.

Configure `GITHUB_CLIENT_SECRET` as a secret in the Cloudflare Worker environment. Do not place the secret in source files or commit it to the repository.

## JWT API

Both JWT endpoints accept POST requests from the permitted origin and require a valid GitHub OAuth access token in `X-GitHub-Access-Token`. JSON responses use `Content-Type: application/json; charset=utf-8` and `Cache-Control: no-store`.

### Create a JWT

`POST /jwt/create`

Required JSON properties:

| Property | Type | Description |
| --- | --- | --- |
| `kid` | string | Key identifier consisting of exactly 32 hexadecimal characters. |
| `aud` | string | Non-empty audience claim. |

Optional property:

| Property | Type | Default | Accepted values |
| --- | --- | --- | --- |
| `expiresIn` | string | `8h` | `8h`, `6m`, or `1y` |

Example request:

```http
POST /jwt/create
Origin: https://subversivo58.github.io
X-GitHub-Access-Token: <github-oauth-access-token>
Content-Type: application/json

{
  "kid": "0123456789abcdef0123456789abcdef",
  "aud": "blog-records",
  "expiresIn": "8h"
}
```

The private key is read from the Worker secret whose name is `K_<kid>`. It must contain a PEM-encoded PKCS#8 Ed25519 private key.

A successful response contains:

```json
{
  "token": "<signed-jwt>"
}
```

The issued token uses the `EdDSA` algorithm and includes these claims:

| Claim | Value |
| --- | --- |
| `iss` | `Blog Subversivo58` |
| `sub` | `https://subversivo58.github.io` |
| `aud` | Audience supplied in the request. |
| `iat` | Issuance time as a Unix timestamp in seconds. |
| `exp` | Expiration time as a Unix timestamp in seconds. |
| `jti` | Random UUID identifying the token. |

The protected JWT header contains `alg: "EdDSA"`, `typ: "JWT"`, and the selected `kid`.

### Renew a JWT

`POST /jwt/refresh`

The request requires:

- `X-GitHub-Access-Token`: valid GitHub OAuth access token.
- `Authorization: Bearer <current-jwt>`: JWT to renew.
- `X-JWT-Public-Key`: PEM-encoded SPKI Ed25519 public key corresponding to the private key held by the Worker.
- `Content-Type: application/json` and a JSON object body. The current implementation validates the body, but does not read any body properties.

The Worker checks the JWT header and required claims, loads the matching `K_<kid>` private key, imports the public key supplied by the client, and proves that the two keys correspond by signing a temporary JWT and verifying it with the supplied public key. It then verifies the original JWT signature and claims. The original token's expiration is deliberately not enforced during this renewal-specific signature check; its issuance time and optional `nbf` claim are still checked.

The replacement JWT receives a new `iat` and `jti`, and retains the original token's validity duration (`exp - iat`) and issuer, subject, and audience.

A successful response contains:

```json
{
  "token": "<replacement-signed-jwt>"
}
```

### JWT errors

Responses use an `error` property and may include a `code` or `detail` property. Relevant codes include:

- `OAUTH_EXPIRED`: GitHub OAuth token is missing, expired, or rejected.
- `INVALID_TOKEN`: current JWT or its validation is invalid.

The HTTP status distinguishes malformed requests, missing keys, upstream validation failures, and token-validation failures. Detailed messages are returned by the current Worker implementation in the `detail` property for JWT creation and renewal failures.

## JWToken module

`JWToken.mjs` exports the `JWToken` class. It provides:

- Base64URL encoding and decoding.
- JSON-to-Base64URL encoding and decoding.
- Creation of coded Error objects.
- Ed25519 key-pair generation.
- Public and private key import in supported Web Crypto formats.
- Key export in PKCS#8, SPKI, or JWK format when the key is extractable.
- Compact JWT signing with an `EdDSA` signature and `kid` header.
- JWT header and payload decoding.
- JWT verification, including issuer, audience, `iat`, `exp`, and optional `nbf` checks.
- Expiration checks using server time and a monotonic clock reference when supplied.
- Renewal requests using HTTP POST and Bearer authentication, followed by verification of the returned token.

Decoding alone does not authenticate a token. Applications must verify the signature and required claims before trusting decoded JWT data.

The module relies on Web Crypto and the runtime-provided `TextEncoder`, `TextDecoder`, `btoa`, `atob`, `fetch`, and `performance` APIs where applicable.

## Configuration and deployment

The repository uses Wrangler. The current `wrangler.jsonc` configuration sets:

- Worker name: `webpush-proxy`.
- Entry point: `ClaudflareWorkersWebpush.js`.
- Compatibility date: `2026-11-09`.
- Cloudflare observability and invocation logs enabled.

Install Wrangler in the deployment environment and authenticate it with Cloudflare. From the repository directory, deploy with:

```bash
npx wrangler deploy
```

Configure the required secrets before using the corresponding features:

```bash
npx wrangler secret put GITHUB_CLIENT_SECRET
npx wrangler secret put K_<kid>
```

Replace `<kid>` with the 32-character hexadecimal key identifier used in JWT creation. The value of `K_<kid>` must be the matching PEM-encoded PKCS#8 Ed25519 private key. Add a separate secret for each supported key identifier.

The Worker configuration does not declare plaintext secret values. Secrets are managed through Cloudflare's Worker environment.

## License

MIT License

Copyright (c) 2026 Lauro Moraes [[AKA Subversivo58]](https://github.com/subversivo58)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
