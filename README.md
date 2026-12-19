# @paymos/nx

Official Nx community plugin for **[Paymos](https://paymos.io)** — a custodial crypto payment processor accepting **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet deposit networks** (11 withdrawal networks; `NEAR` and `SUI` are deposit-only) with unified double-entry merchant balances per asset.

`@paymos/nx` provides Nx generators, Nx executors, and zero-dependency core protocol utilities (`@paymos/nx/core`) aligned with the Paymos SDK conformance contract (`https://api.paymos.io`).

## Features

- **Nx Generators (`generators.json`)**
  - `@paymos/nx:init` — scaffolds `.env.paymos.example` with safe placeholder variables and optionally wires a `paymos-verify-webhook` target in a project's `project.json`.
  - `@paymos/nx:webhook-handler` — scaffolds a zero-dependency TypeScript `X-Webhook-Signature` verifier (`node:crypto` only), a sample RFC 9457 `ProblemDetails` route handler, and a ready-to-run `node:test` unit test inside any Nx project.
- **Nx Executors (`executors.json`)**
  - `@paymos/nx:verify-webhook` — verifies a Paymos `X-Webhook-Signature` header offline in constant time against a regular UTF-8 fixture payload file (rejects symlinks and files over `1 MiB`, supports `PAYMOS_PREVIOUS_WEBHOOK_SECRET` rotation, never logs raw secrets).
  - `@paymos/nx:check-time` — runs a signed `GET /v1/time` connectivity and clock-skew check against `https://api.paymos.io` with `redirect: "manual"` fail-closed protection, bounded response streaming, `AbortController` timeout, and redacted diagnostics.
- **Zero-Dependency Core Protocol Utilities (`@paymos/nx/core`)**
  - Canonical HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{base64}`, `X-Request-Timestamp: {unix}`, empty body -> `""`, RFC 3986 encode-before-sort query canonicalization, strict `https://api.paymos.io` origin lock, dot-segment and multi-pass `%2e`/`%2f`/`%25`/`%5c` traversal rejection).
  - Fail-closed constant-time `X-Webhook-Signature` verifier (`crypto.timingSafeEqual` across all `(secret, v1)` pairs with zero early exit, dual-`v1=` rotation, replay tolerance window, strict lowercase 64-char hex, `<= 16` `v1=` entries, `<= 4096`-byte header, `<= 1 MiB` payload).
  - Canonical Paymos catalog: 9 `InvoiceStatus` values, 18 webhook events, 4 stablecoins (2 decimal places) strictly separated from gold-backed `XAUT` (6 decimal places), 13 deposit / 11 withdrawal networks, and all 45 supported ISO 4217 fiat currencies with exact minor units.
  - Strict Hosted Checkout URL validator (`https://checkout.paymos.io/invoice/{safeId}` and `https://pay.paymos.io/i/{safeId}`).
  - Strict RFC 9457 `ProblemDetails` parser/builder and ReDoS-safe secret redactor.

## Installation

```bash
npm install --save-dev @paymos/nx
```

> Compatible with Nx 19 through 24 and Node.js 20+.

## Quick Start

### 1. Initialize workspace configuration

```bash
nx g @paymos/nx:init --project=my-api
```

This creates `.env.paymos.example` (placeholder keys only) and registers the `paymos-verify-webhook` target in `my-api/project.json`.

Both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`) use the single shared Paymos Merchant API host: `https://api.paymos.io`.

### 2. Generate a zero-dependency webhook handler

```bash
nx g @paymos/nx:webhook-handler --project=my-api --name=paymos-webhook --directory=paymos
```

Generated files inside `my-api/src/paymos/`:
- `paymos-webhook.verifier.ts` — zero-dependency constant-time `X-Webhook-Signature` verifier (`node:crypto` only)
- `paymos-webhook.route.ts` — Fetch API route handler returning RFC 9457 `ProblemDetails` (`application/problem+json; charset=utf-8`) on failures and deduplicating deliveries by verified `event_id`
- `paymos-webhook.spec.ts` — `node:test` unit tests covering canonical signing, secret rotation, malformed headers, and HTTP route error envelopes

### 3. Verify webhook fixtures offline

```bash
PAYMOS_WEBHOOK_SECRET=whsec_placeholder \
PAYMOS_WEBHOOK_SIGNATURE="t=1700000000,v1=..." \
nx run my-api:paymos-verify-webhook
```

Configure `PAYMOS_PREVIOUS_WEBHOOK_SECRET` alongside `PAYMOS_WEBHOOK_SECRET` during 24-hour webhook secret rotation.

### 4. Check API connectivity and clock skew

Add a target in `project.json`:

```json
{
  "targets": {
    "paymos-check-time": {
      "executor": "@paymos/nx:check-time",
      "options": {
        "apiKeyEnvVar": "PAYMOS_API_KEY",
        "apiSecretEnvVar": "PAYMOS_API_SECRET",
        "maxClockSkewSeconds": 300,
        "timeoutMs": 10000
      }
    }
  }
}
```

Then run:

```bash
PAYMOS_API_KEY=pk_test_placeholder \
PAYMOS_API_SECRET=sk_test_placeholder \
nx run my-api:paymos-check-time
```

### 5. Use core utilities directly

```ts
import {
  buildCanonicalQuery,
  isValidCheckoutUrl,
  PAYMOS_STABLECOINS,
  PAYMOS_GOLD_BACKED_ASSETS,
  signRequest,
  verifyWebhookSignature,
} from "@paymos/nx/core";

const signed = signRequest({
  apiKey: process.env.PAYMOS_API_KEY!,
  apiSecret: process.env.PAYMOS_API_SECRET!,
  method: "GET",
  path: "/v1/invoices",
  query: buildCanonicalQuery({ limit: 50, status: ["paid", "paid_over"] }),
});

const verification = verifyWebhookSignature({
  secret: process.env.PAYMOS_WEBHOOK_SECRET,
  previousSecret: process.env.PAYMOS_PREVIOUS_WEBHOOK_SECRET,
  signatureHeader: rawSignatureHeader,
  rawBody: rawPayloadBytes,
});
```

## Pricing & Supported Assets

- **Processing fee:** Standard **1.0%** per settled incoming transfer (floored/rounded down, configurable 0–100% payer pass-through; reduced down to **0.3%** on request for high-volume merchants). No Paymos withdrawal commission (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Supported assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimal places) and gold-backed `XAUT` (6 decimal places). See [Supported Currencies](https://paymos.io/docs/supported-currencies).
- **Supported networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); 11 withdrawal networks (`NEAR` and `SUI` are deposit-only).

## Documentation

- [Paymos Documentation Overview](https://paymos.io/docs/overview)
- [Server SDKs & Request Signing](https://paymos.io/docs/server-sdks)
- [Webhooks Overview](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Error Codes Reference](https://paymos.io/docs/errors/codes)

## Security

See [SECURITY.md](./SECURITY.md) for security guarantees and vulnerability disclosure instructions (`security@paymos.io`).

## License

MIT © 2026 Paymos Labs. See [LICENSE](./LICENSE).
