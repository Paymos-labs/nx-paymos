# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io** rather than opening a public GitHub issue.

Include:
- Affected `@paymos/nx` version and Node.js / Nx versions
- Minimal reproduction steps or proof-of-concept payload
- Impact assessment

We will acknowledge reports within 2 business days and coordinate a fix and release prior to public disclosure.

## Security Guarantees in `@paymos/nx`

- **Origin Lock:** API requests target `https://api.paymos.io` exclusively (both Sandbox `pk_test_*`/`rk_test_*` and Production `pk_live_*`/`rk_live_*`). Redirects are handled with `redirect: "manual"` and rejected fail-closed so signed `Authorization` headers are never forwarded across origins.
- **Constant-Time Webhook Verification:** `X-Webhook-Signature` verification uses `crypto.timingSafeEqual` across all `(secret, v1)` pairs without early exit, enforces a replay tolerance window (default 300s), enforces strict lowercase 64-char hex, bounds headers (`<= 4096` bytes, `<= 16` `v1=` signatures) and payloads (`<= 1 MiB`), and rejects `now <= 0`, `t <= 0`, leading-zero `t=`, duplicate `t=`, and CRLF/control characters.
- **Path & File Safety:** Generators reject path traversal outside the Nx workspace root. The `verify-webhook` executor reads regular files only (rejecting symlinks and files over `1 MiB`) and reads secrets exclusively from environment variable names.
- **Secret Redaction:** Error helpers and executors redact explicit secrets, `HMAC-SHA256 key:sig` tokens, `v1=<hex>` signatures, and Paymos credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`) before logging or throwing.
