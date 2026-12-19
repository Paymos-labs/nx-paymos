import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  assertSafeApiPath,
  assertValidCheckoutUrl,
  buildCanonicalQuery,
  buildWebhookSignatureHeader,
  computeBodyHash,
  createProblemDetails,
  getAssetInvoiceDecimals,
  getFiatMinorUnits,
  isPaymosAcceptedAsset,
  isPaymosDepositNetwork,
  isPaymosDepositOnlyNetwork,
  isPaymosFiatCurrency,
  isPaymosGoldBackedAsset,
  isPaymosInvoiceStatus,
  isPaymosStablecoin,
  isPaymosWebhookEvent,
  isPaymosWithdrawalNetwork,
  isValidCheckoutUrl,
  MAX_WEBHOOK_HEADER_BYTES,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  normalizeApiBaseUrl,
  parseCheckoutUrl,
  parseProblemDetails,
  parseWebhookSignatureHeader,
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_API_ORIGIN,
  PAYMOS_ASSET_DECIMALS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_FIAT_MINOR_UNITS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_HTTP_ERROR_CATEGORIES,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_INVOICE_WEBHOOK_EVENTS,
  PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
  PAYMOS_STABLECOINS,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  PROBLEM_JSON_HEADERS,
  redactSecrets,
  signRequest,
  signWebhookPayload,
  verifyWebhookSignature,
} from "../dist/core/index.js";

describe("Canonical Paymos catalog", () => {
  it("freezes all exported catalog arrays and maps at runtime (L-5)", () => {
    const frozenTargets = [
      PAYMOS_STABLECOINS,
      PAYMOS_GOLD_BACKED_ASSETS,
      PAYMOS_ACCEPTED_ASSETS,
      PAYMOS_ASSET_DECIMALS,
      PAYMOS_DEPOSIT_NETWORKS,
      PAYMOS_WITHDRAWAL_NETWORKS,
      PAYMOS_DEPOSIT_ONLY_NETWORKS,
      PAYMOS_INVOICE_STATUSES,
      PAYMOS_INVOICE_WEBHOOK_EVENTS,
      PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
      PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
      PAYMOS_WEBHOOK_EVENTS,
      PAYMOS_FIAT_CURRENCIES,
      PAYMOS_FIAT_MINOR_UNITS,
      PAYMOS_HTTP_ERROR_CATEGORIES,
    ];
    for (const target of frozenTargets) {
      assert.equal(Object.isFrozen(target), true);
    }
  });

  it("enforces exact asset separation (4 stablecoins 2dp + gold-backed XAUT 6dp)", () => {
    assert.deepEqual([...PAYMOS_STABLECOINS], ["USDT", "USDC", "USD1", "DAI"]);
    assert.deepEqual([...PAYMOS_GOLD_BACKED_ASSETS], ["XAUT"]);
    assert.equal(PAYMOS_ACCEPTED_ASSETS.length, 5);

    for (const coin of PAYMOS_STABLECOINS) {
      assert.equal(isPaymosStablecoin(coin), true);
      assert.equal(isPaymosGoldBackedAsset(coin), false);
      assert.equal(isPaymosAcceptedAsset(coin), true);
      assert.equal(getAssetInvoiceDecimals(coin), 2);
    }

    const goldAsset = "XAUT";
    assert.equal(isPaymosStablecoin(goldAsset), false);
    assert.equal(isPaymosGoldBackedAsset(goldAsset), true);
    assert.equal(isPaymosAcceptedAsset(goldAsset), true);
    assert.equal(getAssetInvoiceDecimals(goldAsset), 6);
    assert.equal(getAssetInvoiceDecimals("BTC"), null);
  });

  it("enforces exact 13 deposit networks and 11 withdrawal networks (NEAR and SUI deposit-only)", () => {
    assert.equal(PAYMOS_DEPOSIT_NETWORKS.length, 13);
    assert.equal(PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
    assert.deepEqual([...PAYMOS_DEPOSIT_ONLY_NETWORKS], ["NEAR", "SUI"]);

    for (const net of PAYMOS_WITHDRAWAL_NETWORKS) {
      assert.equal(isPaymosDepositNetwork(net), true);
      assert.equal(isPaymosWithdrawalNetwork(net), true);
      assert.equal(isPaymosDepositOnlyNetwork(net), false);
    }

    for (const net of ["NEAR", "SUI"]) {
      assert.equal(isPaymosDepositNetwork(net), true);
      assert.equal(isPaymosWithdrawalNetwork(net), false);
      assert.equal(isPaymosDepositOnlyNetwork(net), true);
    }
  });

  it("enforces exact 9 InvoiceStatus values and 18 webhook events", () => {
    assert.equal(PAYMOS_INVOICE_STATUSES.length, 9);
    assert.equal(isPaymosInvoiceStatus("awaiting_client"), true);
    assert.equal(isPaymosInvoiceStatus("paid_over"), true);
    assert.equal(isPaymosInvoiceStatus("unknown"), false);

    assert.equal(PAYMOS_WEBHOOK_EVENTS.length, 18);
    assert.equal(new Set(PAYMOS_WEBHOOK_EVENTS).size, 18);
    assert.equal(isPaymosWebhookEvent("invoice.paid_late"), true);
    assert.equal(isPaymosWebhookEvent("withdrawal.completion_rewound"), true);
    assert.equal(isPaymosWebhookEvent("payment_channel.deposit.confirmed"), true);
    assert.equal(isPaymosWebhookEvent("invoice.unknown"), false);
  });

  it("enforces exact 45 ISO 4217 fiat currencies and minor units (4x0dp, 2x3dp, 39x2dp)", () => {
    assert.equal(PAYMOS_FIAT_CURRENCIES.length, 45);
    assert.equal(Object.keys(PAYMOS_FIAT_MINOR_UNITS).length, 45);

    const zeroDp = PAYMOS_FIAT_CURRENCIES.filter((c) => getFiatMinorUnits(c) === 0);
    const twoDp = PAYMOS_FIAT_CURRENCIES.filter((c) => getFiatMinorUnits(c) === 2);
    const threeDp = PAYMOS_FIAT_CURRENCIES.filter((c) => getFiatMinorUnits(c) === 3);

    assert.deepEqual(zeroDp.sort(), ["CLP", "JPY", "KRW", "VND"]);
    assert.deepEqual(threeDp.sort(), ["BHD", "KWD"]);
    assert.equal(twoDp.length, 39);
    assert.equal(isPaymosFiatCurrency("USD"), true);
    assert.equal(getFiatMinorUnits("USD"), 2);
    assert.equal(getFiatMinorUnits("XXX"), null);
  });
});

describe("Wire signing, RFC 3986 encode-before-sort, origin lock, and path traversal defense", () => {
  it("canonicalizes queries with RFC 3986 encode-before-sort", () => {
    // Raw '/' (0x2F) > '-' (0x2D), but RFC 3986 encoded '%2F' starts with '%' (0x25) < '-' (0x2D).
    const q = buildCanonicalQuery({ tag: ["a-b", "a/b", "a!b"] });
    assert.equal(q, "?tag=a%21b&tag=a%2Fb&tag=a-b");

    const qKeys = buildCanonicalQuery({ "k-1": "1", "k/1": "2" });
    assert.equal(qKeys, "?k%2F1=2&k-1=1");
  });

  it("computes empty bodyHash as '' (never sha256('')) and rejects explicit null timestamp (H-2)", () => {
    assert.equal(computeBodyHash(undefined), "");
    assert.equal(computeBodyHash(""), "");
    assert.equal(computeBodyHash(new Uint8Array(0)), "");

    assert.throws(() =>
      signRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: null,
        method: "GET",
        path: "/v1/time",
      }),
    );

    // R2-L1: strict printable ASCII apiKey (rejects C1 control \u0085, non-ASCII, whitespace, ':') and C1 in query
    for (const badKey of ["pk_test_\u0085key", "pk_test_clé", "pk_test key", "pk_test:key"]) {
      assert.throws(() =>
        signRequest({
          apiKey: badKey,
          apiSecret: "sk_test_secret",
          timestamp: 1_700_000_000,
          method: "GET",
          path: "/v1/time",
        }),
      );
    }
    assert.throws(() => buildCanonicalQuery({ note: "bad\u0085val" }));
    assert.throws(() => buildCanonicalQuery({ "bad\u2028key": "1" }));
  });

  it("strictly locks API base URL to https://api.paymos.io by default", () => {
    assert.equal(normalizeApiBaseUrl("https://api.paymos.io"), PAYMOS_API_ORIGIN);
    assert.equal(normalizeApiBaseUrl("https://api.paymos.io/"), PAYMOS_API_ORIGIN);

    const rejected = [
      "http://api.paymos.io",
      "https://api.paymos.io:443",
      "https://api.paymos.io:8443",
      "https://user@api.paymos.io",
      "https://api.paymos.io/v1",
      "https://api.paymos.io?a=1",
      "https://api.paymos.io#frag",
      "https://api.paymos.io.evil.example",
      "https://evil.example",
      "http://127.0.0.1:8080",
      "http://169.254.169.254",
    ];
    for (const candidate of rejected) {
      assert.throws(() => normalizeApiBaseUrl(candidate), `Expected rejection for: ${candidate}`);
    }

    assert.equal(
      normalizeApiBaseUrl("http://127.0.0.1:4567", { allowLoopbackHttp: true }),
      "http://127.0.0.1:4567",
    );
    assert.throws(() =>
      normalizeApiBaseUrl("http://169.254.169.254", { allowLoopbackHttp: true }),
    );
    assert.throws(() =>
      normalizeApiBaseUrl("https://evil.example", { allowLoopbackHttp: true }),
    );
  });

  it("rejects dot-segment and single/multi-pass %2e/%2f/%25/%5c traversal in API paths", () => {
    assert.equal(assertSafeApiPath("/v1/time"), "/v1/time");
    assert.equal(assertSafeApiPath("/v1/invoices/inv_123/cancel"), "/v1/invoices/inv_123/cancel");

    const badPaths = [
      "v1/time",
      "//v1/time",
      "/v1/./time",
      "/v1/../time",
      "/v1/%2e%2e/time",
      "/v1/%2E%2E/time",
      "/v1/%252e%252e/time",
      "/v1/%25252e/time",
      "/v1/invoices%2fcancel",
      "/v1/invoices%5ccancel",
      "/v1/invoices\\cancel",
      "/v1/time?foo=bar",
      "/v1/time#frag",
      "/v1/time\r\nX-Injected: 1",
    ];
    for (const bad of badPaths) {
      assert.throws(() => assertSafeApiPath(bad), `Expected path rejection for: ${bad}`);
      assert.throws(() =>
        signRequest({
          apiKey: "pk_test_key",
          apiSecret: "sk_test_secret",
          timestamp: 1_700_000_000,
          method: "GET",
          path: bad,
        }),
      );
    }
  });
});

describe("Fail-closed constant-time webhook verifier", () => {
  const secret = "whsec_primary";
  const previousSecret = "whsec_previous";
  const now = 1_700_000_000;
  const body = '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';

  it("supports previousSecret rotation and dual-v1 headers", () => {
    const header = buildWebhookSignatureHeader({
      secret,
      previousSecret,
      timestamp: now,
      rawBody: body,
    });
    const resPrimary = verifyWebhookSignature({
      secret,
      previousSecret,
      signatureHeader: header,
      rawBody: body,
      nowSeconds: now,
    });
    assert.equal(resPrimary.valid, true);
    if (resPrimary.valid) {
      assert.equal(resPrimary.matchedSecretIndex, 0);
      assert.equal(resPrimary.matchedIndex, 0);
    }

    const oldOnlySig = signWebhookPayload(previousSecret, now, body);
    const resRotated = verifyWebhookSignature({
      secret,
      previousSecret,
      signatureHeader: `t=${now},v1=${oldOnlySig}`,
      rawBody: body,
      nowSeconds: now,
    });
    assert.equal(resRotated.valid, true);
    if (resRotated.valid) {
      assert.equal(resRotated.matchedSecretIndex, 1);
    }
  });

  it("rejects now<=0, explicit null nowSeconds/toleranceSeconds (H-2), t<=0, leading-zero t=, duplicate t=, uppercase hex, CRLF/C1/line-sep (L-3), >16 v1=, >4096B header, >1 MiB payload", () => {
    const validSig = signWebhookPayload(secret, now, body);

    // now <= 0 and explicit null (H-2)
    for (const badNow of [0, -1, -100, null]) {
      const r = verifyWebhookSignature({
        secret,
        signatureHeader: `t=${now},v1=${validSig}`,
        rawBody: body,
        nowSeconds: badNow,
      });
      assert.equal(r.valid, false);
      if (!r.valid) assert.equal(r.reason, "invalid_timestamp");
    }

    // Explicit null toleranceSeconds (H-2)
    const nullTol = verifyWebhookSignature({
      secret,
      signatureHeader: `t=${now},v1=${validSig}`,
      rawBody: body,
      nowSeconds: now,
      toleranceSeconds: null,
    });
    assert.equal(nullTol.valid, false);
    if (!nullTol.valid) assert.equal(nullTol.reason, "invalid_tolerance");

    // t <= 0, leading-zero t=, duplicate t=, uppercase hex, CRLF, C1/Unicode line sep (L-3), spaced '='
    const malformedHeaders = [
      `t=0,v1=${validSig}`,
      `t=-1,v1=${validSig}`,
      `t=0${now},v1=${validSig}`,
      `t=${now},t=${now},v1=${validSig}`,
      `t=${now},v1=${validSig.toUpperCase()}`,
      `t=${now},v1=${validSig}\r\n`,
      `t=${now},v1=${validSig}\n`,
      `t=${now},v1=${validSig}\u0085`,
      `t=${now},v1=${validSig}\u2028`,
      `t=${now},v1=${validSig}\u2029`,
      `t = ${now},v1=${validSig}`,
      `t=${now},v1 = ${validSig}`,
      `t=${now}`,
    ];
    for (const h of malformedHeaders) {
      assert.equal(parseWebhookSignatureHeader(h), null, `Expected malformed header: ${h}`);
      const r = verifyWebhookSignature({
        secret,
        signatureHeader: h,
        rawBody: body,
        nowSeconds: now,
      });
      assert.equal(r.valid, false);
      if (!r.valid) assert.equal(r.reason, "malformed_header");
    }

    // >16 v1= entries
    const seventeenV1 = `t=${now},${Array.from({ length: 17 }, () => `v1=${validSig}`).join(",")}`;
    assert.equal(parseWebhookSignatureHeader(seventeenV1), null);
    const sixteenV1 = `t=${now},${Array.from({ length: 16 }, () => `v1=${validSig}`).join(",")}`;
    assert.ok(parseWebhookSignatureHeader(sixteenV1));

    // >4096-byte header
    const oversizedHeader = `t=${now},v1=${validSig},x=${"a".repeat(MAX_WEBHOOK_HEADER_BYTES)}`;
    assert.equal(parseWebhookSignatureHeader(oversizedHeader), null);

    // >1 MiB payload (both Buffer and string pre-check L-3)
    const oversizedBuf = Buffer.alloc(MAX_WEBHOOK_PAYLOAD_BYTES + 1, 0x61);
    const rBigBuf = verifyWebhookSignature({
      secret,
      signatureHeader: `t=${now},v1=${validSig}`,
      rawBody: oversizedBuf,
      nowSeconds: now,
    });
    assert.equal(rBigBuf.valid, false);
    if (!rBigBuf.valid) assert.equal(rBigBuf.reason, "payload_too_large");

    const oversizedStr = "a".repeat(MAX_WEBHOOK_PAYLOAD_BYTES + 1);
    const rBigStr = verifyWebhookSignature({
      secret,
      signatureHeader: `t=${now},v1=${validSig}`,
      rawBody: oversizedStr,
      nowSeconds: now,
    });
    assert.equal(rBigStr.valid, false);
    if (!rBigStr.valid) assert.equal(rBigStr.reason, "payload_too_large");
  });
});

describe("Strict Checkout URL validator", () => {
  it("accepts canonical checkout URLs including benign invoice IDs containing substrings like orders_test or mywgt (H-7)", () => {
    const a = parseCheckoutUrl("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX");
    assert.ok(a);
    assert.equal(a.origin, "https://checkout.paymos.io");
    assert.equal(a.invoiceId, "inv_74BPZFhr9qy9Uz2fbRkdJX");

    const b = assertValidCheckoutUrl("https://pay.paymos.io/i/inv_prod_1");
    assert.equal(b.origin, "https://pay.paymos.io");
    assert.equal(b.invoiceId, "inv_prod_1");

    // H-7: Valid IDs that happen to contain `rs_test_`, `rs_live_`, `rk_test_`, `sk_live_`, `wgt_` mid-word
    const benignIds = [
      "inv_orders_test_123",
      "inv_users_live_789",
      "inv_Park_test_42",
      "inv_task_live_1",
      "inv_mywgt_99",
    ];
    for (const id of benignIds) {
      assert.equal(
        isValidCheckoutUrl(`https://checkout.paymos.io/invoice/${id}`),
        true,
        `Expected valid checkout URL for benign ID: ${id}`,
      );
    }
  });

  it("rejects @, :port, ?query, #fragment, traversal, wrong hosts/paths, and boundary-matched secret prefixes (H-7)", () => {
    const badUrls = [
      "http://checkout.paymos.io/invoice/inv_1",
      "https://checkout.paymos.io:443/invoice/inv_1",
      "https://checkout.paymos.io:8443/invoice/inv_1",
      "https://checkout.paymos.io:/invoice/inv_1",
      "https://user@checkout.paymos.io/invoice/inv_1",
      "https://checkout.paymos.io/invoice/inv_1?foo=bar",
      "https://checkout.paymos.io/invoice/inv_1#section",
      "https://checkout.paymos.io/invoice/../inv_1",
      "https://checkout.paymos.io/invoice/%2e%2e/inv_1",
      "https://checkout.paymos.io/i/inv_1",
      "https://pay.paymos.io/invoice/inv_1",
      ["https://paymos.io", "/pay/inv_1"].join(""),
      ["https://paymos.io", "/i/inv_1"].join(""),
      "https://checkout.paymos.io/invoice/sk_test_secret",
      "https://checkout.paymos.io/invoice/inv_sk_test_secret",
      "https://checkout.paymos.io/invoice/inv-whsec_test_secret",
      "https://checkout.paymos.io/invoice/whsec_test_secret",
      "https://checkout.paymos.io/invoice/pk_live_abc123",
      "https://checkout.paymos.io/invoice/wgt_token123",
    ];
    for (const url of badUrls) {
      assert.equal(isValidCheckoutUrl(url), false, `Expected invalid checkout URL: ${url}`);
      assert.throws(() => assertValidCheckoutUrl(url));
    }
  });
});

describe("RFC 9457 ProblemDetails parser & ReDoS-safe secret redactor", () => {
  it("C-1 & H-1: redacts HMAC-SHA256 [REDACTED]:sig after explicit key pass, preserves trailing punctuation, skips short/<6 or [REDACTED] substrings", () => {
    // C-1: explicit apiKey passed -> Pass 1 produces `HMAC-SHA256 [REDACTED]:sig` -> Pass 2 MUST still redact `:sig`!
    const sig = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=";
    assert.equal(
      redactSecrets(`Authorization: HMAC-SHA256 pk_test_key:${sig}.`, ["pk_test_key"]),
      "Authorization: HMAC-SHA256 [REDACTED].",
    );
    assert.equal(
      redactSecrets(`Header HMAC-SHA256 pk_test_key:${sig}!`, ["pk_test_key"]),
      "Header HMAC-SHA256 [REDACTED]!",
    );
    assert.equal(
      redactSecrets(`Header HMAC-SHA256 pk_test_key:${sig}?`, ["pk_test_key"]),
      "Header HMAC-SHA256 [REDACTED]?",
    );
    assert.equal(
      redactSecrets(`Header HMAC-SHA256 pk_test_key:${sig}:`, ["pk_test_key"]),
      "Header HMAC-SHA256 [REDACTED]:",
    );

    // H-1: short secrets (<6 chars) and substrings of "[REDACTED]" are skipped so prose & tags are never mangled
    assert.equal(
      redactSecrets("Keep plain prose and [REDACTED] intact.", ["a", "plain", "REDACT", "[REDACTED]"]),
      "Keep plain prose and [REDACTED] intact.",
    );

    // Explicit >=6 char compound secret runs BEFORE prefix patterns
    const explicit = "pk_test_abc:extra_opaque_tail";
    assert.equal(
      redactSecrets(`Failed with ${explicit} done`, [explicit]),
      "Failed with [REDACTED] done",
    );

    // HMAC-SHA256 plain prose & JSON \" preservation
    assert.equal(
      redactSecrets("Paymos uses HMAC-SHA256 signing for API requests"),
      "Paymos uses HMAC-SHA256 signing for API requests",
    );
    assert.equal(
      redactSecrets('\\"Authorization\\": \\"HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=\\"'),
      '\\"Authorization\\": \\"HMAC-SHA256 [REDACTED]\\"',
    );

    // Spaced and unspaced v1 = <hex>
    const sigHex = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    assert.equal(redactSecrets(`t=1700000000,v1=${sigHex}`), "t=1700000000,v1=[REDACTED]");
    assert.equal(redactSecrets(`header v1 = ${sigHex} end`), "header v1 = [REDACTED] end");

    // All 6 prefixes redacted while preserving pk_test_**** masks
    const input =
      "keys: pk_test_key rk_live_abcd sk_test_secret rs_live_xyz1 whsec_test_secret wgt_tok1234 masks: pk_test_**** pk_live_*** rk_test_**** whsec_****";
    assert.equal(
      redactSecrets(input),
      "keys: [REDACTED] [REDACTED] [REDACTED] [REDACTED] [REDACTED] [REDACTED] masks: pk_test_**** pk_live_*** rk_test_**** whsec_****",
    );
  });

  it("runs redaction in linear time without ReDoS on 100 KB adversarial inputs", () => {
    const adversarial = `${"HMAC-SHA256 [REDACTED]:".repeat(2500)}${"v1 = ".repeat(4000)}${"pk_test_".repeat(4000)}${"*".repeat(4000)}`;
    const start = performance.now();
    const out = redactSecrets(adversarial, ["opaque_secret_val"]);
    const elapsedMs = performance.now() - start;
    assert.ok(out.length > 0);
    assert.ok(elapsedMs < 250, `Redactor took too long (${elapsedMs.toFixed(1)}ms)`);
  });

  it("H-3, H-4, M-1: enforces type URI allowlist, lowercase SAFE_CODE_RE, maxBodyBytes bounds, and createProblemDetails sanitization", () => {
    // H-4: createProblemDetails sanitizes field (preserving null) and caps/sanitizes errors[] to 50
    const manyErrors = Array.from({ length: 75 }, (_, i) => ({
      code: i === 0 ? "BAD_UPPER" : "field_required",
      field: `field pk_test_key_${i}\r\n`,
      message: `Bad value sk_test_secret_${i}`,
    }));
    const doc = createProblemDetails({
      status: 400,
      code: "validation_failed",
      title: "Bad Request",
      detail: "Validation failed",
      field: "order: pk_test_key\r\n",
      errors: manyErrors,
    });
    assert.equal(doc.type, "https://paymos.io/docs/errors/codes#validation_failed");
    assert.equal(doc.field?.includes("pk_test_key"), false);
    assert.equal(doc.field?.includes("\n"), false);
    assert.equal(doc.errors?.length, 50);
    assert.equal(doc.errors?.[0]?.code, ""); // M-1: uppercase rejected
    assert.equal(doc.errors?.[1]?.code, "field_required");
    assert.equal(doc.errors?.[1]?.field?.includes("pk_test_key"), false);
    assert.equal(doc.errors?.[1]?.message.includes("sk_test_secret"), false);

    // Null field preserved
    const nullFieldDoc = createProblemDetails({
      status: 401,
      code: "INVALID_UPPER",
      title: "Unauthorized",
      detail: "Denied",
      field: null,
    });
    assert.equal(nullFieldDoc.code, "internal_error");
    assert.equal(nullFieldDoc.field, null);
    assert.equal(PROBLEM_JSON_HEADERS["Content-Type"], "application/problem+json; charset=utf-8");

    // H-3: strict type URI allowlist in parseProblemDetails
    const allowedType = parseProblemDetails(
      JSON.stringify({
        type: "https://paymos.io/docs/errors/codes#invalid_signature",
        title: "Unauthorized",
        status: 401,
        detail: "Invalid signature",
        code: "invalid_signature",
      }),
    );
    assert.equal(allowedType?.type, "https://paymos.io/docs/errors/codes#invalid_signature");

    const badTypes = [
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "file:///etc/passwd",
      "https://evil.example/phish",
      "http://paymos.io/docs/errors/codes",
      "https://paymos.io:443/docs/errors/codes",
      "https://user@paymos.io/docs/errors/codes",
      ["https://paymos.io", "/../etc/passwd"].join(""),
      ["https://paymos.io", "/%2e%2e/etc"].join(""),
      "https://paymos.io/docs/errors/codes#pk_test_secret",
      "https://paymos.io/docs/errors/codes#\u202espoof",
      "https://paymos.io/docs/errors/codes#café",
    ];
    for (const badType of badTypes) {
      const p = parseProblemDetails(
        JSON.stringify({ type: badType, title: "Err", status: 400, detail: "Bad" }),
      );
      assert.equal(p?.type, "about:blank", `Expected fallback to about:blank for type: ${badType}`);
    }

    // M-1: uppercase code omitted & invalid maxBodyBytes throws RangeError
    const upperCode = parseProblemDetails(
      JSON.stringify({
        type: "about:blank",
        title: "Bad",
        status: 400,
        detail: "Bad",
        code: "UPPER_CASE",
        errors: [{ code: "BAD_CODE", message: "Required." }],
      }),
    );
    assert.equal(upperCode?.code, undefined);
    assert.equal(upperCode?.errors?.[0]?.code, "");

    for (const badMax of [0, -1, 100_000, Number.NaN, null]) {
      assert.throws(() => parseProblemDetails("{}", { maxBodyBytes: badMax }));
    }
  });
});
