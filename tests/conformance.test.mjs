import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildCanonicalQuery,
  computeBodyHash,
  isValidCheckoutUrl,
  parseProblemDetails,
  PAYMOS_API_ORIGIN,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  signRequest,
  signWebhookPayload,
  verifyAndParseWebhook,
  verifyWebhookSignature,
} from "../dist/core/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const contract = JSON.parse(
  fs.readFileSync(path.join(__dirname, "fixtures", "contract.json"), "utf8"),
);

function getNestedValue(obj, segments) {
  let current = obj;
  for (const key of segments) {
    assert.ok(current !== null && typeof current === "object", `Missing path segment "${key}"`);
    current = current[key];
  }
  return current;
}

describe("Paymos SDK conformance contract (20/20 cryptographic vectors + wire fixtures)", () => {
  it("matches contract metadata (base_url, user_agent_prefix, timestamp header)", () => {
    assert.equal(PAYMOS_API_ORIGIN, contract.base_url);
    assert.equal(PAYMOS_USER_AGENT.startsWith(contract.user_agent_prefix), true);
    assert.equal(PAYMOS_TIMESTAMP_HEADER, contract.request_signing.timestamp_header);
  });

  it("Vector 1/20: post_signing (POST /v1/invoices with JSON body)", () => {
    const v = contract.vectors.post_signing;
    const bodyHash = computeBodyHash(v.body);
    assert.equal(bodyHash, v.body_sha256);

    const signed = signRequest({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
      timestamp: v.timestamp,
      method: v.method,
      path: v.path,
      query: v.query,
      body: v.body,
    });
    assert.equal(signed.bodyHash, v.body_sha256);
    assert.equal(signed.signature, v.signature);
    assert.equal(signed.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
    assert.equal(signed.authorization, v.authorization);
    assert.equal(signed.headers.Authorization, v.authorization);
    assert.equal(signed.headers["X-Request-Timestamp"], v.timestamp);
  });

  it("Vector 2/20: post_empty_body_signing (POST with empty body -> bodyHash is '', never sha256(''))", () => {
    const v = contract.vectors.post_empty_body_signing;
    const bodyHash = computeBodyHash(v.body);
    assert.equal(bodyHash, "");
    assert.notEqual(
      bodyHash,
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );

    const signed = signRequest({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
      timestamp: v.timestamp,
      method: v.method,
      path: v.path,
      query: v.query,
      body: v.body,
    });
    assert.equal(signed.bodyHash, "");
    assert.equal(signed.signature, v.signature);
    assert.equal(signed.signature, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
    assert.equal(signed.authorization, v.authorization);
  });

  it("Vector 3/20: get_query_signing (GET /v1/invoices with RFC 3986 canonical query)", () => {
    const v = contract.vectors.get_query_signing;
    const canonicalQuery = buildCanonicalQuery({
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    });
    assert.equal(canonicalQuery, v.query);

    const signed = signRequest({
      apiKey: v.api_key,
      apiSecret: v.api_secret,
      timestamp: v.timestamp,
      method: v.method,
      path: v.path,
      query: canonicalQuery,
      body: v.body,
    });
    assert.equal(signed.bodyHash, "");
    assert.equal(signed.signature, v.signature);
    assert.equal(signed.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
  });

  it("Vector 4/20: webhook dual-v1 verification and signature digest", () => {
    const v = contract.vectors.webhook;
    const sig = signWebhookPayload(v.secret, v.timestamp, v.raw_body);
    assert.equal(sig, v.signature);
    assert.equal(sig, "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b");

    const res = verifyWebhookSignature({
      secret: v.secret,
      signatureHeader: v.header,
      rawBody: v.raw_body,
      nowSeconds: v.now,
      toleranceSeconds: v.tolerance_seconds,
    });
    assert.equal(res.valid, true);
    if (res.valid) {
      assert.equal(res.matchedIndex, 1);
      assert.equal(res.signatureCount, 2);
      assert.equal(res.timestamp, v.timestamp);
      assert.equal(res.skewSeconds, 0);
    }
  });

  it("Vectors 5-20/20: all 16 TON webhook vectors verify and decode expected payloads", () => {
    const ton = contract.vectors.ton_webhooks;
    assert.equal(ton.vectors.length, 16);

    for (const vec of ton.vectors) {
      const parsed = verifyAndParseWebhook({
        secret: ton.secret,
        signatureHeader: vec.header,
        rawBody: vec.raw_body,
        nowSeconds: ton.now,
        toleranceSeconds: 300,
      });
      assert.equal(parsed.ok, true, `TON vector "${vec.name}" failed verification`);
      if (parsed.ok) {
        assert.equal(parsed.event.event_id, vec.event_id, `event_id mismatch for ${vec.name}`);
        assert.equal(parsed.event.event_type, vec.event_type, `event_type mismatch for ${vec.name}`);
        assert.equal(parsed.event.version, vec.version, `version mismatch for ${vec.name}`);
        for (const expectation of vec.expect) {
          assert.deepEqual(
            getNestedValue(parsed.event.data, expectation.path),
            expectation.value,
            `Field ${expectation.path.join(".")} mismatch for ${vec.name}`,
          );
        }
      }
    }
  });

  it("parses both contract.json RFC 9457 ProblemDetails fixtures (flat and multi)", () => {
    const flatRaw = JSON.stringify(contract.vectors.problem_details.flat);
    const flat = parseProblemDetails(flatRaw);
    assert.ok(flat);
    assert.equal(flat.status, 409);
    assert.equal(flat.code, "conflict");
    assert.equal(flat.field, "client_request_id");
    assert.equal(flat.category, "conflict");

    const multiRaw = JSON.stringify(contract.vectors.problem_details.multi);
    const multi = parseProblemDetails(multiRaw);
    assert.ok(multi);
    assert.equal(multi.status, 400);
    assert.equal(multi.code, "validation_failed");
    assert.equal(multi.category, "validation");
    assert.equal(multi.errors?.length, 1);
    assert.equal(multi.errors?.[0]?.code, "field_required");
    assert.equal(multi.errors?.[0]?.field, "address");
  });

  it("validates all invoice payment_url values from contract.json fixtures", () => {
    const invoiceFixtures = [
      contract.vectors.invoices.create_single_product,
      contract.vectors.invoices.create_multi_product,
      contract.vectors.invoices.legacy_without_products,
      contract.vectors.invoices.null_products,
    ];
    for (const fixture of invoiceFixtures) {
      assert.equal(
        isValidCheckoutUrl(fixture.response.payment_url),
        true,
        `Expected valid checkout URL: ${fixture.response.payment_url}`,
      );
    }
  });
});
