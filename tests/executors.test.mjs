import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildWebhookSignatureHeader,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  runCheckTimeExecutor,
  runVerifyWebhookExecutor,
  signRequest,
  signWebhookPayload,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pluginRoot = path.resolve(__dirname, "..");

describe("Executor schemas (M-5 & L-5)", () => {
  it("M-5: check-time schema.json strictly omits apiBaseUrl and allowLoopbackForTesting", () => {
    const schema = JSON.parse(
      fs.readFileSync(
        path.join(pluginRoot, "dist", "executors", "check-time", "schema.json"),
        "utf8",
      ),
    );
    assert.equal(schema.additionalProperties, false);
    assert.equal("apiBaseUrl" in schema.properties, false);
    assert.equal("allowLoopbackForTesting" in schema.properties, false);
    assert.equal(schema.properties.apiKeyEnvVar.pattern, "^[A-Z_][A-Z0-9_]{0,63}$");
    assert.equal(schema.properties.apiSecretEnvVar.pattern, "^[A-Z_][A-Z0-9_]{0,63}$");
  });

  it("L-5: verify-webhook schema.json enforces env-var patterns", () => {
    const schema = JSON.parse(
      fs.readFileSync(
        path.join(pluginRoot, "dist", "executors", "verify-webhook", "schema.json"),
        "utf8",
      ),
    );
    assert.equal(schema.properties.secretEnvVar.pattern, "^[A-Z_][A-Z0-9_]{0,63}$");
    assert.equal(schema.properties.signatureHeaderEnvVar.pattern, "^[A-Z_][A-Z0-9_]{0,63}$");
    assert.equal(schema.properties.previousSecretEnvVar.pattern, "^(?:|[A-Z_][A-Z0-9_]{0,63})$");
  });
});

describe("Nx verify-webhook executor unit tests", () => {
  let tmpRoot;
  let hasFifo = false;
  const secret = "whsec_exec_primary";
  const previousSecret = "whsec_exec_prev";
  const now = 1_700_000_000;
  const fixtureBody =
    '{"event_id":"evt_exec_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
  const crlfBody =
    '{"event_id":"evt_1\\r\\nFORGED","event_type":"invoice.paid\\u001b[31m","version":1,"occurred_at":1700000000,"data":{}}';

  before(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "paymos-nx-exec-"));
    fs.mkdirSync(path.join(tmpRoot, "fixtures"), { recursive: true });
    fs.writeFileSync(path.join(tmpRoot, "fixtures", "valid.json"), fixtureBody, "utf8");
    fs.writeFileSync(path.join(tmpRoot, "fixtures", "crlf.json"), crlfBody, "utf8");
    fs.writeFileSync(
      path.join(tmpRoot, "fixtures", "oversized.json"),
      Buffer.alloc(MAX_WEBHOOK_PAYLOAD_BYTES + 10, 0x20),
    );
    fs.symlinkSync(
      path.join(tmpRoot, "fixtures", "valid.json"),
      path.join(tmpRoot, "fixtures", "symlink.json"),
    );

    if (process.platform !== "win32") {
      try {
        execFileSync("mkfifo", [path.join(tmpRoot, "fixtures", "pipe.fifo")]);
        hasFifo = true;
      } catch {
        hasFifo = false;
      }
    }
  });

  after(() => {
    if (tmpRoot) {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it("verifies valid UTF-8 fixture, rotated previousSecret, explicit disable previousSecretEnvVar='' (L-5), and scrubs CRLF/ANSI logs (H-5)", async () => {
    const logs = [];
    const header = buildWebhookSignatureHeader({
      secret,
      timestamp: now,
      rawBody: fixtureBody,
    });

    const ok = await runVerifyWebhookExecutor(
      {
        payloadPath: "fixtures/valid.json",
        signatureHeader: header,
        nowSeconds: now,
      },
      { root: tmpRoot },
      {
        env: { PAYMOS_WEBHOOK_SECRET: secret },
        logInfo: (m) => logs.push(m),
        logError: (m) => logs.push(m),
      },
    );
    assert.equal(ok.success, true);
    assert.equal(logs.join("\n").includes(secret), false);

    // Rotation via default PAYMOS_PREVIOUS_WEBHOOK_SECRET
    const oldSig = signWebhookPayload(previousSecret, now, fixtureBody);
    const rotated = await runVerifyWebhookExecutor(
      {
        payloadPath: "fixtures/valid.json",
        signatureHeader: `t=${now},v1=${oldSig}`,
        nowSeconds: now,
      },
      { root: tmpRoot },
      {
        env: {
          PAYMOS_WEBHOOK_SECRET: secret,
          PAYMOS_PREVIOUS_WEBHOOK_SECRET: previousSecret,
        },
        logInfo: (m) => logs.push(m),
        logError: (m) => logs.push(m),
      },
    );
    assert.equal(rotated.success, true);
    assert.equal(logs.join("\n").includes(previousSecret), false);
    assert.equal(logs.join("\n").includes(oldSig), false);

    // L-5: previousSecretEnvVar: "" explicitly disables previous-secret rotation
    const disabledRot = await runVerifyWebhookExecutor(
      {
        payloadPath: "fixtures/valid.json",
        signatureHeader: `t=${now},v1=${oldSig}`,
        previousSecretEnvVar: "",
        nowSeconds: now,
      },
      { root: tmpRoot },
      {
        env: {
          PAYMOS_WEBHOOK_SECRET: secret,
          PAYMOS_PREVIOUS_WEBHOOK_SECRET: previousSecret,
        },
        logInfo: (m) => logs.push(m),
        logError: (m) => logs.push(m),
      },
    );
    assert.equal(disabledRot.success, false);

    // H-5: CRLF & ANSI escapes in event_id / event_type are scrubbed before logging
    const crlfLogs = [];
    const crlfSig = signWebhookPayload(secret, now, crlfBody);
    const crlfRes = await runVerifyWebhookExecutor(
      {
        payloadPath: "fixtures/crlf.json",
        signatureHeader: `t=${now},v1=${crlfSig}`,
        nowSeconds: now,
      },
      { root: tmpRoot },
      {
        env: { PAYMOS_WEBHOOK_SECRET: secret },
        logInfo: (m) => crlfLogs.push(m),
        logError: (m) => crlfLogs.push(m),
      },
    );
    assert.equal(crlfRes.success, true);
    assert.equal(crlfLogs.length, 1);
    assert.equal(/[\r\n\u001b]/.test(crlfLogs[0]), false);
  });

  it("rejects symlinks, FIFOs (M-2), oversized files, dirs, traversal, null options (H-2), secret-like env var names (L-5), and never leaks host paths or raw errors (H-5)", async () => {
    const header = buildWebhookSignatureHeader({
      secret,
      timestamp: now,
      rawBody: fixtureBody,
    });
    const env = { PAYMOS_WEBHOOK_SECRET: secret };
    const errors = [];
    const captureErr = (m) => errors.push(m);

    // Symlink rejected
    assert.equal(
      (
        await runVerifyWebhookExecutor(
          { payloadPath: "fixtures/symlink.json", signatureHeader: header, nowSeconds: now },
          { root: tmpRoot },
          { env, logInfo: () => {}, logError: captureErr },
        )
      ).success,
      false,
    );

    // FIFO rejected without blocking (M-2)
    if (hasFifo) {
      assert.equal(
        (
          await runVerifyWebhookExecutor(
            { payloadPath: "fixtures/pipe.fifo", signatureHeader: header, nowSeconds: now },
            { root: tmpRoot },
            { env, logInfo: () => {}, logError: captureErr },
          )
        ).success,
        false,
      );
    }

    // Oversized > 1 MiB rejected
    assert.equal(
      (
        await runVerifyWebhookExecutor(
          { payloadPath: "fixtures/oversized.json", signatureHeader: header, nowSeconds: now },
          { root: tmpRoot },
          { env, logInfo: () => {}, logError: captureErr },
        )
      ).success,
      false,
    );

    // Directory rejected
    assert.equal(
      (
        await runVerifyWebhookExecutor(
          { payloadPath: "fixtures", signatureHeader: header, nowSeconds: now },
          { root: tmpRoot },
          { env, logInfo: () => {}, logError: captureErr },
        )
      ).success,
      false,
    );

    // Traversal rejected
    assert.equal(
      (
        await runVerifyWebhookExecutor(
          { payloadPath: "../outside.json", signatureHeader: header, nowSeconds: now },
          { root: tmpRoot },
          { env, logInfo: () => {}, logError: captureErr },
        )
      ).success,
      false,
    );

    // Missing workspace root -> sanitized error, NEVER leaks host path (H-5)
    const missingRoot = path.join(tmpRoot, "does-not-exist-host-secret-dir");
    assert.equal(
      (
        await runVerifyWebhookExecutor(
          { payloadPath: "fixtures/valid.json", signatureHeader: header, nowSeconds: now },
          { root: missingRoot },
          { env, logInfo: () => {}, logError: captureErr },
        )
      ).success,
      false,
    );

    // Explicit null toleranceSeconds / nowSeconds fail closed (H-2)
    assert.equal(
      (
        await runVerifyWebhookExecutor(
          { payloadPath: "fixtures/valid.json", signatureHeader: header, toleranceSeconds: null, nowSeconds: now },
          { root: tmpRoot },
          { env, logInfo: () => {}, logError: captureErr },
        )
      ).success,
      false,
    );
    assert.equal(
      (
        await runVerifyWebhookExecutor(
          { payloadPath: "fixtures/valid.json", signatureHeader: header, nowSeconds: null },
          { root: tmpRoot },
          { env, logInfo: () => {}, logError: captureErr },
        )
      ).success,
      false,
    );

    // Secret-like env var names rejected (L-5)
    for (const badVar of ["whsec_inline_forbidden", "SK_LIVE_ABC", "PK_LIVE_KEY", "WHSEC_TEST", "WGT_TOKEN"]) {
      assert.equal(
        (
          await runVerifyWebhookExecutor(
            { payloadPath: "fixtures/valid.json", signatureHeader: header, secretEnvVar: badVar, nowSeconds: now },
            { root: tmpRoot },
            { env, logInfo: () => {}, logError: captureErr },
          )
        ).success,
        false,
      );
    }

    // H-5: Verify host filesystem paths never leaked into error logs
    const joinedErrs = errors.join("\n");
    assert.equal(joinedErrs.includes(tmpRoot), false);
    assert.equal(joinedErrs.includes("does-not-exist-host-secret-dir"), false);
  });
});

describe("Nx check-time executor unit tests", () => {
  const apiKey = "pk_test_key";
  const apiSecret = "sk_test_secret";

  it("executes signed GET /v1/time against https://api.paymos.io with redirect: manual", async () => {
    const seen = [];
    const logs = [];
    const res = await runCheckTimeExecutor(
      { maxClockSkewSeconds: 300 },
      { root: process.cwd() },
      {
        env: { PAYMOS_API_KEY: apiKey, PAYMOS_API_SECRET: apiSecret },
        nowSeconds: () => 1_700_000_000,
        logInfo: (m) => logs.push(m),
        logError: (m) => logs.push(m),
        fetchImpl: async (url, init) => {
          seen.push({ url: String(url), init });
          return new Response(JSON.stringify({ server_time: 1_700_000_002 }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      },
    );

    assert.equal(res.success, true);
    assert.equal(res.serverTime, 1_700_000_002);
    assert.equal(res.skewSeconds, 2);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].url, "https://api.paymos.io/v1/time");
    assert.equal(seen[0].init.method, "GET");
    assert.equal(seen[0].init.redirect, "manual");
    assert.ok(String(seen[0].init.headers.Authorization).startsWith("HMAC-SHA256 pk_test_key:"));
    assert.equal(seen[0].init.headers["X-Request-Timestamp"], "1700000000");
    assert.equal(logs.join("\n").includes(apiSecret), false);
    assert.equal(logs.join("\n").includes(apiKey), false);
  });

  it("C-1, H-5, H-6, M-4, M-5: fails closed on redirects, slow streaming body timeout, bad Content-Length, null options, unexpected errors, and redacts base64 signature", async () => {
    const errorLogs = [];
    const env = { PAYMOS_API_KEY: apiKey, PAYMOS_API_SECRET: apiSecret };

    // 302 Redirect rejected fail-closed
    assert.equal(
      (
        await runCheckTimeExecutor(
          {},
          { root: process.cwd() },
          {
            env,
            nowSeconds: () => 1_700_000_000,
            logInfo: () => {},
            logError: (m) => errorLogs.push(m),
            fetchImpl: async () =>
              new Response(null, { status: 302, headers: { Location: "https://evil.example/steal" } }),
          },
        )
      ).success,
      false,
    );

    // M-4: invalid Content-Length ("12abc") rejected
    assert.equal(
      (
        await runCheckTimeExecutor(
          {},
          { root: process.cwd() },
          {
            env,
            nowSeconds: () => 1_700_000_000,
            logInfo: () => {},
            logError: (m) => errorLogs.push(m),
            fetchImpl: async () =>
              new Response(JSON.stringify({ server_time: 1_700_000_000 }), {
                status: 200,
                headers: { "Content-Length": "12abc" },
              }),
          },
        )
      ).success,
      false,
    );

    // M-4: explicit null timeoutMs / maxClockSkewSeconds fail closed
    assert.equal(
      (
        await runCheckTimeExecutor(
          { timeoutMs: null },
          { root: process.cwd() },
          { env, logInfo: () => {}, logError: (m) => errorLogs.push(m) },
        )
      ).success,
      false,
    );
    assert.equal(
      (
        await runCheckTimeExecutor(
          { maxClockSkewSeconds: null },
          { root: process.cwd() },
          { env, logInfo: () => {}, logError: (m) => errorLogs.push(m) },
        )
      ).success,
      false,
    );

    // M-4: invalid post-request afterTime fails closed
    let clockCall = 0;
    assert.equal(
      (
        await runCheckTimeExecutor(
          {},
          { root: process.cwd() },
          {
            env,
            nowSeconds: () => (++clockCall === 1 ? 1_700_000_000 : -5),
            logInfo: () => {},
            logError: (m) => errorLogs.push(m),
            fetchImpl: async () =>
              new Response(JSON.stringify({ server_time: 1_700_000_000 }), { status: 200 }),
          },
        )
      ).success,
      false,
    );

    // H-6 & R2-L2: AbortController timer aborts hung body stream EVEN when custom fetchImpl ignores init.signal
    const streamLogs = [];
    const hungStreamRes = await runCheckTimeExecutor(
      { timeoutMs: 500 },
      { root: process.cwd() },
      {
        env,
        nowSeconds: () => 1_700_000_000,
        logInfo: () => {},
        logError: (m) => streamLogs.push(m),
        fetchImpl: async () => {
          const stream = new ReadableStream({
            start() {
              // Deliberately ignores AbortSignal and never enqueues or closes.
            },
          });
          return new Response(stream, { status: 200 });
        },
      },
    );
    assert.equal(hungStreamRes.success, false);
    assert.equal(streamLogs[0], "Paymos check-time failed: Request timed out.");

    // M-5: non-canonical origin rejected even via internal deps
    assert.equal(
      (
        await runCheckTimeExecutor(
          {},
          { root: process.cwd() },
          {
            env,
            apiBaseUrl: "https://evil.example",
            logInfo: () => {},
            logError: (m) => errorLogs.push(m),
          },
        )
      ).success,
      false,
    );

    // C-1: Error body echoing Authorization header AND raw base64 signature is fully redacted
    const expectedSigned = signRequest({
      apiKey,
      apiSecret,
      timestamp: 1_700_000_000,
      method: "GET",
      path: "/v1/time",
      body: "",
    });
    const sigLogs = [];
    const leakyErr = await runCheckTimeExecutor(
      {},
      { root: process.cwd() },
      {
        env,
        nowSeconds: () => 1_700_000_000,
        logInfo: () => {},
        logError: (m) => sigLogs.push(m),
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              type: "about:blank",
              title: "Unauthorized",
              status: 401,
              detail: `Bad auth HMAC-SHA256 ${apiKey}:${expectedSigned.signature} and raw ${expectedSigned.signature} and ${apiSecret}`,
              code: "unauthorized",
            }),
            { status: 401 },
          ),
      },
    );
    assert.equal(leakyErr.success, false);
    const sigLogText = sigLogs.join("\n");
    assert.equal(sigLogText.includes(apiKey), false);
    assert.equal(sigLogText.includes(apiSecret), false);
    assert.equal(sigLogText.includes(expectedSigned.signature), false);

    // H-5: Unexpected non-PaymosError thrown by fetch emits fixed generic message (no raw err.message leak)
    const transportLogs = [];
    const netErr = await runCheckTimeExecutor(
      {},
      { root: process.cwd() },
      {
        env,
        nowSeconds: () => 1_700_000_000,
        logInfo: () => {},
        logError: (m) => transportLogs.push(m),
        fetchImpl: async () => {
          throw new Error("internal socket path /var/run/secret-proxy.sock ECONNREFUSED");
        },
      },
    );
    assert.equal(netErr.success, false);
    assert.equal(
      transportLogs[0],
      "Paymos check-time failed due to a network or transport error.",
    );
  });
});
