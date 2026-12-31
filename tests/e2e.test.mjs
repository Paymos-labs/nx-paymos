import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { addProjectConfiguration } from "@nx/devkit";
import { createTreeWithEmptyWorkspace } from "@nx/devkit/testing";
import { buildWebhookSignatureHeader, signRequest } from "../dist/core/index.js";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pluginRoot = path.resolve(__dirname, "..");

const generatorsManifest = JSON.parse(
  fs.readFileSync(path.join(pluginRoot, "generators.json"), "utf8"),
);
const executorsManifest = JSON.parse(
  fs.readFileSync(path.join(pluginRoot, "executors.json"), "utf8"),
);

/**
 * Materializes `@nx/devkit` virtual `Tree` changes onto a real temporary directory on disk
 * using public `node:fs` APIs (zero private `nx/src/...` imports — L-2).
 */
function materializeTreeChanges(workspaceRoot, tree) {
  for (const change of tree.listChanges()) {
    const targetPath = path.join(workspaceRoot, change.path);
    if (change.type === "DELETE") {
      fs.rmSync(targetPath, { recursive: true, force: true });
    } else if (change.content !== null) {
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      fs.writeFileSync(targetPath, change.content);
    }
  }
}

describe("End-to-end Nx plugin workflow (compiled dist/ generators + executors on disk + 127.0.0.1 HTTP server)", () => {
  let workspaceRoot;
  let server;
  let baseUrl;
  let serverMode = "ok";
  let serverTimeOffset = 0;
  let lastRequest = null;

  const apiKey = "pk_test_e2e_key";
  const apiSecret = "sk_test_e2e_sec";

  before(async () => {
    workspaceRoot = fs.mkdtempSync(path.join(os.tmpdir(), "paymos-nx-e2e-"));

    // Local 127.0.0.1 mock Paymos API server for GET /v1/time E2E tests
    server = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => {
        const rawBody = Buffer.concat(chunks).toString("utf8");
        lastRequest = {
          method: req.method,
          url: req.url,
          headers: req.headers,
          body: rawBody,
        };

        if (serverMode === "redirect") {
          res.writeHead(302, { Location: "http://127.0.0.1:1/elsewhere" });
          res.end();
          return;
        }

        if (serverMode === "unauthorized") {
          res.writeHead(401, { "Content-Type": "application/problem+json; charset=utf-8" });
          res.end(
            JSON.stringify({
              type: "https://paymos.io/docs/errors/codes#invalid_signature",
              title: "Unauthorized",
              status: 401,
              detail: `Invalid credentials for ${apiKey}`,
              code: "invalid_signature",
            }),
          );
          return;
        }

        if (serverMode === "slow-headers") {
          setTimeout(() => {
            if (!res.writableEnded) {
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ server_time: Math.floor(Date.now() / 1000) }));
            }
          }, 2_000);
          return;
        }

        if (serverMode === "slow-body") {
          // H-6: Send HTTP 200 headers immediately, then stall body stream beyond timeoutMs!
          res.writeHead(200, { "Content-Type": "application/json" });
          res.write('{"server_time":');
          const timer = setTimeout(() => {
            if (!res.writableEnded) {
              res.end(`${Math.floor(Date.now() / 1000)}}`);
            }
          }, 2_000);
          res.on("close", () => clearTimeout(timer));
          return;
        }

        // Verify canonical HMAC-SHA256 signature on the mock server side!
        const tsHeader = req.headers["x-request-timestamp"];
        const authHeader = req.headers["authorization"];
        const expected = signRequest({
          apiKey,
          apiSecret,
          timestamp: String(tsHeader),
          method: req.method ?? "GET",
          path: req.url ?? "/v1/time",
          body: rawBody,
        });

        if (authHeader !== expected.authorization) {
          res.writeHead(401, { "Content-Type": "application/problem+json; charset=utf-8" });
          res.end(
            JSON.stringify({
              type: "https://paymos.io/docs/errors/codes#invalid_signature",
              title: "Unauthorized",
              status: 401,
              detail: "HMAC mismatch on mock server.",
              code: "invalid_signature",
            }),
          );
          return;
        }

        const serverTime = Math.floor(Date.now() / 1000) + serverTimeOffset;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ server_time: serverTime }));
      });
    });

    await new Promise((resolve) => {
      server.listen(0, "127.0.0.1", resolve);
    });
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    if (workspaceRoot) {
      fs.rmSync(workspaceRoot, { recursive: true, force: true });
    }
  });

  it("loads compiled dist/ generators via generators.json, materializes files onto disk, compiles generated TS, and passes generated unit tests", async () => {
    const initMod = require(path.resolve(pluginRoot, generatorsManifest.generators.init.factory));
    const initFn = initMod.default ?? initMod;
    const whMod = require(
      path.resolve(pluginRoot, generatorsManifest.generators["webhook-handler"].factory),
    );
    const whFn = whMod.default ?? whMod;

    const tree = createTreeWithEmptyWorkspace();
    addProjectConfiguration(tree, "payments", {
      root: "apps/payments",
      sourceRoot: "apps/payments/src",
      projectType: "application",
      targets: {},
    });

    await initFn(tree, { project: "payments", skipFormat: true });
    await whFn(tree, { project: "payments", name: "paymos-webhook", skipFormat: true });
    materializeTreeChanges(workspaceRoot, tree);

    // Verify files exist on disk
    assert.equal(fs.existsSync(path.join(workspaceRoot, ".env.paymos.example")), true);
    const projectJson = JSON.parse(
      fs.readFileSync(path.join(workspaceRoot, "apps", "payments", "project.json"), "utf8"),
    );
    assert.equal(
      projectJson.targets["paymos-verify-webhook"].executor,
      "@paymos/nx:verify-webhook",
    );

    const genDir = path.join(workspaceRoot, "apps", "payments", "src", "paymos");
    const verifierTs = path.join(genDir, "paymos-webhook.verifier.ts");
    const routeTs = path.join(genDir, "paymos-webhook.route.ts");
    const specTs = path.join(genDir, "paymos-webhook.spec.ts");
    assert.equal(fs.existsSync(verifierTs), true);
    assert.equal(fs.existsSync(routeTs), true);
    assert.equal(fs.existsSync(specTs), true);

    // Compile the generated zero-dep TypeScript files under strict mode and run the generated test file!
    const compiledOut = path.join(workspaceRoot, "compiled-gen");
    const tscPath = require.resolve("typescript/bin/tsc");
    execFileSync(
      process.execPath,
      [
        tscPath,
        "--strict",
        "--target",
        "ES2022",
        "--module",
        "CommonJS",
        "--moduleResolution",
        "Node",
        "--esModuleInterop",
        "--skipLibCheck",
        "--outDir",
        compiledOut,
        verifierTs,
        routeTs,
        specTs,
      ],
      { cwd: pluginRoot, stdio: "pipe" },
    );

    execFileSync(
      process.execPath,
      ["--test", path.join(compiledOut, "paymos-webhook.spec.js")],
      { cwd: workspaceRoot, stdio: "pipe" },
    );
  });

  it("loads compiled dist/ verify-webhook executor via executors.json and validates real fixture files on disk", async () => {
    const execMod = require(
      path.resolve(pluginRoot, executorsManifest.executors["verify-webhook"].implementation),
    );
    const verifyExecutor = execMod.default ?? execMod;

    const fixturePath = path.join(workspaceRoot, "fixtures", "paymos-webhook.json");
    fs.mkdirSync(path.dirname(fixturePath), { recursive: true });
    const rawBody =
      '{"event_id":"evt_e2e_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_e2e_1","status":"paid"}}';
    fs.writeFileSync(fixturePath, rawBody, "utf8");

    const secret = "whsec_e2e_secret";
    const ts = 1_700_000_000;
    const header = buildWebhookSignatureHeader({ secret, timestamp: ts, rawBody });

    const prevEnv = process.env.PAYMOS_WEBHOOK_SECRET;
    process.env.PAYMOS_WEBHOOK_SECRET = secret;
    try {
      const ok = await verifyExecutor(
        {
          payloadPath: "fixtures/paymos-webhook.json",
          signatureHeader: header,
          nowSeconds: ts,
        },
        { root: workspaceRoot },
      );
      assert.equal(ok.success, true);

      const tampered = await verifyExecutor(
        {
          payloadPath: "fixtures/paymos-webhook.json",
          signatureHeader: `t=${ts},v1=${"0".repeat(64)}`,
          nowSeconds: ts,
        },
        { root: workspaceRoot },
      );
      assert.equal(tampered.success, false);
    } finally {
      if (prevEnv === undefined) {
        delete process.env.PAYMOS_WEBHOOK_SECRET;
      } else {
        process.env.PAYMOS_WEBHOOK_SECRET = prevEnv;
      }
    }
  });

  it("loads compiled dist/ check-time executor via executors.json and verifies signed GET /v1/time against local 127.0.0.1 HTTP server (incl. H-6 slow body timeout)", async () => {
    const execMod = require(
      path.resolve(pluginRoot, executorsManifest.executors["check-time"].implementation),
    );
    const runCheckTime = execMod.runCheckTimeExecutor;
    assert.equal(typeof execMod.default, "function");
    assert.equal(typeof runCheckTime, "function");

    const env = { PAYMOS_API_KEY: apiKey, PAYMOS_API_SECRET: apiSecret };
    const testDeps = {
      env,
      apiBaseUrl: baseUrl,
      allowLoopbackForTesting: true,
    };

    // 1. Happy path with verified HMAC-SHA256 on the wire
    serverMode = "ok";
    serverTimeOffset = 0;
    const ok = await runCheckTime(
      { timeoutMs: 3000, maxClockSkewSeconds: 300 },
      { root: workspaceRoot },
      testDeps,
    );
    assert.equal(ok.success, true);
    assert.equal(lastRequest.method, "GET");
    assert.equal(lastRequest.url, "/v1/time");
    assert.equal(lastRequest.body, "");
    assert.match(lastRequest.headers["user-agent"], /^paymos-nx-plugin\/\d+\.\d+\.\d+$/);

    // 2. Clock skew > threshold fails
    serverTimeOffset = 600;
    const skewed = await runCheckTime(
      { maxClockSkewSeconds: 60 },
      { root: workspaceRoot },
      testDeps,
    );
    assert.equal(skewed.success, false);

    // 3. HTTP 302 redirect fails closed (redirect: "manual")
    serverMode = "redirect";
    const redir = await runCheckTime({}, { root: workspaceRoot }, testDeps);
    assert.equal(redir.success, false);

    // 4. HTTP 401 RFC 9457 ProblemDetails fails cleanly with redacted logs
    serverMode = "unauthorized";
    const unauthLogs = [];
    const unauth = await runCheckTime(
      {},
      { root: workspaceRoot },
      { ...testDeps, logInfo: () => {}, logError: (m) => unauthLogs.push(m) },
    );
    assert.equal(unauth.success, false);
    assert.equal(unauthLogs.join("\n").includes(apiKey), false);

    // 5. AbortController timeout aborts slow headers cleanly
    serverMode = "slow-headers";
    const timedOutHeaders = await runCheckTime(
      { timeoutMs: 500 },
      { root: workspaceRoot },
      testDeps,
    );
    assert.equal(timedOutHeaders.success, false);

    // 6. H-6: AbortController timeout stays active and aborts slow streaming body cleanly
    serverMode = "slow-body";
    const slowBodyLogs = [];
    const timedOutBody = await runCheckTime(
      { timeoutMs: 500 },
      { root: workspaceRoot },
      { ...testDeps, logInfo: () => {}, logError: (m) => slowBodyLogs.push(m) },
    );
    assert.equal(timedOutBody.success, false);
    assert.equal(slowBodyLogs[0], "Paymos check-time failed: Request timed out.");
  });
});
