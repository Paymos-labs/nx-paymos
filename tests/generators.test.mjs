import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { addProjectConfiguration, readProjectConfiguration } from "@nx/devkit";
import { createTreeWithEmptyWorkspace } from "@nx/devkit/testing";

import { initGenerator, webhookHandlerGenerator } from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pluginRoot = path.resolve(__dirname, "..");

describe("Nx generators (init & webhook-handler)", () => {
  it("L-1: generators.json name matches package.json (@paymos/nx)", () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(pluginRoot, "package.json"), "utf8"));
    const gens = JSON.parse(fs.readFileSync(path.join(pluginRoot, "generators.json"), "utf8"));
    assert.equal(gens.name, pkg.name);
    assert.equal(gens.name, "@paymos/nx");
  });

  it("init generator scaffolds .env.paymos.example with placeholder keys only and optional verify-webhook target", async () => {
    const tree = createTreeWithEmptyWorkspace();
    addProjectConfiguration(tree, "billing-api", {
      root: "apps/billing-api",
      sourceRoot: "apps/billing-api/src",
      projectType: "application",
      targets: {},
    });

    await initGenerator(tree, {
      project: "billing-api",
      skipFormat: true,
    });

    assert.equal(tree.exists(".env.paymos.example"), true);
    const envText = tree.read(".env.paymos.example", "utf8");
    assert.ok(envText);
    assert.ok(envText.includes("https://api.paymos.io"));
    assert.ok(envText.includes("PAYMOS_API_KEY=pk_test_placeholder"));
    assert.ok(envText.includes("PAYMOS_WEBHOOK_SECRET=whsec_placeholder"));
    assert.ok(envText.includes("PAYMOS_PREVIOUS_WEBHOOK_SECRET="));

    const projectConfig = readProjectConfiguration(tree, "billing-api");
    const target = projectConfig.targets?.["paymos-verify-webhook"];
    assert.ok(target);
    assert.equal(target.executor, "@paymos/nx:verify-webhook");
    assert.equal(target.options.payloadPath, "fixtures/paymos-webhook.json");
    assert.equal(target.options.secretEnvVar, "PAYMOS_WEBHOOK_SECRET");
    assert.equal(target.options.previousSecretEnvVar, "PAYMOS_PREVIOUS_WEBHOOK_SECRET");
    assert.equal(target.options.toleranceSeconds, 300);

    // H-8: Fails closed on re-run without overwrite: true; succeeds with overwrite: true
    await assert.rejects(() => initGenerator(tree, { project: "billing-api", skipFormat: true }));
    await initGenerator(tree, {
      project: "billing-api",
      webhookFixturePath: "fixtures/rotated.json",
      overwrite: true,
      skipFormat: true,
    });
    const updated = readProjectConfiguration(tree, "billing-api");
    assert.equal(updated.targets?.["paymos-verify-webhook"]?.options?.payloadPath, "fixtures/rotated.json");
  });

  it("H-8: init generator blocks traversal, .git/node_modules segments, and reserved workspace files", async () => {
    const tree = createTreeWithEmptyWorkspace();
    const badPaths = [
      "../outside.env",
      "/etc/passwd",
      "a\\b.env",
      "%2e%2e/x.env",
      ".git/config",
      ".GIT/hooks/pre-commit",
      "node_modules/pkg/.env.example",
    ];
    for (const bad of badPaths) {
      await assert.rejects(() => initGenerator(tree, { envFilePath: bad, skipFormat: true }));
      await assert.rejects(() =>
        initGenerator(tree, { webhookFixturePath: bad, skipFormat: true }),
      );
    }

    const reservedEnvTargets = [
      ".env",
      "package.json",
      "nx.json",
      "project.json",
      "tsconfig.json",
      "apps/api/.env",
      "apps/api/package.json",
    ];
    for (const reserved of reservedEnvTargets) {
      await assert.rejects(
        () => initGenerator(tree, { envFilePath: reserved, skipFormat: true }),
        `Expected rejection for reserved envFilePath: ${reserved}`,
      );
    }
  });

  it("webhook-handler generator scaffolds zero-dep verifier, RFC 9457 route, and unit test + enforces overwrite guard (H-8)", async () => {
    const tree = createTreeWithEmptyWorkspace();
    addProjectConfiguration(tree, "checkout-svc", {
      root: "apps/checkout-svc",
      sourceRoot: "apps/checkout-svc/src",
      projectType: "application",
      targets: {},
    });

    await webhookHandlerGenerator(tree, {
      project: "checkout-svc",
      name: "paymos-hooks",
      directory: "payments/webhooks",
      toleranceSeconds: 180,
      skipFormat: true,
    });

    const base = "apps/checkout-svc/src/payments/webhooks";
    const verifierPath = `${base}/paymos-hooks.verifier.ts`;
    const routePath = `${base}/paymos-hooks.route.ts`;
    const specPath = `${base}/paymos-hooks.spec.ts`;

    assert.equal(tree.exists(verifierPath), true);
    assert.equal(tree.exists(routePath), true);
    assert.equal(tree.exists(specPath), true);

    const verifierCode = tree.read(verifierPath, "utf8");
    assert.ok(verifierCode);
    assert.ok(verifierCode.includes('from "node:crypto"'));
    assert.ok(verifierCode.includes("timingSafeEqual"));
    assert.ok(verifierCode.includes("DEFAULT_TOLERANCE_SECONDS = 180"));
    assert.equal(verifierCode.includes("@nx/devkit"), false);

    const routeCode = tree.read(routePath, "utf8");
    assert.ok(routeCode);
    assert.ok(routeCode.includes("application/problem+json; charset=utf-8"));
    assert.ok(routeCode.includes("https://paymos.io/docs/errors/codes#"));
    assert.ok(routeCode.includes("createPaymosHooksHandler"));
    assert.ok(routeCode.includes('Allow: "POST"'));

    const specCode = tree.read(specPath, "utf8");
    assert.ok(specCode);
    assert.ok(specCode.includes('from "node:test"'));
    assert.ok(specCode.includes("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"));

    // H-8: Re-running without overwrite: true fails closed; overwrite: true succeeds
    await assert.rejects(() =>
      webhookHandlerGenerator(tree, {
        project: "checkout-svc",
        name: "paymos-hooks",
        directory: "payments/webhooks",
        skipFormat: true,
      }),
    );
    await webhookHandlerGenerator(tree, {
      project: "checkout-svc",
      name: "paymos-hooks",
      directory: "payments/webhooks",
      toleranceSeconds: 240,
      overwrite: true,
      skipFormat: true,
    });
    assert.ok(tree.read(verifierPath, "utf8")?.includes("DEFAULT_TOLERANCE_SECONDS = 240"));
  });

  it("M-6: webhook-handler generator supports standalone Nx root projects (root: '.' or '')", async () => {
    const tree = createTreeWithEmptyWorkspace();
    addProjectConfiguration(tree, "root-app", {
      root: ".",
      sourceRoot: "src",
      projectType: "application",
      targets: {},
    });

    await webhookHandlerGenerator(tree, {
      project: "root-app",
      name: "paymos-webhook",
      directory: "paymos",
      skipFormat: true,
    });

    assert.equal(tree.exists("src/paymos/paymos-webhook.verifier.ts"), true);
    assert.equal(tree.exists("src/paymos/paymos-webhook.route.ts"), true);
    assert.equal(tree.exists("src/paymos/paymos-webhook.spec.ts"), true);

    // Also test root "." with sourceRoot "." and empty directory
    const tree2 = createTreeWithEmptyWorkspace();
    addProjectConfiguration(tree2, "flat-app", {
      root: ".",
      sourceRoot: ".",
      projectType: "application",
      targets: {},
    });
    await webhookHandlerGenerator(tree2, {
      project: "flat-app",
      name: "paymos-webhook",
      directory: "",
      skipFormat: true,
    });
    assert.equal(tree2.exists("paymos-webhook.verifier.ts"), true);
  });

  it("H-8 & L-5: webhook-handler generator blocks traversal, .git/node_modules, and trailing/consecutive hyphens in name", async () => {
    const tree = createTreeWithEmptyWorkspace();
    addProjectConfiguration(tree, "checkout-svc", {
      root: "apps/checkout-svc",
      sourceRoot: "apps/checkout-svc/src",
      projectType: "application",
      targets: {},
    });

    for (const badDir of [
      "../../escape",
      "/tmp/evil",
      "sub\\evil",
      "%2e%2e/escape",
      ".git/hooks",
      "node_modules/evil",
    ]) {
      await assert.rejects(() =>
        webhookHandlerGenerator(tree, {
          project: "checkout-svc",
          directory: badDir,
          skipFormat: true,
        }),
      );
    }

    for (const badName of ["../evil", "Bad_Name", "a/b", "paymos-", "paymos--hook", "-paymos"]) {
      await assert.rejects(() =>
        webhookHandlerGenerator(tree, {
          project: "checkout-svc",
          name: badName,
          skipFormat: true,
        }),
      );
    }
  });
});
