import {
  formatFiles,
  generateFiles,
  readProjectConfiguration,
  type Tree,
  updateProjectConfiguration,
} from "@nx/devkit";
import path from "node:path";
import { DEFAULT_WEBHOOK_TOLERANCE_SECONDS } from "../../core/catalog";
import { PaymosConfigurationError } from "../../core/errors";
import { assertSafeWorkspaceRelativePath } from "../shared";
import type { InitGeneratorSchema } from "./schema";

const RESERVED_ENV_FILE_BASENAMES = new Set([
  ".env",
  "package.json",
  "nx.json",
  "project.json",
  "tsconfig.json",
]);

export async function initGenerator(
  tree: Tree,
  options: InitGeneratorSchema = {},
): Promise<void> {
  const envFilePath = assertSafeWorkspaceRelativePath(
    options.envFilePath ?? ".env.paymos.example",
    "envFilePath",
  );
  const webhookFixturePath = assertSafeWorkspaceRelativePath(
    options.webhookFixturePath ?? "fixtures/paymos-webhook.json",
    "webhookFixturePath",
  );

  const envFileName = path.posix.basename(envFilePath);
  if (RESERVED_ENV_FILE_BASENAMES.has(envFileName.toLowerCase())) {
    throw new PaymosConfigurationError(
      `envFilePath cannot target reserved workspace file "${envFileName}".`,
    );
  }

  const overwrite = options.overwrite === true;

  if (!overwrite && tree.exists(envFilePath)) {
    throw new PaymosConfigurationError(
      `Refusing to overwrite existing file "${envFilePath}". Pass overwrite: true to replace it.`,
    );
  }

  const projectName =
    typeof options.project === "string" && options.project.trim() !== ""
      ? options.project.trim()
      : undefined;
  const projectConfig =
    projectName !== undefined ? readProjectConfiguration(tree, projectName) : undefined;

  if (
    !overwrite &&
    projectConfig !== undefined &&
    projectConfig.targets?.["paymos-verify-webhook"] !== undefined
  ) {
    throw new PaymosConfigurationError(
      `Refusing to overwrite existing "paymos-verify-webhook" target on project "${projectName}". Pass overwrite: true to replace it.`,
    );
  }

  const envDirRaw = path.posix.dirname(envFilePath);
  const envTargetDir = envDirRaw === "." ? "" : envDirRaw;

  generateFiles(tree, path.join(__dirname, "files"), envTargetDir, {
    envFileName,
  });

  if (projectName !== undefined && projectConfig !== undefined) {
    const targets = { ...(projectConfig.targets ?? {}) };

    targets["paymos-verify-webhook"] = {
      executor: "@paymos/nx:verify-webhook",
      options: {
        payloadPath: webhookFixturePath,
        secretEnvVar: "PAYMOS_WEBHOOK_SECRET",
        previousSecretEnvVar: "PAYMOS_PREVIOUS_WEBHOOK_SECRET",
        toleranceSeconds: DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
      },
    };

    updateProjectConfiguration(tree, projectName, {
      ...projectConfig,
      targets,
    });
  }

  if (options.skipFormat !== true) {
    await formatFiles(tree);
  }
}

export default initGenerator;
