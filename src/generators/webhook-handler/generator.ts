import {
  formatFiles,
  generateFiles,
  joinPathFragments,
  names,
  readProjectConfiguration,
  type Tree,
} from "@nx/devkit";
import path from "node:path";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
} from "../../core/catalog";
import { PaymosConfigurationError } from "../../core/errors";
import {
  assertSafeGeneratorName,
  assertSafeProjectRoot,
  assertSafeWorkspaceRelativePath,
} from "../shared";
import type { WebhookHandlerGeneratorSchema } from "./schema";

export async function webhookHandlerGenerator(
  tree: Tree,
  options: WebhookHandlerGeneratorSchema,
): Promise<void> {
  if (typeof options.project !== "string" || options.project.trim() === "") {
    throw new PaymosConfigurationError("project is required for the webhook-handler generator.");
  }

  const projectConfig = readProjectConfiguration(tree, options.project.trim());
  const projectRoot = assertSafeProjectRoot(projectConfig.root, "project.root");
  const sourceRoot =
    projectConfig.sourceRoot !== undefined
      ? assertSafeProjectRoot(projectConfig.sourceRoot, "project.sourceRoot")
      : projectRoot === ""
        ? "src"
        : joinPathFragments(projectRoot, "src");

  const safeName = assertSafeGeneratorName(options.name ?? "paymos-webhook", "name");
  const safeSubdir = assertSafeWorkspaceRelativePath(
    options.directory ?? "paymos",
    "directory",
    { allowEmpty: true },
  );

  const toleranceSeconds =
    options.toleranceSeconds === undefined
      ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : options.toleranceSeconds;
  if (
    typeof toleranceSeconds !== "number" ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `toleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    );
  }

  const joinedTarget =
    sourceRoot === "" && safeSubdir === ""
      ? ""
      : sourceRoot === ""
        ? safeSubdir
        : safeSubdir === ""
          ? sourceRoot
          : joinPathFragments(sourceRoot, safeSubdir);

  const targetDir =
    joinedTarget === ""
      ? ""
      : assertSafeWorkspaceRelativePath(joinedTarget, "targetDir");

  if (options.overwrite !== true) {
    const generatedNames = [
      `${safeName}.verifier.ts`,
      `${safeName}.route.ts`,
      `${safeName}.spec.ts`,
    ];
    for (const file of generatedNames) {
      const candidate = targetDir === "" ? file : joinPathFragments(targetDir, file);
      if (tree.exists(candidate)) {
        throw new PaymosConfigurationError(
          `Refusing to overwrite existing file "${candidate}". Pass overwrite: true to replace it.`,
        );
      }
    }
  }

  const nameVariants = names(safeName);

  generateFiles(tree, path.join(__dirname, "files"), targetDir, {
    fileName: safeName,
    className: nameVariants.className,
    propertyName: nameVariants.propertyName,
    toleranceSeconds,
  });

  if (options.skipFormat !== true) {
    await formatFiles(tree);
  }
}

export default webhookHandlerGenerator;
