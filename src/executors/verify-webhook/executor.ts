import { type ExecutorContext, logger } from "@nx/devkit";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_PAYLOAD_BYTES,
} from "../../core/catalog";
import { PaymosError, redactSecrets, scrubControlChars } from "../../core/errors";
import { verifyAndParseWebhook, verifyWebhookSignature } from "../../core/webhooks";
import { assertValidEnvVarName, readSafeWorkspaceRegularFile } from "../shared";
import type { VerifyWebhookExecutorSchema } from "./schema";

export interface ExecutorResult {
  readonly success: boolean;
}

export interface VerifyWebhookRuntimeDeps {
  readonly env?: NodeJS.ProcessEnv;
  readonly logInfo?: (message: string) => void;
  readonly logError?: (message: string) => void;
}

export async function runVerifyWebhookExecutor(
  options: VerifyWebhookExecutorSchema,
  context: Pick<ExecutorContext, "root">,
  deps: VerifyWebhookRuntimeDeps = {},
): Promise<ExecutorResult> {
  const env = deps.env ?? process.env;
  const logInfo = deps.logInfo ?? ((msg: string) => logger.info(msg));
  const logError = deps.logError ?? ((msg: string) => logger.error(msg));

  let secret: string | undefined;
  let previousSecret: string | undefined;
  let signatureHeader: string | undefined;

  const sanitize = (msg: string): string =>
    scrubControlChars(redactSecrets(msg, [secret, previousSecret, signatureHeader]));

  try {
    const secretEnvVar = assertValidEnvVarName(
      options.secretEnvVar === undefined ? "PAYMOS_WEBHOOK_SECRET" : options.secretEnvVar,
      "secretEnvVar",
    );

    let previousSecretEnvVar: string | null;
    if (options.previousSecretEnvVar === undefined) {
      previousSecretEnvVar = "PAYMOS_PREVIOUS_WEBHOOK_SECRET";
    } else if (options.previousSecretEnvVar === "") {
      // Explicit empty string disables previous-secret rotation lookup rather than falling back.
      previousSecretEnvVar = null;
    } else {
      previousSecretEnvVar = assertValidEnvVarName(
        options.previousSecretEnvVar,
        "previousSecretEnvVar",
      );
    }

    const signatureHeaderEnvVar = assertValidEnvVarName(
      options.signatureHeaderEnvVar === undefined
        ? "PAYMOS_WEBHOOK_SIGNATURE"
        : options.signatureHeaderEnvVar,
      "signatureHeaderEnvVar",
    );

    secret = env[secretEnvVar];
    previousSecret = previousSecretEnvVar === null ? undefined : env[previousSecretEnvVar];
    signatureHeader =
      options.signatureHeader === undefined
        ? env[signatureHeaderEnvVar]
        : options.signatureHeader;

    if (typeof secret !== "string" || secret.trim() === "") {
      logError(sanitize(`Missing webhook secret in environment variable ${secretEnvVar}.`));
      return { success: false };
    }

    if (typeof signatureHeader !== "string" || signatureHeader.trim() === "") {
      logError(
        sanitize(
          `Missing X-Webhook-Signature value (provide options.signatureHeader or set ${signatureHeaderEnvVar}).`,
        ),
      );
      return { success: false };
    }

    const rawBody = readSafeWorkspaceRegularFile(
      context.root,
      options.payloadPath,
      MAX_WEBHOOK_PAYLOAD_BYTES,
      "payloadPath",
    );

    const verifyInput = {
      secret,
      previousSecret,
      signatureHeader,
      rawBody,
      toleranceSeconds:
        options.toleranceSeconds === undefined
          ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
          : options.toleranceSeconds,
      ...(options.nowSeconds !== undefined ? { nowSeconds: options.nowSeconds } : {}),
    };

    if (options.parseJson !== false) {
      const result = verifyAndParseWebhook(verifyInput);
      if (!result.ok) {
        logError(
          sanitize(
            `Paymos webhook verification failed (${result.stage}:${result.reason}): ${result.message}`,
          ),
        );
        return { success: false };
      }
      logInfo(
        sanitize(
          `Paymos webhook verified: event_id=${result.event.event_id} event_type=${result.event.event_type} timestamp=${result.verification.timestamp} skew=${result.verification.skewSeconds}s secret_slot=${result.verification.matchedSecretIndex}`,
        ),
      );
      return { success: true };
    }

    const result = verifyWebhookSignature(verifyInput);
    if (!result.valid) {
      logError(sanitize(`Paymos webhook verification failed (${result.reason}): ${result.message}`));
      return { success: false };
    }

    logInfo(
      sanitize(
        `Paymos webhook signature verified: timestamp=${result.timestamp} skew=${result.skewSeconds}s secret_slot=${result.matchedSecretIndex}`,
      ),
    );
    return { success: true };
  } catch (err: unknown) {
    if (err instanceof PaymosError) {
      logError(sanitize(`Paymos verify-webhook failed: ${err.message}`));
    } else {
      logError("Paymos verify-webhook failed due to an unexpected error.");
    }
    return { success: false };
  }
}

export default async function verifyWebhookExecutor(
  options: VerifyWebhookExecutorSchema,
  context: ExecutorContext,
): Promise<ExecutorResult> {
  return runVerifyWebhookExecutor(options, context);
}
