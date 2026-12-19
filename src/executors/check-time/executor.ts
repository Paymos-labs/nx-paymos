import { type ExecutorContext, logger } from "@nx/devkit";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_API_ORIGIN,
  PAYMOS_USER_AGENT,
} from "../../core/catalog";
import {
  parseProblemDetails,
  PaymosError,
  redactSecrets,
  scrubControlChars,
} from "../../core/errors";
import { signRequest } from "../../core/signing";
import { normalizeApiBaseUrl } from "../../core/urls";
import { assertValidEnvVarName } from "../shared";
import type { CheckTimeExecutorSchema } from "./schema";

export interface CheckTimeExecutorResult {
  readonly success: boolean;
  readonly serverTime?: number;
  readonly localTime?: number;
  readonly skewSeconds?: number;
}

export interface CheckTimeRuntimeDeps {
  readonly env?: NodeJS.ProcessEnv;
  readonly fetchImpl?: typeof globalThis.fetch;
  readonly nowSeconds?: () => number;
  readonly logInfo?: (message: string) => void;
  readonly logError?: (message: string) => void;
  /** Internal test-only base URL override (never exposed in public `schema.json`). */
  readonly apiBaseUrl?: string;
  /** Internal test-only loopback opt-in (never exposed in public `schema.json`). */
  readonly allowLoopbackForTesting?: boolean;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const MIN_TIMEOUT_MS = 500;
const MAX_TIMEOUT_MS = 60_000;
const MAX_TIME_RESPONSE_BYTES = 65_536; // 64 KiB
const DIGITS_ONLY_RE = /^\d+$/;
const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

class PaymosResponseSizeError extends PaymosError {}

function createAbortError(): Error {
  const err = new Error("Request timed out.");
  err.name = "AbortError";
  return err;
}

async function readBoundedResponseText(
  response: Response,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<string> {
  if (signal?.aborted) {
    if (response.body) {
      await response.body.cancel().catch(() => undefined);
    }
    throw createAbortError();
  }

  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const trimmed = contentLengthHeader.trim();
    if (!DIGITS_ONLY_RE.test(trimmed)) {
      if (response.body) {
        await response.body.cancel().catch(() => undefined);
      }
      throw new PaymosResponseSizeError("Response Content-Length header is invalid.");
    }
    const declared = Number(trimmed);
    if (!Number.isSafeInteger(declared) || declared < 0 || declared > maxBytes) {
      if (response.body) {
        await response.body.cancel().catch(() => undefined);
      }
      throw new PaymosResponseSizeError(
        `Response body exceeded maximum allowed size (${maxBytes} bytes).`,
      );
    }
  }

  if (!response.body) {
    return "";
  }

  const reader = response.body.getReader();
  const onAbort = (): void => {
    reader.cancel().catch(() => undefined);
  };
  signal?.addEventListener("abort", onAbort, { once: true });

  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      if (signal?.aborted) {
        await reader.cancel().catch(() => undefined);
        throw createAbortError();
      }
      const { done, value } = await reader.read();
      if (signal?.aborted) {
        throw createAbortError();
      }
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          throw new PaymosResponseSizeError(
            `Response body exceeded maximum allowed size (${maxBytes} bytes).`,
          );
        }
        chunks.push(value);
      }
    }
  } finally {
    signal?.removeEventListener("abort", onAbort);
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return utf8Decoder.decode(merged);
}

export async function runCheckTimeExecutor(
  options: CheckTimeExecutorSchema = {},
  _context?: Pick<ExecutorContext, "root">,
  deps: CheckTimeRuntimeDeps = {},
): Promise<CheckTimeExecutorResult> {
  const env = deps.env ?? process.env;
  const fetchImpl = deps.fetchImpl ?? globalThis.fetch;
  const nowSeconds = deps.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  const logInfo = deps.logInfo ?? ((msg: string) => logger.info(msg));
  const logError = deps.logError ?? ((msg: string) => logger.error(msg));

  let apiKey: string | undefined;
  let apiSecret: string | undefined;
  let signedAuthHeader: string | undefined;
  let signedSignature: string | undefined;
  let controller: AbortController | undefined;

  const secretList = (): readonly (string | undefined)[] => [
    apiKey,
    apiSecret,
    signedAuthHeader,
    signedSignature,
  ];
  const sanitize = (msg: string): string =>
    scrubControlChars(redactSecrets(msg, secretList()));

  try {
    if (typeof fetchImpl !== "function") {
      logError("Global fetch API is unavailable in this Node.js runtime.");
      return { success: false };
    }

    const apiKeyEnvVar = assertValidEnvVarName(
      options.apiKeyEnvVar === undefined ? "PAYMOS_API_KEY" : options.apiKeyEnvVar,
      "apiKeyEnvVar",
    );
    const apiSecretEnvVar = assertValidEnvVarName(
      options.apiSecretEnvVar === undefined ? "PAYMOS_API_SECRET" : options.apiSecretEnvVar,
      "apiSecretEnvVar",
    );

    const timeoutMs = options.timeoutMs === undefined ? DEFAULT_TIMEOUT_MS : options.timeoutMs;
    if (
      typeof timeoutMs !== "number" ||
      !Number.isSafeInteger(timeoutMs) ||
      timeoutMs < MIN_TIMEOUT_MS ||
      timeoutMs > MAX_TIMEOUT_MS
    ) {
      logError(`timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`);
      return { success: false };
    }

    const maxClockSkewSeconds =
      options.maxClockSkewSeconds === undefined
        ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        : options.maxClockSkewSeconds;
    if (
      typeof maxClockSkewSeconds !== "number" ||
      !Number.isSafeInteger(maxClockSkewSeconds) ||
      maxClockSkewSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
      maxClockSkewSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ) {
      logError(
        `maxClockSkewSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
      );
      return { success: false };
    }

    const baseUrl = normalizeApiBaseUrl(
      deps.apiBaseUrl === undefined ? PAYMOS_API_ORIGIN : deps.apiBaseUrl,
      {
        allowLoopbackHttp: deps.allowLoopbackForTesting === true,
      },
    );

    apiKey = env[apiKeyEnvVar];
    apiSecret = env[apiSecretEnvVar];

    if (typeof apiKey !== "string" || apiKey.trim() === "") {
      logError(sanitize(`Missing Paymos API key in environment variable ${apiKeyEnvVar}.`));
      return { success: false };
    }
    if (typeof apiSecret !== "string" || apiSecret.trim() === "") {
      logError(sanitize(`Missing Paymos API secret in environment variable ${apiSecretEnvVar}.`));
      return { success: false };
    }

    const localTime = nowSeconds();
    if (typeof localTime !== "number" || !Number.isSafeInteger(localTime) || localTime <= 0) {
      logError("Local clock produced an invalid Unix timestamp.");
      return { success: false };
    }

    const signed = signRequest({
      apiKey,
      apiSecret,
      timestamp: localTime,
      method: "GET",
      path: "/v1/time",
      body: "",
    });
    signedAuthHeader = signed.authorization;
    signedSignature = signed.signature;

    controller = new AbortController();
    const activeController = controller;
    const timer = setTimeout(() => activeController.abort(), timeoutMs);

    let responseStatus: number;
    let bodyText: string;

    try {
      const response = await fetchImpl(`${baseUrl}/v1/time`, {
        method: "GET",
        headers: {
          ...signed.headers,
          Accept: "application/json",
          "User-Agent": PAYMOS_USER_AGENT,
        },
        redirect: "manual",
        signal: activeController.signal,
      });

      // Fail closed on ANY redirect so signed Authorization headers are never forwarded across origins.
      if (
        response.type === "opaqueredirect" ||
        (response.status >= 300 && response.status < 400)
      ) {
        if (response.body) {
          await response.body.cancel().catch(() => undefined);
        }
        logError(
          sanitize(`Paymos GET /v1/time rejected unexpected redirect (HTTP ${response.status}).`),
        );
        return { success: false };
      }

      responseStatus = response.status;
      bodyText = await readBoundedResponseText(
        response,
        MAX_TIME_RESPONSE_BYTES,
        activeController.signal,
      );
    } finally {
      clearTimeout(timer);
    }

    if (responseStatus !== 200) {
      const problem = parseProblemDetails(bodyText, {
        secrets: secretList(),
      });
      const detail = problem?.detail ?? `HTTP ${responseStatus}`;
      const codePart = problem?.code ? ` code=${problem.code}` : "";
      logError(sanitize(`Paymos GET /v1/time failed (HTTP ${responseStatus}${codePart}): ${detail}`));
      return { success: false };
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(bodyText);
    } catch {
      logError("Paymos GET /v1/time returned invalid JSON.");
      return { success: false };
    }

    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      logError("Paymos GET /v1/time response must be a JSON object.");
      return { success: false };
    }

    const serverTime = (parsed as Record<string, unknown>).server_time;
    if (typeof serverTime !== "number" || !Number.isSafeInteger(serverTime) || serverTime <= 0) {
      logError("Paymos GET /v1/time response is missing a positive integer server_time.");
      return { success: false };
    }

    const afterTime = nowSeconds();
    if (typeof afterTime !== "number" || !Number.isSafeInteger(afterTime) || afterTime <= 0) {
      logError("Local clock produced an invalid post-request Unix timestamp.");
      return { success: false };
    }

    const skewSeconds = Math.abs(afterTime - serverTime);
    if (skewSeconds > maxClockSkewSeconds) {
      logError(
        sanitize(
          `Paymos clock skew (${skewSeconds}s) exceeds maximum allowed (${maxClockSkewSeconds}s). server_time=${serverTime} local_time=${afterTime}`,
        ),
      );
      return {
        success: false,
        serverTime,
        localTime: afterTime,
        skewSeconds,
      };
    }

    logInfo(
      sanitize(
        `Paymos GET /v1/time reachable: origin=${baseUrl} server_time=${serverTime} local_time=${afterTime} skew=${skewSeconds}s`,
      ),
    );
    return {
      success: true,
      serverTime,
      localTime: afterTime,
      skewSeconds,
    };
  } catch (err: unknown) {
    if (controller?.signal.aborted || (err instanceof Error && err.name === "AbortError")) {
      logError("Paymos check-time failed: Request timed out.");
    } else if (err instanceof PaymosError) {
      logError(sanitize(`Paymos check-time failed: ${err.message}`));
    } else {
      logError("Paymos check-time failed due to a network or transport error.");
    }
    return { success: false };
  }
}

export default async function checkTimeExecutor(
  options: CheckTimeExecutorSchema,
  context: ExecutorContext,
): Promise<CheckTimeExecutorResult> {
  // Public Nx executor entry point is strictly locked to https://api.paymos.io.
  return runCheckTimeExecutor(options, context);
}
