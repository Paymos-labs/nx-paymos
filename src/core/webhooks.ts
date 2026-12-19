import { createHmac, timingSafeEqual } from "node:crypto";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_HEADER_BYTES,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  MAX_WEBHOOK_SIGNATURES,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
} from "./catalog";

export interface ParsedWebhookHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export interface VerifyWebhookSignatureInput {
  readonly secret: string | readonly string[] | null | undefined;
  readonly previousSecret?: string | null | undefined;
  readonly signatureHeader: string | null | undefined;
  readonly rawBody: string | Uint8Array;
  readonly nowSeconds?: number;
  readonly toleranceSeconds?: number;
}

export type WebhookVerificationFailureReason =
  | "empty_secret"
  | "invalid_body"
  | "payload_too_large"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "malformed_header"
  | "timestamp_skew"
  | "signature_mismatch";

export type WebhookVerificationResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedIndex: number;
      readonly matchedSecretIndex: number;
      readonly signatureCount: number;
      readonly skewSeconds: number;
    }
  | {
      readonly valid: false;
      readonly reason: WebhookVerificationFailureReason;
      readonly message: string;
      readonly timestamp?: number;
      readonly skewSeconds?: number;
    };

export interface BuildWebhookHeaderInput {
  readonly secret: string;
  readonly timestamp: number;
  readonly rawBody: string | Uint8Array;
  readonly previousSecret?: string;
}

export interface PaymosWebhookEnvelope<TData = Record<string, unknown>> {
  readonly event_id: string;
  readonly event_type: string;
  readonly version: number;
  readonly occurred_at: number;
  readonly data: TData;
}

export type VerifyAndParseWebhookResult<TData = Record<string, unknown>> =
  | {
      readonly ok: true;
      readonly verification: Extract<WebhookVerificationResult, { valid: true }>;
      readonly event: PaymosWebhookEnvelope<TData>;
    }
  | {
      readonly ok: false;
      readonly stage: "signature" | "payload";
      readonly reason: string;
      readonly message: string;
    };

const UNIX_TIMESTAMP_RE = /^[1-9]\d{0,11}$/;
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function validatePositiveTimestamp(timestamp: number): number {
  if (
    typeof timestamp !== "number" ||
    !Number.isSafeInteger(timestamp) ||
    timestamp <= 0 ||
    !UNIX_TIMESTAMP_RE.test(String(timestamp))
  ) {
    throw new TypeError("Webhook timestamp must be a positive integer Unix timestamp (1-12 digits).");
  }
  return timestamp;
}

function toRawBodyBuffer(rawBody: string | Uint8Array): Buffer {
  if (typeof rawBody === "string") {
    return Buffer.from(rawBody, "utf8");
  }
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  }
  throw new TypeError("rawBody must be a string or Uint8Array.");
}

function collectCandidateSecrets(
  secret: string | readonly string[] | null | undefined,
  previousSecret?: string | null | undefined,
): string[] {
  const out: string[] = [];
  if (typeof secret === "string") {
    if (secret.trim() !== "") {
      out.push(secret);
    }
  } else if (Array.isArray(secret)) {
    for (const item of secret) {
      if (typeof item === "string" && item.trim() !== "") {
        out.push(item);
      }
    }
  }
  if (typeof previousSecret === "string" && previousSecret.trim() !== "") {
    out.push(previousSecret);
  }
  return out;
}

/**
 * Parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-lowercase-hex}[,v1=...]`) fail-closed.
 *
 * Rejects:
 * - empty or `> 4096`-byte headers
 * - CRLF or any ASCII control character
 * - missing `t=`, duplicate `t=`, `t <= 0`, leading-zero `t=`
 * - whitespace around `=` or inside keys/values
 * - uppercase hex or non-64-char `v1=` entries
 * - missing `v1=` or `> 16` `v1=` entries
 */
export function parseWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedWebhookHeader | null {
  if (
    typeof header !== "string" ||
    header.length === 0 ||
    header.length > MAX_WEBHOOK_HEADER_BYTES ||
    Buffer.byteLength(header, "utf8") > MAX_WEBHOOK_HEADER_BYTES ||
    CONTROL_CHARS_RE.test(header) ||
    header.trim() === ""
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const rawPart of header.split(",")) {
    const trimmedPart = rawPart.trim();
    if (trimmedPart === "") {
      return null;
    }
    const eqIndex = trimmedPart.indexOf("=");
    if (eqIndex < 1) {
      return null;
    }
    const key = trimmedPart.slice(0, eqIndex);
    const value = trimmedPart.slice(eqIndex + 1);
    if (key === "" || value === "" || /\s/.test(key) || /\s/.test(value)) {
      return null;
    }

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !UNIX_TIMESTAMP_RE.test(value)) {
        return null;
      }
      const parsedTs = Number(value);
      if (!Number.isSafeInteger(parsedTs) || parsedTs <= 0) {
        return null;
      }
      timestamp = parsedTs;
    } else if (key === "v1") {
      if (!LOWER_HEX_64_RE.test(value)) {
        return null;
      }
      signatures.push(value);
      if (signatures.length > MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return { timestamp, signatures };
}

/**
 * Computes a lowercase 64-char hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}`.
 */
export function signWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): string {
  if (typeof secret !== "string" || secret.trim() === "") {
    throw new TypeError("Webhook secret must be a non-empty string.");
  }
  validatePositiveTimestamp(timestamp);
  if (
    (typeof rawBody === "string" && rawBody.length > MAX_WEBHOOK_PAYLOAD_BYTES) ||
    (rawBody instanceof Uint8Array && rawBody.byteLength > MAX_WEBHOOK_PAYLOAD_BYTES)
  ) {
    throw new RangeError(`Webhook payload exceeds maximum allowed size (${MAX_WEBHOOK_PAYLOAD_BYTES} bytes).`);
  }
  const bodyBuf = toRawBodyBuffer(rawBody);
  if (bodyBuf.byteLength > MAX_WEBHOOK_PAYLOAD_BYTES) {
    throw new RangeError(`Webhook payload exceeds maximum allowed size (${MAX_WEBHOOK_PAYLOAD_BYTES} bytes).`);
  }
  return createHmac("sha256", secret)
    .update(`${timestamp}.`, "utf8")
    .update(bodyBuf)
    .digest("hex");
}

/**
 * Builds a canonical `X-Webhook-Signature` header (`t={unix},v1={hex}[,v1={hex}]`).
 */
export function buildWebhookSignatureHeader(input: BuildWebhookHeaderInput): string {
  const primary = signWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${primary}`];
  if (typeof input.previousSecret === "string" && input.previousSecret.trim() !== "") {
    const secondary = signWebhookPayload(input.previousSecret, input.timestamp, input.rawBody);
    parts.push(`v1=${secondary}`);
  }
  return parts.join(",");
}

/**
 * Fail-closed constant-time `X-Webhook-Signature` verifier.
 *
 * Evaluates ALL `(secret, v1)` pairs with `crypto.timingSafeEqual` and ZERO early exit.
 * Supports `previousSecret` rotation, replay tolerance (`0..86400`, default `300s`),
 * strict timestamp validation (`now > 0`, `t > 0`, no leading-zero or duplicate `t=`),
 * strict lowercase 64-hex `v1=`, max 16 `v1=` entries, max 4096-byte header, and max 1 MiB payload.
 */
export function verifyWebhookSignature(
  input: VerifyWebhookSignatureInput,
): WebhookVerificationResult {
  if (typeof input.rawBody !== "string" && !(input.rawBody instanceof Uint8Array)) {
    return {
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    };
  }

  // Pre-check string UTF-16 length / Uint8Array byte length before Buffer allocation (every UTF-16 code unit encodes to >=1 UTF-8 byte).
  if (
    (typeof input.rawBody === "string" && input.rawBody.length > MAX_WEBHOOK_PAYLOAD_BYTES) ||
    (input.rawBody instanceof Uint8Array && input.rawBody.byteLength > MAX_WEBHOOK_PAYLOAD_BYTES)
  ) {
    return {
      valid: false,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum size of ${MAX_WEBHOOK_PAYLOAD_BYTES} bytes.`,
    };
  }

  const rawBodyBuf = toRawBodyBuffer(input.rawBody);
  if (rawBodyBuf.byteLength > MAX_WEBHOOK_PAYLOAD_BYTES) {
    return {
      valid: false,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum size of ${MAX_WEBHOOK_PAYLOAD_BYTES} bytes.`,
    };
  }

  const candidateSecrets = collectCandidateSecrets(input.secret, input.previousSecret);
  if (candidateSecrets.length === 0) {
    return {
      valid: false,
      reason: "empty_secret",
      message: "Webhook signing secret is required.",
    };
  }

  const toleranceSeconds =
    input.toleranceSeconds === undefined
      ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : input.toleranceSeconds;
  if (
    typeof toleranceSeconds !== "number" ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return {
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    };
  }

  const nowSeconds =
    input.nowSeconds === undefined ? Math.floor(Date.now() / 1000) : input.nowSeconds;
  if (typeof nowSeconds !== "number" || !Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) {
    return {
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a positive integer.",
    };
  }

  const parsed = parseWebhookSignatureHeader(input.signatureHeader);
  if (!parsed) {
    return {
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    };
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return {
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds tolerance (${toleranceSeconds}s).`,
      timestamp: parsed.timestamp,
      skewSeconds,
    };
  }

  const prefixBuf = Buffer.from(`${parsed.timestamp}.`, "utf8");
  const candidateBuffers = parsed.signatures.map((sig) => Buffer.from(sig, "hex"));

  let matchedIndex = -1;
  let matchedSecretIndex = -1;

  // Constant-time evaluation over ALL (secret, v1) pairs with ZERO early exit.
  for (let secretIndex = 0; secretIndex < candidateSecrets.length; secretIndex += 1) {
    const expectedBuf = createHmac("sha256", candidateSecrets[secretIndex]!)
      .update(prefixBuf)
      .update(rawBodyBuf)
      .digest();

    for (let sigIndex = 0; sigIndex < candidateBuffers.length; sigIndex += 1) {
      const candidateBuf = candidateBuffers[sigIndex]!;
      const isMatch =
        candidateBuf.byteLength === expectedBuf.byteLength &&
        timingSafeEqual(candidateBuf, expectedBuf);
      if (isMatch && matchedIndex === -1) {
        matchedIndex = sigIndex;
        matchedSecretIndex = secretIndex;
      }
    }
  }

  if (matchedIndex !== -1) {
    return {
      valid: true,
      timestamp: parsed.timestamp,
      matchedIndex,
      matchedSecretIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    };
  }

  return {
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  };
}

/**
 * Verifies the `X-Webhook-Signature` HMAC over raw bytes first, then strictly decodes UTF-8
 * and validates the Paymos webhook JSON envelope (`event_id`, `event_type`, `version`, `occurred_at`, `data`).
 */
export function verifyAndParseWebhook<TData = Record<string, unknown>>(
  input: VerifyWebhookSignatureInput,
): VerifyAndParseWebhookResult<TData> {
  const verification = verifyWebhookSignature(input);
  if (!verification.valid) {
    return {
      ok: false,
      stage: "signature",
      reason: verification.reason,
      message: verification.message,
    };
  }

  let jsonText: string;
  if (typeof input.rawBody === "string") {
    jsonText = input.rawBody;
  } else {
    try {
      jsonText = fatalUtf8Decoder.decode(input.rawBody);
    } catch {
      return {
        ok: false,
        stage: "payload",
        reason: "invalid_utf8",
        message: "Webhook payload is not valid UTF-8.",
      };
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    return {
      ok: false,
      stage: "payload",
      reason: "invalid_json",
      message: "Webhook payload is not valid JSON.",
    };
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ok: false,
      stage: "payload",
      reason: "invalid_envelope",
      message: "Webhook payload root must be a JSON object.",
    };
  }

  const record = parsed as Record<string, unknown>;
  if (
    typeof record.event_id !== "string" ||
    record.event_id.trim() === "" ||
    typeof record.event_type !== "string" ||
    record.event_type.trim() === "" ||
    typeof record.version !== "number" ||
    !Number.isSafeInteger(record.version) ||
    record.version < 1 ||
    typeof record.occurred_at !== "number" ||
    !Number.isSafeInteger(record.occurred_at) ||
    record.occurred_at <= 0 ||
    record.data === null ||
    typeof record.data !== "object" ||
    Array.isArray(record.data)
  ) {
    return {
      ok: false,
      stage: "payload",
      reason: "invalid_envelope",
      message: "Webhook payload is missing required envelope fields.",
    };
  }

  return {
    ok: true,
    verification,
    event: {
      event_id: record.event_id,
      event_type: record.event_type,
      version: record.version,
      occurred_at: record.occurred_at,
      data: record.data as TData,
    },
  };
}
