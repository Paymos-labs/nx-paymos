import {
  getHttpErrorCategory,
  PAYMOS_PROBLEM_TYPE_BASE,
  type PaymosHttpErrorCategory,
} from "./catalog";

export interface ProblemErrorItem {
  readonly code: string;
  readonly field?: string | null;
  readonly message: string;
}

export interface ProblemDetails {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail: string;
  readonly code?: string;
  readonly instance?: string;
  readonly field?: string | null;
  readonly errors?: readonly ProblemErrorItem[];
  readonly trace_id?: string;
  readonly category?: PaymosHttpErrorCategory;
}

export interface CreateProblemDetailsInput {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly field?: string | null;
  readonly errors?: readonly ProblemErrorItem[];
  readonly instance?: string;
  readonly traceId?: string;
}

export interface ParseProblemDetailsOptions {
  readonly secrets?: readonly (string | null | undefined)[];
  readonly maxBodyBytes?: number;
}

export const REDACTED_PLACEHOLDER = "[REDACTED]" as const;
export const MIN_EXPLICIT_SECRET_LENGTH = 6;

/** Canonical RFC 9457 ProblemDetails response headers. */
export const PROBLEM_JSON_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Content-Type": "application/problem+json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
});

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;
const MAX_PROBLEM_BODY_BYTES = 65_536;
const MAX_PROBLEM_STRING_LEN = 512;
const MAX_PROBLEM_CODE_LEN = 128;
const MAX_PROBLEM_ERRORS = 50;
// Strictly lowercase canonical error code format (no /i flag).
const SAFE_CODE_RE = /^[a-z0-9_.-]{1,64}$/;
const PROBLEM_URI_DISALLOWED_RE = /[\u0000-\u0020\u007f-\uffff\\<>"'`]/;
const PROBLEM_URI_TRAVERSAL_RE = /%(?:25|2e|2f|5c)/i;

// Strictly linear O(N) ReDoS-safe patterns (disjoint adjacent token classes, no nested quantifiers).
// 1. Matches `HMAC-SHA256 <key>:<sig>` even when Pass 1 already replaced key or sig with `[REDACTED]`,
//    while preserving plain prose ("HMAC-SHA256 signing"), JSON `\"`, and trailing `[.!?:]+`.
const HMAC_AUTH_CREDENTIAL_RE =
  /\b(HMAC-SHA256)([ \t]+)(?:\[REDACTED\]|[A-Za-z0-9_.-]+):(?:\[REDACTED\]|[A-Za-z0-9+/=_-]+)/gi;

// 2. Matches `v1=<hex>` and spaced `v1 = <hex>` (16..128 hex chars).
const WEBHOOK_V1_HEX_RE =
  /(^|[^A-Za-z0-9_])(v1[ \t]*=[ \t]*)([0-9a-fA-F]{16,128})(?![0-9a-fA-F])/g;

// 3. Matches Paymos credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`) with optional trailing stars
//    so the replacer preserves explicit masked forms like `pk_test_****` while redacting real tokens even in markdown `**...**`.
const CREDENTIAL_PREFIX_RE =
  /(^|[^A-Za-z0-9_])((?:pk|rk|sk|rs|whsec|wgt)_[A-Za-z0-9_+/=-]*)(\*{2,})?/gi;

const SCOPED_KEY_PREFIX_RE = /^(?:pk|rk|sk|rs)_(?:live|test)_/i;

function rfc3986EncodeSafe(value: string): string | null {
  try {
    return encodeURIComponent(value).replace(
      /[!'()*]/g,
      (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
    );
  } catch {
    return null;
  }
}

function isSafeExplicitSecretVariant(candidate: string): boolean {
  if (candidate.length < MIN_EXPLICIT_SECRET_LENGTH) {
    return false;
  }
  if (candidate === REDACTED_PLACEHOLDER || REDACTED_PLACEHOLDER.includes(candidate)) {
    return false;
  }
  return true;
}

function expandExplicitSecrets(
  extraSecrets?: readonly (string | null | undefined)[],
): string[] {
  if (!extraSecrets || extraSecrets.length === 0) {
    return [];
  }
  const variants = new Set<string>();
  for (const raw of extraSecrets) {
    if (typeof raw !== "string" || !isSafeExplicitSecretVariant(raw)) {
      continue;
    }
    variants.add(raw);

    const jsonEscaped = JSON.stringify(raw).slice(1, -1);
    if (isSafeExplicitSecretVariant(jsonEscaped)) {
      variants.add(jsonEscaped);
      if (jsonEscaped.includes("/")) {
        const slashEscapedJson = jsonEscaped.split("/").join("\\/");
        if (isSafeExplicitSecretVariant(slashEscapedJson)) {
          variants.add(slashEscapedJson);
        }
      }
    }
    if (raw.includes("/")) {
      const slashEscaped = raw.split("/").join("\\/");
      if (isSafeExplicitSecretVariant(slashEscaped)) {
        variants.add(slashEscaped);
      }
    }
    try {
      const urlEncoded = encodeURIComponent(raw);
      if (isSafeExplicitSecretVariant(urlEncoded)) {
        variants.add(urlEncoded);
      }
    } catch {
      // Ignore unpaired surrogates.
    }
    const rfc3986 = rfc3986EncodeSafe(raw);
    if (rfc3986 !== null && isSafeExplicitSecretVariant(rfc3986)) {
      variants.add(rfc3986);
    }
  }
  return [...variants].sort((a, b) => b.length - a.length);
}

/**
 * Strips C0/C1/DEL control characters and Unicode line/paragraph separators to prevent log/header injection.
 */
export function scrubControlChars(input: string): string {
  if (typeof input !== "string" || input.length === 0) {
    return "";
  }
  return input.replace(CONTROL_CHARS_RE, " ").trim();
}

/**
 * ReDoS-safe, strictly linear secret redactor.
 *
 * Redaction order:
 * 1. Explicit secrets (`length >= 6`, never matching/corrupting `[REDACTED]`, longest-first across verbatim/JSON/URL encodings) BEFORE prefix patterns.
 * 2. `HMAC-SHA256 key:sig` tokens (including `[REDACTED]:sig` after Pass 1, preserving plain prose, JSON `\"`, and trailing `[.!?:]+`).
 * 3. `v1=<hex>` and spaced `v1 = <hex>` webhook signatures.
 * 4. Paymos credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`), preserving masked forms such as `pk_test_****`.
 */
export function redactSecrets(
  input: string,
  extraSecrets?: readonly (string | null | undefined)[],
): string {
  if (typeof input !== "string" || input.length === 0) {
    return "";
  }

  let output = input;

  // Pass 1: Explicit secrets BEFORE prefix patterns.
  for (const secret of expandExplicitSecrets(extraSecrets)) {
    if (output.includes(secret)) {
      output = output.split(secret).join(REDACTED_PLACEHOLDER);
    }
  }

  // Pass 2: `HMAC-SHA256 key:sig` tokens (handles `[REDACTED]:sig` after Pass 1; preserves plain prose, JSON `\"`, and trailing punctuation).
  output = output.replace(
    HMAC_AUTH_CREDENTIAL_RE,
    (_full, scheme: string, ws: string) => `${scheme}${ws}${REDACTED_PLACEHOLDER}`,
  );

  // Pass 3: `v1=<hex>` and spaced `v1 = <hex>` signatures.
  output = output.replace(
    WEBHOOK_V1_HEX_RE,
    (_full, lead: string, keyEq: string) => `${lead}${keyEq}${REDACTED_PLACEHOLDER}`,
  );

  // Pass 4: Recognizable Paymos credential prefixes, preserving `pk_test_****` masks.
  output = output.replace(
    CREDENTIAL_PREFIX_RE,
    (full: string, lead: string, token: string, trailingStars?: string) => {
      const lower = token.toLowerCase();

      if (SCOPED_KEY_PREFIX_RE.test(lower)) {
        // e.g. `pk_test_`, `pk_live_`, `rk_test_`, `rk_live_`, `sk_test_`, `sk_live_`, `rs_test_`, `rs_live_`
        const payload = token.slice(8);
        if (payload.length === 0) {
          // Bare prefix or mask such as `pk_test_****` / `pk_live_***`.
          return full;
        }
        return `${lead}${REDACTED_PLACEHOLDER}${trailingStars ?? ""}`;
      }

      if (lower.startsWith("whsec_") || lower.startsWith("wgt_")) {
        const prefixLen = lower.startsWith("whsec_") ? 6 : 4;
        const payload = token.slice(prefixLen);
        if (payload.length < 3) {
          // Bare prefix or mask such as `whsec_****` / `wgt_****`.
          return full;
        }
        return `${lead}${REDACTED_PLACEHOLDER}${trailingStars ?? ""}`;
      }

      // Unscoped `pk_`, `rk_`, `sk_`, `rs_`
      const payload = token.slice(3);
      const lowerPayload = payload.toLowerCase();
      if (payload.length < 3 || lowerPayload === "live" || lowerPayload === "test") {
        return full;
      }
      return `${lead}${REDACTED_PLACEHOLDER}${trailingStars ?? ""}`;
    },
  );

  return output;
}

function sanitizeBound(
  value: string,
  maxLen: number,
  secrets?: readonly (string | null | undefined)[],
): string {
  const clean = scrubControlChars(redactSecrets(value, secrets));
  return clean.length > maxLen ? `${clean.slice(0, maxLen - 1)}…` : clean;
}

/**
 * Strictly validates an RFC 9457 `type` URI against an allowlist:
 * ONLY `"about:blank"` or a clean `https://paymos.io/...` URI (no userinfo, no explicit port,
 * no control chars, no dot-segment/percent-encoded traversal, no embedded secrets).
 * Falls back to `"about:blank"` for any disallowed or malformed URI.
 */
function sanitizeProblemTypeUri(
  rawType: unknown,
  secrets?: readonly (string | null | undefined)[],
): string {
  if (typeof rawType !== "string") {
    return "about:blank";
  }
  if (rawType === "about:blank") {
    return "about:blank";
  }
  if (
    rawType.length === 0 ||
    rawType.length > MAX_PROBLEM_STRING_LEN ||
    PROBLEM_URI_DISALLOWED_RE.test(rawType) ||
    !rawType.startsWith("https://paymos.io") ||
    rawType.includes("@") ||
    PROBLEM_URI_TRAVERSAL_RE.test(rawType)
  ) {
    return "about:blank";
  }

  // Inspect raw authority before new URL() so `:443` / empty `:` / userinfo cannot be normalized away.
  const afterScheme = rawType.slice("https://".length);
  const sepIdx = afterScheme.search(/[/?#]/);
  const rawAuthority = sepIdx === -1 ? afterScheme : afterScheme.slice(0, sepIdx);
  if (rawAuthority !== "paymos.io") {
    return "about:blank";
  }

  const rawPathAndRest = sepIdx === -1 ? "/" : afterScheme.slice(sepIdx);
  const pathStopIdx = rawPathAndRest.search(/[?#]/);
  const rawPath = pathStopIdx === -1 ? rawPathAndRest : rawPathAndRest.slice(0, pathStopIdx);
  if (
    rawPath.includes("//") ||
    rawPath.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    return "about:blank";
  }

  let parsed: URL;
  try {
    parsed = new URL(rawType);
  } catch {
    return "about:blank";
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.hostname !== "paymos.io" ||
    parsed.port !== "" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.pathname.includes("//") ||
    parsed.pathname.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    return "about:blank";
  }

  // Reject any URI carrying a secret token rather than leaving a secret-derived URL.
  if (redactSecrets(rawType, secrets) !== rawType) {
    return "about:blank";
  }

  return rawType;
}

function sanitizeStrictCode(
  rawCode: unknown,
  secrets?: readonly (string | null | undefined)[],
): string | undefined {
  if (typeof rawCode !== "string" || !SAFE_CODE_RE.test(rawCode)) {
    return undefined;
  }
  if (redactSecrets(rawCode, secrets) !== rawCode) {
    return undefined;
  }
  return rawCode;
}

function sanitizeProblemErrorItems(
  rawErrors: readonly unknown[],
  secrets?: readonly (string | null | undefined)[],
): ProblemErrorItem[] {
  const cleaned: ProblemErrorItem[] = [];
  for (const item of rawErrors.slice(0, MAX_PROBLEM_ERRORS)) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) {
      continue;
    }
    const entry = item as Record<string, unknown>;
    const itemCode = sanitizeStrictCode(entry.code, secrets) ?? "";
    const itemMessage =
      typeof entry.message === "string"
        ? sanitizeBound(entry.message, MAX_PROBLEM_STRING_LEN, secrets)
        : "";
    const itemField =
      entry.field === null
        ? null
        : typeof entry.field === "string"
          ? sanitizeBound(entry.field, MAX_PROBLEM_CODE_LEN, secrets)
          : undefined;
    if (itemCode !== "" || itemMessage !== "") {
      cleaned.push(
        itemField === undefined
          ? { code: itemCode, message: itemMessage }
          : { code: itemCode, field: itemField, message: itemMessage },
      );
    }
  }
  return cleaned;
}

/**
 * Strictly parses an RFC 9457 `ProblemDetails` JSON payload, redacting secrets,
 * allowlisting `type` URIs (`about:blank` or `https://paymos.io/...`), enforcing lowercase
 * `SAFE_CODE_RE` on `code` and `errors[].code`, and stripping control characters from every field.
 */
export function parseProblemDetails(
  rawBody: string,
  options: ParseProblemDetailsOptions = {},
): ProblemDetails | null {
  const maxBytes =
    options.maxBodyBytes === undefined ? MAX_PROBLEM_BODY_BYTES : options.maxBodyBytes;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_PROBLEM_BODY_BYTES) {
    throw new RangeError(
      `maxBodyBytes must be an integer between 1 and ${MAX_PROBLEM_BODY_BYTES}.`,
    );
  }

  if (typeof rawBody !== "string" || rawBody.trim() === "") {
    return null;
  }

  if (rawBody.length > maxBytes || Buffer.byteLength(rawBody, "utf8") > maxBytes) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return null;
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }

  const record = parsed as Record<string, unknown>;

  // Require at least one canonical RFC 9457 member (`title`, `status`, `detail`, `type`, or `code`).
  const hasRfc9457Field =
    typeof record.type === "string" ||
    typeof record.title === "string" ||
    typeof record.status === "number" ||
    typeof record.detail === "string" ||
    typeof record.code === "string";
  if (!hasRfc9457Field) {
    return null;
  }

  if (
    record.status !== undefined &&
    (typeof record.status !== "number" ||
      !Number.isInteger(record.status) ||
      record.status < 100 ||
      record.status > 599)
  ) {
    return null;
  }

  const secrets = options.secrets;
  const status = typeof record.status === "number" ? record.status : 500;
  const type = sanitizeProblemTypeUri(record.type, secrets);
  const title =
    typeof record.title === "string" && record.title.trim() !== ""
      ? sanitizeBound(record.title, MAX_PROBLEM_STRING_LEN, secrets)
      : `HTTP ${status}`;
  const detail =
    typeof record.detail === "string" && record.detail.trim() !== ""
      ? sanitizeBound(record.detail, MAX_PROBLEM_STRING_LEN, secrets)
      : title;

  const code = sanitizeStrictCode(record.code, secrets);

  let instance: string | undefined;
  if (typeof record.instance === "string" && record.instance.trim() !== "") {
    instance = sanitizeBound(record.instance, MAX_PROBLEM_STRING_LEN, secrets);
  }

  let field: string | null | undefined;
  if (record.field === null) {
    field = null;
  } else if (typeof record.field === "string") {
    field = sanitizeBound(record.field, MAX_PROBLEM_CODE_LEN, secrets);
  }

  let traceId: string | undefined;
  if (typeof record.trace_id === "string" && record.trace_id.trim() !== "") {
    traceId = sanitizeBound(record.trace_id, MAX_PROBLEM_CODE_LEN, secrets);
  }

  let errors: ProblemErrorItem[] | undefined;
  if (Array.isArray(record.errors)) {
    errors = sanitizeProblemErrorItems(record.errors, secrets);
  }

  const category = getHttpErrorCategory(status);

  return {
    type,
    title,
    status,
    detail,
    ...(code !== undefined ? { code } : {}),
    ...(instance !== undefined ? { instance } : {}),
    ...(field !== undefined ? { field } : {}),
    ...(errors !== undefined ? { errors } : {}),
    ...(traceId !== undefined ? { trace_id: traceId } : {}),
    ...(category !== undefined ? { category } : {}),
  };
}

/**
 * Constructs a strictly compliant RFC 9457 `ProblemDetails` document using
 * Paymos's canonical error documentation type URI (`https://paymos.io/docs/errors/codes#<code>`),
 * sanitizing and bounding all fields including `field` and `errors[]`.
 */
export function createProblemDetails(input: CreateProblemDetailsInput): ProblemDetails {
  if (!Number.isInteger(input.status) || input.status < 400 || input.status > 599) {
    throw new RangeError("ProblemDetails status must be an integer HTTP error status (400-599).");
  }
  const safeCode = sanitizeStrictCode(input.code) ?? "internal_error";
  const category = getHttpErrorCategory(input.status);

  let field: string | null | undefined;
  if (input.field === null) {
    field = null;
  } else if (typeof input.field === "string") {
    field = sanitizeBound(input.field, MAX_PROBLEM_CODE_LEN);
  }

  let errors: ProblemErrorItem[] | undefined;
  if (Array.isArray(input.errors)) {
    errors = sanitizeProblemErrorItems(input.errors);
  }

  return {
    type: `${PAYMOS_PROBLEM_TYPE_BASE}${safeCode}`,
    title: sanitizeBound(input.title, MAX_PROBLEM_STRING_LEN),
    status: input.status,
    detail: sanitizeBound(input.detail, MAX_PROBLEM_STRING_LEN),
    code: safeCode,
    ...(field !== undefined ? { field } : {}),
    ...(errors !== undefined ? { errors } : {}),
    ...(input.instance !== undefined
      ? { instance: sanitizeBound(input.instance, MAX_PROBLEM_STRING_LEN) }
      : {}),
    ...(input.traceId !== undefined
      ? { trace_id: sanitizeBound(input.traceId, MAX_PROBLEM_CODE_LEN) }
      : {}),
    ...(category !== undefined ? { category } : {}),
  };
}

export class PaymosError extends Error {
  constructor(message: string, extraSecrets?: readonly (string | null | undefined)[]) {
    super(sanitizeBound(message, MAX_PROBLEM_STRING_LEN, extraSecrets));
    this.name = new.target.name;
  }

  toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      message: this.message,
    };
  }
}

Object.defineProperty(PaymosError.prototype, Symbol.for("nodejs.util.inspect.custom"), {
  value: function inspectPaymosError(this: PaymosError): string {
    return `${this.name}: ${this.message}`;
  },
  configurable: true,
  writable: true,
});

export class PaymosConfigurationError extends PaymosError {}

export class PaymosApiError extends PaymosError {
  readonly status: number;
  readonly code: string | undefined;
  readonly problem: ProblemDetails | null;

  constructor(
    status: number,
    rawBody: string,
    extraSecrets?: readonly (string | null | undefined)[],
  ) {
    const problem = parseProblemDetails(rawBody, { secrets: extraSecrets });
    const summary = problem?.detail ?? `Paymos API returned HTTP ${status}.`;
    super(`Paymos API error (HTTP ${status}): ${summary}`, extraSecrets);
    this.status = status;
    this.code = problem?.code;
    this.problem = problem;
  }

  override toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      status: this.status,
      ...(this.code !== undefined ? { code: this.code } : {}),
      message: this.message,
    };
  }
}
