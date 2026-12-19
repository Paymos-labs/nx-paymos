import { createHash, createHmac } from "node:crypto";
import { PAYMOS_TIMESTAMP_HEADER } from "./catalog";
import { assertSafeApiPath } from "./urls";

export type QueryScalarValue = string | number;
export type QueryParamValue = QueryScalarValue | readonly QueryScalarValue[] | null | undefined;
export type QueryParamsInput =
  | Record<string, QueryParamValue>
  | URLSearchParams
  | readonly (readonly [string, QueryScalarValue])[];

export interface SignRequestInput {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly timestamp?: string | number;
  readonly method: string;
  readonly path: string;
  readonly query?: string | QueryParamsInput;
  readonly body?: string | Uint8Array;
}

export interface SignedRequestResult {
  readonly timestamp: string;
  readonly method: string;
  readonly path: string;
  readonly query: string;
  readonly bodyHash: string;
  readonly stringToSign: string;
  readonly signature: string;
  readonly authorization: string;
  readonly headers: {
    readonly Authorization: string;
    readonly [PAYMOS_TIMESTAMP_HEADER]: string;
  };
}

const INVALID_API_KEY_RE = /[^\x21-\x7e]|:/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const UNIX_TIMESTAMP_RE = /^[1-9]\d{0,11}$/;
const HTTP_METHOD_RE = /^[A-Za-z]+$/;
const PRINTABLE_ASCII_QUERY_RE = /^[\x21-\x7e]+$/;

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * RFC 3986 percent-encoding (additionally encodes `!`, `'`, `(`, `)`, `*`).
 */
export function rfc3986Encode(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

/**
 * Encodes a single URI path segment using RFC 3986 rules, rejecting dot-segments and control chars.
 */
export function encodePathSegment(value: string): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value === "." ||
    value === ".." ||
    CONTROL_CHARS_RE.test(value)
  ) {
    throw new TypeError("Path segment must be a non-empty string without '.'/'..' or control characters.");
  }
  return rfc3986Encode(value);
}

function normalizeQueryScalar(key: string, value: unknown): string {
  if (typeof value === "string") {
    if (value === "" || CONTROL_CHARS_RE.test(value)) {
      throw new TypeError(`Invalid Paymos query parameter value for "${key}".`);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError(`Paymos query parameter number must be finite for "${key}".`);
    }
    return String(value);
  }
  throw new TypeError(`Paymos query parameter values must be strings or finite numbers for "${key}".`);
}

function validateQueryKey(key: string): void {
  if (typeof key !== "string" || key === "" || CONTROL_CHARS_RE.test(key)) {
    throw new TypeError("Paymos query parameter key must be a non-empty string without control characters.");
  }
}

/**
 * Builds a canonical Paymos query string using **RFC 3986 encode-before-sort** semantics:
 * 1. RFC 3986 percent-encodes every `(key, value)` pair BEFORE sorting.
 * 2. Sorts encoded pairs lexicographically by ASCII code units (`encodedKey`, then `encodedValue`).
 * 3. Prepends `?` when non-empty, or returns `""` when empty.
 */
export function buildCanonicalQuery(params: QueryParamsInput): string {
  if (params === null || typeof params !== "object") {
    throw new TypeError("Query params must be a plain object, URLSearchParams, or tuple array.");
  }

  const encodedPairs: [string, string][] = [];

  if (params instanceof URLSearchParams) {
    for (const [key, value] of params.entries()) {
      validateQueryKey(key);
      const scalar = normalizeQueryScalar(key, value);
      encodedPairs.push([rfc3986Encode(key), rfc3986Encode(scalar)]);
    }
  } else if (Array.isArray(params)) {
    for (const entry of params) {
      if (!Array.isArray(entry) || entry.length !== 2) {
        throw new TypeError("Query param tuple must be a [key, value] pair.");
      }
      const key = entry[0] as string;
      const value = entry[1] as QueryScalarValue;
      validateQueryKey(key);
      const scalar = normalizeQueryScalar(key, value);
      encodedPairs.push([rfc3986Encode(key), rfc3986Encode(scalar)]);
    }
  } else {
    const record = params as Record<string, QueryParamValue>;
    for (const key of Object.keys(record)) {
      validateQueryKey(key);
      const raw = record[key];
      if (raw === undefined || raw === null) {
        continue;
      }
      if (Array.isArray(raw)) {
        if (raw.length === 0) {
          throw new TypeError(`Paymos query filter array cannot be empty for "${key}".`);
        }
        const encodedKey = rfc3986Encode(key);
        for (const item of raw) {
          const scalar = normalizeQueryScalar(key, item);
          encodedPairs.push([encodedKey, rfc3986Encode(scalar)]);
        }
      } else {
        const scalar = normalizeQueryScalar(key, raw);
        encodedPairs.push([rfc3986Encode(key), rfc3986Encode(scalar)]);
      }
    }
  }

  if (encodedPairs.length === 0) {
    return "";
  }

  encodedPairs.sort((a, b) => compareAscii(a[0], b[0]) || compareAscii(a[1], b[1]));
  return `?${encodedPairs.map(([k, v]) => `${k}=${v}`).join("&")}`;
}

/**
 * Computes lowercase hex SHA-256 over exact UTF-8 string or raw bytes.
 */
export function sha256Hex(input: string | Uint8Array): string {
  if (typeof input === "string") {
    return createHash("sha256").update(input, "utf8").digest("hex");
  }
  if (input instanceof Uint8Array) {
    return createHash("sha256").update(input).digest("hex");
  }
  throw new TypeError("SHA-256 input must be a string or Uint8Array.");
}

/**
 * Computes canonical Paymos request body hash.
 * Empty bodies MUST produce `""` (never `sha256("") = e3b0c442...`).
 */
export function computeBodyHash(body?: string | Uint8Array): string {
  if (body === undefined) {
    return "";
  }
  if (typeof body === "string") {
    return body.length === 0 ? "" : sha256Hex(body);
  }
  if (body instanceof Uint8Array) {
    return body.byteLength === 0 ? "" : sha256Hex(body);
  }
  throw new TypeError("Request body must be a string, Uint8Array, or undefined.");
}

function normalizeTimestamp(timestamp: string | number | undefined): string {
  const resolved = timestamp === undefined ? Math.floor(Date.now() / 1000) : timestamp;
  if (typeof resolved === "number") {
    if (!Number.isSafeInteger(resolved) || resolved <= 0) {
      throw new TypeError("Request timestamp must be a positive integer Unix timestamp (1-12 digits).");
    }
    const str = String(resolved);
    if (!UNIX_TIMESTAMP_RE.test(str)) {
      throw new TypeError("Request timestamp must be a positive integer Unix timestamp (1-12 digits).");
    }
    return str;
  }
  if (typeof resolved !== "string" || !UNIX_TIMESTAMP_RE.test(resolved)) {
    throw new TypeError(
      "Request timestamp must be a positive Unix timestamp string without leading zeros (1-12 digits).",
    );
  }
  return resolved;
}

function normalizeQueryForSigning(query?: string | QueryParamsInput): string {
  if (query === undefined || query === "" || query === "?") {
    return "";
  }
  if (typeof query === "string") {
    if (!PRINTABLE_ASCII_QUERY_RE.test(query) || query.includes("#") || query.includes("\\")) {
      throw new TypeError(
        "Request query string must contain printable ASCII without whitespace, '#', or '\\'.",
      );
    }
    return query.startsWith("?") ? query : `?${query}`;
  }
  return buildCanonicalQuery(query);
}

/**
 * Signs a Paymos Merchant API request using canonical HMAC-SHA256:
 * - `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}`
 * - `X-Request-Timestamp: {unix_seconds}`
 * - Canonical string: `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{bodyHash}`
 * - Empty body produces `""` (never `sha256("")`).
 */
export function signRequest(input: SignRequestInput): SignedRequestResult {
  if (
    typeof input.apiKey !== "string" ||
    input.apiKey.length === 0 ||
    INVALID_API_KEY_RE.test(input.apiKey)
  ) {
    throw new TypeError("apiKey must be a non-empty string without whitespace, control characters, or ':'.");
  }
  if (typeof input.apiSecret !== "string" || input.apiSecret.trim() === "") {
    throw new TypeError("apiSecret must be a non-empty string.");
  }
  if (
    typeof input.method !== "string" ||
    !HTTP_METHOD_RE.test(input.method)
  ) {
    throw new TypeError("HTTP method must be a non-empty ASCII token.");
  }

  const safePath = assertSafeApiPath(input.path);
  const timestamp = normalizeTimestamp(input.timestamp);
  const upperMethod = input.method.toUpperCase();
  const query = normalizeQueryForSigning(input.query);
  const bodyHash = computeBodyHash(input.body);
  const stringToSign = `${timestamp}\n${upperMethod}\n${safePath}\n${query}\n${bodyHash}`;
  const signature = createHmac("sha256", input.apiSecret)
    .update(stringToSign, "utf8")
    .digest("base64");
  const authorization = `HMAC-SHA256 ${input.apiKey}:${signature}`;

  return {
    timestamp,
    method: upperMethod,
    path: safePath,
    query,
    bodyHash,
    stringToSign,
    signature,
    authorization,
    headers: {
      Authorization: authorization,
      [PAYMOS_TIMESTAMP_HEADER]: timestamp,
    },
  };
}
