import { PAYMOS_API_ORIGIN, PAYMOS_CHECKOUT_ORIGIN, PAYMOS_PAY_ORIGIN } from "./catalog";
import { PaymosConfigurationError } from "./errors";

const MAX_URL_LENGTH = 2_048;
const MAX_DECODE_PASSES = 6;
const DISALLOWED_RAW_CHARS_RE = /[\u0000-\u0020\u007f-\uffff\\<>"'`]/;
const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const SAFE_INVOICE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const PERCENT_TRAVERSAL_RE = /%(?:25|2e|2f|5c)/i;
const VALID_PERCENT_SEQ_RE = /%[0-9a-fA-F]{2}/g;
const RAW_PERCENT_RE = /%/;
const CHECKOUT_SECRET_PREFIX_RE =
  /(?:^|[-_])(?:(?:pk|rk|sk|rs)_(?:live|test)_|(?:whsec|wgt)_)/i;

const CHECKOUT_HOST_PATTERNS: readonly {
  readonly origin: string;
  readonly hostname: string;
  readonly prefix: string;
  readonly regex: RegExp;
}[] = [
  {
    origin: PAYMOS_CHECKOUT_ORIGIN,
    hostname: "checkout.paymos.io",
    prefix: "/invoice/",
    regex: /^https:\/\/checkout\.paymos\.io\/invoice\/([A-Za-z0-9_-]{1,128})$/,
  },
  {
    origin: PAYMOS_PAY_ORIGIN,
    hostname: "pay.paymos.io",
    prefix: "/i/",
    regex: /^https:\/\/pay\.paymos\.io\/i\/([A-Za-z0-9_-]{1,128})$/,
  },
];

export interface ApiOriginOptions {
  /**
   * Explicitly permits loopback `http://127.0.0.1[:port]`, `http://localhost[:port]`,
   * or `http://[::1][:port]` ONLY for automated local mock HTTP server tests.
   * Production callers MUST keep this `false` (default).
   */
  readonly allowLoopbackHttp?: boolean;
}

export interface ParsedCheckoutUrl {
  readonly origin: typeof PAYMOS_CHECKOUT_ORIGIN | typeof PAYMOS_PAY_ORIGIN;
  readonly invoiceId: string;
  readonly href: string;
}

function decodePercentOnce(value: string): { decoded: string; changed: boolean } {
  let changed = false;
  const decoded = value.replace(VALID_PERCENT_SEQ_RE, (seq) => {
    changed = true;
    const code = Number.parseInt(seq.slice(1), 16);
    return String.fromCharCode(code);
  });
  return { decoded, changed };
}

function hasMalformedPercentEscape(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    if (value.charCodeAt(i) === 0x25) {
      if (i + 2 >= value.length || !/^[0-9a-fA-F]{2}$/.test(value.slice(i + 1, i + 3))) {
        return true;
      }
    }
  }
  return false;
}

function hasDotOrSlashAnomaly(pathname: string): boolean {
  if (pathname.includes("\\") || pathname.includes("//")) {
    return true;
  }
  for (const segment of pathname.split("/")) {
    if (segment === "." || segment === "..") {
      return true;
    }
  }
  return false;
}

/**
 * Strictly validates an API request path (e.g. `/v1/time`, `/v1/invoices`).
 * Rejects dot-segments (`.` / `..`), double slashes, backslashes, query/fragment injection,
 * control characters, malformed percent escapes, and single- or multi-pass `%2e`/`%2f`/`%25`/`%5c` traversal.
 */
export function assertSafeApiPath(rawPath: string): string {
  if (
    typeof rawPath !== "string" ||
    rawPath.length === 0 ||
    rawPath.length > MAX_URL_LENGTH ||
    !rawPath.startsWith("/") ||
    !PRINTABLE_ASCII_RE.test(rawPath) ||
    rawPath.includes("?") ||
    rawPath.includes("#") ||
    rawPath.includes("\\")
  ) {
    throw new PaymosConfigurationError(
      "API request path must start with '/' and contain printable ASCII without '?', '#', '\\', or whitespace.",
    );
  }

  if (hasDotOrSlashAnomaly(rawPath) || PERCENT_TRAVERSAL_RE.test(rawPath)) {
    throw new PaymosConfigurationError(
      "API request path rejected due to dot-segment or percent-encoded traversal sequence.",
    );
  }

  if (hasMalformedPercentEscape(rawPath)) {
    throw new PaymosConfigurationError("API request path contains a malformed percent escape.");
  }

  let current = rawPath;
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass += 1) {
    const { decoded, changed } = decodePercentOnce(current);
    if (!changed) break;
    current = decoded;

    if (
      !PRINTABLE_ASCII_RE.test(current) ||
      hasDotOrSlashAnomaly(current) ||
      PERCENT_TRAVERSAL_RE.test(current) ||
      current.includes("?") ||
      current.includes("#")
    ) {
      throw new PaymosConfigurationError(
        "API request path rejected after multi-pass percent decoding.",
      );
    }
    if (hasMalformedPercentEscape(current)) {
      throw new PaymosConfigurationError(
        "API request path contains a nested malformed percent escape.",
      );
    }
  }

  // Reject any leftover percent encoding still present after MAX_DECODE_PASSES (e.g. deeply nested %2525...).
  if (RAW_PERCENT_RE.test(current) && PERCENT_TRAVERSAL_RE.test(current)) {
    throw new PaymosConfigurationError("API request path contains deeply nested percent encoding.");
  }

  return rawPath;
}

function validatePortString(rawPort: string | undefined): boolean {
  if (rawPort === undefined) return true;
  if (!/^[1-9]\d{0,4}$/.test(rawPort)) return false;
  const num = Number(rawPort);
  return Number.isInteger(num) && num >= 1 && num <= 65_535;
}

/**
 * Validates and normalizes the Paymos Merchant API base URL.
 *
 * - Default (`allowLoopbackHttp: false`): strictly locked to `https://api.paymos.io`
 *   (rejects explicit `:port` including `:443`, `@` userinfo, `?query`, `#fragment`,
 *   non-root paths, cleartext `http://`, and every other host).
 * - With `allowLoopbackHttp: true`: additionally allows `http://127.0.0.1[:port]`,
 *   `http://localhost[:port]`, or `http://[::1][:port]` strictly for local mock test servers.
 */
export function normalizeApiBaseUrl(
  rawUrl: string,
  options: ApiOriginOptions = {},
): string {
  if (
    typeof rawUrl !== "string" ||
    rawUrl.length === 0 ||
    rawUrl.length > MAX_URL_LENGTH ||
    DISALLOWED_RAW_CHARS_RE.test(rawUrl) ||
    rawUrl.includes("@") ||
    rawUrl.includes("?") ||
    rawUrl.includes("#") ||
    rawUrl.includes("%")
  ) {
    throw new PaymosConfigurationError(
      `API base URL must be strictly locked to ${PAYMOS_API_ORIGIN}.`,
    );
  }

  if (rawUrl === PAYMOS_API_ORIGIN || rawUrl === `${PAYMOS_API_ORIGIN}/`) {
    return PAYMOS_API_ORIGIN;
  }

  if (options.allowLoopbackHttp === true) {
    const loopbackMatch =
      /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?\/?$/.exec(rawUrl);
    if (loopbackMatch && validatePortString(loopbackMatch[2])) {
      const parsed = new URL(rawUrl);
      if (
        parsed.protocol === "http:" &&
        parsed.username === "" &&
        parsed.password === "" &&
        parsed.pathname === "/" &&
        parsed.search === "" &&
        parsed.hash === ""
      ) {
        return parsed.origin;
      }
    }
  }

  throw new PaymosConfigurationError(
    `API base URL must be strictly locked to ${PAYMOS_API_ORIGIN}.`,
  );
}

/**
 * Returns `true` only when `rawUrl` is strictly `https://api.paymos.io` (or `https://api.paymos.io/`).
 */
export function isPaymosApiOrigin(rawUrl: unknown): rawUrl is string {
  if (typeof rawUrl !== "string") return false;
  try {
    return normalizeApiBaseUrl(rawUrl, { allowLoopbackHttp: false }) === PAYMOS_API_ORIGIN;
  } catch {
    return false;
  }
}

/**
 * Strictly parses a Paymos Hosted Checkout URL.
 *
 * Accepts ONLY:
 * - `https://checkout.paymos.io/invoice/{safeId}`
 * - `https://pay.paymos.io/i/{safeId}`
 *
 * Rejects `@` userinfo, explicit `:port` (including `:443`), `?query`, `#fragment`,
 * percent-encoded/raw traversal, control chars, and embedded Paymos credential prefixes.
 */
export function parseCheckoutUrl(rawUrl: unknown): ParsedCheckoutUrl | null {
  if (
    typeof rawUrl !== "string" ||
    rawUrl.length === 0 ||
    rawUrl.length > MAX_URL_LENGTH ||
    DISALLOWED_RAW_CHARS_RE.test(rawUrl)
  ) {
    return null;
  }

  // Explicit pre-parse rejection of userinfo, query, fragment, and percent escapes.
  if (
    rawUrl.includes("@") ||
    rawUrl.includes("?") ||
    rawUrl.includes("#") ||
    rawUrl.includes("%")
  ) {
    return null;
  }

  // Explicitly reject any `:port` or empty `:` in raw authority before `new URL()` can normalize `:443`.
  if (!rawUrl.startsWith("https://")) {
    return null;
  }
  const afterScheme = rawUrl.slice("https://".length);
  const slashIdx = afterScheme.indexOf("/");
  if (slashIdx <= 0) {
    return null;
  }
  const rawAuthority = afterScheme.slice(0, slashIdx);
  if (rawAuthority.includes(":") || rawAuthority.includes("@")) {
    return null;
  }

  for (const spec of CHECKOUT_HOST_PATTERNS) {
    const match = spec.regex.exec(rawUrl);
    if (!match) continue;
    const invoiceId = match[1];
    if (
      !invoiceId ||
      !SAFE_INVOICE_ID_RE.test(invoiceId) ||
      CHECKOUT_SECRET_PREFIX_RE.test(invoiceId)
    ) {
      return null;
    }

    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return null;
    }

    if (
      parsed.protocol !== "https:" ||
      parsed.hostname !== spec.hostname ||
      parsed.port !== "" ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      parsed.pathname !== `${spec.prefix}${invoiceId}` ||
      parsed.href !== rawUrl
    ) {
      return null;
    }

    return {
      origin: spec.origin as typeof PAYMOS_CHECKOUT_ORIGIN | typeof PAYMOS_PAY_ORIGIN,
      invoiceId,
      href: parsed.href,
    };
  }

  return null;
}

export function isValidCheckoutUrl(rawUrl: unknown): rawUrl is string {
  return parseCheckoutUrl(rawUrl) !== null;
}

export function assertValidCheckoutUrl(rawUrl: string): ParsedCheckoutUrl {
  const parsed = parseCheckoutUrl(rawUrl);
  if (!parsed) {
    throw new PaymosConfigurationError(
      "Checkout URL must be https://checkout.paymos.io/invoice/{safeId} or https://pay.paymos.io/i/{safeId} without credentials, explicit port, query, fragment, traversal, or secrets.",
    );
  }
  return parsed;
}
