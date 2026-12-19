import { normalizePath } from "@nx/devkit";
import path from "node:path";
import { PaymosConfigurationError } from "../core/errors";

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const ENCODED_TRAVERSAL_RE = /%(?:25|2e|2f|5c)/i;
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;
const KEBAB_NAME_RE = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;
const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
const FORBIDDEN_PATH_SEGMENTS = new Set([".git", "node_modules"]);

/**
 * Validates that a generator path input is a safe workspace-relative POSIX path
 * that cannot escape the workspace root via `..`, absolute paths, Windows drives,
 * backslashes, control characters, percent-encoded traversal sequences, or reserved
 * `.git` / `node_modules` directory segments.
 */
export function assertSafeWorkspaceRelativePath(
  rawPath: string,
  label: string,
  options: { readonly allowEmpty?: boolean } = {},
): string {
  if (typeof rawPath !== "string") {
    throw new PaymosConfigurationError(`${label} must be a string.`);
  }
  const trimmed = rawPath.trim();
  if (trimmed === "") {
    if (options.allowEmpty) {
      return "";
    }
    throw new PaymosConfigurationError(`${label} must be a non-empty workspace-relative path.`);
  }

  if (
    trimmed.length > 512 ||
    CONTROL_CHARS_RE.test(trimmed) ||
    trimmed.includes("\\") ||
    trimmed.startsWith("/") ||
    WINDOWS_DRIVE_RE.test(trimmed) ||
    ENCODED_TRAVERSAL_RE.test(trimmed)
  ) {
    throw new PaymosConfigurationError(
      `${label} must be a safe workspace-relative POSIX path without traversal, drive letters, or backslashes.`,
    );
  }

  const rawSegments = trimmed.split("/");
  for (const segment of rawSegments) {
    if (
      segment === "" ||
      segment === "." ||
      segment === ".." ||
      !SAFE_SEGMENT_RE.test(segment) ||
      FORBIDDEN_PATH_SEGMENTS.has(segment.toLowerCase())
    ) {
      throw new PaymosConfigurationError(
        `${label} contains an unsafe or reserved path segment; '..', '.git', 'node_modules', and empty segments are forbidden.`,
      );
    }
  }

  const normalized = normalizePath(path.posix.normalize(trimmed));
  if (
    normalized === "" ||
    normalized === "." ||
    normalized === ".." ||
    normalized.startsWith("../") ||
    normalized.startsWith("/")
  ) {
    throw new PaymosConfigurationError(`${label} resolves outside the workspace root.`);
  }

  return normalized;
}

/**
 * Validates an Nx project `root` or `sourceRoot`, permitting standalone root projects (`"."` or `""`)
 * normalized to `""`, while strictly rejecting traversal, absolute paths, `.git`, and `node_modules`.
 */
export function assertSafeProjectRoot(rawRoot: string, label: string): string {
  if (typeof rawRoot !== "string") {
    throw new PaymosConfigurationError(`${label} must be a string.`);
  }
  const trimmed = rawRoot.trim();
  if (trimmed === "" || trimmed === ".") {
    return "";
  }
  return assertSafeWorkspaceRelativePath(trimmed, label);
}

/**
 * Validates a strict kebab-case generator artifact name (e.g. `paymos-webhook`).
 * Rejects trailing hyphens (`paymos-`), consecutive hyphens (`paymos--hook`), uppercase, and non-ASCII.
 */
export function assertSafeGeneratorName(rawName: string, label = "name"): string {
  if (typeof rawName !== "string" || rawName.length > 64 || !KEBAB_NAME_RE.test(rawName)) {
    throw new PaymosConfigurationError(
      `${label} must be lowercase kebab-case starting with a letter without trailing or consecutive hyphens (1-64 chars).`,
    );
  }
  return rawName;
}
