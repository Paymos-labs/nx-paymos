import fs from "node:fs";
import path from "node:path";
import { PaymosConfigurationError } from "../core/errors";
import { assertSafeWorkspaceRelativePath } from "../generators/shared";

const ENV_VAR_NAME_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;
const SECRET_LIKE_ENV_PREFIX_RE = /^(?:(?:PK|RK|SK|RS)_(?:LIVE|TEST)_|(?:WHSEC|WGT)_)/;

/**
 * Validates that an option carries an environment variable NAME (e.g. `PAYMOS_WEBHOOK_SECRET`),
 * never an inline credential value or uppercase secret-like token prefix.
 */
export function assertValidEnvVarName(rawName: string, label: string): string {
  if (
    typeof rawName !== "string" ||
    !ENV_VAR_NAME_RE.test(rawName) ||
    SECRET_LIKE_ENV_PREFIX_RE.test(rawName)
  ) {
    throw new PaymosConfigurationError(
      `${label} must be a valid uppercase environment variable name (e.g. PAYMOS_WEBHOOK_SECRET) without credential prefixes.`,
    );
  }
  return rawName;
}

/**
 * Reads a regular UTF-8/binary fixture file strictly inside `workspaceRoot`.
 *
 * Security guarantees:
 * - Rejects path traversal (`..`, absolute paths, Windows drives, backslashes, `.git`, `node_modules`, encoded traversal).
 * - Walks every path segment with `lstatSync` and rejects ANY symbolic link.
 * - Opens with `O_NOFOLLOW | O_NONBLOCK` (where supported) to prevent TOCTOU symlink swaps and FIFO blocking DoS.
 * - Enforces `maxBytes` BOTH before reading (`fstatSync().size`) and while reading.
 * - Wraps all filesystem errors as sanitized `PaymosConfigurationError` (never exposing host filesystem paths).
 */
export function readSafeWorkspaceRegularFile(
  workspaceRoot: string,
  relativePath: string,
  maxBytes: number,
  label = "payloadPath",
): Buffer {
  if (typeof workspaceRoot !== "string" || workspaceRoot.trim() === "") {
    throw new PaymosConfigurationError("Workspace root path is required.");
  }
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    throw new PaymosConfigurationError("maxBytes must be a positive integer.");
  }

  const safeRelPosix = assertSafeWorkspaceRelativePath(relativePath, label);

  let realRoot: string;
  try {
    realRoot = fs.realpathSync(workspaceRoot);
  } catch {
    throw new PaymosConfigurationError("Workspace root directory could not be resolved.");
  }

  const segments = safeRelPosix.split("/");
  let current = realRoot;
  for (let i = 0; i < segments.length; i += 1) {
    current = path.join(current, segments[i]!);
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(current);
    } catch {
      throw new PaymosConfigurationError(`${label} does not exist inside workspace: ${safeRelPosix}`);
    }

    if (stat.isSymbolicLink()) {
      throw new PaymosConfigurationError(`${label} cannot be or traverse a symbolic link.`);
    }

    const isLast = i === segments.length - 1;
    if (!isLast && !stat.isDirectory()) {
      throw new PaymosConfigurationError(`${label} parent path is not a directory.`);
    }
    if (isLast && !stat.isFile()) {
      throw new PaymosConfigurationError(`${label} must reference a regular file.`);
    }
  }

  let canonicalTarget: string;
  try {
    canonicalTarget = fs.realpathSync(current);
  } catch {
    throw new PaymosConfigurationError(`${label} could not be resolved inside workspace: ${safeRelPosix}`);
  }

  const rootPrefix = realRoot.endsWith(path.sep) ? realRoot : `${realRoot}${path.sep}`;
  if (!canonicalTarget.startsWith(rootPrefix)) {
    throw new PaymosConfigurationError(`${label} resolved outside workspace root.`);
  }

  const noFollowFlag = typeof fs.constants.O_NOFOLLOW === "number" ? fs.constants.O_NOFOLLOW : 0;
  const nonBlockFlag = typeof fs.constants.O_NONBLOCK === "number" ? fs.constants.O_NONBLOCK : 0;
  const openFlags = fs.constants.O_RDONLY | noFollowFlag | nonBlockFlag;

  let fd: number | undefined;
  try {
    try {
      fd = fs.openSync(canonicalTarget, openFlags);
    } catch {
      throw new PaymosConfigurationError(`${label} could not be opened as a regular file: ${safeRelPosix}`);
    }

    let fdStat: fs.Stats;
    try {
      fdStat = fs.fstatSync(fd);
    } catch {
      throw new PaymosConfigurationError(`${label} metadata could not be inspected: ${safeRelPosix}`);
    }

    if (!fdStat.isFile()) {
      throw new PaymosConfigurationError(`${label} must reference a regular file.`);
    }
    if (fdStat.size > maxBytes) {
      throw new PaymosConfigurationError(
        `${label} exceeds maximum allowed file size (${maxBytes} bytes).`,
      );
    }

    const chunks: Buffer[] = [];
    const readBuf = Buffer.allocUnsafe(Math.min(65_536, maxBytes + 1));
    let totalRead = 0;

    while (true) {
      let bytesRead: number;
      try {
        bytesRead = fs.readSync(fd, readBuf, 0, readBuf.length, null);
      } catch {
        throw new PaymosConfigurationError(`${label} could not be read: ${safeRelPosix}`);
      }
      if (bytesRead === 0) break;
      totalRead += bytesRead;
      if (totalRead > maxBytes) {
        throw new PaymosConfigurationError(
          `${label} exceeds maximum allowed file size (${maxBytes} bytes).`,
        );
      }
      chunks.push(Buffer.from(readBuf.subarray(0, bytesRead)));
    }

    return Buffer.concat(chunks, totalRead);
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close errors during cleanup.
      }
    }
  }
}
