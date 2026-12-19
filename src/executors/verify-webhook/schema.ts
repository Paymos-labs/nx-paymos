export interface VerifyWebhookExecutorSchema {
  /** Workspace-relative path to a regular UTF-8 webhook payload fixture file (<= 1 MiB, symlinks rejected). */
  readonly payloadPath: string;
  /** Optional `X-Webhook-Signature` header value. When omitted, read from `signatureHeaderEnvVar`. */
  readonly signatureHeader?: string;
  /** Environment variable name holding `X-Webhook-Signature` when `signatureHeader` is omitted. Defaults to `PAYMOS_WEBHOOK_SIGNATURE`. */
  readonly signatureHeaderEnvVar?: string;
  /** Environment variable name holding the primary Paymos webhook signing secret. Defaults to `PAYMOS_WEBHOOK_SECRET`. */
  readonly secretEnvVar?: string;
  /** Optional environment variable name holding the previous webhook signing secret during key rotation. Defaults to `PAYMOS_PREVIOUS_WEBHOOK_SECRET`. */
  readonly previousSecretEnvVar?: string;
  /** Replay tolerance window in seconds (0..86400). Defaults to `300`. */
  readonly toleranceSeconds?: number;
  /** Optional deterministic Unix timestamp (seconds > 0) for offline fixture verification. */
  readonly nowSeconds?: number;
  /** Whether to also verify UTF-8 decoding and Paymos webhook JSON envelope structure. Defaults to `true`. */
  readonly parseJson?: boolean;
}
