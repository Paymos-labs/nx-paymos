export interface CheckTimeExecutorSchema {
  /** Environment variable name holding the Paymos API key (`pk_test_*` / `pk_live_*` or `rk_*`). Defaults to `PAYMOS_API_KEY`. */
  readonly apiKeyEnvVar?: string;
  /** Environment variable name holding the Paymos API secret. Defaults to `PAYMOS_API_SECRET`. */
  readonly apiSecretEnvVar?: string;
  /** Request timeout in milliseconds (500..60000). Defaults to `10000`. */
  readonly timeoutMs?: number;
  /** Maximum tolerated absolute clock skew in seconds (0..86400). Defaults to `300`. */
  readonly maxClockSkewSeconds?: number;
}
