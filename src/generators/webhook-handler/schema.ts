export interface WebhookHandlerGeneratorSchema {
  /** Target Nx project name where the webhook handler files will be created. */
  readonly project: string;
  /** Kebab-case base name for the generated verifier, route, and unit test files. Defaults to `paymos-webhook`. */
  readonly name?: string;
  /** Subdirectory inside the target project's source root. Defaults to `paymos`. */
  readonly directory?: string;
  /** Default webhook replay tolerance window in seconds (0..86400). Defaults to `300`. */
  readonly toleranceSeconds?: number;
  /** Allow overwriting existing generated handler files. Defaults to `false`. */
  readonly overwrite?: boolean;
  /** Skip running `@nx/devkit` `formatFiles`. */
  readonly skipFormat?: boolean;
}
