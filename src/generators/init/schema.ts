export interface InitGeneratorSchema {
  /** Optional Nx project name to add a `paymos-verify-webhook` target into its `project.json`. */
  readonly project?: string;
  /** Workspace-relative path for the generated example environment file. Defaults to `.env.paymos.example`. */
  readonly envFilePath?: string;
  /** Workspace-relative webhook payload fixture path configured in the optional target. Defaults to `fixtures/paymos-webhook.json`. */
  readonly webhookFixturePath?: string;
  /** Allow overwriting an existing env example file or `paymos-verify-webhook` target. Defaults to `false`. */
  readonly overwrite?: boolean;
  /** Skip running `@nx/devkit` `formatFiles`. */
  readonly skipFormat?: boolean;
}
