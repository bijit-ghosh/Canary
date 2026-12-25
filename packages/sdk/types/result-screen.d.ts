export type ScreenVerdict = 'clean' | 'flagged' | 'redacted' | 'marked' | 'withheld';

export interface ResultScreenOptions {
  /** Strings of at least 8 characters that must never reach the model, such as the tool's own key. */
  secrets?: string[];
  /** withhold (default), mark (prefix a notice and keep the result), or allow (report only). */
  injection?: 'withhold' | 'mark' | 'allow';
  /** For text that directs the reader's answer or code: mark (default), withhold, or allow (report only). */
  directives?: 'withhold' | 'mark' | 'allow';
  /** redact (default) or withhold the whole result. */
  secretsMode?: 'redact' | 'withhold';
  /** Results larger than this, as JSON, are withheld. Defaults to 1 MiB. */
  maxResultBytes?: number;
}

export interface ScreenOutcome {
  /** What the agent may read. */
  value: unknown;
  verdict: ScreenVerdict;
  /** Finding kinds only, never content, such as secret:github_token or injection:ignore_instructions. */
  findings: string[];
  redactions: number;
}

export interface ResultScreen {
  screen(result: unknown, options?: { tool?: string }): ScreenOutcome;
  version: number;
}

export declare function createResultScreen(options?: ResultScreenOptions): ResultScreen;
export declare const markNotice: string;
export declare const screenVersion: number;
