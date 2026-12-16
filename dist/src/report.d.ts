import type { Finding, Severity } from "./types.js";
export type Format = "human" | "json" | "sarif";
export interface Report {
    command: string;
    findings: Finding[];
    notes: string[];
    toolVersion: string;
    /** Command-specific data included in JSON output only (e.g. soak evidence). */
    extra?: unknown;
}
export declare function renderReport(r: Report, format: Format): string;
/**
 * Make one output line safe to print whatever repo-controlled text (paths, script excerpts, IOC
 * notes) it carries. Every replacement is a \uXXXX escape, which is also a valid JSON string
 * escape, so JSON and SARIF output still parse back to the original text.
 *
 * The GitHub Actions runner scans stdout for workflow commands in two forms: "::cmd::" at the start
 * of a line after leading whitespace, and the legacy "##[cmd]" anywhere in a line (TryParseV2 and
 * TryParse in actions/runner src/Runner.Common/ActionCommand.cs; see also
 * https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands).
 * Unescaped, a malicious postinstall could forge annotations or send "::stop-commands::".
 */
export declare function neutralise(line: string): string;
/** Exit status 1 when any unsuppressed finding is at or above the threshold. */
export declare function gateExitCode(findings: Finding[], failOn: Severity | "never"): 0 | 1;
