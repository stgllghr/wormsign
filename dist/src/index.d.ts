import type { ScanResult } from "./scan.js";
import type { Finding, Severity } from "./types.js";
export { UsageError } from "./types.js";
export { renderReport } from "./report.js";
export type { Finding, Severity } from "./types.js";
export type { Format, Report } from "./report.js";
export type { ScanResult } from "./scan.js";
export interface ScanOptions {
    /** Include installed package manifests under node_modules. Default: false. */
    nodeModules?: boolean;
    /** Hash every file, within the scanner's existing byte limits. Default: false. */
    hashAll?: boolean;
    /** Additional trusted registry hostnames; the standard npm/Yarn hosts remain allowed. */
    registryHosts?: string[];
    /** Explicit trusted IOC directory. Default: this release's bundled data, without the user cache. */
    iocsDirectory?: string;
}
/**
 * Scan without network access, subprocesses, writes or repository baseline suppressions.
 * Findings and notes are observations, never authorization to install or execute code.
 * Invalid options, roots or explicit IOC data throw UsageError; unchecked project inputs remain findings.
 */
export declare function scan(root: string, options?: ScanOptions): ScanResult;
/** Same finding threshold as the CLI. Zero is below threshold, not an execution allow decision. */
export declare function gateExitCode(findings: Finding[], failOn?: Severity | "never"): 0 | 1;
