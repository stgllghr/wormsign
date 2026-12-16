/** Public, read-only library surface. CLI and implementation internals are not API exports. */
import { resolve } from "node:path";
import { makeContext } from "./checks/context.js";
import { bundledIocDir, loadIocs } from "./iocs.js";
import { scanDirectory } from "./scan.js";
import { gateExitCode as reportGateExitCode } from "./report.js";
import { parseSeverity, UsageError } from "./types.js";
export { UsageError } from "./types.js";
export { renderReport } from "./report.js";
const OPTION_KEYS = new Set(["nodeModules", "hashAll", "registryHosts", "iocsDirectory"]);
function validate(root, options) {
    if (typeof root !== "string" || !root.trim())
        throw new UsageError("scan needs a nonempty directory path");
    if (!options || typeof options !== "object" || Array.isArray(options) || Object.keys(options).some(key => !OPTION_KEYS.has(key))) {
        throw new UsageError("invalid scan options");
    }
    for (const key of ["nodeModules", "hashAll"]) {
        if (options[key] !== undefined && typeof options[key] !== "boolean")
            throw new UsageError(`${key} must be a boolean`);
    }
    if (options.iocsDirectory !== undefined && (typeof options.iocsDirectory !== "string" || !options.iocsDirectory.trim())) {
        throw new UsageError("iocsDirectory must be a nonempty directory path");
    }
    if (options.registryHosts !== undefined && (!Array.isArray(options.registryHosts) || !options.registryHosts.every(host => typeof host === "string" && host.length > 0 && !/[\s/:@?#]/u.test(host)))) {
        throw new UsageError("registryHosts must be an array of hostnames");
    }
}
/**
 * Scan without network access, subprocesses, writes or repository baseline suppressions.
 * Findings and notes are observations, never authorization to install or execute code.
 * Invalid options, roots or explicit IOC data throw UsageError; unchecked project inputs remain findings.
 */
export function scan(root, options = {}) {
    validate(root, options);
    const iocs = loadIocs({ dir: options.iocsDirectory ?? bundledIocDir });
    const result = scanDirectory(resolve(root), makeContext(iocs, options), { nodeModules: options.nodeModules ?? false });
    return { ...result, notes: [...iocs.notes, ...result.notes] };
}
/** Same finding threshold as the CLI. Zero is below threshold, not an execution allow decision. */
export function gateExitCode(findings, failOn = "high") {
    if (failOn !== "never")
        parseSeverity(failOn);
    return reportGateExitCode(findings, failOn);
}
