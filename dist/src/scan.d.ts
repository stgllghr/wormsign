import type { Finding } from "./types.js";
import type { ScanContext } from "./checks/context.js";
import type { ParsedLockfile } from "./lockfile/index.js";
export interface ScanOptions {
    nodeModules: boolean;
    /** Path prefixes (posix, relative to root) excluded from scanning. Set from the baseline file. */
    ignorePrefixes?: string[];
}
export interface ScanResult {
    findings: Finding[];
    filesScanned: number;
    /** Files under ignorePrefixes, which were not read. */
    filesIgnored: number;
    /** Things the scan could not do, shown to the user so that silence is never mistaken for clean. */
    notes: string[];
}
/**
 * A lockfile parsed by its folded name, so that PACKAGE-LOCK.JSON is read as the package-lock.json a case-insensitive
 * disk makes it. The result keeps the path as written.
 */
export declare function parseLockfileAnyCase(rel: string, text: string): ParsedLockfile | undefined;
export declare function scanDirectory(root: string, ctx: ScanContext, opts: ScanOptions): ScanResult;
