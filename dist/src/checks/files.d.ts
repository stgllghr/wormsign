import type { Finding } from "../types.js";
import type { ScanContext } from "./context.js";
/** A file's SHA-256, or why it was not hashed. Never follows a symlink (see readBytes). */
export declare function sha256OfFile(path: string): {
    sha256: string;
} | {
    problem: string;
};
/** Basenames worth hashing: any name in the IOC list. */
export declare function candidateNames(ctx: ScanContext): Set<string>;
/**
 * Hash IOCs whose source published no file name, labelled "(description)" in
 * the IOC data. No basename matches such a label, so only --hash-all checks them.
 */
export declare function hashesOnlyCheckedWithHashAll(ctx: ScanContext): string[];
/**
 * Hash and name IOCs for one file. `abs` is undefined for a symlink, which is
 * never read, so only its name counts. A file that should have been hashed but
 * was not is passed to onUnhashed, so the skip is never silent.
 */
export declare function checkFile(rel: string, abs: string | undefined, names: Set<string>, ctx: ScanContext, onUnhashed?: (why: string) => void): Finding[];
