import type { Finding } from "./types.js";
export interface BaselineEntry {
    fingerprint: string;
    justification: string;
    /** ISO date (YYYY-MM-DD). After this date the entry stops suppressing. */
    expires?: string;
}
export interface IgnorePath {
    /** Posix path prefix relative to the scan root. */
    path: string;
    justification: string;
}
export interface Baseline {
    version: 1;
    entries: BaselineEntry[];
    /** Whole paths excluded from scanning (fixtures, vendored IOC data). Each needs a justification. */
    ignorePaths: IgnorePath[];
}
export declare const BASELINE_FILE = ".wormsign-baseline.json";
export declare const MIN_JUSTIFICATION = 15;
export declare function isRealJustification(j: unknown): j is string;
/** 32 lower-case hex characters, as every output format prints a fingerprint. */
export declare function isFingerprint(s: unknown): s is string;
/** A real calendar date: "2026-02-30" would otherwise roll over and "2026-13-45" would never expire. */
export declare function isCalendarDate(s: unknown): s is string;
export declare function isIgnored(rel: string, prefixes: string[]): boolean;
/** Most bytes a baseline file may hold: thousands of entries, and a bound on what a checked tree can make wormsign read. */
export declare const MAX_BASELINE_BYTES: number;
/**
 * Reads a baseline file as every other file a checked tree brings is read: a regular file of at most
 * MAX_BASELINE_BYTES, opened without waiting on a FIFO (O_NONBLOCK) and, for the file found in the checked directory
 * (`follow: false`), without following a final symlink (O_NOFOLLOW). A tree that commits .wormsign-baseline.json as a
 * link to /dev/zero or as a FIFO would otherwise make wormsign read without end or wait forever. An explicit
 * --baseline is the caller's choice and may be a link, but is still read only as a regular file under the cap.
 */
export declare function loadBaseline(path: string, opts?: {
    follow?: boolean;
}): Baseline;
/** The text of a baseline file, read as loadBaseline reads it (`baseline add` reads the file it extends this way). */
export declare function readBaselineText(path: string, opts?: {
    follow?: boolean;
}): string;
/**
 * Every command reads a baseline through here. A leading UTF-8 byte-order mark is not content (editors on Windows add
 * one, and npm strips it from package.json), so it is dropped everywhere rather than accepted by one command only.
 */
export declare function parseBaseline(text: string, where: string): Baseline;
export declare function validateBaseline(raw: unknown, where?: string): Baseline;
/**
 * Rules whose findings no baseline entry suppresses. WS-SK-006 and WS-OS-901 are an outage under --on-outage warn: an
 * outage is transient, so an entry for one would waive the next outage that leaves the same package unchecked.
 */
export declare const NOT_BASELINABLE: ReadonlySet<string>;
/** Why, for baseline add --from. */
export declare const NOT_BASELINABLE_WHY = "an outage under --on-outage warn is transient, so an entry for one would waive the next outage that leaves the same package unchecked";
/**
 * Marks baselined findings as suppressed. An expired entry does not suppress and
 * adds a WS-BL-001 finding so the expiry is visible instead of silently ignored.
 * A finding of a NOT_BASELINABLE rule, or one marked notBaselinable (a requirements problem soak does not understand
 * well enough for its key to fix what an install fetches: src/python/requirements.ts approvable), is never suppressed,
 * whatever the file lists.
 */
export declare function applyBaseline(findings: Finding[], baseline: Baseline | undefined, now: Date): Finding[];
