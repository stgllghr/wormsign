import type { OutageLedger } from "./net.js";
import type { Finding } from "./types.js";
export interface OsvPackage {
    name: string;
    version: string;
    file?: string;
}
/** OSV ecosystem names, exactly as the API spells them (https://ossf.github.io/osv-schema/#affectedpackage-field). */
export type OsvEcosystem = "npm" | "PyPI";
/**
 * What every call in one run shares (soak asks once per ecosystem), so a version whose GHSA records were read for one
 * call is not asked again by the next, and the per-run query ceiling counts every call. One per run, from
 * newOsvSession(). A call made without one shares nothing, and its ceiling is its own.
 */
export interface OsvSession {
    /** GHSA id -> whether its record lists CWE-506, for every GHSA record read in this run. */
    cwe506: Map<string, boolean>;
    /** Versions whose records were requested (POST /v1/query) in this run: at most MAX_RECORD_QUERIES. */
    queries: number;
    /**
     * Set when a record query failed after its retry with a network error, a timeout, HTTP 429 or a 5xx (OSV, not one
     * version, is the problem): why. No record query starts after it.
     */
    stopped?: string;
}
export declare const newOsvSession: () => OsvSession;
export interface OsvOptions {
    /** The ecosystem of every package in this call. Default "npm". */
    ecosystem?: OsvEcosystem;
    /** The run's shared state. Without one, the call shares nothing with any other. */
    session?: OsvSession;
    fetchImpl?: typeof fetch;
    /** Batches, and record queries, in flight at once. */
    concurrency?: number;
    timeoutMs?: number;
    /** How a record query waits before its retry after HTTP 429 or 503 (see RETRY_WAIT_MS). Default: a timer. */
    sleep?: (ms: number) => Promise<void>;
    /** --on-outage warn: the run's ledger, told of every answer from OSV and given the claim for an outage (see above). */
    outages?: OutageLedger;
}
/** What one call returns: the findings, and the same answers as data, so a caller never parses a finding's key. */
export interface OsvResult {
    findings: Finding[];
    /** The name@version ids with no complete answer from OSV (WS-OS-900), sorted. */
    unchecked: string[];
    /**
     * name@version -> its malicious-package record ids (MAL- ids, and GHSA ids whose record lists CWE-506), in OSV's
     * order, for every version that has at least one. A version whose later page failed, or whose GHSA records were not
     * all read, is here and in `unchecked` too: only a version outside `unchecked` was answered in full.
     */
    records: Map<string, string[]>;
    /** With a ledger: name@version -> the transport failure, for each version this call filed in its outage claim. */
    outages: Map<string, string>;
    /**
     * Notes about this call for the caller to print as they are: "OSV records requested for N version(s) (GHSA
     * classification)" when it requested any, with the ecosystem after a comma when it is not npm ("(GHSA
     * classification, PyPI)"), so two calls' notes in one run differ.
     */
    notes: string[];
}
/**
 * Versions whose records are requested (POST /v1/query) per run (per session), at most. Only a version with a GHSA id
 * not yet classified in the run is asked, so this bounds the versions with GitHub advisories a run's lockfiles lock.
 * On 2026-10-08, a 2020-era PyPI lock of 19 versions, tensorflow@2.4.0 among them, had 520 distinct GHSA ids and took
 * 19 queries (5 MB in 7.5 seconds); tensorflow-cpu@2.4.0 and tensorflow-gpu@2.4.0 beside tensorflow@2.4.0 took none,
 * their advisories being tensorflow's. Past it, the versions not asked, in name and version order, are unchecked
 * (WS-OS-900).
 */
export declare const MAX_RECORD_QUERIES = 1000;
/** Which names and versions each ecosystem sends to OSV; anything else is reported unchecked. */
export declare const OSV_VALID: Record<OsvEcosystem, {
    name(name: string): boolean;
    version(version: string): boolean;
}>;
/** The prefix of an ecosystem's finding keys: none for npm (its keys predate PyPI), "pypi:" for PyPI. */
export declare const osvKeyPrefix: (ecosystem: OsvEcosystem) => string;
/** The host every OSV request goes to, as WS-OS-901, the UNVERIFIED line and the ledger name it; and its root, probed. */
export declare const OSV_HOST = "api.osv.dev";
export declare function checkOsv(packages: OsvPackage[], opts?: OsvOptions): Promise<Finding[]>;
export declare function checkOsvDetailed(packages: OsvPackage[], opts?: OsvOptions): Promise<OsvResult>;
