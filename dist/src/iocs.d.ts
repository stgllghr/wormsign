import type { Severity } from "./types.js";
export interface PackageSet {
    id: string;
    wave: string;
    source: string;
    packages: Record<string, string[]>;
}
export interface HashIoc {
    sha256: string;
    name: string;
    wave: string;
    source: string;
    note?: string;
}
export interface NameIoc {
    name: string;
    nameOnlySeverity: Severity;
    wave: string;
    source: string;
    note?: string;
}
export interface WorkflowIoc {
    name: string;
    severity: Severity;
    wave: string;
    source: string;
    note?: string;
}
export interface RunnerIoc {
    name: string;
    wave: string;
    source: string;
    note?: string;
}
export interface RepoPattern {
    id: string;
    match: "nameExact" | "nameContains" | "descriptionExact" | "descriptionContains" | "nameRegexAndDescriptionExact";
    name?: string;
    nameRegex?: string;
    description?: string;
    severity: Severity;
    wave: string;
    source: string;
}
export interface EndpointIoc {
    substring: string;
    severity: Severity;
    wave: string;
    source: string;
}
/** A version a source lists in error. The set keeps it as the source prints it; the loader drops it. */
export interface Exclusion {
    set: string;
    name: string;
    version: string;
    checked: string;
    reason: string;
    evidence: string[];
}
export interface IocSet {
    packageSets: PackageSet[];
    hashes: HashIoc[];
    names: NameIoc[];
    workflowFiles: WorkflowIoc[];
    runnerNames: RunnerIoc[];
    repoPatterns: RepoPattern[];
    branches: {
        name: string;
        wave: string;
        source: string;
    }[];
    endpoints: EndpointIoc[];
    /** Date of the data ("YYYY-MM-DD"), the same in all five files. Undefined for unversioned test data. */
    version: string | undefined;
    /** Which data was loaded and why, so that a caller can report the IOC source alongside the findings. */
    notes: string[];
}
export declare const bundledIocDir: string;
/**
 * The update-iocs cache: $XDG_CACHE_HOME/wormsign/iocs, or ~/.cache/wormsign/iocs when XDG_CACHE_HOME is unset, empty
 * or not absolute. The XDG Base Directory spec says a relative path there is invalid and must be ignored; read as
 * given, it would load the cache from the scanned repository's own files.
 */
export declare function userIocDir(env?: Record<string, string | undefined>): string;
declare const FILES: readonly ["packages", "files", "workflows", "repos", "endpoints"];
/**
 * The most bytes one IOC file may have, downloaded (update-iocs) or read (the bundled data, --iocs, the cache). The
 * largest today, packages.json, is about 200 KB. A bound, because whoever controls the feed, or can write the cache
 * on a shared runner (docs/github-action.md), decides what every later scan parses.
 */
export declare const MAX_IOC_FILE_BYTES: number;
/**
 * GitHub repository names are at most 100 characters (the API refuses a longer one), so a nameRegex never needs to
 * see more than that.
 */
export declare const MAX_REPO_NAME = 100;
/**
 * Why a repository nameRegex is refused, or undefined. audit-org runs it on every repository name, so its cost is
 * bounded whatever the feed says: at most 100 characters; no backreference; no repeating quantifier on a group, which
 * is the nested repetition behind exponential backtracking (^([\w.-]+)+!$ takes 0.3 s on a 26-character name and doubles
 * with each character); and at most 2 variable-length quantifiers (*, +, ?, {n,} or {n,m}), so the work on a name
 * of at most 100 characters is at most quadratic. It must also compile.
 */
export declare function nameRegexProblem(src: string): string | undefined;
/**
 * Why `name` is not a branch IOC, or undefined. A branch IOC is a branch name that git check-ref-format accepts
 * (https://git-scm.com/docs/git-check-ref-format: no "..", no empty component, no component that starts with "."
 * or ends with ".lock", no trailing "."), in the characters [A-Za-z0-9._/-], optionally ending in one "*" that makes
 * it a prefix (git forbids "*" in ref names, so the marker is never part of a name). A prefix may stop anywhere, so its
 * last component only has to start well. audit-org puts the name in a request path, where a ".." component would
 * send the token to another API endpoint.
 */
export declare function branchIocProblem(name: string): string | undefined;
/** Validates the five IOC data files and returns the merged set. Throws on any entry without provenance. */
export declare function parseIocs(files: Record<(typeof FILES)[number], unknown>): IocSet;
/**
 * Why `candidate` (a download or the update-iocs cache) is not used over `bundled`, or undefined if it
 * is newer. Versions are dates, so this treats data no newer than the release as already in it.
 * Same-dated data with other content breaks that assumption: update-iocs refuses to download it,
 * and loadIocs ignores such a cache with a note, so its extra IOCs are not used until a newer date.
 * update-iocs and loadIocs both use this, so data that update-iocs writes is data that scans use.
 */
export declare function staleReason(candidate: IocSet, bundled: IocSet): string | undefined;
export declare function loadIocDir(dir: string): IocSet;
/**
 * Loads `--iocs <dir>` when given. Otherwise loads the bundled data and adds the `update-iocs`
 * cache's IOCs when the cache is newer; a stale, partial or invalid cache is ignored with a note.
 * The cache never replaces the bundled data, so it can never hide an IOC shipped in a release.
 */
export declare function loadIocs(opts?: {
    dir?: string;
    cacheDir?: string;
}): IocSet;
export interface PackageIndex {
    /** name -> version -> source URL */
    lookup(name: string, version: string): string | undefined;
}
export declare function indexPackages(sets: PackageSet[]): PackageIndex;
export {};
