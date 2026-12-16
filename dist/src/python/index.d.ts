import { type FileNameInfo } from "./filenames.js";
import type { OutageLedger } from "../net.js";
export declare const SIMPLE_JSON = "application/vnd.pypi.simple.v1+json";
/** PEP 700's upload-time format, with the fractional digits optional (PyPI gives 6 or none). */
export declare const UPLOAD_TIME: RegExp;
/** The largest response read. PyPI's largest project pages are a few megabytes. */
export declare const MAX_SIMPLE_BYTES: number;
export declare const MAX_REDIRECTS = 3;
export declare const CONCURRENCY = 2;
export declare const NOT_FOUND = "not on the index (deleted or quarantined), or never published";
/** The User-Agent soak sends to the index: PyPI asks API clients for a unique one with a contact. */
export declare function userAgent(version?: string): string;
/**
 * An index URL in the one form compared: scheme, host (and a non-default port) and path without trailing slashes,
 * lowercase scheme and host, no credentials, query or fragment. undefined when it is not an http(s) URL, or when it has
 * a query or fragment (an index URL has neither; such a URL is never equal to another).
 */
export declare function normalizeIndexUrl(raw: string): string | undefined;
/**
 * The origin an index serves its files from, as `<scheme>://<host>`: https://files.pythonhosted.org for pypi.org (its
 * Simple pages link there), else the index's own origin. Undefined when the index is not a URL normalizeIndexUrl takes.
 */
export declare function indexFileOrigin(index: string): string | undefined;
/**
 * A URL as messages and notes show it: without user name or password, whether the URL parser finds them or not (a URL
 * it refuses, such as one with a port out of range, or one it reads without userinfo, such as `git+ssh:user:token@host`,
 * still loses what looks like userinfo: src/url.ts stripUserinfo). Cut to 300 characters, or 200 when it is not a URL.
 */
export declare function displayUrl(raw: string): string;
/**
 * A lock's file URL names the index's file: it is the index's URL for the file (IndexFile.url, the WHATWG serialisation
 * of what the index gave) character for character, with or without the index's own fragment. Nothing on the lock's
 * side is normalised, because installers do not parse URLs alike: pip 26.2.1 rebuilds a download URL with Python's
 * urlsplit (network/auth.py), so `https://files.pythonhosted.org\@evil.example/../packages/...`, which WHATWG (Node,
 * uv) serialises to the files.pythonhosted.org URL, sends pip's request to evil.example. uv 0.10.9 and 0.12.21 and
 * pip 26.2.1 write PyPI's file URLs back unchanged (every lock in test/fixtures/python), so this refuses none of them.
 */
export declare function sameFileUrl(lockUrl: string, indexUrl: string | undefined): boolean;
export type ProjectState = "active" | "archived" | "deprecated" | "quarantined";
export declare const PROJECT_STATES: readonly ProjectState[];
export type ProjectStatus = 
/** `given`: the index stated it (absent means active). */
{
    state: ProjectState;
    reason?: string;
    given: boolean;
} | {
    state: "unknown";
    value: string;
};
export interface IndexFile {
    filename: string;
    /** Absolute: resolved against the response's URL (PEP 691 allows relative URLs). */
    url?: string;
    /** Lowercase hex, when the index gives a well-formed one. */
    sha256?: string;
    /** PEP 700 upload time, only when it matches UPLOAD_TIME and is a real instant. */
    uploadTime?: string;
    /** Why the upload time is missing, when it is. */
    uploadTimeProblem?: string;
    yanked: boolean;
    yankedReason?: string;
    /** The project and version its file name states (undefined: not a wheel or sdist name, or ambiguous). */
    dist?: FileNameInfo;
}
export interface IndexProject {
    name: string;
    apiVersion: string;
    status: ProjectStatus;
    files: IndexFile[];
    /** The URL the response came from (after same-origin redirects). */
    url: string;
}
/**
 * `outage`, with `error`: the retry's failure was an outage (src/net.ts), HTTP 429 or a 5xx, or a transport failure
 * before any status line (not a body that is slow, cut off or unreadable, nor a redirect hop's failure).
 */
export type ProjectFetch = {
    project: IndexProject;
} | {
    notFound: string;
} | {
    error: string;
    outage?: string;
};
/** A PEP 700 upload time, or why it is not one. */
export declare function readUploadTime(v: unknown): {
    time: string;
} | {
    problem: string;
};
/** Interprets a Simple JSON project response. Anything outside the documented shape is an error, never "no files". */
export declare function parseSimpleProject(body: unknown, name: string, responseUrl: string): {
    project: IndexProject;
} | {
    error: string;
};
/** The files of one release: the index's files whose file name states this project and (PEP 440-equal) version. */
export declare function releaseFiles(project: IndexProject, name: string, version: string): IndexFile[];
export type Binding = {
    file: IndexFile;
} | {
    problem: string;
};
/**
 * The index file a locked sha256 belongs to: a file of this project and this version (PEP 440 equality, from its file
 * name) with that sha256. When several are, the youngest (an absent upload time counts as youngest), so the age is
 * never overstated. Otherwise the reason, in soak's wording.
 */
export declare function bindLockedFile(project: IndexProject, name: string, version: string, sha256: string): Binding;
export interface IndexClientOptions {
    /** The index URL (--pypi-index), e.g. https://pypi.org/simple/. */
    index: string;
    fetchImpl?: typeof fetch;
    /** Requests in flight at once; default CONCURRENCY. */
    concurrency?: number;
    userAgent?: string;
    timeoutMs?: number;
    /** --on-outage warn: the run's ledger, told of every answer from the index (any status but 429 and the 5xx). */
    outages?: OutageLedger;
}
export interface IndexClient {
    /** The project's page, fetched at most once per client. Never rejects. */
    project(name: string): Promise<ProjectFetch>;
    /** HTTP requests made so far (redirects and retries count). */
    readonly requests: number;
}
export declare function createIndexClient(opts: IndexClientOptions): IndexClient;
