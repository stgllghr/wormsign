export interface FileNameInfo {
    kind: "wheel" | "sdist";
    /** PEP 503-normalised project name. */
    name: string;
    /** Canonical PEP 440 version. */
    version: string;
}
/** The project and version a wheel file name states, or undefined when it is not a valid wheel file name. */
export declare function parseWheelFilename(filename: string, expectedName?: string): FileNameInfo | undefined;
/** The project and version an sdist file name states, or undefined when it is not one or is ambiguous. */
export declare function parseSdistFilename(filename: string, expectedName?: string): FileNameInfo | undefined;
/** A wheel or sdist file name's project and version; undefined for anything else or anything ambiguous. */
export declare function parseDistFilename(filename: string, expectedName?: string): FileNameInfo | undefined;
/** The last path component of a URL's path (percent-decoded) or of a relative path, or undefined. */
export declare function basenameOf(urlOrPath: string): string | undefined;
/** Lowercase hex digests by algorithm, as a lockfile records them for one file. */
export type FileHashes = Record<string, string>;
/** A digest in the form wormsign binds: lowercase hex of the algorithm's length. */
export declare function isHexDigest(algorithm: string, digest: string): boolean;
/**
 * One locked distribution file (an sdist, a wheel or a direct archive), as any of the readers records it. Readers
 * report a problem for a file without a usable sha256, so `sha256` is set on every file a reader returns without one.
 */
export interface LockedFile {
    kind: "sdist" | "wheel" | "archive";
    /** The file name: the lock's own name field, else the last component of its path or URL. */
    filename?: string;
    url?: string;
    /** A relative path, as written in the lock. */
    path?: string;
    size?: number;
    /** As the lock states it (never trusted: the index's upload time is the one wormsign uses). */
    uploadTime?: string;
    hashes: FileHashes;
    sha256?: string;
}
/**
 * The binding rule every lockfile reader applies to every file entry: wormsign identifies a locked file on the index
 * by its sha256 alone, so a file with no sha256 (none, or only other algorithms) cannot be bound and is a problem.
 * Returns the problem, or undefined when the file has a sha256 (then copied to `sha256`).
 */
export declare function bindSha256(f: LockedFile, where: string): string | undefined;
