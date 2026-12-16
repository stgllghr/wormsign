/** The git rule: the tracked files (relative to the root, "/"-separated), or why there are none. */
export type GitTracking = ReadonlySet<string> | "no-work-tree" | "git-error";
export interface LocalOptions {
    /** Absolute path of the scanned root. */
    root: string;
    git: GitTracking;
    /** What git said when it failed, for the message. */
    gitError?: string;
    /**
     * With a tracked set: the untracked paths git ignores (`git ls-files -z --others --ignored --exclude-standard
     * --directory` at the root; a directory with a trailing "/"), which a directory walk skips (src/python/paths.ts).
     */
    gitIgnored?: ReadonlySet<string>;
    /** Passed to paths.ts: most entries a directory walk visits. */
    maxEntries?: number;
}
/** `untracked`: the only reason is files git does not track (src/python/paths.ts). */
export type LocalCheck = {
    ok: true;
    rel: string;
    abs: string;
} | {
    ok: false;
    problem: string;
    untracked?: true;
};
/** The largest path archive hashed. */
export declare const MAX_ARCHIVE_BYTES: number;
/**
 * A local source tree named by a lock in directory `base` ("" for the root). ok only when it is local by every rule
 * above; otherwise the reason, which soak reports as "local source not present in the reviewed tree".
 */
export declare function checkLocalDirectory(raw: string, base: string, opts: LocalOptions): LocalCheck;
/**
 * A uv `virtual` source named by a lock in directory `base`: a path by the rules above whose pyproject.toml or setup.py
 * is a regular, tracked (per the git rule) file in the reviewed tree. The directory is not walked (see above).
 */
export declare function checkVirtualProject(raw: string, base: string, opts: LocalOptions): LocalCheck;
/** The sha256 of a regular file, read without following a final symlink, or why it could not be read. */
export declare function sha256File(path: string, max?: number): {
    sha256: string;
} | {
    problem: string;
};
/**
 * A path archive named by a lock in directory `base`: the path rules above for a regular file, then its sha256 must be
 * the lock's. ok with the file's location; otherwise the reason.
 */
export declare function checkLocalArchive(raw: string, lockedSha256: string, base: string, opts: LocalOptions): LocalCheck;
