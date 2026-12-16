export interface LocalPathOptions {
    /** Absolute path of the scanned root. */
    root: string;
    /** Directory of the lockfile, "/"-separated and relative to root ("" for the root itself). */
    base: string;
    /** The tracked files ("/"-separated, relative to root), when git is available. */
    tracked?: ReadonlySet<string>;
    /** Most entries a directory walk visits before it gives up (a problem). Default 20,000. */
    maxEntries?: number;
    /**
     * Untracked paths git ignores, "/"-separated and relative to root, a directory with a trailing "/", as
     * `git ls-files -z --others --ignored --exclude-standard --directory` run at the root lists them. Used only with
     * `tracked`: the walk neither counts, enters nor checks them.
     */
    ignored?: ReadonlySet<string>;
}
/** `untracked`: the only reason is files git does not track (see above). */
export type LocalPathCheck = {
    ok: true;
    rel: string;
    abs: string;
} | {
    ok: false;
    problem: string;
    untracked?: true;
};
/** Checks a local path from a lockfile; `expect` is what the lock says it is. */
export declare function checkLocalPath(raw: string, expect: "file" | "directory", opts: LocalPathOptions): LocalPathCheck;
