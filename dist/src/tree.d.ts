/** A read-only view of a project at one point: a directory on disk or a git revision. */
export interface Tree {
    label: string;
    list(): string[];
    read(path: string): string | undefined;
    /**
     * Undefined when `path` is absent or leads, by exact names, to one regular file this tree holds. Otherwise (a symlink
     * out of the tree, through a directory installs link into or a name it lacks, a name another entry holds in another
     * case or that is not valid UTF-8, a submodule or a directory) what an install reads there is not known, so the path is reported as not checked, and this returns a
     * stamp of the whole tree but its BASELINE_FILE: that path may lead to anything in it, so only the same content may
     * keep a baseline entry. The baseline file is left out because the entry lives there (an edit to it is a WS-DF-005
     * finding of its own). Absent (test trees): never.
     */
    unfollowed?(path: string): string | undefined;
    /** True when `path` is a regular file of this tree under exactly that name, with no symlink on the way. Absent (test trees): never asked. */
    regularFile?(path: string): boolean;
    /**
     * What git attributes `names` are for each of `paths` in this revision, as `git check-attr --source=<rev>` gives them
     * (the revision's .gitattributes files, above the tree's top too, then info/attributes and core.attributesFile):
     * path -> name -> "set", "unset", "unspecified" or the value. git 2.40 or later; throws when git cannot tell.
     * Absent (directory trees): never asked.
     */
    attributes?(paths: string[], names: string[]): Map<string, Map<string, string>>;
    /**
     * The bytes git stores for each of `paths` that is a blob in this revision (other objects, a submodule, are left out),
     * read in one `git cat-file --batch`; throws when one is missing (a partial clone) or they hold more than `maxTotal`
     * bytes in all. Absent (directory trees): never asked.
     */
    blobs?(paths: string[], maxTotal: number): Map<string, Buffer>;
    /**
     * What this tree holds under exactly `path` ("" or "." is the tree's top), no link followed: a regular file's bytes
     * as stored (never decoded), a symlink's target text, a directory with its entries' names (sorted); undefined when
     * absent (or under a symlink, which git cannot store). A problem when it cannot be told: a path another entry's name
     * folds like (a case-insensitive disk keeps one of the two), a submodule, a file over `maxBytes` (MAX_ENTRY_BYTES)
     * or a blob git cannot read. Each path is read once per `maxBytes` for the life of the tree, then answered from
     * memory (the same object again), while the files kept stay within MAX_CACHED_ENTRY_BYTES; one past it is read again.
     * Absent (directory trees): never asked.
     */
    entry?(path: string, maxBytes?: number): TreeEntry | undefined;
    /**
     * The object id of the regular file under exactly `path` (Tree.entry's "file"), so that diff can tell an unchanged
     * file without reading it; undefined for anything else. Absent (directory trees): files are read and compared.
     */
    blob?(path: string): string | undefined;
    /**
     * The directory on disk, for a directory tree (dirTree): diff reads a Python project's build files there as soak
     * reads them (src/python/build.ts fsBuildReader). Absent for a git tree, which has Tree.entry, and for test trees.
     */
    root?: string;
}
/** One entry of a tree under its exact path (Tree.entry). */
export type TreeEntry = {
    kind: "file";
    bytes: Buffer;
} | {
    kind: "symlink";
    target: string;
} | {
    kind: "dir";
    names: string[];
} | {
    kind: "problem";
    why: string;
};
/** The largest file Tree.entry reads (a build file: pyproject.toml, setup.cfg, a hook, a backend-path file). */
export declare const MAX_ENTRY_BYTES: number;
/**
 * Most bytes of file content git's Tree.entry keeps for the life of one tree. A file that would pass it is read again
 * each time it is asked for (the answer is the same), so a change of large build files cannot make diff hold every one
 * of them, on both revisions, at once: 19 hook neighbours of 50 MB peaked at 2.75 GB.
 */
export declare const MAX_CACHED_ENTRY_BYTES: number;
export declare const DIR_PREFIX = "dir:";
/**
 * Files are read as the package manager reads them, through symlinks, so symlinks are listed too. Only a regular file
 * inside the root is followed: a FIFO or /dev/zero would hang the gate, and a file outside the root is not part of the
 * change. Anything else reads as the link's own text and is reported as not checked, as in gitTree.
 */
export declare function dirTree(root: string): Tree;
/**
 * The form paths are matched in. macOS and Windows file systems are case-insensitive by default, so npm, pnpm and
 * yarn there read .NPMRC as .npmrc (checked with npm 10.9.2), and APFS also opens .pnpmfile.cjſ (long s) as
 * .pnpmfile.cjs, K (Kelvin sign) as k and ẞ or ß as ss. NFKC, then lower-, upper- and lower-casing merges every pair
 * of code points APFS merged in a probe of the whole BMP; the few it merges that a file system keeps apart only add
 * findings. Windows also drops trailing periods and spaces from a name (Microsoft, "File path formats on Windows
 * systems", Trim characters), so a file a commit names `package.json.` or `package-lock.json ` is package.json and
 * package-lock.json there: every "/"-separated segment loses its trailing periods and spaces too, unless it is made of
 * nothing else (`...` is a name on Windows). Stripping from every segment, not only where Windows does, only adds
 * matches.
 */
export declare const fold: (s: string) => string;
/**
 * Settings every git call here runs with. A blob missing from a partial clone (`--filter=blob:none`) would otherwise
 * be fetched from the promisor remote on demand, over the network and with the repository's own transport settings
 * (core.sshCommand runs a program the repository's .git/config names): no lazy fetch (GIT_NO_LAZY_FETCH, git 2.44),
 * and every transport refused (protocol.allow=never) for older git, so a missing blob is an error, never a fetch.
 * No prompt for credentials, and no fsmonitor program. The walker's git calls (src/walk.ts gitRunner) use it too.
 */
export declare const NO_FETCH: {
    args: string[];
    env: {
        GIT_NO_LAZY_FETCH: string;
    };
};
/**
 * The tree of commit `rev`, seen from `repo`, which may be a subdirectory of the repository: paths are
 * listed relative to it and read back with "./", which git resolves from the working directory, not the root.
 */
export declare function gitTree(repo: string, rev: string): Tree;
/** The top-level directory of the git repository containing `dir`. */
export declare function gitRoot(dir: string): string;
/**
 * The directory `skills --project` writes under: the top-level directory of the git repository containing `dir`, but
 * only when that directory holds `dir` (both compared as real paths). A repository's core.worktree, or GIT_WORK_TREE,
 * makes git name any directory as the top level, and the skill would then be written outside the project the command
 * runs in.
 */
export declare function projectRoot(dir: string): string;
/**
 * `dir:<path>` is a directory; anything else is a git revision of `repo`. Never guessed from what exists on
 * disk: a change that adds a directory named "HEAD" or "origin/main" must not replace the revision it names.
 */
export declare function resolveTree(arg: string, repo: string): Tree;
