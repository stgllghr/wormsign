import type { ParsedLockfile } from "./lockfile/index.js";
import type { Finding } from "./types.js";
export declare const UNSUPPORTED_LOCKFILES: string[];
/** Keyed on the reason too, so a baseline entry for one problem with a file does not hide a different one. */
export declare function lockfileProblem(file: string, why: string): Finding;
/**
 * Does this package.json text declare dependencies that an install would fetch? undefined when it is
 * not a JSON object, so the caller reports it instead of reading "no dependencies". npm 7+ installs
 * the root project's peerDependencies (verified npm 10.9.2: they are locked with "peer": true).
 */
export declare function declaresDependencies(packageJson: string): boolean | undefined;
export type EntryType = "file" | "dir" | "symlink" | "other";
export interface WalkEntry {
    /** The directory, "/"-separated and relative to the root: "." for the root (lockfilesIn's form). */
    dir: string;
    name: string;
    /** posix.join(dir, name): "x" at the root, never "./x". */
    rel: string;
    /** What readdir says the entry is, never following a symlink. */
    type: EntryType;
    /** The virtual environment this entry is in, when one is walked without its site-packages (no work tree, untracked root, git failing). */
    venv?: string;
}
/** The walk in order: each entry, and the walker's own findings where lockfilesIn reported them. */
export type WalkEvent = {
    entry: WalkEntry;
} | {
    finding: Finding;
};
/**
 * The git rule's inputs: the tracked files, or why there are none. "untracked-root": the root is in a work tree, but git
 * tracks no file at or under it (a tarball extracted into an ignored or untracked directory of another repository), so
 * git reviewed nothing here; it is treated as no work tree.
 */
export type GitState = {
    kind: "tracked";
    tracked: ReadonlySet<string>;
} | {
    kind: "no-work-tree";
} | {
    kind: "untracked-root";
} | {
    kind: "git-error";
    error: string;
};
/** Runs git with `args` from the root. */
export type GitRun = (args: string[]) => {
    status: number | null;
    stdout: string;
    stderr: string;
    error?: NodeJS.ErrnoException;
};
/**
 * One walk of the tree, shared by npm and Python discovery. Its findings are pushed only by npmLockfiles, which every
 * run calls exactly once (Python-only runs too); its notes are reported once, before discovery's own
 * (`[...walk.notes, ...discovery.notes]`), on every run. git() runs git: a caller asks for it only when it needs the
 * tracked set (gitForPython when there are Python locks), so a tree without venvs never runs git.
 */
export interface TreeWalk {
    /** Absolute path of the root. */
    root: string;
    events: WalkEvent[];
    /** The entries of `events`, in order. */
    entries: WalkEntry[];
    /** The walker's own findings of `events`, in order. npmLockfiles pushes them; nothing else must, or they repeat. */
    findings: Finding[];
    /** What the walk skipped or could not decide, for the report. */
    notes: string[];
    /** Venv shapes skipped whole (untracked), and those walked without their site-packages (no work tree, untracked root, git failing). */
    venvs: {
        skipped: string[];
        partial: string[];
    };
    /** The git rule for this root, run once on first use. */
    git(): GitState;
    /**
     * With a tracked set: the untracked paths git ignores (`git ls-files -z --others --ignored --exclude-standard
     * --directory`; a directory with a trailing "/"), run once on first use. undefined without a tracked set or when git
     * fails, which makes the local-source walk (src/python/paths.ts) skip nothing.
     */
    gitIgnored(): ReadonlySet<string> | undefined;
}
export interface WalkTreeOptions {
    /** The environment git runs with (main.ts passes io.env); PATH finds git. Default: process.env. */
    env?: Record<string, string | undefined>;
    /** Runs git (tests); default: git from the root, as described above. */
    git?: GitRun;
}
/** A name any consumer of the walk reads, by folded name: reported when it sits in a site-packages subtree that is not walked. */
export declare function isWatchedName(name: string, rel: string): boolean;
/**
 * git from `root`, as described in the module comment. git is found on PATH by src/exec.ts and run by its absolute
 * path; a git inside the scanned tree is never run (a git-error: the caller fails closed), and none on PATH is ENOENT.
 */
export declare function gitRunner(root: string, env?: Record<string, string | undefined>): GitRun;
/**
 * The git rule: the tracked set when the root is in a work tree and `git ls-files` succeeded; no work tree;
 * or git failing (a dubious-ownership refusal, a broken repository, git missing beside a .git), which callers treat as
 * a failure, never as "nothing tracked" or "no work tree".
 */
export declare function gitStateOf(root: string, run: GitRun): GitState;
/** The site-packages directories of a venv shape at `dir` (relative to the root), or undefined when it is not one. */
export declare function venvShape(root: string, dir: string): string[] | undefined;
/**
 * Walks `root` (see the module comment). Throws UsageError only when the root is not a directory, as lockfilesIn did;
 * everything else that keeps a part of the tree from being read is a finding.
 */
export declare function walkTree(root: string, opts?: WalkTreeOptions): TreeWalk;
/**
 * npm's half of discovery over a walk: main.ts's lockfilesIn, unchanged in what it reads, reports and returns, and in
 * what order. It pushes the walker's own findings too, each where lockfilesIn reported it, so a caller pushes them
 * through this and nothing else.
 *
 * Lockfiles under root. Anything that keeps a lockfile from being read becomes a high finding, not a note, and so does
 * a package.json that declares dependencies with no lockfile in its directory or a parent. Workspace membership is not
 * parsed: any lockfile above a package.json counts as covering it, so a standalone nested project under a locked root
 * is not reported. Symlinks are reported, never followed, which keeps reads inside root.
 */
export declare function npmLockfiles(root: string, walk: TreeWalk, findings: Finding[]): ParsedLockfile[];
/**
 * ConfigOptions.npmInputs (src/soak-config.ts TreeInputs): the walk holds an npm, pnpm, Yarn or bun input, a lockfile (read or
 * not, a symlink included), a package.json or a bunfig.toml, by folded name as npmLockfiles reads them.
 */
export declare function hasNpmInputs(walk: TreeWalk): boolean;
/** The old lockfilesIn over a fresh walk (main.ts makes one walk per run and shares it with Python discovery). */
export declare function lockfilesIn(root: string, findings: Finding[], opts?: WalkTreeOptions): ParsedLockfile[];
