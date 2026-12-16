import type { Pylock } from "./pylock.js";
import type { RequirementsUnit } from "./requirements.js";
import type { UvLock } from "./uvlock.js";
export type PyLockKind = "uv" | "script" | "pylock" | "requirements";
/**
 * Where a package comes from, as its lock says:
 * - registry: an index, `value` its URL as the lock wrote it ("" when the lock records none: a pylock package without
 *   `index`); a uv `registry` that is a local path (a find-links directory) is a registry whose value is that path;
 * - url, git, vcs: a direct URL, a git source (uv.lock) or a VCS source (pylock: `<type>+<url or path>[@<commit>]`);
 * - path: a uv.lock path archive (always a file: uv records directories as directory/editable/virtual);
 * - directory, editable, virtual: a local source tree (pylock directories are directory or editable);
 * - archive: a pylock [packages.archive], `value` its url or path;
 * - requirements: a requirements-file entry; `value` is "" (the install's index settings decide).
 */
export type PySourceKind = "registry" | "url" | "git" | "path" | "directory" | "editable" | "virtual" | "archive" | "vcs" | "requirements";
export interface PySource {
    kind: PySourceKind;
    value: string;
    subdirectory?: string;
}
export interface PyHash {
    /** As the lock names it (lowercase for every format soak reads). */
    alg: string;
    /** Lowercase hex. */
    digest: string;
}
/** What the lock wrote to find the file: a URL or a relative path, and the file name when one is known. */
export interface PyFileLocator {
    url?: string;
    path?: string;
    filename?: string;
}
export interface PyFile {
    locator: PyFileLocator;
    hashes: PyHash[];
    /** What the lock says the file is; absent for requirements entries, which only list hashes. */
    kind?: "sdist" | "wheel" | "archive";
}
export interface PyPackage {
    /** PEP 503-normalised. */
    name: string;
    /** Canonical PEP 440; absent when the lock gives none (a problem for anything but a local source tree). */
    version?: string;
    source: PySource;
    files: PyFile[];
    /** May the name go to the index and OSV? See the module comment. */
    sendable: boolean;
    /** Why the name may not be sent, when discovery knows; soak puts it in the finding. */
    unsent?: string;
    /** The index the lock records for the package (uv.lock `registry`, pylock `index`), as written. */
    lockIndex?: string;
    /** The file the entry is in, "/"-separated and relative to the root: the lock's, or a requirements include's. */
    file?: string;
    /** Its line, for requirements entries. */
    line?: number;
    /** A requirements entry from a file included with -c. */
    constraint?: boolean;
}
/**
 * A reader's reason that a lockfile could not be read in full, and the sha256 of the content it is about (the
 * [[package]] table, file entry, requirements line or whole file; "" when nothing was read). soak keys the finding on
 * both, so a baseline entry for a problem approves that content only.
 */
export interface ReaderProblem {
    text: string;
    covers: string;
    /** How to fix it, when `text` ends with "; <fix>" (requirements files): left out of the finding's key. */
    fix?: string;
    /** For a requirements file, what the lock rule refused (RequirementsUnit.lockRule). */
    lockRule?: "line" | "file";
    /** Why no baseline entry may approve it (RequirementsUnit.unapprovable); absent when one may. */
    unapprovable?: string;
}
/** A reader's problems and their covers (parallel lists, as the readers keep them) as ReaderProblems. */
export declare const readerProblems: (r: {
    problems: string[];
    covers: string[];
    fixes?: string[];
}) => ReaderProblem[];
export interface PyLock {
    kind: PyLockKind;
    /** "/"-separated, relative to the root. */
    file: string;
    packages: PyPackage[];
    /** Every reason the file could not be read in full; soak reports each one (WS-SK-002). */
    problems: ReaderProblem[];
}
export interface MapOptions {
    /** The configured index (--pypi-index), to decide `sendable`. */
    pypiIndex: string;
    /** Local archives' names may be sent to the index (--pypi-index was given explicitly); see the module comment. */
    sendLocalArchives?: boolean;
}
/** A uv.lock, or a PEP 723 script lock (`kind: "script"`), read by readUvLock. */
export declare function fromUvLock(file: string, lock: UvLock, opts: MapOptions & {
    kind?: "uv" | "script";
}): PyLock;
/** The install-settings verdict discovery gives for entries that record no index: may their names be sent, and why not. */
export interface SendOptions {
    sendable?: boolean;
    unsent?: string;
}
/**
 * A pylock.toml, read by readPylock. A package without `index` (every `pip lock` and PDM export) is sendable only when
 * opts.sendable is true (discovery confirmed the install's index settings) and every file URL it gives is on the
 * index's file origin; otherwise `unsent` says why. A file given by path makes it a local archive (see MapOptions).
 */
export declare function fromPylock(file: string, lock: Pylock, opts: MapOptions & SendOptions): PyLock;
/**
 * A requirements unit (a file and its -r/-c includes), read by readRequirements. Each entry becomes one package whose
 * files are its hashes, one file per digest: a requirements file pins hashes, not files. `sendable` is false unless
 * the caller has confirmed the install's index settings (opts.sendable).
 */
export declare function fromRequirements(unit: RequirementsUnit, opts?: SendOptions): PyLock;
/** The lockfile's directory, "/"-separated and relative to the root ("" for the root itself), as paths.ts takes it. */
export declare function lockDir(file: string): string;
/** The sha256 a file is bound by, if the lock gives one. */
export declare function sha256Of(f: PyFile): string | undefined;
/** A file as messages name it: its file name, else its path or URL, else its first hash. */
export declare function fileLabel(f: PyFile): string;
