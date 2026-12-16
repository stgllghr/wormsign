/**
 * pylock.toml reader (PEP 751, the "pylock.toml Specification" at packaging.python.org; lock-version 1.x).
 *
 * Returns one typed entry per [[packages]] table, in file order. Never throws; every reason the file cannot be read in
 * full is in `problems`, and a caller must treat a lock with problems as unverified, whatever `packages` holds.
 *
 * Strictness, beyond what the specification requires of an installer:
 * - an unknown key at the top level, in a package, in a source table or in a file entry is a problem (the
 *   specification lets a 1.x reader merely warn), so a field that changes what is installed cannot pass unread;
 * - a package names exactly one source: [packages.vcs], [packages.directory], [packages.archive], or sdist and/or
 *   wheels (the specification makes them mutually exclusive);
 * - every file entry (sdist, wheel, archive) needs a hashes table holding a sha256, or it "cannot be bound to an index
 *   file"; a package with no file entries at all is a problem unless its source is a local directory or VCS;
 * - a file entry gives a url or a path, not both: pip 26.2.1 and uv 0.12.21 install from the path when both are there
 *   (pip's _package_dist_url; uv's PylockTomlWheel, PylockTomlSdist and PylockTomlArchive), and pip 26.2.1's
 *   `pip lock` and uv 0.12.21's `uv export` each write only one;
 * - a package without `version` is a problem unless it is a directory or VCS source tree (which must not have one),
 *   since it can be neither bound nor checked against OSV.
 * `created-by` and each file's `upload-time` are recorded, never trusted. Comparing `index` and file URLs with the index
 * and checking local paths are the caller's.
 *
 * Each problem has a digest of the content it is about in `covers`, as in uvlock.ts: the [[packages]] table or file
 * entry it is about (toml.ts contentDigest), else the file's bytes (or the whole document's canonical form).
 */
import { type LockedFile } from "./filenames.js";
import { type TomlRead, type TomlTable } from "./toml.js";
export type PylockSource = {
    kind: "files";
    index?: string;
} | {
    kind: "archive";
    index?: string;
    subdirectory?: string;
} | {
    kind: "vcs";
    type: string;
    url?: string;
    path?: string;
    commitId?: string;
    subdirectory?: string;
} | {
    kind: "directory";
    path: string;
    editable: boolean;
    subdirectory?: string;
};
export interface PylockPackage {
    /** Position among the [[packages]] tables, from 0. */
    index: number;
    /** PEP 503-normalised. */
    name: string;
    /** Canonical PEP 440 version, when the lock gives one. */
    version?: string;
    marker?: string;
    source: PylockSource;
    sdist?: LockedFile;
    wheels: LockedFile[];
    archive?: LockedFile;
}
export interface Pylock {
    lockVersion?: string;
    createdBy?: string;
    requiresPython?: string;
    packages: PylockPackage[];
    problems: string[];
    /** For each problem, the sha256 of the content it is about (see the module comment); "" when nothing was read. */
    covers: string[];
}
/** pylock.toml and pylock.<name>.toml, per the specification's file name rule. */
export declare const isPylockName: (base: string) => boolean;
/** Reads a pylock.toml file. */
export declare function readPylock(path: string): Pylock;
/** A pylock.toml from readToml's or tomlOfBytes' reading of it. */
export declare function pylockOf(read: TomlRead): Pylock;
/**
 * Interprets a parsed pylock.toml document. `fileSha256` is the digest of the file's bytes, which a problem with the
 * whole document covers; without it, the document's canonical form.
 */
export declare function parsePylock(doc: TomlTable, fileSha256?: string): Pylock;
