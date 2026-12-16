/**
 * uv.lock reader, also used for PEP 723 script locks (`<script>.lock`, the same format).
 *
 * Returns one typed entry per [[package]] table, in file order: a forking resolution locks one name at several
 * versions (or from several sources), and every entry is kept. Never throws; every reason the file cannot be read in
 * full is in `problems`, and a caller must treat a lock with problems as unverified, whatever `packages` holds.
 *
 * The format is uv's (crates/uv-lock/src/lock/mod.rs at uv 0.12.21 and 0.12.23: LockWire, PackageWire, SourceWire,
 * SourceDist, WheelWire). uv ignores keys it does not know; this reader does not: an unknown key at the top level, in
 * a package, in its source or in a file entry is a problem, so a field that changes what is installed cannot pass
 * unread. Version 1 only; `revision` must be one this reader knows (REVISIONS).
 *
 * Binding: every sdist and wheel must carry a sha256 hash ("cannot be bound to an index file" otherwise), and a
 * package whose source should have files (registry, registry path, URL, path archive) must list at least one. A file
 * entry names at most one of url, path and filename: uv uses the first of them in that order (WheelWire's TryFrom,
 * SourceDist's deserializer) and ignores the rest, so with two the name read here could be another file's.
 * Comparing a registry URL with the index and checking local paths are the caller's (src/python/paths.ts).
 *
 * Each problem has a digest of the content it is about in `covers` (the same index): the canonical form of the
 * [[package]] table or file entry (toml.ts contentDigest) for a problem with one, else the file's bytes (or, for a
 * document parsed elsewhere, the whole document's canonical form). A baseline entry for a problem then approves that
 * content only: another url, hash or package in its place is a new finding.
 */
import { type LockedFile } from "./filenames.js";
import { type TomlRead, type TomlTable } from "./toml.js";
/**
 * Lockfile revisions this reader knows. uv 0.12.23's source lists them (crates/uv-lock/src/lock/mod.rs, "Version 1
 * revisions"): 0 the original format (a missing `revision` reads as 0), 1 provides-extras, 2 upload times, 3
 * package-specific exclude-newer, 4 locks that omit package metadata, 5 default groups. uv 0.10.9 and 0.12.21 wrote
 * revision 3 for every fixture in test/fixtures/python/locks (scripts/gen-py-fixtures.sh); uv 0.12.23 wrote 5 in the
 * PyPI research run of 2026-10-08. A later revision is a problem until it has been looked at.
 */
export declare const REVISIONS: readonly number[];
export type UvSource = {
    kind: "registry";
    url: string;
} | {
    kind: "registry-path";
    path: string;
} | {
    kind: "git";
    url: string;
} | {
    kind: "url";
    url: string;
    subdirectory?: string;
} | {
    kind: "path";
    path: string;
} | {
    kind: "directory" | "editable" | "virtual";
    path: string;
};
export interface UvPackage {
    /** Position among the [[package]] tables, from 0. */
    index: number;
    /** PEP 503-normalised. */
    name: string;
    /** Canonical PEP 440 version; absent only for a local source tree (directory, editable, virtual). */
    version?: string;
    source: UvSource;
    sdist?: LockedFile;
    wheels: LockedFile[];
    resolutionMarkers: string[];
}
export interface UvLock {
    version?: number;
    revision?: number;
    requiresPython?: string;
    packages: UvPackage[];
    /** [manifest].members: the workspace members, normalised. */
    members: string[];
    /** [options] as written (exclude-newer, exclude-newer-span, ...), for callers that report them. */
    options: TomlTable;
    problems: string[];
    /** For each problem, the sha256 of the content it is about (see the module comment); "" when nothing was read. */
    covers: string[];
}
/** Reads a uv.lock (or script lock) file. */
export declare function readUvLock(path: string): UvLock;
/** A uv.lock (or script lock) from readToml's or tomlOfBytes' reading of it. */
export declare function uvLockOf(read: TomlRead): UvLock;
/**
 * Interprets a parsed uv.lock document. `fileSha256` is the digest of the file's bytes, which a problem with the whole
 * document covers; without it, the document's canonical form.
 */
export declare function parseUvLock(doc: TomlTable, fileSha256?: string): UvLock;
