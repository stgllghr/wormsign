import type { Finding } from "../types.js";
import { type BuildReader } from "./build.js";
import { type PyLock } from "./model.js";
import type { TreeEntry } from "../tree.js";
/** The base revision as main.ts gives it: root-relative paths. */
export interface BaseRevision {
    read(rel: string): string | undefined;
    list(): string[];
    /** A regular file under exactly that path, no symlink on the way (src/tree.ts Tree.regularFile). */
    regularFile(rel: string): boolean;
    /** What the base holds under exactly that path, bytes never decoded (src/tree.ts Tree.entry). */
    entry(rel: string): TreeEntry | undefined;
    /** The base revision's git attributes for these paths (src/tree.ts Tree.attributes); base-entries.ts asks. */
    attributes?(paths: string[], names: string[]): Map<string, Map<string, string>>;
    /** The base revision's blobs at these paths, in one read (src/tree.ts Tree.blobs); base-entries.ts asks. */
    blobs?(paths: string[], maxTotal: number): Map<string, Buffer>;
}
/** What the head read: its locks (to find the files a requirements unit read) and the index they were mapped for. */
export interface HeadLocks {
    locks: PyLock[];
    pypiIndex: string;
}
/** The findings with every WS-SK-005 the base does not give raised to high (see the module comment). */
export declare function raiseNewBuilds(findings: Finding[], base: BaseRevision, label: string, head: HeadLocks): Finding[];
/**
 * Did the base's own soak read `file` as a lock? By the names discovery reads without any other file's help: uv.lock and
 * pylock.toml as regular files; a requirements file by name (src/python/manifest.ts) that pip and uv do not both refuse;
 * a script lock `<script>.lock` only beside a regular file holding a `# /// script` block. A file discovery reaches
 * only through an include or by its content counts as not read: noisier, never quieter.
 */
export declare function baseReadsLock(base: BaseRevision, file: string): boolean;
/**
 * The base's directory `dir` as a BuildReader (src/python/build.ts): Tree.entry of each path, exact names only. A
 * symlink on the way is a problem, as on disk; an absent path is missing. diff reads both of its git revisions with it
 * (src/diff.ts pythonBuildFindings).
 */
export declare function gitBuildReader(base: Pick<BaseRevision, "entry">, dir: string): BuildReader;
