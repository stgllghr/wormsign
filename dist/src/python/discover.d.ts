import { type Finding } from "../types.js";
import { type TreeWalk } from "../walk.js";
import { type PipConfigProbe } from "./indexes.js";
import { type GitTracking } from "./local.js";
import { type PyLock } from "./model.js";
export interface DiscoverOptions {
    /** --pypi-index (default https://pypi.org/simple/). */
    pypiIndex: string;
    /** --pypi-index was given explicitly: waives only "pip config not read". */
    pypiIndexExplicit?: boolean;
    /** The process environment (main.ts: io.env), for install settings and git. */
    env?: Record<string, string | undefined>;
    /** The pip config probe (main.ts: pipConfigProbe(io.env)); absent: pip's configuration is never read. */
    pipConfig?: PipConfigProbe;
    /** --config-only: no install settings are collected and nothing is probed. */
    configOnly?: boolean;
    /** The walk to read (main.ts shares one with npm); default a new walkTree(root). */
    walk?: TreeWalk;
    /** Passed to collectInstallSettings (tests). */
    uvConfigFiles?: string[];
    /** Passed to collectInstallSettings (tests); default true. */
    ancestors?: boolean;
    /** The most requirements entries all units may hold together (default MAX_REQUIREMENT_ENTRIES; tests pass less). */
    maxRequirementEntries?: number;
    /** The baseline's ignorePaths: Python inputs under them are not read (see the module comment). */
    ignore?: string[];
    /** Called with each path the content pass opens (tests count them). */
    onRead?: (rel: string) => void;
}
/**
 * What discovery returns. The wiring main.ts must do around it (and does, in soak), which nothing here can enforce:
 * (a) notes: the walk's own notes are not in `notes`; report `[...walk.notes, ...discovery.notes]`, once, on every run
 *     (npm-only runs too: the walk's notes are about the whole tree);
 * (b) the walker's findings (symlinked directories, unlistable directories, names in skipped site-packages) are not in
 *     `findings`: they are pushed by npmLockfiles(root, walk, findings), which every run must call exactly once,
 *     Python-only runs included;
 * (c) gitForPython(walk, locks) runs git: call it only when `locks` is non-empty, so a tree without venvs or Python
 *     locks never runs git (the npm byte-identical guarantee);
 * (d) `findings` holds WS-SK-005, which src/rules.ts registers;
 * (e) pypiIndexExplicit is true only when --pypi-index was given (it also lets local archives' names be sent);
 * (f) pipConfig is pipConfigProbe(io.env): absent means pip's configuration is never read, which keeps every
 *     requirements entry and pylock package without an index from being sent;
 * (g) PR mode (--base): an entry in `locks` the base's own soak read identically is not checked again
 *     (src/python/base-entries.ts, which reads the base with pythonBaseLocks and counts a file only when the base's
 *     soak read it as a lock: the base's text at the same path is not enough, since a pin could land first in a file
 *     the base never read as one); pythonBaseIdentities serves base-builds.ts. `findings` are file-level and reported
 *     on every run, PR mode or not.
 */
export interface PythonDiscovery {
    /** Every lock read, for checkPythonLocks. */
    locks: PyLock[];
    /** Discovery's findings (not the walker's own, which npmLockfiles reports). */
    findings: Finding[];
    notes: string[];
    /** The tree has Python locks, scripts with metadata, requirements files or manifests (ConfigOptions.pythonInputs). */
    pythonInputs: boolean;
}
/**
 * The most requirements entries discovery holds across all units (about 2 KB each once mapped): 250,000 keeps a tree of
 * many small files that each include one large file far from the heap limit.
 */
export declare const MAX_REQUIREMENT_ENTRIES = 250000;
/** The git rule and ignored paths for checkPythonLocks, from the walk: ignored paths only when a lock has a local source tree. */
export declare function gitForPython(walk: TreeWalk, locks: PyLock[]): {
    git: GitTracking;
    gitError?: string;
    gitIgnored?: ReadonlySet<string>;
};
/** Finds and reads every Python input under `root` (see the module comment). Never throws. */
export declare function discoverPython(root: string, opts: DiscoverOptions): PythonDiscovery;
/** Why a file named like a requirements file that wormsign cannot read as one is WS-SK-002 (refusedByPipAndUv). */
export declare const UNREAD_BY_NAME = "it is named like a pip requirements file, but wormsign cannot read it as one, so none of its packages were checked. pip and uv do not read such files alike (uv installs from some lines pip refuses), so check that neither installs from it before you approve it with a baseline entry (it holds for these exact bytes; any edit reports it again) or an ignorePaths entry for its directory; if something does, make it a hash lock (`uv pip compile --generate-hashes`)";
/** The same for a file found by its content: a --hash option or a --require-hashes line. */
export declare const UNREAD_BY_CONTENT = "it is written like a pip requirements file (it holds a --hash option or a --require-hashes line), but wormsign cannot read it as one, so none of its packages were checked. pip and uv do not read such files alike (uv installs from some lines pip refuses), so check that neither `pip install -r` nor `uv pip install -r` installs from it before you approve it with a baseline entry (it holds for these exact bytes; any edit reports it again) or an ignorePaths entry for its directory";
/**
 * PR mode (--base): the base revision's copy of each head lock, read from the same file by the same reader and mapped
 * by the same mapper (src/python/base-builds.ts asks it whether a WS-SK-005 build or sdist-only package was already
 * there, and src/python/base-entries.ts reads the base's requirements units with it). `read(rel)` is the base tree's text of a root-relative path (main.ts: `(rel) => baseTree.read(\`./${rel}\`)`),
 * undefined when the base has no such file; `bytes(rel)` its bytes as stored (main.ts: Tree.entry), from which a
 * requirements file is read with its includes by the same reader (requirements.ts), in memory, limited to the files the
 * head's unit read entries from. Nothing of the base is written to disk.
 * Whatever the base lacks or cannot read contributes nothing. This says what the base's text at those paths holds,
 * not that the base's own soak read that text as a lock: base-builds.ts and base-entries.ts check that separately. The base's
 * requirements units are bounded as discovery bounds the head's (maxRequirementEntries, default
 * MAX_REQUIREMENT_ENTRIES): past the bound nothing more is read from the base. Never throws.
 */
export declare function pythonBaseLocks(read: (rel: string) => string | undefined, head: PyLock[], opts: {
    pypiIndex: string;
    maxRequirementEntries?: number;
    bytes?: (rel: string) => Uint8Array | undefined;
}): PyLock[];
/**
 * The identity of every package in pythonBaseLocks, as `<file>\0<pythonIdentity>`, where the file is the one the entry
 * is in (a requirements entry's own file, else the lock's): an identity counts only in the file that held it.
 */
export declare function pythonBaseIdentities(read: (rel: string) => string | undefined, head: PyLock[], opts: {
    pypiIndex: string;
    maxRequirementEntries?: number;
    bytes?: (rel: string) => Uint8Array | undefined;
}): Set<string>;
