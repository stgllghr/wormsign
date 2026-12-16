/**
 * Install settings (docs/soak.md, "Requirements files": install settings and the pip config probe): what could make an install of a requirements file or a pylock.toml use another index or skip
 * hash checks, where soak can see it.
 *
 * Requirements files record no index, and neither does a pylock package without `index` (every `pip lock` output), so
 * before any such entry's name is sent to the index or OSV, discovery collects every setting that could point the
 * install elsewhere, and fails closed (WS-SK-002 "an install may use another index: <where>", nothing sent) if any of
 * them names something other than --pypi-index or cannot be read. This is a deliberately over-inclusive collection of
 * keys, not a model of pip's or uv's precedence: any non-default value anywhere fails closed.
 *
 * Index settings ("index" hits):
 * - environment: every PIP_* variable pip reads as index-url, extra-index-url, find-links or no-index (pip lower-cases
 *   the name after PIP_ and reads "_" as "-", so PIP_Index_Url counts), and UV_INDEX_URL, UV_EXTRA_INDEX_URL,
 *   UV_INDEX, UV_DEFAULT_INDEX, UV_FIND_LINKS, UV_NO_INDEX;
 * - pip's configuration, through the probe (`python3 -m pip config list`, every section; the :env: lines are the
 *   environment, read above) and, when PIP_CONFIG_FILE names a file, that file read directly too, so a probe that
 *   cannot run does not hide it. A relative PIP_CONFIG_FILE or UV_CONFIG_FILE is a hit itself: it names a file
 *   relative to the install's working directory, which soak cannot know;
 * - uv configuration: `index-url`, `extra-index-url`, `find-links`, `no-index`, `default-index` and `[[index]]`, at the
 *   top level and under `[pip]`, in every uv.toml and every pyproject.toml `[tool.uv]` from the lock's directory up to
 *   the root, and in the directories above the root (they apply to every lock), in the user's and the system's
 *   uv.toml, and in the file UV_CONFIG_FILE names;
 * - any pip.conf or pip.ini in the tree: pip reads one when PIP_CONFIG_FILE or a virtual environment's site
 *   configuration points at it, so its presence alone fails closed.
 * File names in the tree are matched folded (src/tree.ts fold, as manifest.ts matches them): uv on a case-insensitive
 * file system (APFS, NTFS) reads UV.toml as its uv.toml and PyProject.toml as its pyproject.toml.
 * A value equal to --pypi-index (src/python/index.ts normalizeIndexUrl) is not a hit; `no-index = false` is not one.
 *
 * Hash settings ("hash" hits, WS-SK-002 "an install may skip hash checks: <where>"): `verify-hashes` or
 * `require-hashes` set to false (or to anything but a boolean), and `no-verify-hashes` set, in the same uv files and
 * tables; and UV_NO_VERIFY_HASHES set to anything but a false value, UV_VERIFY_HASHES or UV_REQUIRE_HASHES set to a
 * false value. pip has no setting that turns hash checking off for a file holding --require-hashes (pip 26.2.1 refuses
 * --no-require-hashes beside it).
 *
 * Unreadable means fail closed: a uv or pip file that exists but cannot be read or parsed is an index hit ("could not
 * be read"). The probe is different: when pip's configuration cannot be read (python3 missing, a non-zero exit, a
 * timeout, output this does not understand), that is never "no index": discovery makes the entries unsendable unless
 * --pypi-index was given explicitly, and says so in a note. A setting soak can see always fails closed.
 *
 * Build-forcing configuration (WS-SK-005, medium, keyed on the file, key and value): `no-binary`, `no-binary-package`,
 * `no-build-isolation`, `no-build-isolation-package`, `extra-build-dependencies`, `extra-build-variables`,
 * `config-settings` and `config-settings-package`, at the top level or under [pip], in a uv.toml, a pyproject.toml
 * [tool.uv] or a PEP 723 script block's [tool.uv] in the tree, when set to anything but false or empty. Each makes an install build packages from source (or
 * build them in the install's own environment), and build requirements are never locked. Settings outside the tree
 * (environment, user and system files) are not reported as WS-SK-005: there is no file in the review to point at.
 *
 * Messages show URLs without user name or password (src/python/index.ts displayUrl): an index URL often carries a token.
 */
import { spawnSync } from "node:child_process";
import { type Finding } from "../types.js";
import { type TomlRead, type TomlTable } from "./toml.js";
/**
 * Runs `python3 -m pip <args>`: its exit code and standard output; "unavailable" when python3 could not be run; or
 * why it was not run (a python3 inside the scanned tree: src/exec.ts).
 */
export type PipConfigProbe = (args: string[]) => {
    code: number | null;
    stdout: string;
} | "unavailable" | {
    notRun: string;
};
export interface SettingHit {
    kind: "index" | "hash";
    /** Where it is set: "environment variable PIP_INDEX_URL", "ci/uv.toml [pip] extra-index-url", ... */
    where: string;
    /** What it says, credentials removed. */
    detail: string;
    /** The file in the tree that sets it ("/"-separated, relative to the root), when it is one. */
    file?: string;
    /** The directory (relative to the root) whose locks it governs, itself and below; undefined: every lock. */
    scope?: string;
}
export interface InstallSettings {
    /** Hits that govern every lock. */
    global: SettingHit[];
    /** Why pip's configuration could not be read, when the probe ran and could not read it. */
    pipNotRead?: string;
    /** The hits that govern a lock in `dir` (relative to the root, "." for the root). */
    forDir(dir: string): SettingHit[];
}
/** What collectInstallSettings needs to know about the tree. */
export interface SettingsTree {
    /** Absolute path of the root. */
    root: string;
    /** Every walked path's type (relative to the root): which uv.toml, pyproject.toml, pip.conf and pip.ini exist. */
    types: ReadonlyMap<string, "file" | "dir" | "symlink" | "other">;
    /** A tree file read as TOML (discovery's cache, so each pyproject.toml is parsed once). */
    toml(rel: string): TomlRead;
}
export interface SettingsOptions {
    /** --pypi-index. */
    pypiIndex: string;
    env: Record<string, string | undefined>;
    /** Run the pip probe (v4: only on a run that is about to send requirements or pylock-without-index names). */
    probe: boolean;
    /** The probe; absent: pip's configuration is not read ("unavailable"). */
    pipConfig?: PipConfigProbe;
    /** uv.toml files outside the tree to read (default: the user's and the system's, from env; see userSystemUvToml). */
    uvConfigFiles?: string[];
    /** Read uv.toml and pyproject.toml in the directories above the root (default true). */
    ancestors?: boolean;
}
/** The hits in one uv configuration table (a uv.toml, a pyproject.toml's [tool.uv], or the file UV_CONFIG_FILE names). */
export declare function uvTableHits(table: TomlTable, where: string, pypiIndex: string, base: Omit<SettingHit, "kind" | "where" | "detail">): SettingHit[];
/** pip's RawConfigParser, over-inclusively: [section], `key = value` or `key: value`, indented continuation lines. */
export declare function iniValues(text: string): {
    section: string;
    key: string;
    value: string;
}[];
/** Python's repr of a str, read back: '...' or "...", with the escapes repr writes. undefined when it is not one. */
export declare function unrepr(s: string): string | undefined;
/** `python3 -m pip config list` output: section, key and value of each line, or undefined when a line is not one. */
export declare function parsePipConfigList(stdout: string): {
    section: string;
    key: string;
    value: string;
}[] | undefined;
/** The user's and the system's uv.toml, where uv 0.10 and 0.12 look for them. */
export declare function userSystemUvToml(env: Record<string, string | undefined>): string[];
/** The probe's time limit (v4: 15 s); after it, python3 is killed with SIGKILL. */
export declare const PROBE_TIMEOUT_MS = 15000;
/** The most standard output the probe reads; more is "did not finish". */
export declare const MAX_PROBE_OUTPUT: number;
/** The interpreter variables v4 removes before the probe runs (plus PYTHONSAFEPATH set, so no directory joins sys.path). */
export declare const PROBE_DROPPED_ENV: string[];
/**
 * The real probe for main.ts: `python3 -m pip <args>` run the way soak runs `npm --version` (installedVersion): from
 * the filesystem root, never the scanned tree or a temporary directory (python3 -m puts its working directory first
 * on sys.path, so a pip/__main__.py there would run instead of pip), with PYTHONPATH, PYTHONSTARTUP, PYTHONHOME and
 * PYTHONUSERBASE removed from the environment, PIP_CONFIG_FILE kept (it decides what pip reads), a 15 s timeout and at
 * most 1 MiB of output. python3 is found on PATH by src/exec.ts and run by its absolute path; one inside `root` (the
 * scanned tree) is not run at all ({ notRun }). "unavailable" when python3 cannot be found or started. `spawn` is
 * spawnSync (tests pass a recorder).
 */
export declare function pipConfigProbe(env: Record<string, string | undefined>, spawn?: typeof spawnSync, root?: string): PipConfigProbe;
/** Collects every install setting soak can see (see the module comment). Never throws. */
export declare function collectInstallSettings(tree: SettingsTree, opts: SettingsOptions): InstallSettings;
/**
 * WS-SK-005 for build-forcing keys in a uv.toml, a pyproject.toml's [tool.uv] or a PEP 723 script block's [tool.uv]
 * (uv reads the same settings there for `uv run --script`). `source` defaults to the file's (folded) name: uv.toml,
 * else pyproject.toml; a script's block (`doc` is its metadata) is "script".
 */
export declare function buildConfigFindings(rel: string, doc: TomlTable, source?: "uv.toml" | "pyproject.toml" | "script"): Finding[];
