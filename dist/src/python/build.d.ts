import { type Finding } from "../types.js";
import type { PyLockKind } from "./model.js";
import { type TomlTable } from "./toml.js";
/** What PEP 517/518 frontends (pip, uv, build) use when a project has no [build-system]. */
export declare const DEFAULT_REQUIRES: string[];
export declare const DEFAULT_BACKEND = "setuptools.build_meta:__legacy__";
/**
 * Most hook files one project's build configuration may name (hookPaths, told apart by their path without "." and
 * empty names, so `hooks/./h.py` is `hooks/h.py`). Past it the build counts as unreadable, its hook files unread: the
 * time a build takes to read is bounded by the project's files, not by how many ways a short pyproject.toml names them.
 */
export declare const MAX_HOOK_FILES = 64;
/** Most backend-path entries one project may list (told apart without "." and empty names); past it, as MAX_HOOK_FILES. */
export declare const MAX_BACKEND_PATHS = 16;
/** The largest build file read (pyproject.toml, setup.cfg, a hook, a backend-path file): more is a problem. */
export declare const MAX_BUILD_FILE_BYTES: number;
/** The version tag of the build digest: a change to what it covers changes the tag, so no old key matches a new one. */
export declare const BUILD_DIGEST_VERSION = "wormsign-pypi-build-4";
/**
 * [project] keys that are metadata only: copied into the built distribution's metadata, never read for the build's
 * requirements by any backend or frontend. A version bump or a new description keeps the key.
 */
export declare const PROJECT_METADATA_KEYS: ReadonlySet<string>;
/**
 * [tool.<name>] tables that only a linter, formatter, type checker, spell checker or test runner reads; no PEP 517
 * build backend or frontend (pip, uv, build) reads them, so editing one cannot change a build or its requirements:
 * ruff (linter and formatter), black (formatter), isort (import sorter), mypy and pyright (type checkers), pytest
 * (test runner, [tool.pytest.ini_options]), coverage (coverage.py, measured test coverage), pylint (linter), flake8
 * (linter; read through the flake8-pyproject plugin), codespell (spell checker). Any other tool table counts.
 */
export declare const NON_BUILD_TOOLS: ReadonlySet<string>;
/**
 * Build backends whose build requirements (get_requires_for_build_*) never come from [project] or
 * [dependency-groups]: setuptools (setup_requires comes from setup.cfg and setup.py, both digested whole), flit_core,
 * pdm-backend, poetry-core, maturin, scikit-build-core, meson-python, uv_build, and hatchling, which returns its
 * builders' and hooks' dependencies (under [tool.hatch], digested) and the project's own dependencies or features only
 * when `require-runtime-dependencies` or `require-runtime-features` is set (hatchProjectFree). Named exactly as
 * build-backend names them, and only when backend-path is empty: an in-tree module on backend-path could take the
 * name. For any other backend, or none named, [project] and [dependency-groups] count (but PROJECT_METADATA_KEYS).
 */
export declare const PROJECT_FREE_BACKENDS: ReadonlySet<string>;
/** hatchling keys that make get_requires_for_build_* return [project] dependencies or optional dependencies. */
export declare const HATCH_RUNTIME_KEYS: readonly string[];
/**
 * Files a backend runs or loads as a build hook by default, digested whole when present: setup.py (setuptools),
 * hatch_build.py (hatchling's custom hook), pdm_build.py (pdm-backend's), build.py (poetry-core's build script). Other
 * top-level .py files are the project's own code (a flat module, noxfile.py, conftest.py) and do not decide the build,
 * unless a hook setting names them (hookPaths).
 */
export declare const DEFAULT_BUILD_FILES: readonly string[];
/** Build configuration beside pyproject.toml, digested whole: setuptools' setup.cfg, uv's uv.toml, hatchling's hatch.toml. */
export declare const BUILD_CONFIG_FILES: readonly string[];
export interface LocalBuild {
    /** build-system.requires, or the default when there is no [build-system]; undefined when pyproject.toml cannot be read. */
    requires?: string[];
    backend?: string;
    /** No [build-system] table (or no pyproject.toml): the default setuptools backend builds it. */
    defaultBackend: boolean;
    /**
     * sha256 over the build files (BUILD_DIGEST_VERSION), not what a hook or setup.py reads or imports when it runs, nor
     * a hook outside the project's directory (recorded by its path): pyproject.toml as parsed, without the keys listed as
     * not deciding it (buildRelevant), or its bytes when it cannot be parsed (and a symlinked one by its link);
     * BUILD_CONFIG_FILES (setup.cfg, uv.toml, hatch.toml) and DEFAULT_BUILD_FILES (setup.py, hatch_build.py,
     * pdm_build.py, build.py) whole, symlinks by their link text (projectFile); the files a hatch, PDM or Poetry hook
     * setting names (hookPaths); the backend-path files; and for a uv.lock's build, the workspace root's [tool.uv] and
     * uv.toml.
     */
    digest: string;
    /**
     * What the digest covers, input by input, as [name, value] (src/diff.ts names the inputs that changed between two
     * revisions): "pyproject.toml" (as parsed, [build-system] included), each of BUILD_CONFIG_FILES and
     * DEFAULT_BUILD_FILES, each hook path a setting names (with the .py files beside it), "backend-path" and, for a
     * uv.lock's build, "the workspace root's [tool.uv] and uv.toml". The digest is computed from the same values.
     */
    inputs: [string, string][];
    /** Why pyproject.toml could not be read, when it could not. */
    problem?: string;
    /** Some entry could not be read (over a cap, a name another entry folds like, ...): a base build with one is new. */
    unreadable: boolean;
    /** The caps this build is past, each a phrase naming the cap ("it names more than 64 hook files"); each makes it unreadable. */
    limits: string[];
}
/**
 * hatch.toml beside pyproject.toml, which hatchling reads as it reads [tool.hatch]: absent (undefined), its table, or
 * "unreadable" (not TOML, a symlink, not UTF-8), which counts as holding anything.
 */
export type HatchToml = TomlTable | "unreadable" | undefined;
/**
 * The hatchling backend reads no [project] dependency for the build: no HATCH_RUNTIME_KEYS key under [tool.hatch] or
 * anywhere in hatch.toml (and hatch.toml, if present, can be read).
 */
export declare function hatchProjectFree(doc: TomlTable, hatch?: HatchToml): boolean;
/** Do [project] and [dependency-groups] leave this project's build requirements alone (PROJECT_FREE_BACKENDS)? */
export declare function projectFree(doc: TomlTable, hatch?: HatchToml): boolean;
/**
 * pyproject.toml without what is known not to decide the build: [project]'s PROJECT_METADATA_KEYS, [tool]'s
 * NON_BUILD_TOOLS, and, when projectFree, all of [project] and [dependency-groups]. Everything else is kept. A
 * [project] or [tool] left empty is dropped, so adding the first [tool.ruff] to a file with no [tool] keeps the key.
 */
export declare function buildRelevant(doc: TomlTable, hatch?: HatchToml): TomlTable;
/**
 * The files a build hook or custom builder is loaded from, as pyproject.toml and hatch.toml name them: under
 * [tool.hatch] and in hatch.toml, every `path` (build and metadata hooks of any target, a custom builder) but those of
 * the version and envs tables; under [tool.pdm], every `custom-hook`; [tool.poetry] `build` (a script path) or
 * `build.script`. Each hook can add build requirements from code. The default files are DEFAULT_BUILD_FILES.
 */
export declare function hookPaths(doc: TomlTable, hatch?: HatchToml): string[];
/**
 * The sha256 of a whole build file, each CRLF read as LF. Git for Windows checks text files out with CRLF
 * (core.autocrlf=true, its default) while the repository stores LF, so the head's disk and the base's blob of one
 * unchanged file would otherwise never match. A lone CR stays as it is, and a file holding a NUL byte (binary to git,
 * which converts no line endings in it) is hashed byte for byte.
 */
export declare function fileDigest(bytes: Buffer): string;
/**
 * A project as the build digest reads it: the entry at exactly a "/"-separated path relative to the project ("" is the
 * project itself), no link followed on the way (a path through a symlink is a problem). Two implementations: the disk
 * (fsBuildReader, the head) and a git tree (src/python/base-builds.ts, the base), which read identical content alike,
 * symlinks by their link text and bytes never decoded, so the base's build is digested without writing anything.
 */
export type BuildEntry = {
    kind: "file";
    bytes: Buffer;
} | {
    kind: "symlink";
    target: string;
} | {
    kind: "dir";
    names: string[];
} | {
    kind: "missing";
} | {
    kind: "problem";
    why: string;
};
export interface BuildReader {
    entry(rel: string): BuildEntry;
    /**
     * The digest (fileDigest) of the text of the file a symlink at `rel` leads to, followed as the whole tree follows
     * links (src/tree.ts Tree.read, which reaches past the project's directory), or undefined when nothing is read
     * there. Only diff gives it, on both of its revisions alike, hashing each text once per tree; soak's readers do not,
     * so its keys record a link by its text alone.
     */
    followed?(rel: string): string | undefined;
}
/**
 * The disk under `root`: lstat on every name of the path (a symlink before the last name is a problem, never
 * followed), a symlink's link text, a directory's names, a regular file's bytes opened with O_NOFOLLOW and at most
 * `maxBytes` (more is a problem).
 */
export declare function fsBuildReader(root: string, maxBytes?: number): BuildReader;
/**
 * Reads what decides how the project in `dir` (absolute) is built. `workspaceRoot` (absolute) is the directory of the
 * uv.lock that installs it: uv applies the workspace root's [tool.uv] and uv.toml to every member's build. Never throws.
 */
export declare function readLocalBuild(dir: string, workspaceRoot?: string): LocalBuild;
/** The build digest over any reader (see BuildReader): the disk for the head, a git tree for the base. Never throws. */
export declare function localBuild(project: BuildReader, workspace?: BuildReader): LocalBuild;
/** WS-SK-005 for a local project the install builds. `dir` is relative to the root ("" for the root). */
export declare function localBuildFinding(a: {
    name: string;
    dir: string;
    lockFile: string;
    lockKind: PyLockKind;
    sourceKind: string;
}, b: LocalBuild): Finding;
/** WS-SK-005 for a package whose every locked file is an sdist. */
export declare function sdistOnlyFinding(a: {
    name: string;
    version: string;
    identity: string;
    file: string;
    line?: number;
    filenames: string[];
}): Finding;
