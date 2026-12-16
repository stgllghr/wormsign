export interface RequirementEntry {
    /** "/"-separated path relative to the root. */
    file: string;
    /** Line of the requirement (the first line, when continued with "\"). */
    line: number;
    /** PEP 503-normalised. */
    name: string;
    extras: string[];
    /** Canonical PEP 440 version. */
    version: string;
    /** The version as written after "==". */
    rawVersion: string;
    marker?: string;
    /** Digests by algorithm (sha256, sha384, sha512), lowercase hex. */
    hashes: Record<string, string[]>;
    /** The sha256 digests, the ones wormsign binds. */
    sha256: string[];
    /** From a file included with -c. */
    constraint: boolean;
}
export interface RequirementsUnit {
    /** The file read, relative to the root. */
    file: string;
    /** Every file read for the unit, the root file first. */
    files: string[];
    /** Where --require-hashes is, in a file not reached through -c, if anywhere. */
    requireHashes?: {
        file: string;
        line: number;
    };
    entries: RequirementEntry[];
    /** Each as "<file>:<line>: <what>; <how to fix it>". */
    problems: string[];
    /** For each problem, the sha256 of the content it is about (see the module comment); "" when it covers nothing. */
    covers: string[];
    /** For each problem, its "<how to fix it>" ("" for none): soak keys the finding without it, so a reworded fix keeps it. */
    fixes: string[];
    /**
     * For each problem, what the lock rule refused, where the fix is to make the file a hash lock (LOCK_REMEDIATION, or
     * for a file whose requirements all have their hashes requireHashesRemedy): "line" for a line (a requirement that is
     * not `name==version` with a sha256 --hash, or an option a lock does not allow), "file" for the missing
     * --require-hashes line, undefined for any other problem.
     */
    lockRule: ("line" | "file" | undefined)[];
    /**
     * For each problem, why no baseline entry may approve it, or undefined when one may: approvable decides, and only a
     * line soak positively understands opts in.
     */
    unapprovable: (string | undefined)[];
    /**
     * Where the unit's own text may name another index: an index option, a line whose options were not all read, an
     * include not followed, a file not read in full. `option` is what was found there.
     */
    indexOptions: {
        file: string;
        line?: number;
        option: string;
    }[];
    /** The root file holds only blank lines and comments. */
    empty: boolean;
    /**
     * Every line read, as pip's line parser yields it: includes expanded in place and the -r/-c lines themselves left
     * out. A line whose options are refused is not here (it is a problem). For comparing with pip's own parser.
     */
    lines: (ParsedLine & {
        file: string;
    })[];
}
/** One logical line as pip's line parser sees it: the requirement text and the options after it. */
export interface ParsedLine {
    line: number;
    args: string;
    options: {
        name: "hash" | "require-hashes" | "requirement" | "constraint";
        value?: string;
    }[];
}
export declare const LOCK_REMEDIATION = "make the file a hash lock: regenerate it with `uv pip compile --generate-hashes` or `pip-compile --generate-hashes`, then add a `--require-hashes` line";
/**
 * The fix for a file whose every requirement already has its hashes and that lacks only the --require-hashes line: that
 * line alone makes it a hash lock (pip applies it to the files the file includes too). Regenerating stays the second
 * option.
 */
export declare const requireHashesRemedy: (file: string) => string;
/** The largest requirements file read, and the most bytes one unit reads in all (includes counted each time). */
export declare const MAX_REQUIREMENTS_BYTES: number;
/** Most lines one unit may read, counted after continuation lines are joined and comments and blank lines dropped. */
export declare const MAX_UNIT_LINES = 100000;
/** Most problems listed for one unit; reading stops at the next one. */
export declare const MAX_UNIT_PROBLEMS = 200;
/** A comment on a line continued with "\\": the two readings (test/fixtures/python/requirements/continued). */
export declare const CONTINUED_COMMENT = "a comment (\"#\" at the start or after a space) on a line that ends in \"\\\": pip joins the next line into the comment, so never installs what it names, while uv ends the comment at the line break and reads the next line on its own";
/** An option continued with "\\": the two readings (the same fixture). */
export declare const CONTINUED_OPTION = "an option on a line that ends in \"\\\": pip joins the next line to it, while uv reads the option's value to the line break, the spaces and \"\\\" included (`-r a.txt \\` names the file \"a.txt \"), so the two can read different files or settings";
/** A "\\" glued to the text before it at the end of a requirement or hash line: the two readings (the same fixture). */
export declare const GLUED_BACKSLASH = "a \"\\\" with no space before it at the end of a line: pip joins the next line to the text before it, so the two read as one (a hash, a version), while uv does not join them and reads the next line on its own";
/** Any other continued line: outside the shape pip-compile and uv pip compile write. */
export declare const CONTINUED_SHAPE = "a line continued with \"\\\" outside the shape pip-compile and uv pip compile write (a requirement ending in \" \\\", then --hash=sha256:<64 hex digits> lines): pip joins every such line to the next, while uv reads some up to the line break, so the two can read different packages";
/**
 * What a physical line (its "\r" dropped) does to a continuation (pip joins a line ending in "\\" to the next):
 * whether the line after it continues this one, or why the file is refused. An allowlist, as approvable is: only the
 * shape pip-compile and uv pip compile write is read, a requirement (not an option) ending in a space and one "\\",
 * then --hash=sha256:<digest> lines indented with spaces, each but the last ending so. Anything else continued (an
 * option, whose value uv reads to the line break; a comment; a "\\" glued to the text; a doubled "\\"; a tab, which
 * pip does not split on; a line that is not such a hash) pip and uv may read apart. A comment line ending in "\\"
 * continues nothing, for either.
 */
export declare function continuation(l: string, continuing: boolean): {
    continuing: boolean;
} | {
    problem: string;
    fix: string;
};
/** Lines, or a problem: `limit` when the problem is reaching maxLines. */
type TextResult = {
    lines: {
        line: number;
        text: string;
    }[];
} | {
    problem: string;
    line?: number;
    limit?: true;
    fix?: string;
};
/** Decodes a requirements file's bytes as pip does, refusing what pip and uv would read differently. */
export declare function decodeRequirements(bytes: Uint8Array): {
    text: string;
} | {
    problem: string;
    line?: number;
};
/**
 * pip's preprocess (join continuation lines, drop comments, skip blank lines), after the separator checks. More than
 * `maxLines` lines left at the end is a problem.
 */
export declare function preprocessRequirements(text: string, maxLines?: number): TextResult;
/**
 * Tokenises and reads the options of one line, accepting only the options a lock may use, written in full. A problem
 * may carry its own fix.
 */
export declare function parseLine(line: {
    line: number;
    text: string;
}): {
    parsed: ParsedLine;
} | {
    problem: string;
    fix?: string;
    option: string;
};
/**
 * What soak understood a problem's line to be, for approvable: (a) a plain index requirement it parsed to the end (a
 * name, extras, a marker and specifiers, with nothing but the hash options it reads); or (b) a local file, with what
 * was found at each place pip may look.
 */
export type ApprovalBasis = {
    kind: "index-requirement";
    name: string;
} | {
    kind: "local-file";
    places: LocalFileState[];
};
/**
 * May a baseline entry approve a requirements problem? No, by default (ADR 0001): a problem's key covers its line,
 * and only for a line soak positively understands does that line fix what an install fetches. So only:
 * - (a) a plain index requirement soak parsed to the end (ApprovalBasis "index-requirement"), whose name as written
 *   (not normalized, which turns its dots into dashes) is not an archive's file name (pip installs
 *   `foo-1.0-py3-none-any.whl[x]` from that file);
 * - (b) a local file every place of which soak resolved to a regular file inside the root, keyed by its sha256, or to
 *   nothing (missing), and at least one to a file: a path missing at every place, a directory, or one soak cannot pin
 *   (localFileState's unkeyable cases) does not qualify.
 * Anything else (an option, an include, `${`, a line soak could not split or parse, a halt, and the missing
 * --require-hashes line, which is keyed on no text of the file: REQUIRE_HASHES_WHY) is not approvable.
 */
export declare function approvable(basis: ApprovalBasis | undefined): boolean;
/**
 * A ".." segment after a named one (a/../b, either separator): pip resolves such a path as text (os.path.abspath), uv
 * joins it as written and the system follows a symlink at "a" first, so ".." climbs from where the link points. soak
 * follows neither reading.
 */
export declare function climbsAfterName(path: string): boolean;
/**
 * Where a unit's files come from: their bytes, and whether an include may name a path. The disk by default (readBytes,
 * and checkLocalPath: a regular file inside the root, no symlink on the way); PR mode reads the base revision's unit
 * in memory instead (src/python/discover.ts pythonBaseLocks), so nothing of the base is written to disk.
 */
export interface RequirementsSource {
    read(rel: string): {
        bytes: Uint8Array;
    } | {
        problem: string;
    };
    include(rel: string): {
        ok: true;
    } | {
        ok: false;
        problem: string;
    };
    /**
     * What a requirement line naming a local file finds at `rel` (inside the root; localFileState). Absent: "not read".
     */
    state?(rel: string): LocalFileState;
}
/**
 * What a requirement line naming a local file finds at `rel`: a `key` when soak can pin it by what it holds, or why
 * not (`unkeyable`), which makes the line's problem one no baseline entry approves: a fixed word for, say, a file
 * outside the root would approve any bytes later put there.
 * - keyed: `sha256:<hex>` of a regular file, with ` via <path>` when symlinks lead there (the target's path inside the
 *   root: pip follows them, so the link and its target are both in the key); `missing` (a file that appears later
 *   changes the key); `directory` (its contents are not in the key: docs/soak.md says so);
 * - unkeyable: a path with a backslash or none a file system opens; a symlink that does not resolve (dangling, a loop)
 *   or leads outside the root; something other than a regular file or directory; a file larger than `maxBytes`
 *   (MAX_ARCHIVE_BYTES, 4 GiB); a file that cannot be read. Never throws.
 */
export type LocalFileState = {
    key: string;
} | {
    unkeyable: string;
};
export declare function localFileState(root: string, rel: string, maxBytes?: number): LocalFileState;
/**
 * Reads the requirements file at `rel` (relative to `root`) and every file it includes, as one unit, from `source`
 * (the disk under `root` by default; `root` also bounds where an include may point). Never throws.
 */
export declare function readRequirements(root: string, rel: string, source?: RequirementsSource): RequirementsUnit;
export {};
