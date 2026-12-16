export declare const TAG = "# /// script";
/** The most bytes of a file read for the content rules. */
export declare const CONTENT_LIMIT: number;
/** The most bytes of a script read for its block. */
export declare const MAX_SCRIPT_BYTES: number;
/** Bytes read from a large file to see whether its first line is a uv shebang. */
export declare const SHEBANG_BYTES = 4096;
/**
 * Extensions (folded) of the files the content pass reads besides .py, .pyw and files with no extension: names given to
 * requirements files (requirements.in, deps.lock, ci.pip, base.req, packages.lst, tools.deps, pip.conf-style .conf,
 * .cfg and .ini) and to scripts run by path (.sh and the like).
 */
export declare const CONTENT_EXTENSIONS: ReadonlySet<string>;
/** Does the content pass read this file (besides a file with a `<name>.lock` beside it)? See the module comment. */
export declare function isContentCandidate(name: string): boolean;
/** A PEP 723 script's lock: `<script path>.lock`, for every script (uv 0.10.9 and 0.12.21). */
export declare const scriptLockPath: (script: string) => string;
/** Has a line that is exactly "# /// script", lines split on "\r\n", "\r" or "\n". */
export declare function hasScriptTagLine(buf: Buffer): boolean;
/** The first line is a shebang whose tokens include uv and run. */
export declare function isUvShebang(buf: Buffer): boolean;
/**
 * Python codec names (normalised as Python's encodings.normalize_encoding does: lower case, runs of other characters
 * as "_") whose text is not the ASCII the bytes spell: every codec and alias in CPython 3.14.6's encodings package that
 * decodes the bytes 0x20-0x7e, "\t", "\n" and "\r" to anything else or not at all (listed with a script over
 * encodings.aliases and the codec modules), plus unicode_escape and raw_unicode_escape, which turn `\x2d` into "-".
 * Any other name is either ASCII-compatible or not a codec Python has (pip then fails), so its bytes are searched.
 */
export declare const OPAQUE_CODECS: ReadonlySet<string>;
/**
 * The text pip would read, for searching (see the module comment): `{ text }`, or `{ opaque, codec }` when pip would
 * decode it with an encoding whose text is not visible in its bytes (`codec` normalised as OPAQUE_CODECS lists it).
 */
export declare function pipView(buf: Buffer): {
    text: string;
} | {
    opaque: string;
    codec: string;
};
/** The lines pip parses: split as str.splitlines splits, a line ending in "\\" joined to the next unless it is a comment. */
export declare function pipLogicalLines(text: string): string[];
/** The requirements content rule: pip or uv would read a `--hash` option or a `--require-hashes` line in the file. */
export declare function looksLikeRequirements(buf: Buffer): boolean;
/**
 * Might pip or uv read this as a requirement? False only when it is certainly not one: not a path or URL (a "/", a
 * "\\", a leading ".", "://", "@" or an archive name, which pip reads as a path or URL), no "${" (pip expands it
 * first), and not `name [extras] [version specifiers] [; marker]` by PEP 508's grammar. A linear scan.
 */
export declare function mayBeRequirement(text: string): boolean;
/**
 * Would pip and uv both refuse this file as a requirements file? True when, read as pip decodes it, some line, comments
 * dropped and continued lines joined, is certainly neither a requirement nor options the reader accepts, taken both
 * ways a line splits into a requirement and options (pip splits on spaces only, uv on any whitespace). False whenever
 * it cannot be sure: a coding line naming any codec but plain UTF-8 or ASCII (PLAIN_CODECS: `# coding: idna` changes
 * the text pip reads) or an opaque one; a text holding a character other than a tab, a line feed, a carriage return
 * followed by a line feed and U+0020-U+007E, where Python's whitespace, line breaks and comments differ from
 * JavaScript's (NOT_PLAIN: one U+001F at the start of a line is whitespace pip strips, so "\x1fidna==3.10" is a
 * requirement pip installs); a line continued with "\" in any shape but the one pip-compile writes, which pip joins
 * to the next line and uv may not; "${" on the line. A linear scan.
 * It never hides a file: discovery (src/python/discover.ts) reports a file it calls refused as one high WS-SK-002 for
 * the whole file, keyed on its content, instead of reading the file's packages, so being wrong only changes which
 * high findings a file gives.
 */
export declare function refusedByPipAndUv(buf: Buffer): boolean;
/** What a chunked read of a file larger than CONTENT_LIMIT found. */
export interface LargeScan {
    /** A line that is exactly `# /// script`. */
    tag: boolean;
    /** The bytes of a hash or require-hashes option (`--h` or `--r` after "--", quotes and backslashes dropped), a byte-order mark, or an opaque coding line. */
    requirements: boolean;
}
/**
 * Reads a regular file of at most `maxBytes` (without following a final symlink) one chunk at a time, so memory stays
 * at one chunk whatever its size, and reports whether it may be a PEP 723 script or a requirements file: what decides
 * whether discovery reads it in full. Over-inclusive: `--recursive` counts as a candidate, and the full read decides.
 */
export declare function scanLargeFile(path: string, maxBytes: number): LargeScan | {
    problem: string;
};
