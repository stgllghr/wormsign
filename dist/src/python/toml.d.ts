import { TomlDate } from "../vendor/smol-toml/index.js";
/** A parsed TOML table. Values are TomlValue; every object has a null prototype. */
export type TomlTable = Record<string, unknown>;
/**
 * A parsed document, or why not. `sha256` is the digest of the file's bytes when they could be read (readToml), so a
 * problem with the whole file can be keyed on exactly what was read.
 */
export type TomlRead = ({
    doc: TomlTable;
} | {
    problem: string;
}) & {
    sha256?: string;
};
/** The sha256 of some bytes, hex. */
export declare const bytesDigest: (b: Uint8Array | string) => string;
/**
 * The sha256 of a TOML value in a canonical form: tables with their keys sorted, arrays in order, strings as JSON,
 * numbers, booleans and dates each tagged with their type, nothing truncated. Two values with the same content give
 * the same digest however the file wrote them (key order, quoting, inline or not, comments); any change to the content
 * as parsed changes it (smol-toml reads the float 1.0 as the number 1, so those two are one value here). Built with an explicit stack, so a deeply nested value cannot overflow the call stack.
 * A reader problem is keyed on this digest of the table it is about (src/python/soak.ts lockProblemFinding).
 */
export declare function contentDigest(v: unknown): string;
/** The largest TOML file read: lockfiles of very large workspaces stay far below this (a 100k-package lock is ~40 MB). */
export declare const MAX_TOML_BYTES: number;
/**
 * Decodes UTF-8 without dropping a byte-order mark, so the caller can see one. Measured 2026-10-08: Python 3.14's
 * tomllib and pip 26.2.1 (loading pyproject.toml) reject a TOML file that starts with U+FEFF; uv 0.10.9 and 0.12.21
 * accept it in both uv.lock and pyproject.toml, and so does smol-toml. Tools disagree, so a BOM is a problem rather
 * than something to strip.
 */
export declare function decodeUtf8(bytes: Uint8Array): {
    text: string;
} | {
    problem: string;
};
/** Parses TOML text. A leading U+FEFF and any parse error are problems; nothing is thrown. */
export declare function parseToml(text: string): TomlRead;
/** Reads and parses a TOML file of at most MAX_TOML_BYTES. */
export declare function readToml(path: string, maxBytes?: number): TomlRead;
/**
 * A TOML file's bytes as readToml reads them once it has them: their sha256, then UTF-8, then TOML. PR mode reads the
 * base revision's blobs with it (src/python/base-entries.ts), so the base's lock is read exactly as the head's is.
 */
export declare function tomlOfBytes(bytes: Uint8Array): TomlRead;
/** A TOML value shown in a message: JSON with bigints as digits, cut at 200 characters. Never throws. */
export declare function show(v: unknown): string;
/** A table's own value for key, or undefined. Never reads the prototype chain. */
export declare function get(table: TomlTable, key: string): unknown;
/** A TOML table (not an array, not a date). */
export declare function isTable(v: unknown): v is TomlTable;
/** The table's own keys that are not in `known`. */
export declare function unknownKeys(table: TomlTable, known: readonly string[]): string[];
/** A non-negative integer that fits a JS number exactly (sizes); a bigint or a float is not one. */
export declare function isSafeCount(v: unknown): v is number;
/**
 * An offset date-time as an RFC 3339 UTC string with milliseconds ("2024-12-04T17:35:26.000Z"), or undefined for any
 * other value (a local date-time, date or time, which carries no instant).
 */
export declare function offsetDateTime(v: unknown): string | undefined;
export { TomlDate };
