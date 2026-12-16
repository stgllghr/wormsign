export declare const MAX_TEXT_BYTES: number;
export declare function toPosix(p: string): string;
export interface WalkOptions {
    includeNodeModules: boolean;
    /** Called with each symlink that is skipped, so a caller can report one it cannot afford to ignore. */
    onSymlink?: (rel: string) => void;
    /** Called with a directory or entry that could not be read, and the error code, so a skip is never silent. */
    onUnreadable?: (rel: string, code: string) => void;
}
/**
 * Yields regular files under root (relative posix paths). Never follows
 * symlinks, so walking a hostile repo never leaves the scan root.
 */
export declare function walk(root: string, opts: WalkOptions): Generator<string>;
/** A file's bytes or text, or why it could not be read. Callers must report `problem`, never treat it as empty. */
export type BytesRead = {
    bytes: Buffer;
} | {
    problem: string;
};
export type TextRead = {
    text: string;
} | {
    problem: string;
};
/**
 * Opens a regular file, refuses one larger than maxBytes (when given), and calls `use` with its descriptor and size,
 * closing it afterwards. O_NOFOLLOW refuses a symlink as the final path component (even one swapped in after walk()
 * listed the path); it does not cover a parent directory swapped for a symlink during the scan. Where the platform
 * does not define the flag (Windows), it is not applied. Every failure, including an error `use` throws, is a problem:
 * the readers of every command build on this, so they open files the same way and say the same things.
 */
export declare function withRegularFile<T>(path: string, maxBytes: number | undefined, use: (fd: number, size: number) => T | {
    problem: string;
}): T | {
    problem: string;
};
/** Reads a regular file of at most maxBytes, opened by withRegularFile. */
export declare function readBytes(path: string, maxBytes: number): BytesRead;
/** How far readChunks got: the size of the file, every byte of which was visited, or why it could not be read. */
export type ChunksRead = {
    size: number;
} | {
    problem: string;
};
/**
 * Reads a regular file of at most maxBytes, opened by withRegularFile, and calls visit with each chunk of at most
 * overlap + chunkBytes bytes. Each chunk after the first starts with the last `overlap` bytes of the one before, so
 * any run of at most overlap + 1 bytes lies whole in at least one chunk. `line` is the 1-based line the chunk starts
 * on. Memory stays at one chunk whatever the size of the file.
 */
export declare function readChunks(path: string, opts: {
    maxBytes: number;
    chunkBytes: number;
    overlap: number;
}, visit: (chunk: Buffer, line: number) => void): ChunksRead;
/**
 * The text without a leading UTF-8 byte-order mark. npm and pnpm strip one before parsing (verified with npm 10.9.2,
 * pnpm 11.16), and npm installs from a package-lock.json that starts with one, so the gate must read it too.
 */
export declare function stripBom(text: string): string;
/** readBytes for a text file: NUL bytes are a problem, and a leading byte-order mark is dropped. */
export declare function readText(path: string, maxBytes?: number): TextRead;
/**
 * Returns a lookup from string index to 1-based line number. Newline offsets
 * are collected once, so k lookups cost O(n + k log n) rather than O(k * n).
 */
export declare function lineIndex(text: string): (index: number) => number;
