import type { BaseRevision } from "./base-builds.js";
import { type PyLock, type PyPackage } from "./model.js";
/** What src/python/soak.ts asks about the base (see the module comment). */
export interface BaseLocks {
    /** Did the base's soak read this entry of this lock identically, so that PR mode need not check it again? */
    holds(lock: PyLock, pkg: PyPackage): boolean;
    /** What made locks or the whole base count as not read, for the report's notes. */
    notes(): string[];
}
/** Nothing is the base's: every entry is checked. */
export declare const nothingOnBase: (why?: string) => BaseLocks;
/**
 * What the lock records for an entry, and where: its kind and file, the file the entry is in, the PEP 503 name, the
 * version, the source (kind, value, subdirectory), the index the lock records, whether it came from a -c include, and
 * every file with its url, path, file name and kind as the lock wrote them and every hash it gives. Lines and order
 * are not part of it: an entry moved within its file is the same entry.
 */
export declare function entryIdentity(lock: PyLock, p: PyPackage): string;
/** The git attributes that make a checkout's bytes differ from the blob's (gitattributes(5)). */
export declare const CONVERTING_ATTRIBUTES: string[];
/**
 * The base revision's locks as its own soak read them, for the head's `head` locks. `ignore` is the ignorePaths that
 * may have passed a file over on the base (undefined when they are unknown: then nothing is the base's).
 */
export declare function baseLocks(base: Pick<BaseRevision, "read" | "entry" | "list" | "attributes" | "blobs">, head: readonly PyLock[], opts: {
    pypiIndex: string;
    ignore: readonly string[] | undefined;
    maxRequirementEntries?: number;
}): BaseLocks;
