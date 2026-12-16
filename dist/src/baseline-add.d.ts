import type { BaselineEntry } from "./baseline.js";
export interface AddRequest {
    fingerprints: string[];
    /** The justification every new entry gets. */
    reason: string;
    /** YYYY-MM-DD: the last day the new entries suppress. */
    expires?: string;
    /** A report written by `--format json` (--from): each fingerprint must be a finding in it that an entry can approve. */
    from?: string;
    now: Date;
}
export interface AddResult {
    path: string;
    created: boolean;
    added: BaselineEntry[];
}
/** The writes that put the new file in place. Tests pass their own to make one fail. */
export interface AddOps {
    write(fd: number, text: string): void;
    rename(from: string, to: string): void;
    /** How long to wait for another baseline add to release the file's lock, in milliseconds (default LOCK_WAIT_MS). */
    lockWaitMs?: number;
    /** For tests: runs after each read of a lock file another add holds, before baseline add decides what it is. */
    lockRead?: () => void;
}
/**
 * Appends one entry per fingerprint to the baseline at `path`, creating `{"version": 1, "entries": []}` first when
 * there is none. The existing file must pass every check a scan makes, and none of the fingerprints may be in it
 * already. Every other field is kept as written (ignorePaths included), and the file is rewritten as 2-space JSON.
 * A symlink, anything but a regular file, or a file the user cannot write is refused, never written through or
 * replaced. The new text goes to a temporary file in the same directory, which is renamed into place, so a failure
 * leaves the old file whole; a lock file beside it (lock()) keeps two baseline adds from losing each other's entries.
 */
export declare function addToBaseline(path: string, req: AddRequest, ops?: AddOps): AddResult;
