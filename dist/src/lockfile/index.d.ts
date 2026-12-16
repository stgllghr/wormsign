import type { LockedPackage, ParsedLockfile } from "./types.js";
export type { LockedPackage, ParsedLockfile } from "./types.js";
export declare const LOCKFILE_NAMES: readonly ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"];
/**
 * Parses a lockfile by its file name. A file the parser cannot fully read
 * throws; callers must report that rather than treat it as "no packages".
 */
export declare function parseLockfileText(file: string, text: string): ParsedLockfile | undefined;
export declare function packageKey(p: LockedPackage): string;
/** What the installer fetches, not only the label: an entry relabelled to another tarball or integrity is a different artifact. */
export declare function artifactKey(p: LockedPackage): string;
