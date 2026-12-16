import type { LockedPackage } from "./types.js";
export declare function isYarnBerry(text: string): boolean;
/**
 * yarn.lock v1 (classic): blocks of `"a@^1", "a@^1.2":` followed by indented
 * `version "x"`, `resolved "url#sha1"`, `integrity ...` and dependency lists.
 * Throws on a line or block it cannot read rather than dropping it.
 */
export declare function parseYarnClassic(text: string): LockedPackage[];
/**
 * yarn.lock (berry, v2+). The `resolution:` locator is what Yarn fetches, so
 * name, version and source come from it rather than from the header, which may
 * list several descriptors or an alias. Berry records a `checksum` of its own
 * archive format, not a registry integrity, so integrity is not checked for
 * berry lockfiles.
 */
export declare function parseYarnBerry(text: string): LockedPackage[];
