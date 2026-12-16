import type { LockedPackage } from "./types.js";
/** Package name from a lockfile v2/v3 key such as "node_modules/a/node_modules/@s/b". */
export declare function nameFromPath(key: string): string;
export declare function parseNpmLock(text: string): LockedPackage[];
