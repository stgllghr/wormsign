import type { LockedPackage } from "./types.js";
/** "@scope/name@1.2.3(peer@1)" (v9), "/name@1.2.3(peer@1)" (v6), "/name/1.2.3_peer@1" (v5). */
export declare function splitPnpmKey(raw: string): {
    name: string;
    version: string;
} | undefined;
/**
 * Reads the top-level `packages:` map of pnpm-lock.yaml (v5-v9). Hand-rolled
 * because ADR 0005 allows no YAML dependency, so it accepts only
 * the layout pnpm writes (plain top-level keys, two-space entries, four-space
 * fields, a resolution as a flow map or, for runtimes, a block of plain keys) and
 * throws on anything else: pnpm reads the file with a real YAML parser, so a
 * reformatted lockfile it still installs from must not parse to fewer packages
 * here.
 */
export declare function parsePnpmLock(text: string): LockedPackage[];
