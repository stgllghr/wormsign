import type { LockedPackage } from "./types.js";
/**
 * A version spelled as the registry publishes it: npm publish stores semver.clean(version), so numbers have no
 * leading zeros and build metadata is dropped. npm reads `07.0.0` or `7.0.0+x` as 7.0.0, which an exact-match IOC
 * lookup would miss, so anything but this spelling is not a registry identity.
 */
export declare const SEMVER: RegExp;
/**
 * pnpm and Yarn 2+ read their lockfiles with real YAML parsers, which drop node
 * properties (`&anchor`, `!!str`) that a line-based reader keeps as text: pnpm
 * installs is-number from `&a is-number@7.0.0:`, which would read as the name
 * `&a is-number`. Rather than list every syntax trick, accept only identities
 * that look like a real package and throw on the rest. A package fetched from
 * the registry by name and version (no `resolved`) needs its version in the
 * registry's spelling (SEMVER): npm 10 also installs is-number 7.0.0 from
 * `"version": "v7.0.0"`. Any other source is identified by `resolved`, and its
 * version is whatever its manifest says (pnpm 11.16 and yarn 4.18 lock a file:
 * tarball at "1.0"); a registry tarball's own identity is IOC-checked from its
 * URL (checks/lockfile.ts).
 */
export declare function checkIdentity(p: LockedPackage, where: string): LockedPackage;
