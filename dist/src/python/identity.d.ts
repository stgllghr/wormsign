import type { PyPackage } from "./model.js";
/** The canonical JSON identity() digests. Arrays only, so no key order is involved. */
export declare function canonicalIdentity(p: PyPackage): string;
/** The sha256 (lowercase hex) of the package's canonical identity. */
export declare function identityDigest(p: PyPackage): string;
/** "pypi:" + identityDigest: the value baseline keys carry, and PR mode compares to tell a build the change adds. */
export declare function pythonIdentity(p: PyPackage): string;
