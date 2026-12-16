import type { Severity } from "./types.js";
/** The fields of a full packument these signals read. Field shapes checked on registry.npmjs.org on 2026-10-02. */
export interface Packument {
    name: string;
    /** version -> ISO publish time. Kept for versions that are no longer in `versions`. */
    time?: Record<string, string>;
    versions?: Record<string, PackumentVersion>;
}
export interface PackumentVersion {
    /** The account that published. A trusted (OIDC) publish has name "GitHub Actions" and a trustedPublisher. */
    _npmUser?: {
        name?: string;
        trustedPublisher?: {
            id?: string;
        };
    };
    scripts?: Record<string, unknown>;
    /** Present when the version was published with a provenance attestation. */
    dist?: {
        attestations?: {
            provenance?: unknown;
        };
    };
}
export interface RegistrySignal {
    ruleId: string;
    severity: Severity;
    message: string;
    /** name@version only, so the fingerprint does not change with the version it was compared with. */
    key: string;
}
export interface RegistrySignals {
    /** The version compared with; undefined when there was nothing to compare with. */
    previous?: string;
    signals: RegistrySignal[];
}
/**
 * Compare `version` with `previousVersion` (the base lockfile's version, when the caller knows it) or else with the
 * newest version published before it on its own major line, falling back to a lower major only when its line has none.
 * Packages that maintain several lines publish them interleaved, and each line keeps its own release process.
 * Versions no longer on the registry are never compared with.
 */
export declare function registrySignals(doc: Packument, version: string, previousVersion?: string): RegistrySignals;
