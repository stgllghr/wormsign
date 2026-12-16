/**
 * PEP 440 versions: parsing, the canonical (normalised) form, and comparison. No specifier evaluation anywhere.
 *
 * Follows packaging 26.2 (vendored in pip 26.2.1: pip/_vendor/packaging/version.py), the reference implementation:
 * - the grammar is its VERSION_PATTERN (case-insensitive; optional leading "v"; "alpha"/"beta"/"c"/"pre"/"preview"
 *   and "rev"/"r" spellings; "-", "_" and "." separators; implicit post releases such as "1.0-1"), except that
 *   surrounding whitespace is not accepted here: callers pass a token, never a padded string;
 * - the canonical form is what `str(Version(v))` prints: no "v", no epoch when it is 0, "a"/"b"/"rc", ".postN",
 *   ".devN", a lowercase local label whose all-digit segments lose their leading zeros, and the release segments as
 *   written (trailing zeros are kept: "1.0.0" stays "1.0.0");
 * - comparison is its `_cmpkey` ordering: trailing zeros of the release do not count ("1.0" == "1.0.0"), a dev-only
 *   release sorts before alpha, beta and rc, a release sorts after its pre-releases and before its post-releases, and
 *   a local label sorts after the same version without one (strings before numbers within it).
 *
 * Numbers are kept as digit strings, so a segment too long for a JS number still compares exactly.
 */
/** Versions longer than this are not parsed (src/osv.ts caps what it sends at 256). */
export declare const MAX_VERSION_LENGTH = 1024;
/** A parsed version. Numbers are digit strings without leading zeros ("0" for zero). */
export interface Version {
    epoch: string;
    release: string[];
    pre?: {
        letter: "a" | "b" | "rc";
        n: string;
    };
    post?: string;
    dev?: string;
    /** Local label segments: numbers as digit strings without leading zeros, words in lowercase. */
    local?: {
        num: boolean;
        value: string;
    }[];
}
/** Parses a PEP 440 version, or returns undefined when it is not one. */
export declare function parseVersion(text: string): Version | undefined;
/** The canonical string of a parsed version (packaging's `str(Version(...))`). */
export declare function formatVersion(v: Version): string;
/** The canonical form of a version string, or undefined when it is not a PEP 440 version. */
export declare function canonicalVersion(text: string): string | undefined;
/**
 * A version already in canonical form, at most 256 characters: exactly what src/osv.ts sends to OSV for PyPI
 * (OSV_VALID.PyPI.version, PEP 440 Appendix B's is_canonical regex plus a normalised local label).
 * test/python-readers.test.ts checks that the two accept the same set.
 */
export declare function isCanonicalVersion(text: string): boolean;
/** Orders two parsed versions as PEP 440 (and packaging) do: negative, zero or positive. */
export declare function compareVersions(a: Version, b: Version): number;
/** PEP 440 equality of two version strings ("1.0" equals "1.0.0" and "1.0.post0" equals "1.0-0"); false if either is invalid. */
export declare function versionsEqual(a: string, b: string): boolean;
