export const SEVERITIES = ["info", "low", "medium", "high", "critical"];
export function severityRank(s) {
    return SEVERITIES.indexOf(s);
}
export function parseSeverity(s) {
    if (SEVERITIES.includes(s))
        return s;
    throw new UsageError(`invalid severity "${s}" (expected one of ${SEVERITIES.join(", ")})`);
}
export class UsageError extends Error {
}
import { createHash } from "node:crypto";
/**
 * How many hex characters of a SHA-256 a fingerprint keeps, and a digest of content inside a finding's key: 32, so
 * 128 bits. A baseline entry approves a fingerprint, so this is what binds an approval to the content it was given
 * for. Finding other content with an approved entry's value (a second preimage) takes about 2^128 hashes; crafting two
 * contents, one to get approved and one to ship, that share a value (a collision) takes about 2^64.
 * docs/baseline.md#fingerprints says the same.
 */
export const FINGERPRINT_HEX = 32;
export const KEY_DIGEST_HEX = 32;
export function fingerprint(ruleId, file, key) {
    return createHash("sha256").update(`${ruleId}\0${file ?? ""}\0${key}`).digest("hex").slice(0, FINGERPRINT_HEX);
}
/** The digest of content that a finding's key carries (a script's command, a file's bytes, a setting's value). */
export function keyDigest(data) {
    return createHash("sha256").update(data).digest("hex").slice(0, KEY_DIGEST_HEX);
}
export function makeFinding(f) {
    return { ...f, fingerprint: fingerprint(f.ruleId, f.file, f.key) };
}
