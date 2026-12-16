import type { Finding } from "./types.js";
import type { LockedPackage, ParsedLockfile } from "./lockfile/index.js";
import type { OsvEcosystem, OsvSession } from "./osv.js";
import type { OutageLedger } from "./net.js";
import type { Baseline } from "./baseline.js";
import type { Tree } from "./tree.js";
import type { RegistrySetting } from "./soak-config.js";
export interface SoakOptions {
    minAgeMs: number;
    registry: string;
    now: Date;
    fetchImpl?: typeof fetch;
    concurrency?: number;
    /** onlyKey() keys (lockfile and soakIdentity) to check; when set, other locked packages are skipped (PR mode). */
    only?: Set<string>;
    /** The registries an install of a lockfile is configured to use (see installRegistries). */
    installRegistries?: (lock: ParsedLockfile) => RegistrySetting[];
    /** PR mode: the base revision's lockfiles, so registry signals compare a changed package with the version it replaces. */
    base?: ParsedLockfile[];
    /** Ask OSV for malicious-package records for each locked version of a name the registry returned a document for. */
    osv?: boolean;
    /** The run's OSV state, shared with another ecosystem's check in the same run (see OsvSession). */
    osvSession?: OsvSession;
    /** How a registry request waits before its retry (see packumentWait). Default: a timer; tests pass their own. */
    sleep?: (ms: number) => Promise<void>;
    /** The most bytes of one package document read (default MAX_PACKUMENT_BYTES; tests pass less). */
    maxPackumentBytes?: number;
    /**
     * --on-outage warn: the run's ledger (src/net.ts), told of every answer from the registry. A package the registry
     * left unchecked only because of an outage is filed there as a claim (WS-SK-006 if the registry gives no answer in
     * the whole run, else WS-SK-002), and so is OSV's outage.
     */
    outages?: OutageLedger;
}
/** On a full run, registry signals are read only for versions published this recently (see SIGNAL_WINDOW). */
export declare const SIGNAL_WINDOW_DAYS = 14;
export interface SoakEvidence {
    name: string;
    version: string;
    /** Always written. Every entry checked on the npm registry (from npm, pnpm and Yarn lockfiles) is "npm". */
    ecosystem: OsvEcosystem;
    publishedAt?: string;
    ageHours?: number;
    status: "ok" | "too-new" | "unverifiable";
    reason?: string;
    /** Registry signals, when read: the version compared with (absent: none), and the rules that fired. */
    registry?: {
        comparedWith?: string;
        signals: string[];
    };
    /** OSV malicious-package record ids, when OSV answered for this version ([] = no record). Absent: not checked. */
    osv?: string[];
    /** The upload time of the release's first file. */
    releaseFirstFileAt?: string;
    /** The index's project status (PEP 792), when it gave one. */
    projectStatus?: string;
    /** The release's files the lockfile pins. */
    files?: SoakFile[];
    /** How many files the lockfile pins, when `files` is cut short. */
    filesTotal?: number;
}
/** A file of a PyPI release, as the index lists it. */
export interface SoakFile {
    filename: string;
    sha256: string;
    uploadTime: string;
    yanked?: boolean;
}
/** Evidence order: name, then version, then ecosystem (the same name@version can be both an npm and a PyPI package). */
export declare function compareEvidence(a: SoakEvidence, b: SoakEvidence): number;
export interface SoakResult {
    findings: Finding[];
    evidence: SoakEvidence[];
    /** What was not checked, and why. */
    notes: string[];
}
/** What the installer fetches, not only the label: an entry relabelled to another tarball is a different package. */
export declare function soakIdentity(p: LockedPackage): string;
/** PR mode's key for a locked package: its lockfile and its soakIdentity, so an entry counts as unchanged only in the file that held it. */
export declare function onlyKey(file: string, p: LockedPackage): string;
/** A package's document URL: the name is one path segment, a scope's slash written %2F as npm writes it. */
export declare function registryUrl(registry: string, name: string): string;
/**
 * The local packages' names, each once. An npm workspace is in the lockfile twice: as its directory, named by its
 * path when the entry has no name field ("packages/a") and by that field otherwise, and as the node_modules link to it,
 * named by the package and resolved to that path. The directory entry a link resolves to is the link's package.
 */
export declare function localNames(local: readonly LockedPackage[]): string[];
/**
 * The most bytes of one package document soak reads. Full documents of popular names run to tens of MiB (every
 * version's manifest is in them) and eight are read at once; a larger answer is refused while it is read, and the
 * package fails closed (WS-SK-002) rather than the run running out of memory.
 */
export declare const MAX_PACKUMENT_BYTES: number;
/**
 * A registry answer of HTTP 429 or a 5xx is retried once, after a wait: Retry-After's delay in seconds (digits only),
 * at most 30 seconds, or 2 to 3 seconds (a random part, so eight workers that hit a limit together do not retry
 * together). A retry at once, as before, met the same limit.
 */
export declare function packumentWait(retryAfter: string | null, random?: () => number): number;
export declare function checkSoakLockfiles(locks: ParsedLockfile[], opts: SoakOptions): Promise<SoakResult>;
/** One ecosystem's OSV check in a soak run. */
export interface OsvRun {
    ecosystem: OsvEcosystem;
    /** The versions to ask about, each with its lockfile: only versions of names the index returned a document for. */
    sent: {
        name: string;
        version: string;
        file: string;
    }[];
    /** The index those names were looked up on, and the option that set it ("--registry"). */
    index: string;
    flag: string;
    /** The hosts of the ecosystem's public index. When `index` is on none of them, nothing is sent and the check fails closed. */
    publicHost: readonly string[];
    /** That public index as the message names it ("the public npm registry"). */
    label: string;
    /** What was not sent to OSV, and why, for the coverage note. */
    skipped: string[];
    /** The run's evidence: the entries of this ecosystem that OSV answered for get `osv`; no other entry is touched. */
    evidence: SoakEvidence[];
    /** The run's notes: the coverage note, then OSV's own notes, are added here. */
    notes: string[];
    /**
     * Said in brackets after the coverage note's first clause, so two ecosystems' notes in one run can be told apart
     * ("(PyPI)"). Unset for npm, whose note predates it.
     */
    noteLabel?: string;
    /** The run's OSV state, shared by every ecosystem's call (see OsvSession). */
    session?: OsvSession;
    fetchImpl?: typeof fetch;
    /** --on-outage warn: the run's ledger (see OsvOptions). */
    outages?: OutageLedger;
}
/**
 * OSV malicious-package records for `sent`, asked only when the index is public (otherwise WS-OS-900, nothing sent).
 * Records each answer in the evidence and the coverage in `notes`. Reads OSV's answers as data, never from finding keys.
 */
export declare function runOsv(run: OsvRun): Promise<Finding[]>;
/**
 * The baseline as committed in another tree (the PR base), so a change cannot baseline its own findings. Read by the
 * same parser as scan's and diff's, so the three commands accept and reject the same files with the same messages.
 */
export declare function baselineAt(tree: Tree, label: string): Baseline | undefined;
