import type { OutageLedger } from "../net.js";
import type { OsvSession } from "../osv.js";
import { type SoakResult } from "../soak.js";
import { type Finding } from "../types.js";
import { type IndexFile } from "./index.js";
import { type GitTracking } from "./local.js";
import { type PyLock, type PySource } from "./model.js";
import type { BaseLocks } from "./base-entries.js";
export interface PythonSoakOptions {
    minAgeMs: number;
    now: Date;
    /** --pypi-index, e.g. https://pypi.org/simple/. */
    pypiIndex: string;
    fetchImpl?: typeof fetch;
    /** Ask OSV about the packages whose project the index served. */
    osv?: boolean;
    osvSession?: OsvSession;
    /** Absolute path of the scanned root. */
    root: string;
    /** The git rule (src/python/local.ts). */
    git: GitTracking;
    gitError?: string;
    /** With a tracked set: the untracked paths git ignores, which a local source tree's walk skips (src/python/local.ts). */
    gitIgnored?: ReadonlySet<string>;
    /**
     * PR mode (soak --base). Outside it, a local source tree whose only problem is files git does not track is medium
     * (a developer's checkout holds such files); in PR mode it stays high.
     */
    pr?: boolean;
    /**
     * PR mode (soak --base): what the base's own soak read (src/python/base-entries.ts). An entry it read identically is
     * not checked again; reader problems and local sources are checked on every run all the same.
     */
    base?: BaseLocks;
    /** Index requests in flight at once (default 2). */
    concurrency?: number;
    userAgent?: string;
    /**
     * --on-outage warn: the run's ledger (src/net.ts), told of every answer from the index. A package the index left
     * unchecked only because of an outage is filed there as a claim (WS-SK-006 if the index gives no answer in the whole
     * run, else WS-SK-002), and so is OSV's outage.
     */
    outages?: OutageLedger;
}
/** Most files listed in one evidence entry. */
export declare const MAX_EVIDENCE_FILES = 50;
/** Most file problems one WS-SK-002 message lists; the rest are counted. */
export declare const MAX_FILE_PROBLEMS = 3;
export declare const QUARANTINED = "the index marks the project quarantined (PEP 792: unsafe, e.g. malware); from the spec and warehouse source, not observed live";
/**
 * A reader problem without its position: `[[package]] #12`, `wheel #3`, `requirements.txt:34:`, `line 4, column 2`.
 * The key digests this with the content the problem covers, so a package or line added above a baselined problem does
 * not bring it back, and other content with the same problem (another name, hash or url there, a second such line) is
 * a new finding.
 */
export declare function problemContent(problem: string): string;
/** A problem's text without its "; <fix>" ending, when it has one. */
export declare const withoutFix: (text: string, fix: string | undefined) => string;
/**
 * WS-SK-002 for a reader problem, or a file-level problem discovery finds: keyed on the file, the problem without its
 * position and without its fix (`fix`, the text after "; " that says how to fix it), and `covers`, the sha256 of the
 * content it is about ("" when nothing could be read), so a baseline entry approves that problem with that content and
 * hides no other, and a reworded fix keeps the fingerprint. The message keeps the fix.
 */
export declare function lockProblemFinding(file: string, text: string, covers: string, fix?: string): Finding;
/** Most refused lines one "not a hash lock" finding names; the rest are counted. */
export declare const MAX_UNLOCKED_LINES = 10;
/**
 * WS-SK-002 for each of a lock's reader problems, except in a requirements file with no --require-hashes line (one
 * that is not a hash lock at all, such as a file of `==` pins without hashes): there the missing line and every line
 * the lock rule refused are one finding, since one fix (LOCK_REMEDIATION) makes all of them a lock and nothing in
 * them was checked. It is keyed as the per-problem findings are, on the file and on each refused line's problem
 * without its position and the line's text, sorted: moving a line keeps the key, and adding or editing one does not.
 */
export declare function readerProblemFindings(lock: PyLock): Finding[];
/** The directory a local source tree's install builds: its path, joined with a pylock `subdirectory` (pip and uv build path/subdirectory). */
export declare function localSourcePath(s: PySource): string;
/**
 * Does a file name the lock gives (pylock `name`, a path's or url's last component) name this index file? The same
 * string; or, since uv writes `name` normalised (pyyaml-6.0.1-..., jaraco_classes-3.4.0-... for PyPI's PyYAML-6.0.1-...
 * and jaraco.classes-3.4.0-...), the same kind, project (PEP 503) and version (PEP 440), and for a wheel the same
 * build and compatibility tags (without case, as installers read them; pip picks a pylock wheel by these tags), for
 * an sdist the same extension.
 */
export declare function namesIndexFile(name: string, ix: IndexFile): boolean;
export declare function checkPythonLocks(locks: PyLock[], opts: PythonSoakOptions): Promise<SoakResult>;
