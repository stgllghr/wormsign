/**
 * One classifier for the network failures of soak's three services, the npm registry (src/soak.ts), the Python index
 * (src/python/index.ts) and OSV (src/osv.ts): which failure is an outage, and so may be reported at medium under
 * `--on-outage warn` (WS-SK-006, WS-OS-901), and which stays a fail-closed finding (WS-SK-002, WS-OS-900).
 *
 * Two tests, both needed:
 * - The request: after the client's retry it failed in transport before any status line came back (a DNS or
 *   connection error, a TLS handshake that broke off, a timeout), or the status was 429 or a 5xx. A failure after a
 *   status line (a body that is slow, cut off or unreadable), a 404 or another 4xx, a redirect, an answer that does not
 *   parse or has the wrong shape, a certificate the client rejects, an integrity mismatch, a young version, a registry
 *   or name wormsign cannot vouch for, and any thrown error this file does not recognise are not.
 * - The host (OutageLedger): it gave no other answer in the whole run, and a probe sent after the run gets none
 *   either. One name the registry will not serve, while it serves the rest or its root, is that name's problem, not
 *   an outage: it stays high. A host that answers at any point in the run, and so one that goes down mid-run, fails
 *   closed.
 */
import type { Finding } from "./types.js";
/** What `--on-outage` chooses. "fail", the default, keeps every network failure a fail-closed finding. */
export type OnOutage = "fail" | "warn";
export declare const ON_OUTAGE: readonly OnOutage[];
/** HTTP 429 and every 5xx: each client retries them once, and when the retry fails too the service is out. */
export declare function isTransientStatus(status: number): boolean;
/**
 * The transport failure a thrown fetch error is, worded for a message ("connection failed (ECONNREFUSED)"), or
 * undefined when it is anything else. Node's fetch throws TypeError("fetch failed") with the cause holding the code,
 * an AggregateError of them when it tried several addresses, a TypeError("terminated") when the body broke off, and the
 * AbortSignal.timeout() reason, a DOMException named TimeoutError, when a request ran out of time. A SyntaxError (a body
 * that is not JSON), an HTTP parser error (an answer that is not HTTP), a certificate verdict or an error without a
 * known code is not an outage. The clients ask only about a failure that came before any status line.
 */
export declare function transportFailure(e: unknown): string | undefined;
/** One package version an outage left unchecked under --on-outage warn: the host that was out, why, and the package. */
export interface Unverified {
    host: string;
    error: string;
    /** "<ecosystem>:<name>@<version>", so a package the registry and OSV both missed counts once. */
    id: string;
}
/**
 * What a check reports for the requests an outage may explain, decided once the run is over: `warn` (WS-SK-006,
 * WS-OS-901) when `host` never answered, else `failClosed`, exactly what the check reports without the option.
 */
export interface OutageClaim {
    /** The host whose outage the claim rests on, as `answered` records it (URL.host: name and any port). */
    host: string;
    /** The URL the ledger probes, with HEAD, when the run never heard from the host: its root. */
    probe: string;
    failClosed: Finding[];
    warn: Finding[];
    unverified: Unverified[];
}
/**
 * The run's outages under --on-outage warn. Each client records every host that answers (`answered`: any status but
 * 429 and the 5xx); each check files a claim instead of a finding for what an outage left unchecked. `resolve`, after
 * every request of the run, probes each claimed host that never answered once, with HEAD on its root (no package name
 * is sent): the host is out only when that probe fails in transport or is answered 429, 502, 503 or 504. A host that answered at any point in the run,
 * or answers the probe, gets every claim on it back as its fail-closed findings.
 */
export declare class OutageLedger {
    #private;
    /** The host gave an HTTP answer that is not 429 or a 5xx: it is not out, whatever its other requests did. */
    answered(host: string): void;
    claim(c: OutageClaim): void;
    /** How many claims the checks have filed so far. */
    get filed(): number;
    /** The claims' findings, and the packages the UNVERIFIED line counts. Call once, after every check of the run. */
    resolve(fetchImpl?: typeof fetch, timeoutMs?: number): Promise<{
        findings: Finding[];
        unverified: Unverified[];
    }>;
}
/** The note and stderr line every --on-outage warn run with an outage prints. */
export declare const UNVERIFIED = "UNVERIFIED: ";
/**
 * `UNVERIFIED: N packages not checked (<host> unreachable: <error>; ...); --on-outage warn`, or undefined when the run
 * had no outage. Each host is named once, with the error of its first package in host and id order.
 */
export declare function outageSummary(list: readonly Unverified[]): string | undefined;
