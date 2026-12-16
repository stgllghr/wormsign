export const ON_OUTAGE = ["fail", "warn"];
/** HTTP 429 and every 5xx: each client retries them once, and when the retry fails too the service is out. */
export function isTransientStatus(status) {
    return status === 429 || status >= 500;
}
/** getaddrinfo's codes for a name that did not resolve, now or for good (Node's dns module, errors). */
const DNS = new Set(["ENOTFOUND", "EAI_AGAIN", "EAI_FAIL"]);
/** A connection that could not be made or broke: libuv's codes, and undici's for a socket or connect timeout. */
const CONNECT = new Set([
    "ECONNREFUSED",
    "ECONNRESET",
    "ECONNABORTED",
    "ETIMEDOUT",
    "EHOSTUNREACH",
    "EHOSTDOWN",
    "ENETUNREACH",
    "ENETDOWN",
    "EPIPE",
    "UND_ERR_CONNECT_TIMEOUT",
    "UND_ERR_SOCKET",
    "UND_ERR_HEADERS_TIMEOUT",
    "UND_ERR_BODY_TIMEOUT",
    "UND_ERR_CLOSED",
]);
/** A TLS handshake that broke off or spoke another protocol: OpenSSL's ERR_SSL_ reasons, EPROTO, a handshake timeout. */
const TLS = /^(?:ERR_SSL_|EPROTO$|ERR_TLS_HANDSHAKE_TIMEOUT$)/;
/**
 * A certificate verdict: the client rejected what the server presented (CERT_HAS_EXPIRED, UNABLE_TO_VERIFY_LEAF_SIGNATURE,
 * DEPTH_ZERO_SELF_SIGNED_CERT, SELF_SIGNED_CERT_IN_CHAIN, ERR_TLS_CERT_ALTNAME_INVALID, HOSTNAME_MISMATCH), or an
 * ERR_SSL_ alert about a certificate. That says the server may not be the one asked for: a reason to fail, never an
 * outage, wherever it is in the error's chain.
 */
const CERTIFICATE = /CERT|UNABLE_TO_|HOSTNAME_MISMATCH|_CA$|VERIFY|SIGNATURE/;
/**
 * The transport failure a thrown fetch error is, worded for a message ("connection failed (ECONNREFUSED)"), or
 * undefined when it is anything else. Node's fetch throws TypeError("fetch failed") with the cause holding the code,
 * an AggregateError of them when it tried several addresses, a TypeError("terminated") when the body broke off, and the
 * AbortSignal.timeout() reason, a DOMException named TimeoutError, when a request ran out of time. A SyntaxError (a body
 * that is not JSON), an HTTP parser error (an answer that is not HTTP), a certificate verdict or an error without a
 * known code is not an outage. The clients ask only about a failure that came before any status line.
 */
export function transportFailure(e) {
    const chain = [];
    let x = e;
    for (let depth = 0; depth < 4 && typeof x === "object" && x !== null; depth++, x = x.cause)
        chain.push(x);
    const codesOf = (y) => [y.code, ...(Array.isArray(y.errors) ? y.errors.map((z) => z?.code) : [])].filter((c) => typeof c === "string");
    if (chain.some((y) => codesOf(y).some((code) => CERTIFICATE.test(code))))
        return undefined;
    for (const y of chain) {
        if (y.name === "TimeoutError")
            return "timed out";
        for (const code of codesOf(y)) {
            if (DNS.has(code))
                return `DNS lookup failed (${code})`;
            if (CONNECT.has(code))
                return `connection failed (${code})`;
            if (TLS.test(code))
                return `TLS failed (${code})`;
        }
    }
    return undefined;
}
/**
 * The probe's answers that say the host is not there to answer: rate limited, or a gateway that could not reach it
 * (502, 503, 504). Any other status, 500, 501 (no HEAD) and 505 included, comes from a host that is up.
 */
const PROBE_DOWN = new Set([429, 502, 503, 504]);
/**
 * The run's outages under --on-outage warn. Each client records every host that answers (`answered`: any status but
 * 429 and the 5xx); each check files a claim instead of a finding for what an outage left unchecked. `resolve`, after
 * every request of the run, probes each claimed host that never answered once, with HEAD on its root (no package name
 * is sent): the host is out only when that probe fails in transport or is answered 429, 502, 503 or 504. A host that answered at any point in the run,
 * or answers the probe, gets every claim on it back as its fail-closed findings.
 */
export class OutageLedger {
    #answered = new Set();
    #probed = new Set();
    #claims = [];
    /** The host gave an HTTP answer that is not 429 or a 5xx: it is not out, whatever its other requests did. */
    answered(host) {
        this.#answered.add(host);
    }
    claim(c) {
        this.#claims.push(c);
    }
    /** How many claims the checks have filed so far. */
    get filed() {
        return this.#claims.length;
    }
    /** The claims' findings, and the packages the UNVERIFIED line counts. Call once, after every check of the run. */
    async resolve(fetchImpl = fetch, timeoutMs = 30_000) {
        for (const c of this.#claims) {
            if (this.#answered.has(c.host) || this.#probed.has(c.host))
                continue;
            this.#probed.add(c.host);
            try {
                const res = await fetchImpl(c.probe, { method: "HEAD", redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
                if (!PROBE_DOWN.has(res.status))
                    this.answered(c.host);
            }
            catch (e) {
                // Only a transport failure confirms the outage; a certificate verdict or anything unknown fails closed.
                if (transportFailure(e) === undefined)
                    this.answered(c.host);
            }
        }
        const findings = [];
        const unverified = [];
        for (const c of this.#claims) {
            if (this.#answered.has(c.host)) {
                findings.push(...c.failClosed);
            }
            else {
                findings.push(...c.warn);
                unverified.push(...c.unverified);
            }
        }
        return { findings, unverified };
    }
}
/** The note and stderr line every --on-outage warn run with an outage prints. */
export const UNVERIFIED = "UNVERIFIED: ";
/**
 * `UNVERIFIED: N packages not checked (<host> unreachable: <error>; ...); --on-outage warn`, or undefined when the run
 * had no outage. Each host is named once, with the error of its first package in host and id order.
 */
export function outageSummary(list) {
    if (list.length === 0)
        return undefined;
    const n = new Set(list.map((u) => u.id)).size;
    const byHost = new Map();
    for (const u of [...list].sort((a, b) => a.host.localeCompare(b.host) || a.id.localeCompare(b.id)))
        if (!byHost.has(u.host))
            byHost.set(u.host, u.error);
    const hosts = [...byHost].map(([host, error]) => `${host} unreachable: ${error}`).join("; ");
    return `${UNVERIFIED}${n} package${n === 1 ? "" : "s"} not checked (${hosts}); --on-outage warn`;
}
