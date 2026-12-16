import { makeFinding } from "./types.js";
import { formatDuration } from "./duration.js";
import { artifactKey } from "./lockfile/index.js";
import { isGitSpec } from "./checks/lockfile.js";
import { registryTarball } from "./lockfile/tarball.js";
import { checkOsvDetailed, osvKeyPrefix } from "./osv.js";
import { isTransientStatus, transportFailure } from "./net.js";
import { registrySignals } from "./registry-signals.js";
import { BASELINE_FILE, parseBaseline } from "./baseline.js";
import { redactUrl, redirectProblem } from "./url.js";
/** On a full run, registry signals are read only for versions published this recently (see SIGNAL_WINDOW). */
export const SIGNAL_WINDOW_DAYS = 14;
/**
 * Every worm version measured (3,547 across five waves, docs/evidence/soak-latency.md) had a public malware record
 * within 7 days of publish once three matching artefacts are corrected, and OSV had a record for all of them, so
 * past twice that OSV is the better witness. Older versions are left out so a mature lockfile does not report every
 * publisher change in its history.
 */
const SIGNAL_WINDOW = SIGNAL_WINDOW_DAYS * 86_400_000;
/** Evidence order: name, then version, then ecosystem (the same name@version can be both an npm and a PyPI package). */
export function compareEvidence(a, b) {
    return a.name.localeCompare(b.name) || a.version.localeCompare(b.version) || a.ecosystem.localeCompare(b.ecosystem);
}
/** What the installer fetches, not only the label: an entry relabelled to another tarball is a different package. */
export function soakIdentity(p) {
    return artifactKey(p);
}
/** PR mode's key for a locked package: its lockfile and its soakIdentity, so an entry counts as unchanged only in the file that held it. */
export function onlyKey(file, p) {
    return `${file}\0${soakIdentity(p)}`;
}
/** A package's document URL: the name is one path segment, a scope's slash written %2F as npm writes it. */
export function registryUrl(registry, name) {
    return `${registry.replace(/\/+$/, "")}/${name.replaceAll("/", "%2F")}`;
}
function hostOf(url) {
    try {
        return new URL(url).host;
    }
    catch {
        return undefined;
    }
}
/** registry.yarnpkg.com serves the npm registry under another name; Yarn Classic lockfiles record it. */
const NPM_PUBLIC = ["registry.npmjs.org", "registry.yarnpkg.com"];
function sameRegistry(url, registry) {
    const a = hostOf(url);
    const b = hostOf(registry);
    return a !== undefined && (a === b || (NPM_PUBLIC.includes(a) && NPM_PUBLIC.includes(b ?? "")));
}
const NO_PRIVATE = "wormsign checks one registry (--registry) and sends no credentials. If the entry is trusted, baseline it with a justification: the baseline entry pins its name, version, resolved source and integrity, so any change to them fails again";
/** "local" for code that lives in the repository, a reason when the age cannot be checked on `registry`, undefined when it can. */
function sourceProblem(p, registry, configured) {
    const r = p.resolved;
    if (p.local || (r !== undefined && /^(file|link|portal|workspace):/.test(r)))
        return "local";
    // A git URL can carry a token in its userinfo (git+https://x-access-token:<token>@github.com/...): never printed.
    if ([r, p.version].some((s) => s !== undefined && isGitSpec(s)))
        return `it resolves from a git source (${redactUrl(r ?? p.version).slice(0, 100)}), which has no registry publish time`;
    // Yarn Berry's patch: protocol wraps a registry version (e.g. its built-in compat patches); that version is what gets checked.
    if (r !== undefined && !(r.startsWith("patch:") && r.includes("@npm%3A")) && !sameRegistry(r, registry)) {
        return `it resolves from ${hostOf(r) ?? redactUrl(r).slice(0, 80)}, not ${redactUrl(registry)} (${NO_PRIVATE})`;
    }
    // A scope's own registry replaces the default for that scope.
    const scope = p.name.startsWith("@") ? p.name.split("/")[0] : "";
    const own = configured.filter((c) => scope !== "" && c.scope === scope);
    const other = [...(own.length > 0 ? own : configured.filter((c) => c.scope === "")), ...configured.filter((c) => c.scope === "*")].find((c) => !sameRegistry(c.url, registry));
    // Registry URLs from config can hold a token in their userinfo or query: never printed.
    if (other)
        return `${other.where} installs ${scope || "packages"} from ${redactUrl(other.url).slice(0, 100)}, not ${redactUrl(registry)} (${NO_PRIVATE})`;
    return undefined;
}
/**
 * The local packages' names, each once. An npm workspace is in the lockfile twice: as its directory, named by its
 * path when the entry has no name field ("packages/a") and by that field otherwise, and as the node_modules link to it,
 * named by the package and resolved to that path. The directory entry a link resolves to is the link's package.
 */
export function localNames(local) {
    const targets = new Set(local.flatMap((p) => (p.resolved !== undefined ? [p.resolved] : [])));
    return [...new Set(local.filter((p) => !targets.has(p.name)).map((p) => p.name))];
}
/** The registry tarball path of a version: "name/-/file.tgz" or "@scope/name/-/file.tgz". */
function tarballTail(url) {
    try {
        return /(?:@[^/]+\/)?[^/]+\/-\/[^/]+$/.exec(decodeURIComponent(new URL(url).pathname))?.[0];
    }
    catch {
        return undefined;
    }
}
/**
 * Is the locked artifact the registry's name@version? An entry can keep an old, benign label while
 * its resolved/integrity point at another tarball, and `npm ci` installs that tarball.
 */
function artifactMismatch(p, v) {
    const known = new Map();
    for (const tok of (v.dist?.integrity ?? "").split(/\s+/))
        if (tok.includes("-"))
            known.set(tok.slice(0, tok.indexOf("-")), tok);
    if (v.dist?.shasum && !known.has("sha1"))
        known.set("sha1", `sha1-${Buffer.from(v.dist.shasum, "hex").toString("base64")}`);
    let matched = false;
    for (const tok of (p.integrity ?? "").split(/\s+/).filter((t) => t.includes("-"))) {
        const want = known.get(tok.slice(0, tok.indexOf("-")));
        if (want === undefined)
            continue;
        if (want !== tok)
            return "its lockfile integrity differs from the registry's for that version, so it installs a different tarball than its name and version claim";
        matched = true;
    }
    // Without a resolved URL the installer fetches name@version from the registry itself, provided the
    // lockfile parser reports the name and version the installer fetches (an alias's target, not its label).
    if (matched || p.resolved === undefined || p.resolved.startsWith("patch:"))
        return undefined;
    const tail = tarballTail(p.resolved);
    if (tail !== undefined && v.dist?.tarball !== undefined && tail === tarballTail(v.dist.tarball))
        return undefined;
    return "its resolved URL is not the registry's tarball for that version and no integrity hash can be compared with the registry's";
}
/**
 * The most bytes of one package document soak reads. Full documents of popular names run to tens of MiB (every
 * version's manifest is in them) and eight are read at once; a larger answer is refused while it is read, and the
 * package fails closed (WS-SK-002) rather than the run running out of memory.
 */
export const MAX_PACKUMENT_BYTES = 200 * 1024 * 1024;
/**
 * A registry answer of HTTP 429 or a 5xx is retried once, after a wait: Retry-After's delay in seconds (digits only),
 * at most 30 seconds, or 2 to 3 seconds (a random part, so eight workers that hit a limit together do not retry
 * together). A retry at once, as before, met the same limit.
 */
export function packumentWait(retryAfter, random = Math.random) {
    return retryAfter !== null && /^\d+$/.test(retryAfter) ? Math.min(Number(retryAfter) * 1000, 30_000) : 2_000 + Math.floor(random() * 1_000);
}
const timer = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
/** A body of at most `max` bytes, refused as soon as more is seen (or declared); undefined when it is too large. */
async function readCapped(res, max) {
    const declared = Number(res.headers.get("content-length"));
    if (Number.isFinite(declared) && declared > max)
        return undefined;
    if (!res.body)
        return "";
    const chunks = [];
    let total = 0;
    const reader = res.body.getReader();
    for (;;) {
        const { done, value } = await reader.read();
        if (done)
            break;
        total += value.byteLength;
        if (total > max) {
            reader.cancel().catch(() => undefined);
            return undefined;
        }
        chunks.push(value);
    }
    return Buffer.concat(chunks).toString("utf8");
}
/**
 * `doc` only when the registry returned a package document with publish times and a version list; otherwise `error`,
 * and `outage` when the retry's failure was an outage (src/net.ts): HTTP 429 or a 5xx, or a transport failure before
 * any status line, so not a body that is slow, cut off or unreadable. Any other status tells the ledger the registry
 * answered.
 */
async function fetchPackument(name, opts) {
    const f = opts.fetchImpl ?? fetch;
    const max = opts.maxPackumentBytes ?? MAX_PACKUMENT_BYTES;
    const host = hostOf(opts.registry) ?? "";
    for (let attempt = 0; attempt < 2; attempt++) {
        let status = false;
        try {
            // Must be the full packument: the abbreviated one (install-v1+json) has no `time`. "manual": a redirect is
            // refused below, never followed to plain http or another host, where anyone on the path could forge publish times.
            const res = await f(registryUrl(opts.registry, name), { headers: { accept: "application/json" }, redirect: "manual", signal: AbortSignal.timeout(30_000) });
            status = true;
            if (!isTransientStatus(res.status))
                opts.outages?.answered(host);
            const redirect = redirectProblem(res);
            if (redirect)
                return { error: `registry returned ${redirect}; pass the registry's final https URL as --registry` };
            if (res.status === 404)
                return { error: `package not found in ${redactUrl(opts.registry)} (${NO_PRIVATE})` };
            if (res.status === 401 || res.status === 403)
                return { error: `registry returned HTTP ${res.status} (${NO_PRIVATE})` };
            if (isTransientStatus(res.status)) {
                if (attempt === 0) {
                    await (opts.sleep ?? timer)(packumentWait(res.headers.get("retry-after")));
                    continue;
                }
                return { error: `registry returned HTTP ${res.status}`, outage: `HTTP ${res.status}` };
            }
            if (!res.ok)
                return { error: `registry returned HTTP ${res.status}` };
            const text = await readCapped(res, max);
            if (text === undefined)
                return { error: `the registry's package document is larger than ${Math.round(max / 1024 / 1024)} MiB, the most soak reads` };
            const body = JSON.parse(text);
            if (!body.time || typeof body.time !== "object")
                return { error: "registry response has no publish times (proxy or mirror stripped them)" };
            if (!body.versions || typeof body.versions !== "object")
                return { error: "registry response has no version list" };
            return { doc: body };
        }
        catch (e) {
            if (attempt === 1) {
                const outage = status ? undefined : transportFailure(e);
                return { error: `request failed: ${e.message}`, ...(outage !== undefined ? { outage } : {}) };
            }
        }
    }
    return { error: "unreachable" };
}
export async function checkSoakLockfiles(locks, opts) {
    const evidence = [];
    const findings = [];
    // Keyed on the artifact, not the label: a baseline entry approves one source and tarball, and any change to them fails again.
    const sk002 = (pkg, file, reason) => makeFinding({ ruleId: "WS-SK-002", severity: "high", message: `Cannot verify soak time for ${pkg.name}@${pkg.version}: ${reason}`, file, key: soakIdentity(pkg) });
    const unverifiable = (pkg, file, reason) => {
        evidence.push({ name: pkg.name, version: pkg.version, ecosystem: "npm", status: "unverifiable", reason });
        findings.push(sk002(pkg, file, reason));
    };
    const host = hostOf(opts.registry) ?? "";
    /**
     * --on-outage warn: the registry did not answer for the package, so nothing about it was checked (OSV is not asked
     * either). The evidence is what it is without the option; the finding is the ledger's to decide.
     */
    const claimOutage = (ledger, pkg, file, reason, outage) => {
        evidence.push({ name: pkg.name, version: pkg.version, ecosystem: "npm", status: "unverifiable", reason });
        const message = `Soak time not checked for ${pkg.name}@${pkg.version}: ${host} unreachable: ${outage}. Its age, identity and OSV records are unverified; --on-outage warn reports it at medium, and by default it fails closed (WS-SK-002, high)`;
        ledger.claim({
            host,
            probe: `${opts.registry.replace(/\/+$/, "")}/`,
            failClosed: [sk002(pkg, file, reason)],
            warn: [makeFinding({ ruleId: "WS-SK-006", severity: "medium", message, file, key: soakIdentity(pkg) })],
            unverified: [{ host, error: outage, id: `npm:${pkg.name}@${pkg.version}` }],
        });
    };
    const seen = new Set();
    const unchanged = new Set();
    /** Local packages, each entry as the lockfile gives it (see localNames). */
    const local = [];
    const byName = new Map();
    for (const lock of locks) {
        const configured = opts.installRegistries?.(lock) ?? [];
        for (const pkg of lock.packages) {
            const id = soakIdentity(pkg);
            if (opts.only && !opts.only.has(onlyKey(lock.file, pkg))) {
                unchanged.add(id);
                continue;
            }
            const problem = sourceProblem(pkg, opts.registry, configured);
            // An artifact locked in several lockfiles is checked once, unless their registry settings disagree about it.
            if (seen.has(`${id}\0${problem ?? ""}`))
                continue;
            seen.add(`${id}\0${problem ?? ""}`);
            if (problem === "local")
                local.push(pkg);
            else if (problem !== undefined)
                unverifiable(pkg, lock.file, problem);
            else if (pkg.version === "")
                unverifiable(pkg, lock.file, "the lockfile entry has no version, so its publish time cannot be looked up");
            else {
                // Age-check what is downloaded, not the label: an entry relabelled as an old package can point at a young tarball.
                const t = pkg.resolved && !pkg.runtime ? registryTarball(pkg.resolved) : undefined;
                const target = t && (t.name !== pkg.name || t.version !== pkg.version) ? { ...pkg, name: t.name, version: t.version } : pkg;
                byName.set(target.name, [...(byName.get(target.name) ?? []), { pkg: target, file: lock.file }]);
            }
        }
    }
    const notes = opts.only ? [`${unchanged.size} unchanged package(s) not checked (PR mode)`] : [];
    const locals = localNames(local);
    // Local packages count as the local note counts them, each once; every other entry not asked about counts as itself.
    const notSent = seen.size - [...byName.values()].flat().length - local.length + locals.length;
    if (locals.length > 0)
        notes.push(`${locals.length} local package(s) not age-checked (their code is in this repository): ${locals.slice(0, 10).join(", ")}${locals.length > 10 ? ", ..." : ""}`);
    /** PR mode: the versions the base lockfile (the same file) locked under this name. */
    const baseVersions = (file, name) => new Set(opts.base?.find((l) => l.file === file)?.packages.filter((p) => p.name === name).map((p) => p.version));
    /** PR mode: the base's version of this name, when it locked exactly one other version of it. */
    const previousIn = (file, name, version) => {
        const vs = baseVersions(file, name);
        return vs.size === 1 && !vs.has(version) ? [...vs][0] : undefined;
    };
    let alreadyLocked = 0;
    const why = opts.only ? "read because the change adds or updates it" : `read because it was published in the last ${SIGNAL_WINDOW_DAYS} days`;
    const notCompared = [];
    const signalsFor = (doc, name, version, file) => {
        // A base version the registry no longer lists cannot be compared with, so the newest earlier publish is used instead.
        const base = opts.only ? previousIn(file, name, version) : undefined;
        const r = registrySignals({ ...doc, name }, version, base !== undefined && doc.versions[base] ? base : undefined);
        for (const s of r.signals)
            findings.push(makeFinding({ ruleId: s.ruleId, severity: s.severity, message: `${s.message} (registry signal ${why})`, file, key: s.key }));
        if (r.previous === undefined)
            notCompared.push(`${name}@${version}`);
        return { ...(r.previous !== undefined ? { comparedWith: r.previous } : {}), signals: r.signals.map((s) => s.ruleId) };
    };
    const names = [...byName.keys()];
    /** Names the registry returned a document for: the only names OSV is asked about. */
    const served = new Set();
    let next = 0;
    const worker = async () => {
        while (next < names.length) {
            const name = names[next++];
            const { doc, error, outage } = await fetchPackument(name, opts);
            if (doc)
                served.add(name);
            for (const { pkg, file } of byName.get(name) ?? []) {
                if (error !== undefined && outage !== undefined && opts.outages) {
                    claimOutage(opts.outages, pkg, file, error, outage);
                    continue;
                }
                const id = `${name}@${pkg.version}`;
                const published = doc?.time[pkg.version];
                const meta = doc?.versions[pkg.version];
                const t = published ? Date.parse(published) : NaN;
                const problem = error ??
                    (Number.isNaN(t) ? `no publish time recorded for version ${pkg.version}`
                        : !meta ? `version ${pkg.version} is no longer in the registry (unpublished or removed, often because it was malicious)`
                            : artifactMismatch(pkg, meta));
                if (problem !== undefined) {
                    unverifiable(pkg, file, problem);
                    continue;
                }
                const age = opts.now.getTime() - t;
                const ageHours = Math.round((age / 3_600_000) * 10) / 10;
                // A full run reads them only for recent versions; PR mode for every version the change adds or updates, not for a
                // version the base already locked (an entry whose source alone changed): its history is not news.
                const inBase = opts.only !== undefined && baseVersions(file, name).has(pkg.version);
                if (inBase)
                    alreadyLocked++;
                const registry = !inBase && (opts.only !== undefined || age < SIGNAL_WINDOW) ? { registry: signalsFor(doc, name, pkg.version, file) } : {};
                if (age < opts.minAgeMs) {
                    evidence.push({ name, version: pkg.version, ecosystem: "npm", publishedAt: published, ageHours, status: "too-new", ...registry });
                    findings.push(makeFinding({
                        ruleId: "WS-SK-001",
                        severity: "high",
                        message: `${id} was published ${formatDuration(Math.max(age, 0))} ago, inside the required ${formatDuration(opts.minAgeMs)} soak window (published ${published})`,
                        file,
                        key: id,
                    }));
                }
                else {
                    evidence.push({ name, version: pkg.version, ecosystem: "npm", publishedAt: published, ageHours, status: "ok", ...registry });
                }
            }
        }
    };
    await Promise.all(Array.from({ length: Math.min(opts.concurrency ?? 8, Math.max(names.length, 1)) }, worker));
    const read = evidence.filter((e) => e.registry).length;
    notes.push(opts.only ? `registry signals read for ${read} changed package version(s)` : `registry signals read for ${read} package version(s) published in the last ${SIGNAL_WINDOW_DAYS} days; older versions not read`);
    if (alreadyLocked > 0)
        notes.push(`registry signals not read for ${alreadyLocked} version(s) the base lockfile already locked (the entry changed, not the version)`);
    if (notCompared.length > 0)
        notes.push(`registry signals: ${notCompared.length} version(s) not compared with an earlier version (none on the registry to compare with), so install-script and provenance changes were not checked: ${notCompared.sort().slice(0, 10).join(", ")}${notCompared.length > 10 ? ", ..." : ""}`);
    if (opts.osv) {
        const toOsv = [...byName].filter(([name]) => served.has(name)).flatMap(([, entries]) => entries);
        const unserved = [...byName].filter(([name]) => !served.has(name)).flatMap(([, entries]) => entries).length;
        const skipped = [
            ...(notSent > 0 ? [`${notSent} not sent to OSV (local code, git, or another registry: soak sends their names nowhere)`] : []),
            ...(unserved > 0 ? [`${unserved} not sent to OSV (the registry did not return a document for them, so the name may not be public)`] : []),
        ];
        findings.push(...(await runOsv({
            ecosystem: "npm",
            sent: toOsv.map(({ pkg, file }) => ({ name: pkg.name, version: pkg.version, file })),
            index: opts.registry,
            publicHost: NPM_PUBLIC,
            label: "the public npm registry",
            flag: "--registry",
            skipped,
            evidence,
            notes,
            ...(opts.outages ? { outages: opts.outages } : {}),
            ...(opts.fetchImpl ? { fetchImpl: opts.fetchImpl } : {}),
            ...(opts.osvSession ? { session: opts.osvSession } : {}),
        })));
    }
    evidence.sort(compareEvidence);
    return { findings, evidence, notes };
}
/**
 * OSV malicious-package records for `sent`, asked only when the index is public (otherwise WS-OS-900, nothing sent).
 * Records each answer in the evidence and the coverage in `notes`. Reads OSV's answers as data, never from finding keys.
 */
export async function runOsv(run) {
    const idOf = (p) => `${p.name}@${p.version}`;
    const ids = new Set(run.sent.map(idOf));
    const label = run.noteLabel === undefined ? "" : ` (${run.noteLabel})`;
    if (ids.size === 0) {
        if (run.skipped.length > 0)
            run.notes.push(`0 package version(s) checked against OSV${label}; ${run.skipped.join("; ")}`);
        return [];
    }
    if (!run.publicHost.includes(hostOf(run.index) ?? "")) {
        const message = `${ids.size} package version(s) were not checked against OSV: ${run.flag} ${redactUrl(run.index)} is not ${run.label}, so their names are not sent to api.osv.dev. Pass --no-osv to run without this check`;
        return [makeFinding({ ruleId: "WS-OS-900", severity: "high", message, key: `${osvKeyPrefix(run.ecosystem)}registry ${redactUrl(run.index)}` })];
    }
    const res = await checkOsvDetailed(run.sent, { ecosystem: run.ecosystem, ...(run.outages ? { outages: run.outages } : {}), ...(run.fetchImpl ? { fetchImpl: run.fetchImpl } : {}), ...(run.session ? { session: run.session } : {}) });
    const unchecked = new Set(res.unchecked);
    const answered = new Set([...ids].filter((id) => !unchecked.has(id)));
    for (const e of run.evidence)
        if (e.ecosystem === run.ecosystem && answered.has(idOf(e)))
            e.osv = res.records.get(idOf(e)) ?? [];
    run.notes.push(`${answered.size} package version(s) checked against OSV for malicious-package records${label}${run.skipped.map((s) => `; ${s}`).join("")}`, ...res.notes);
    return res.findings;
}
/**
 * The baseline as committed in another tree (the PR base), so a change cannot baseline its own findings. Read by the
 * same parser as scan's and diff's, so the three commands accept and reject the same files with the same messages.
 */
export function baselineAt(tree, label) {
    // "./": relative to the scanned directory even when that is a subdirectory of the git repository.
    const text = tree.read(`./${BASELINE_FILE}`);
    return text === undefined ? undefined : parseBaseline(text, `${BASELINE_FILE} at ${label}`);
}
