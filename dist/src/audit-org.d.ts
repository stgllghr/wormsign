import type { Finding } from "./types.js";
import type { IocSet, RepoPattern } from "./iocs.js";
export interface AuditOptions {
    org: string;
    token: string;
    iocs: IocSet;
    fetchImpl?: typeof fetch;
    apiBase?: string;
    /** Upper bound on repositories that get per-repository checks (workflows, branches, runners). */
    maxRepos?: number;
    /** Visibility flips within this window count as a burst. */
    burstWindowMs?: number;
    burstThreshold?: number;
    /** Only audit-log events on or after this day are considered. */
    since?: Date;
}
export interface AuditResult {
    findings: Finding[];
    notes: string[];
    /** Set when a worm check got no answer anywhere, or the checks stopped early; the CLI then fails even without findings. */
    incomplete?: string;
}
interface Repo {
    name: string;
    full_name: string;
    private: boolean;
    description: string | null;
    archived?: boolean;
}
export declare function matchRepoPattern(p: RepoPattern, repo: Pick<Repo, "name" | "description">): boolean;
export declare function auditOrg(opts: AuditOptions): Promise<AuditResult>;
export {};
