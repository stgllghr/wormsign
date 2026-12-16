export declare const SKILL_NAME = "wormsign";
export declare const MANIFEST = ".wormsign-skill.json";
export declare const bundledSkillDir: string;
export declare const AGENTS: readonly ["claude", "codex", "cursor"];
export type Agent = (typeof AGENTS)[number];
export declare const ACTIONS: readonly ["install", "check", "uninstall"];
export type Action = (typeof ACTIONS)[number];
export declare function parseAction(s: string | undefined): Action;
/** --agent values: comma-separated and repeatable; undefined when none was given. */
export declare function parseAgents(values: string[] | undefined): Agent[] | undefined;
/**
 * The home folder the user-level targets are under: $HOME when it is an absolute path, else the system's home folder
 * if that is one. An empty or relative HOME would otherwise put the skill under the working directory.
 */
export declare function userHome(env: Record<string, string | undefined>, fallback?: () => string): string;
export interface Where {
    home: string;
    env: Record<string, string | undefined>;
    /** --project: the git root; unset for the user folders. */
    projectRoot?: string;
}
/** Claude Code's folder: $CLAUDE_CONFIG_DIR when it is absolute, else ~/.claude. */
export declare function claudeDir(w: Where): string;
/** The agents whose user folders exist. */
export declare function detectAgents(w: Where): Agent[];
export interface Target {
    agents: Agent[];
    skillsDir: string;
    dir: string;
    /** No path component below this one may be a symbolic link: the project root, or the skills folder itself. */
    guardFrom: string;
}
/**
 * One target per folder. Codex reads .agents/skills; Cursor reads that folder and Claude Code's, so Cursor shares
 * Claude Code's copy when both are selected (and Cursor reads that folder), and Codex's otherwise: the .agents copy is
 * written only for Codex, or for Cursor without Claude Code.
 */
export declare function targetsFor(agents: Agent[], w: Where): Target[];
export interface Bundle {
    version: string;
    files: Map<string, Buffer>;
}
export declare function loadBundle(dir?: string, version?: string): Bundle;
export declare function manifestText(b: Bundle): string;
export interface Inspection {
    /** absent: nothing at that path; ours: a folder with a wormsign manifest; foreign: anything else. */
    state: "absent" | "ours" | "foreign";
    why?: string;
    version?: string;
    /** In the manifest, not on disk. */
    lost: string[];
    /** On disk, differing from the manifest. */
    edited: string[];
    /** On disk, not in the manifest. */
    extra: string[];
    odd: string[];
    /** Files holding anything but printable ASCII and newline. */
    notPlain: string[];
    /** In this release's skill, not in the manifest. */
    missing: string[];
    /** In the manifest with a hash other than this release's, or in the manifest and not in this release's skill. */
    differs: string[];
    /** The manifest's version or files differ from this release's skill. */
    outdated: boolean;
}
export declare function inspect(dir: string, bundle: Bundle): Inspection;
/** Nothing on disk differs from what wormsign wrote there. */
export declare const unedited: (i: Inspection) => boolean;
/** Exactly this release's skill. */
export declare const current: (i: Inspection) => boolean;
export interface Outcome {
    lines: string[];
    code: 0 | 1;
}
export interface Options {
    agents?: Agent[];
    dryRun: boolean;
    force: boolean;
}
/** The renames and removals that put a new copy in place of an old one, or take a copy out. Tests pass their own. */
export interface FsOps {
    rename(from: string, to: string): void;
    remove(path: string): void;
}
export declare function runSkills(action: Action, o: Options, where: Where, bundleOrDir?: Bundle | string, ops?: FsOps): Outcome;
