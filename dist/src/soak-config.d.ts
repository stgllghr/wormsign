import type { Finding } from "./types.js";
import type { ParsedLockfile } from "./lockfile/index.js";
export type Manager = "npm" | "pnpm" | "yarn" | "bun";
/** First release that enforces the setting. Older releases accept it and ignore it (verified for npm 10.9.2). */
export declare const ENFORCED_SINCE: Record<Manager, string>;
/** The settings in .npmrc text. The last occurrence of a key wins, as in npm (verified with npm 10.9.2). */
export declare function npmrcEntries(text: string): Map<string, string>;
export declare function npmrcValue(text: string, key: string): string | undefined;
/** A number of days as npm reads min-release-age (a Number): undefined for an empty or non-numeric value. */
export declare function parseDays(raw: string): number | undefined;
export declare function readNpmrc(text: string): {
    days: number;
    raw: string;
} | undefined;
/**
 * bunfig.toml [install] minimumReleaseAge, in seconds. Bun reads bunfig.toml as TOML, where `604_800` is the integer
 * 604800: Bun 1.3's lexer drops the underscores (src/interchange/toml/lexer.zig), Bun 1.4's accepts one only between
 * digits (src/parsers/toml.rs, check_underscore). So the value is read as a TOML decimal integer: digits, single
 * underscores between digits, no leading zero. Any other value (a float, a hex integer, a string, `604__800`) comes back
 * without seconds, and the check reports it as unreadable (WS-SK-004) instead of passing it or calling it missing.
 * harden-dev.sh's H07 reads it the same way (test/harden.test.ts holds both to one table).
 */
export declare function readBunfig(text: string): {
    seconds?: number;
    raw: string;
} | undefined;
/** bunfig.toml [install] minimumReleaseAgeExcludes, joined to one line (arrays may span lines). */
export declare function bunExcludes(text: string): string | undefined;
export interface InstalledVersion {
    version?: string;
    /** Where the version came from, for the message. */
    source: string;
}
/**
 * The package manager version that runs in a project in `dir` (relative to `root`). A committed
 * yarnPath or packageManager pin decides it, from the nearest file in dir or its parents up to the
 * root that sets one: Yarn runs the nearest yarnPath (verified, Yarn 4.10.3) and corepack uses the
 * nearest package.json with a packageManager field (verified, corepack in Node 23.11). Otherwise the
 * binary is asked from the filesystem root. It is never run inside the scanned tree or a shared temp
 * directory: Yarn runs the yarnPath of a .yarnrc.yml in its working directory or any parent
 * (verified, Yarn 1.22.22), and anyone can write one into /tmp.
 */
export declare function installedVersion(manager: Manager, root: string, env: Record<string, string | undefined>, dir?: string): InstalledVersion;
/** Where package-manager settings come from besides the scanned tree. */
export interface RcSources {
    /** Text of the user-level .npmrc, if any. */
    userNpmrc?: string;
    /** Text of the user-level ~/.yarnrc.yml, if any. */
    userYarnrc?: string;
    /** Where pnpm 11's global config.yaml is (for messages) and its text, if any. */
    userPnpm?: [where: string, text: string];
    env?: Record<string, string | undefined>;
}
/**
 * What else the tree holds. A caller that says it has Python inputs must also say whether it has npm inputs: leaving
 * that out does not compile, so the no-package-manager finding is never dropped by an omission.
 */
export type TreeInputs = {
    /** The tree has Python lockfiles or manifests. */
    pythonInputs?: false;
    /** The tree has npm, pnpm, Yarn or bun inputs: a lockfile (read or not), a package.json or a bunfig.toml. */
    npmInputs?: boolean;
} | {
    pythonInputs: true;
    npmInputs: boolean;
};
export type ConfigOptions = RcSources & TreeInputs & {
    minAgeMs: number;
    /** Which version of `manager` runs in `dir` (relative to the root). */
    versionOf: (manager: Manager, dir: string) => InstalledVersion;
};
export declare function checkSoakConfig(root: string, locks: ParsedLockfile[], opts: ConfigOptions): Finding[];
/** A configured registry: scope "" is the default, "@x" one scope's, "*" every package (a setting that could not be read). */
export interface RegistrySetting {
    scope: string;
    url: string;
    where: string;
}
/**
 * Every registry an install of this lockfile may be configured to use. All sources are kept, not
 * only the one that would win, so a registry set anywhere fails closed instead of leaking a private
 * name to --registry. Sources (verified npm 10.9.2, pnpm 10.16.0 and 11.16.0, Yarn 4.10.3):
 * npm, pnpm and Yarn Classic read the lockfile directory's .npmrc, the user's, and npm_config_* /
 * pnpm_config_* variables; pnpm 11 also reads registry and registries in pnpm-workspace.yaml and its global config.yaml;
 * Yarn Berry reads npmRegistryServer and npmScopes from its .yarnrc.yml files and YARN_NPM_REGISTRY_SERVER.
 * A settings file that could not be interpreted counts as an unknown registry for every package.
 */
export declare function installRegistries(root: string, lock: ParsedLockfile, src: RcSources): RegistrySetting[];
/** A user-level settings file: undefined when it does not exist; any other read error stops the run, since its settings would be unknown. */
export declare function readUserFile(path: string): string | undefined;
