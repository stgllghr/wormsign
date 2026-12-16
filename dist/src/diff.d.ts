import type { Finding } from "./types.js";
import type { ScanContext } from "./checks/context.js";
import type { Tree } from "./tree.js";
export interface DiffResult {
    findings: Finding[];
    notes: string[];
}
export interface DiffOptions {
    /** Path prefixes skipped on both sides (the baseline's ignorePaths). */
    ignore?: string[];
}
/** Also read by scan (WS-LC-004), so the two commands agree on which files these are. */
export declare const isGateConfig: (path: string) => boolean;
/**
 * Repository files that head's package-manager config names as code to run, relative to the config file as yarn 4.10
 * and pnpm 11.16 resolve them: yarnPath, plugins and injectEnvironmentFiles (.yarnrc.yml; an env file can set
 * NODE_OPTIONS=--require=...), yarn-path (.yarnrc), pnpmfile and globalPnpmfile (pnpm-workspace.yaml in pnpm 11),
 * pnpmfile and global-pnpmfile (.npmrc in pnpm 9) and script-shell (.npmrc, npm runs every script with it).
 * Pointing them somewhere else edits the config, which is gated. The YAML files are read with the same strict
 * subset as soak (Yarn 4.10.3 also reads `"yarnPath":` and `yarnPath :`), and a YAML config with anything outside it
 * is returned in `unread`, since the code it names could not be found. scan follows the same paths (WS-LC-004).
 */
export declare function configuredCode(head: Tree): {
    paths: Set<string>;
    unread: Finding[];
};
export declare function diffTrees(base: Tree, head: Tree, ctx: ScanContext, opts?: DiffOptions): DiffResult;
