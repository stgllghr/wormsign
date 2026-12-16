import type { Finding } from "../types.js";
import type { ScanContext } from "./context.js";
/** Run for every consumer when the package is installed from a registry. */
export declare const INSTALL_HOOKS: readonly ["preinstall", "install", "postinstall"];
/**
 * Every script an install runs in the project itself and its workspaces. Checked by writing a marker from every
 * candidate script: npm 10.9.2 (`install` and `ci`) ran all but pnpm:devPreinstall; pnpm 11.16.0 ran pre/post/install,
 * the prepare family and pnpm:devPreinstall; yarn 1.22.22 ran pre/post/install, prepublish and prepare. Those beyond
 * INSTALL_HOOKS do not run when the package is installed as a registry dependency, so scan checks only their content
 * ("prepare" alone is usually husky); diff reports any change to any of them.
 */
export declare const LOCAL_INSTALL_HOOKS: readonly ["preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare", "predependencies", "dependencies", "postdependencies", "pnpm:devPreinstall"];
export interface PackageJsonLike {
    name?: string;
    version?: string;
    private?: boolean;
    scripts?: Record<string, unknown>;
    [field: string]: unknown;
}
/** The manifest as an object, or undefined when it is not one: `null`, `[]` and `"x"` all parse without error. */
export declare function parseManifest(text: string): PackageJsonLike | undefined;
export declare function suspiciousReasons(cmd: string): string[];
/**
 * Names a script may execute. Recall comes first, because WS-LC-003 is the only
 * signal for a payload whose name alone is low severity: every word counts
 * (`cat x | node`, `node < x`, `--require=x`, `NODE_OPTIONS`, `npx tsx x`) except
 * one in an output position, a `>` target or an output flag's value such as
 * `--outfile dist/bundle.js`. Node resolves `node bundle` and `require('./bundle')`
 * to bundle.js, so those also yield the `.js` name. Best effort, not a shell parser.
 */
export declare function executedFiles(cmd: string): string[];
/** The scanned project: its real path, and whether a posix path relative to it is one the baseline excludes from the scan. */
export interface Project {
    root: string;
    isIgnored: (rel: string) => boolean;
    /** The baseline's ignorePaths prefixes, relative to root. */
    ignored?: string[];
}
/**
 * Checks one package.json that belongs to the project being scanned (not
 * node_modules; see checkInstalledPackage for those).
 */
export declare function checkLifecycle(file: string, text: string, ctx: ScanContext, project?: Project): Finding[];
/**
 * Which package managers run `node-gyp rebuild` at install for a .gyp file named `name` beside this manifest, so that
 * gyp runs the shell command in each `<!(...)` expansion. Each tests a script by truthiness, so `"install": ""` counts
 * as none.
 * - npm 10.9.2 (@npmcli/run-script, @npmcli/package-json): any *.gyp file, with no install or preinstall script and
 *   gypfile not false.
 * - pnpm 11.16.0: binding.gyp, with no install or preinstall script. It does not read gypfile.
 * - Yarn 1.22.22: binding.gyp, with no install script. It reads neither preinstall nor gypfile.
 * The binding.gyp test ignores case, as macOS and Windows file systems do.
 */
export declare function gypRunners(pkg: {
    scripts?: unknown;
    gypfile?: unknown;
}, name: string): string[];
/** "a", "a and b", "a, b and c". */
export declare const joinAnd: (xs: readonly string[]) => string;
/**
 * Whether npm installs a dependency spec from a local path. Follows
 * npm-package-arg 12 (npm 10.9.2): a spec is local when it starts with file:,
 * ".", "~/" or a drive letter, or when it is not a URL or GitHub user/repo
 * shorthand and has a slash or a tarball name. A "%" can make npm's shorthand
 * parse fail, so a spec with one is never shorthand.
 */
export declare function isLocalSpec(spec: string): boolean;
/**
 * WS-SC-900 for each override in a pnpm-workspace.yaml that installs from a
 * place the scan does not read. pnpm 11.16 reads overrides there, not from
 * package.json, resolves a file: value against the workspace root, and ran the
 * install scripts of `evil: "file:./node_modules/.cache/evil"` (verified with
 * dangerouslyAllowAllBuilds; without it pnpm still installed the package). With
 * no YAML parser, only a block map of one-line scalars under a top-level
 * `overrides:` is read; any other shape fails closed.
 *
 * Also WS-SC-900 for each `packages:` pattern that can match a package the scan
 * does not read, as for npm and yarn workspaces: pnpm 11.16.0 installed
 * `vendor/x` from `packages: ["vendor/*"]`, with vendor in ignorePaths, and ran
 * its postinstall. Only a block list of one-line scalars, or a one-line flow
 * list of them, is read; any other shape fails closed.
 */
export declare function checkPnpmWorkspace(file: string, text: string, project: Project): Finding[];
export declare function contentFindings(file: string, hook: string, cmd: string, line: number | undefined, ctx: ScanContext): Finding[];
