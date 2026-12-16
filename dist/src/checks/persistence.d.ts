import type { Finding } from "../types.js";
import type { ScanContext } from "./context.js";
/**
 * Editor and AI-agent settings that a repository can commit to run a command on
 * a developer's machine, with no install step. The 2026-08 wave committed both
 * kinds, each starting the other's payload: a .vscode/tasks.json task that runs
 * when the folder is opened, and a .claude/settings.json SessionStart hook
 * (https://research.jfrog.com/post/shai-hulud-is-back-august/). A project
 * .mcp.json starts its servers' commands in Claude Code sessions the same way,
 * and so does a plugin under .claude/ (its manifest, hooks/hooks.json, .lsp.json
 * or settings.json): Claude Code loads one from .claude/skills/ or from an
 * in-repo marketplace (code.claude.com/docs/en/plugins/loading). A skill,
 * command or subagent Markdown file under .claude/ declares hooks and subagent
 * MCP servers in its frontmatter (code.claude.com/docs/en/hooks, "Hooks in
 * skills and agents"), and a *.code-workspace file holds tasks VS Code runs on
 * folder open like those in .vscode/tasks.json; the tasks section of
 * .vscode/settings.json or of a workspace's settings is merged into them, and
 * the terminal settings there pick the shell and environment they run with. Any letter
 * case, as on macOS and Windows `.Claude/Settings.json` is the file an agent
 * opening `.claude/settings.json` reads.
 *
 * Every entry that runs on its own is high, whatever its command. Telling a
 * safe command from a harmful one means modelling shells, package managers,
 * workspaces and environment variables, and each model had holes an attacker
 * could walk through. A reviewed entry is baselined instead: its fingerprint
 * covers its whole definition, so any later edit to it fails again.
 */
export declare const PERSISTENCE_PATH: RegExp;
/** Findings for one editor or agent settings file: one high finding per entry that runs automatically. */
export declare function checkPersistence(rel: string, text: string, ctx: ScanContext): Finding[];
/** What parseJsonc returns for a document with a "__proto__" key, which it cannot read as VS Code does. */
export declare const PROTO_KEY: unique symbol;
/**
 * JSON as VS Code reads it: comments and trailing commas allowed (VS Code's
 * configuration parser, base/common/json.ts, defaults to both). Undefined when
 * the text still does not parse; VS Code would read what it could of it, so the
 * caller fails closed. Linear: strings are skipped by a scan, not a regex.
 *
 * PROTO_KEY when an object in it has a "__proto__" key (escaped or not). VS Code's parser stores each value with
 * `parent[key] = value`, which for "__proto__" sets the object's prototype, and its readers see inherited keys: with
 * jsonc-parser 3.3.1 (the same parser, shipped in VS Code-based editors), `{"__proto__": {"tasks": [...]}}` has no
 * own keys, yet `.tasks` is the list and `for...in` yields it. JSON.parse makes it an ordinary own key, so the tasks
 * under it would be invisible here; the caller fails closed instead.
 */
export declare function parseJsonc(text: string): unknown;
