import type { Finding } from "../types.js";
import type { ParsedLockfile } from "../lockfile/index.js";
import type { ScanContext } from "./context.js";
/** Git sources, including the codeload.github.com archives yarn 1 and pnpm record for github: dependencies. */
export declare function isGitSpec(resolved: string): boolean;
export declare function checkLockfile(lock: ParsedLockfile, ctx: ScanContext): Finding[];
