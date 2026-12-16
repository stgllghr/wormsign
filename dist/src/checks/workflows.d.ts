import type { Finding } from "../types.js";
import type { ScanContext } from "./context.js";
export declare const WORKFLOW_PATH: RegExp;
/**
 * The most lines one `${{ }}` expression may take in. GitHub's expressions are conditions and values: of the 2,530 in
 * the workflows and actions of the false-positive corpus's 15 repositories, 13 span lines, the longest 9. A `${{` with
 * no `}}` within this many lines is reported as not checked, so a stray `${{` cannot join the rest of a file into one.
 */
export declare const MAX_EXPRESSION_LINES = 50;
export declare function checkWorkflow(file: string, text: string, ctx: ScanContext): Finding[];
