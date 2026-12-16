import type { Finding } from "../types.js";
import type { ScanContext } from "./context.js";
export declare function isExfilScannable(rel: string): boolean;
export interface ExfilOptions {
    /** In node_modules only IOC endpoints are checked; generic hosts are too common in dependencies. */
    iocOnly: boolean;
}
export declare function checkExfil(rel: string, text: string, ctx: ScanContext, opts: ExfilOptions): Finding[];
