import type { Finding } from "../types.js";
import type { ScanContext } from "./context.js";
export declare const NM_PACKAGE_JSON: RegExp;
/**
 * Checks one installed package: IOC name@version, and any install-time script.
 * Every package with an install script is reported (WS-NM-001) because the point
 * of the deep scan is an inventory of what ran code at install time.
 */
export declare function checkInstalledPackage(rel: string, abs: string, text: string, ctx: ScanContext): Finding[];
