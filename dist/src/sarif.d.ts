import type { Finding, Severity } from "./types.js";
export declare function sarifLevel(s: Severity): "error" | "warning" | "note";
export declare function compareFindings(a: Finding, b: Finding): number;
/** Deterministic SARIF 2.1.0 (no timestamps, sorted), so output can be diffed and golden-tested. */
export declare function toSarif(findings: Finding[], toolVersion: string): unknown;
