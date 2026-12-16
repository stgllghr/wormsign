/** A scalar's string: quotes removed, and '' in a single-quoted one read as ' (as pnpm 11.16.0 does, verified). */
export declare const unquote: (v: string) => string;
/**
 * A read key's value: a scalar (quotes kept: a quoted "false" is a string, not the boolean), a list as one line, a
 * map, or (pathsValue) the paths a setting names, unquoted.
 */
export type YamlValue = string | string[] | Map<string, YamlValue>;
/** A settings file's values for the keys its checks read, what in it this reader does not model, and a digest of its text. */
export interface YamlDoc {
    values: Map<string, YamlValue>;
    problems: string[];
    digest: string;
}
/** A line's text and 1-based number. */
interface Line {
    text: string;
    n: number;
}
type Fail = (why: string, n: number) => undefined;
/** Reads a key's value from the rest of its line and the lines under it, or reports why it cannot. */
export type Reader = (head: Line, under: Line[], fail: Fail) => YamlValue | undefined;
/** A YAML 1.2 null: a spelling of it, or nothing. */
export declare const NULL: RegExp;
/** A one-line scalar, with nothing under its key. */
export declare const scalarValue: Reader;
/** A list of scalars, as one line: "- a - b" from a block list, a one-level flow list "[a, b]", or null. Any item makes it a finding. */
export declare const listValue: Reader;
/** A block map whose values `read` reads, or null or "{}" for an empty one. */
export declare const mapOf: (read: Reader) => Reader;
/**
 * The paths that `keys` of a YAML settings file name, read with the strict subset above. `problems` lists what the
 * reader does not model anywhere in the file; a caller that follows these paths must fail closed on any.
 */
export declare function yamlPaths(text: string, keys: string[]): {
    values: Map<string, string[]>;
    problems: string[];
};
/** Reads the keys `readers` names from a YAML settings file. A lone CR ends a line, as in YAML (verified, pnpm 11.16.0). */
export declare function readYaml(text: string, readers: Map<string, Reader>): YamlDoc;
/** A scalar or list setting, as one line. */
export declare const yamlText: (v: YamlValue | undefined) => string | undefined;
/** A map setting (empty when unset). */
export declare const yamlMap: (v: YamlValue | undefined) => Map<string, YamlValue>;
export {};
