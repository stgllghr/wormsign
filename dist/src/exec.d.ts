export type Program = {
    path: string;
} | {
    refused: string;
} | {
    missing: string;
};
/** Is `p` at or under `root`? Both absolute. */
export declare function isInside(p: string, root: string): boolean;
/** The program `name` on env's PATH, unless it is inside one of `roots` (see the module comment). Never throws. */
export declare function findProgram(name: string, env: Record<string, string | undefined>, roots: string[]): Program;
