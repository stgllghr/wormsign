export interface IO {
    stdout(s: string): void;
    stderr(s: string): void;
    env: Record<string, string | undefined>;
    now(): Date;
    fetchImpl?: typeof fetch;
    /** How soak waits before retrying a registry request (tests pass one that does not wait). Default: a timer. */
    sleep?: (ms: number) => Promise<void>;
    /** Whether stdout is a terminal (process.stdout.isTTY), so a human report printed there is on the person's screen. */
    stdoutIsTTY?: boolean;
}
export declare const EXIT: {
    readonly OK: 0;
    readonly FINDINGS: 1;
    readonly ERROR: 2;
};
interface Parsed {
    command: string;
    positionals: string[];
    flags: Map<string, string[]>;
}
/** What each command accepts. Anything else is a usage error: a dropped argument would be a silent false green. */
export declare const COMMANDS: Record<string, {
    usage: string;
    min: number;
    max: number;
    flags: string[];
}>;
export declare function parseArgs(argv: string[]): Parsed;
export declare function run(argv: string[], io: IO): Promise<number>;
export {};
