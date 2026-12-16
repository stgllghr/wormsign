/** "72h", "3d", "1 week", "90m" -> milliseconds. A bare number is rejected: the unit would be a guess. */
export declare function parseDuration(input: string): number;
export declare function formatDuration(ms: number): string;
