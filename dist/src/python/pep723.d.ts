/**
 * PEP 723 inline script metadata: the `# /// script` block, read the way uv reads it.
 *
 * uv's parser (crates/uv-scripts/src/lib.rs, ScriptTag::parse, read at uv 0.10.9 and 0.12.21) is the reference:
 * 1. Find the FIRST occurrence of the bytes "# /// script". None: no block.
 * 2. It must start the file or follow "\r" or "\n"; otherwise: no block (uv does not look further).
 * 3. The text before it and from it on must be UTF-8 (an error in uv).
 * 4. From there, lines are split as Rust's str::lines does (on "\n" and "\r\n"; a bare "\r" stays in the line), and
 *    the first line must be exactly "# /// script" (so a trailing space, or a bare "\r" after the tag, is no block).
 * 5. Following lines that are "#" or start with "# " are the block body ("#" or "# " removed); the first other line
 *    ends it. The closing line is the LAST body line that is exactly "///"; none is an error ("unclosed").
 * 6. The body before the closing line, joined with "\n", is TOML.
 * uv 0.12.21 also refuses a second complete `script` block after the first; 0.10.9 does not.
 *
 * So a BOM before the tag, an indented tag and a tag with trailing spaces are not blocks (uv runs such a script
 * without installing anything). What uv would refuse, or what another reader may see differently, is a problem:
 * - a tag line uv does not use: any line that is exactly "# /// script" when lines are split as Python's universal
 *   newlines split them ("\r\n", "\r" or "\n"), other than the one uv opens the block at. That covers a second block
 *   (0.10.9 and 0.12.21 disagree), a tag after a first "# /// script" that is not at a line start, and a tag ended by a
 *   bare "\r" (Python tools read a block there, uv does not);
 * - an unclosed block, bytes that are not UTF-8, and a body that is not valid TOML.
 */
import { type TomlTable } from "./toml.js";
export type ScriptBlock = {
    kind: "none";
} | {
    kind: "block";
    metadata: TomlTable; /** 1-based line of the opening tag */
    line: number;
} | {
    kind: "problem";
    problem: string;
};
/** Reads the script block of a file's bytes. Never throws. */
export declare function parseScriptBlock(bytes: Uint8Array): ScriptBlock;
