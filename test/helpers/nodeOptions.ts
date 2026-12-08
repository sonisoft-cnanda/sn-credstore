/**
 * A `--require` for NODE_OPTIONS that survives spaces in the path. Node splits
 * NODE_OPTIONS on spaces unless a value is double-quoted, and inside quotes a backslash
 * escapes the next character, so backslashes (Windows paths) and quotes are escaped.
 */
export function requireOption(path: string): string {
    return `--require "${path.replace(/[\\"]/g, '\\$&')}"`;
}
