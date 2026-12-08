/**
 * now-sdk's `path.join`, for the path it builds to credentials.enc.
 *
 * now-sdk 4.14 joins with `pathe` 1.x (re-exported as `path` by
 * @servicenow/sdk-build-core), not node:path, and the two disagree on values a user
 * can put in SN_SDK_CREDENTIALS_DIR. pathe turns every `\` into `/`, and it collapses
 * runs of `/` BEFORE that, so `//server/share` loses its UNC prefix while
 * `\\server\share` keeps it. An import that read a file now-sdk does not read (and
 * `now-sdk auth --delete all` would not delete) would describe the wrong file, so
 * this is a port, not an approximation. The QA gate (scripts/verify-sdk-path.mjs)
 * compares it with each allowlisted SDK's own credentialsFilePath().
 *
 * Ported from pathe 1.1.2 (https://github.com/unjs/pathe): join, normalize,
 * normalizeString, isAbsolute and normalizeWindowsPath, unchanged in behaviour.
 * Its licence follows.
 */

/*!
 * pathe — MIT License
 *
 * Copyright (c) Pooya Parsa <pooya@pi0.io> - Daniel Roe <daniel@roe.dev>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

const DRIVE_LETTER_START = /^[A-Za-z]:\//;
const UNC = /^[/\\]{2}/;
const IS_ABSOLUTE = /^[/\\](?![/\\])|^[/\\]{2}(?!\.)|^[A-Za-z]:[/\\]/;
const DRIVE_LETTER = /^[A-Za-z]:$/;

function normalizeWindowsPath(input: string): string {
    if (!input) return input;
    return input.replace(/\\/g, '/').replace(DRIVE_LETTER_START, (r) => r.toUpperCase());
}

function isAbsolute(p: string): boolean {
    return IS_ABSOLUTE.test(p);
}

/** Resolves `.` and `..` segments and drops empty ones. */
function normalizeString(path: string, allowAboveRoot: boolean): string {
    let res = '';
    let lastSegmentLength = 0;
    let lastSlash = -1;
    let dots = 0;
    let char: string | null = null;
    for (let index = 0; index <= path.length; ++index) {
        if (index < path.length) {
            char = path[index]!;
        } else if (char === '/') {
            break;
        } else {
            char = '/';
        }
        if (char === '/') {
            if (lastSlash === index - 1 || dots === 1) {
                // An empty or `.` segment: nothing to add.
            } else if (dots === 2) {
                if (res.length < 2 || lastSegmentLength !== 2 || res[res.length - 1] !== '.' || res[res.length - 2] !== '.') {
                    if (res.length > 2) {
                        const lastSlashIndex = res.lastIndexOf('/');
                        if (lastSlashIndex === -1) {
                            res = '';
                            lastSegmentLength = 0;
                        } else {
                            res = res.slice(0, lastSlashIndex);
                            lastSegmentLength = res.length - 1 - res.lastIndexOf('/');
                        }
                        lastSlash = index;
                        dots = 0;
                        continue;
                    } else if (res.length > 0) {
                        res = '';
                        lastSegmentLength = 0;
                        lastSlash = index;
                        dots = 0;
                        continue;
                    }
                }
                if (allowAboveRoot) {
                    res += res.length > 0 ? '/..' : '..';
                    lastSegmentLength = 2;
                }
            } else {
                if (res.length > 0) {
                    res += `/${path.slice(lastSlash + 1, index)}`;
                } else {
                    res = path.slice(lastSlash + 1, index);
                }
                lastSegmentLength = index - lastSlash - 1;
            }
            lastSlash = index;
            dots = 0;
        } else if (char === '.' && dots !== -1) {
            ++dots;
        } else {
            dots = -1;
        }
    }
    return res;
}

function normalize(input: string): string {
    if (input.length === 0) return '.';
    let path = normalizeWindowsPath(input);
    const isUNCPath = UNC.test(path);
    const isPathAbsolute = isAbsolute(path);
    const trailingSeparator = path[path.length - 1] === '/';
    path = normalizeString(path, !isPathAbsolute);
    if (path.length === 0) {
        if (isPathAbsolute) return '/';
        return trailingSeparator ? './' : '.';
    }
    if (trailingSeparator) path += '/';
    if (DRIVE_LETTER.test(path)) path += '/';
    if (isUNCPath) {
        if (!isPathAbsolute) return `//./${path}`;
        return `//${path}`;
    }
    return isPathAbsolute && !isAbsolute(path) ? `/${path}` : path;
}

/** pathe's `join`: forward-slash runs collapse first, then backslashes become `/`. */
export function sdkPathJoin(...parts: string[]): string {
    let joined: string | undefined;
    for (const part of parts) {
        if (part && part.length > 0) joined = joined === undefined ? part : `${joined}/${part}`;
    }
    if (joined === undefined) return '.';
    return normalize(joined.replace(/\/\/+/g, '/'));
}
