import { parse as parseYaml } from "yaml";

export interface Parsed {
  data: Record<string, unknown>;
  body: string;
}

/** Control characters other than tab/newline/CR, plus bidi and zero-width characters (REQ-576). */
// eslint-disable-next-line no-control-regex
export const FORBIDDEN_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\uFFFE\uFFFF]/;

export class FrontMatterError extends Error {
  constructor(public readonly path: string, message: string) {
    super(`${path}: ${message}`);
  }
}

/**
 * Bun's native YAML 1.2 parser misparsed unquoted line ranges (e.g. `lines: 298-309` -> `298`) and some
 * mappings in Bun 1.3.x. Require Bun >= 1.4.0 before enabling the native fast path; older versions fall back
 * cleanly to the `yaml` npm parser.
 */
export function isBunYamlVersionSupported(version: string | undefined): boolean {
  if (!version) return false;
  const match = /^(\d+)\.(\d+)/.exec(version.trim());
  if (!match) return false;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  return major > 1 || (major === 1 && minor >= 4);
}

const bunGlobal = (globalThis as {
  Bun?: { version?: string; YAML?: { parse?: (s: string) => unknown } };
}).Bun;

const bunYamlParse: ((s: string) => unknown) | undefined =
  isBunYamlVersionSupported(bunGlobal?.version) && typeof bunGlobal?.YAML?.parse === "function"
    ? bunGlobal.YAML.parse
    : undefined;

// Reusable flat buffer for zero-allocation duplicate-key checking: triples of (indent, keyStart, keyEnd).
let keySlots = new Int32Array(3 * 512);
function ensureKeySlots(need: number): void {
  if (need <= keySlots.length) return;
  const next = new Int32Array(Math.max(need, keySlots.length * 2));
  next.set(keySlots);
  keySlots = next;
}

function keysEqual(s: string, a0: number, a1: number, b0: number, b1: number): boolean {
  const len = a1 - a0;
  if (len !== b1 - b0) return false;
  for (let i = 0; i < len; i++) if (s.charCodeAt(a0 + i) !== s.charCodeAt(b0 + i)) return false;
  return true;
}

/**
 * Only plain ASCII identifier keys (`[A-Za-z_][A-Za-z0-9_-]*`) that cannot be canonicalized by YAML 1.2 core schema
 * (booleans, nulls, numbers) or split by whitespace/tabs/nested sequence dashes are accepted for the Bun native path.
 */
function isSafePlainKey(s: string, start: number, end: number): boolean {
  const len = end - start;
  if (len <= 0) return false;
  const c0 = s.charCodeAt(start);
  if (!((c0 >= 65 && c0 <= 90) || (c0 >= 97 && c0 <= 122) || c0 === 95)) return false; // [A-Za-z_]
  for (let i = start + 1; i < end; i++) {
    const ch = s.charCodeAt(i);
    if (!((ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || (ch >= 48 && ch <= 57) || ch === 95 || ch === 45)) {
      return false; // [A-Za-z0-9_-]
    }
  }
  if (len === 4) {
    const sub = s.slice(start, end);
    if (sub === "true" || sub === "True" || sub === "TRUE" || sub === "null" || sub === "Null" || sub === "NULL") return false;
  } else if (len === 5) {
    const sub = s.slice(start, end);
    if (sub === "false" || sub === "False" || sub === "FALSE") return false;
  }
  return true;
}

function isBlockScalarIndicator(s: string, start: number, end: number): boolean {
  const len = end - start;
  if (len !== 1 && len !== 2) return false;
  const c0 = s.charCodeAt(start);
  if (c0 !== 124 && c0 !== 62) return false; // | or >
  if (len === 1) return true;
  const c1 = s.charCodeAt(start + 1);
  return c1 === 45 || c1 === 43; // - or +
}

/**
 * Single-pass validator for a single-line JSON-style flow value (`{...}` or `[...]`) so common
 * inline objects like `agent: {"tool":"codex",...}` and `subagents: [{"model":"...",...}]` stay on
 * `Bun.YAML.parse` instead of falling back to the ~40x slower JS `yaml` parser. Only accepts strict
 * JSON syntax (double-quoted keys/strings, JSON primitives, balanced `{}`/`[]`) with verified-unique
 * keys inside every object; anything else (aliases, anchors, tags, unquoted/duplicate keys) returns
 * false and falls back to `yaml`.
 */
function isSafeJsonFlowValue(s: string, start: number, end: number): boolean {
  let k = start;
  const skipWs = () => {
    while (k < end) {
      const c = s.charCodeAt(k);
      if (c === 32 || c === 9) k++;
      else break;
    }
  };
  const readJsonString = (): string | null => {
    if (k >= end || s.charCodeAt(k) !== 34) return null;
    const contentStart = k + 1;
    k++;
    let hasEscape = false;
    while (k < end) {
      const c = s.charCodeAt(k);
      if (c === 92) { // '\'
        hasEscape = true;
        k += 2;
        if (k > end) return null;
        continue;
      }
      if (c === 34) {
        const raw = s.slice(contentStart, k);
        k++;
        if (!hasEscape) return raw;
        try {
          return JSON.parse(`"${raw}"`) as string;
        } catch {
          return null;
        }
      }
      if (c < 32) return null;
      k++;
    }
    return null;
  };
  const parseValue = (depth: number): boolean => {
    if (depth > 6) return false;
    skipWs();
    if (k >= end) return false;
    const c = s.charCodeAt(k);
    if (c === 34) return readJsonString() !== null;
    if (c === 123) { // '{'
      k++;
      skipWs();
      if (k < end && s.charCodeAt(k) === 125) { k++; return true; }
      const keys = new Set<string>();
      while (k < end) {
        skipWs();
        const key = readJsonString();
        if (key === null || keys.has(key)) return false;
        keys.add(key);
        skipWs();
        if (k >= end || s.charCodeAt(k) !== 58) return false; // ':'
        k++;
        if (!parseValue(depth + 1)) return false;
        skipWs();
        if (k >= end) return false;
        const sep = s.charCodeAt(k);
        if (sep === 125) { k++; return true; } // '}'
        if (sep !== 44) return false; // ','
        k++;
      }
      return false;
    }
    if (c === 91) { // '['
      k++;
      skipWs();
      if (k < end && s.charCodeAt(k) === 93) { k++; return true; }
      while (k < end) {
        if (!parseValue(depth + 1)) return false;
        skipWs();
        if (k >= end) return false;
        const sep = s.charCodeAt(k);
        if (sep === 93) { k++; return true; } // ']'
        if (sep !== 44) return false; // ','
        k++;
      }
      return false;
    }
    if (c === 116 && s.startsWith("true", k)) { k += 4; return true; }
    if (c === 102 && s.startsWith("false", k)) { k += 5; return true; }
    if (c === 110 && s.startsWith("null", k)) { k += 4; return true; }
    // JSON number: optional '-', digits, optional '.digits', optional exponent
    if (c === 45 || (c >= 48 && c <= 57)) {
      if (c === 45) k++;
      if (k >= end) return false;
      const d0 = s.charCodeAt(k);
      if (d0 === 48) {
        k++;
      } else if (d0 >= 49 && d0 <= 57) {
        k++;
        while (k < end && s.charCodeAt(k) >= 48 && s.charCodeAt(k) <= 57) k++;
      } else {
        return false;
      }
      if (k < end && s.charCodeAt(k) === 46) {
        k++;
        if (k >= end || s.charCodeAt(k) < 48 || s.charCodeAt(k) > 57) return false;
        while (k < end && s.charCodeAt(k) >= 48 && s.charCodeAt(k) <= 57) k++;
      }
      if (k < end && (s.charCodeAt(k) === 101 || s.charCodeAt(k) === 69)) {
        k++;
        if (k < end && (s.charCodeAt(k) === 43 || s.charCodeAt(k) === 45)) k++;
        if (k >= end || s.charCodeAt(k) < 48 || s.charCodeAt(k) > 57) return false;
        while (k < end && s.charCodeAt(k) >= 48 && s.charCodeAt(k) <= 57) k++;
      }
      return true;
    }
    return false;
  };
  if (!parseValue(0)) return false;
  skipWs();
  if (k === end) return true;
  // Allow trailing `# comment` preceded by whitespace
  return s.charCodeAt(k) === 35 && k > start && (s.charCodeAt(k - 1) === 32 || s.charCodeAt(k - 1) === 9);
}

function isYamlSpecialFloatAt(s: string, start: number, end: number, dotIdx: number): boolean {
  if (dotIdx + 4 > end) return false;
  const c1 = s.charCodeAt(dotIdx + 1);
  const c2 = s.charCodeAt(dotIdx + 2);
  const c3 = s.charCodeAt(dotIdx + 3);
  const isInf = (c1 === 105 || c1 === 73) && (c2 === 110 || c2 === 78) && (c3 === 102 || c3 === 70);
  const isNan = (c1 === 110 || c1 === 78) && (c2 === 97 || c2 === 65) && (c3 === 110 || c3 === 78);
  if (!isInf && !isNan) return false;
  if (dotIdx + 4 < end) {
    const next = s.charCodeAt(dotIdx + 4);
    if (next !== 32 && next !== 9 && next !== 93 && next !== 44 && next !== 35) return false;
  }
  if (dotIdx === start) return true;
  const prev = s.charCodeAt(dotIdx - 1);
  if (prev === 32 || prev === 9 || prev === 91 || prev === 44) return true;
  if (isInf && (prev === 43 || prev === 45)) { // '+' or '-' before .inf
    if (dotIdx - 1 === start) return true;
    const beforeSign = s.charCodeAt(dotIdx - 2);
    return beforeSign === 32 || beforeSign === 9 || beforeSign === 91 || beforeSign === 44;
  }
  return false;
}

function isSafeValueSpan(s: string, start: number, end: number): boolean {
  if (start >= end) return true;
  const vc = s.charCodeAt(start);
  if (vc === 123 || vc === 91) {
    if (isSafeJsonFlowValue(s, start, end)) return true;
  }
  if (vc === 38 || vc === 42 || vc === 33 || vc === 123) return false; // &, *, !, {
  let bracketDepth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let k = start; k < end; k++) {
    const ch = s.charCodeAt(k);
    if (inDouble) {
      if (ch === 92) { k++; continue; }
      if (ch === 34) inDouble = false;
      continue;
    }
    if (inSingle) {
      if (ch === 39) {
        if (k + 1 < end && s.charCodeAt(k + 1) === 39) { k++; continue; }
        inSingle = false;
      }
      continue;
    }
    if (ch === 34) { inDouble = true; continue; }
    if (ch === 39) { inSingle = true; continue; }
    if (ch === 35 && k > start && (s.charCodeAt(k - 1) === 32 || s.charCodeAt(k - 1) === 9)) break;
    if (ch === 123 || ch === 125 || ch === 38 || ch === 42 || ch === 33) return false; // {, }, &, *, !
    if (ch === 58 && (k + 1 === end || s.charCodeAt(k + 1) === 32 || s.charCodeAt(k + 1) === 9)) return false; // unquoted ':' followed by whitespace/EOL
    if (ch === 46 && isYamlSpecialFloatAt(s, start, end, k)) return false; // .inf / .nan YAML 1.2 special floats
    if (ch === 91) { bracketDepth++; continue; } // [
    if (ch === 93) {
      if (bracketDepth <= 0) return false;
      bracketDepth--;
      continue;
    }
    if (bracketDepth > 0 && ch === 58) return false; // ':' inside [...] could be a flow mapping [a: 1]
  }
  return !inSingle && !inDouble && bracketDepth === 0;
}

/**
 * Guard for Bun's native YAML 1.2 parser: Bun.YAML.parse is ~8x faster and builds flat strings with zero JS AST
 * garbage, but unlike `yaml` with `{ uniqueKeys: true, maxAliasCount: 0 }` it silently overwrites duplicate keys
 * and resolves aliases. Zero-allocation single-pass scanner: returns true only for straightforward block YAML with
 * verified-unique keys and no anchors, aliases, tags, or flow mappings; everything else falls back to `yaml`.
 */
function isSafeForBunYaml(yamlText: string): boolean {
  if (yamlText.includes("\r") || yamlText.includes("\t")) return false;
  const len = yamlText.length;
  let slotCount = 0; // number of (indent, k0, k1) triples currently on the active mapping stack
  let blockScalarIndent = -1;
  let lineStart = 0;

  while (lineStart < len) {
    let lineEnd = yamlText.indexOf("\n", lineStart);
    if (lineEnd < 0) lineEnd = len;

    let p = lineStart;
    while (p < lineEnd && yamlText.charCodeAt(p) === 32) p++;
    const curLineStart = lineStart;
    const indent = p - curLineStart;
    lineStart = lineEnd + 1;

    if (p === lineEnd) continue; // blank line
    const first = yamlText.charCodeAt(p);
    if (first === 35) continue; // '#' comment
    if (first === 9 || first === 91 || first === 123 || first === 38 || first === 42 || first === 33) return false; // tab, [, {, &, *, !

    if (blockScalarIndent >= 0) {
      if (indent > blockScalarIndent) continue;
      blockScalarIndent = -1;
    }

    // Sequence item: `-` or `- ...`
    if (first === 45 && (p + 1 === lineEnd || yamlText.charCodeAt(p + 1) === 32)) {
      // Pop only deeper mappings (> indent); sibling mapping keys at `indent` remain active in the parent mapping.
      while (slotCount > 0 && keySlots[(slotCount - 1) * 3]! > indent) slotCount--;
      let q = p + 2;
      while (q < lineEnd && (yamlText.charCodeAt(q) === 32 || yamlText.charCodeAt(q) === 9)) q++;
      if (q < lineEnd) {
        const c0 = yamlText.charCodeAt(q);
        if (c0 === 33 || c0 === 45 || c0 === 91 || c0 === 123 || c0 === 38 || c0 === 42) return false; // ! - [ { & *
        const colon = yamlText.indexOf(":", q);
        if (colon > q && colon < lineEnd && (colon + 1 === lineEnd || yamlText.charCodeAt(colon + 1) === 32)) {
          if (!isSafePlainKey(yamlText, q, colon)) return false;
          const itemIndent = q - curLineStart;
          let v0 = colon + 1;
          while (v0 < lineEnd && (yamlText.charCodeAt(v0) === 32 || yamlText.charCodeAt(v0) === 9)) v0++;
          let v1 = lineEnd;
          while (v1 > v0 && (yamlText.charCodeAt(v1 - 1) === 32 || yamlText.charCodeAt(v1 - 1) === 9)) v1--;
          if (v0 < v1) {
            if (!isSafeValueSpan(yamlText, v0, v1)) return false;
            if (isBlockScalarIndicator(yamlText, v0, v1)) blockScalarIndent = itemIndent;
          }
          ensureKeySlots((slotCount + 1) * 3);
          keySlots[slotCount * 3] = itemIndent;
          keySlots[slotCount * 3 + 1] = q;
          keySlots[slotCount * 3 + 2] = colon;
          slotCount++;
        } else if (!isSafeValueSpan(yamlText, q, lineEnd)) {
          return false;
        }
      }
      continue;
    }

    // Mapping key: `key: val`
    const colon = yamlText.indexOf(":", p);
    if (colon <= p || colon >= lineEnd) return false;
    if (colon + 1 < lineEnd && yamlText.charCodeAt(colon + 1) !== 32) return false;
    if (!isSafePlainKey(yamlText, p, colon)) return false;

    // Pop any deeper mappings
    while (slotCount > 0 && keySlots[(slotCount - 1) * 3]! > indent) slotCount--;
    // Check for duplicate key at this exact indent level (walk backwards while indent matches)
    for (let s = slotCount - 1; s >= 0 && keySlots[s * 3]! === indent; s--) {
      if (keysEqual(yamlText, keySlots[s * 3 + 1]!, keySlots[s * 3 + 2]!, p, colon)) return false;
    }
    ensureKeySlots((slotCount + 1) * 3);
    keySlots[slotCount * 3] = indent;
    keySlots[slotCount * 3 + 1] = p;
    keySlots[slotCount * 3 + 2] = colon;
    slotCount++;

    let v0 = colon + 1;
    while (v0 < lineEnd && (yamlText.charCodeAt(v0) === 32 || yamlText.charCodeAt(v0) === 9)) v0++;
    let v1 = lineEnd;
    while (v1 > v0 && (yamlText.charCodeAt(v1 - 1) === 32 || yamlText.charCodeAt(v1 - 1) === 9)) v1--;
    if (v0 < v1) {
      if (!isSafeValueSpan(yamlText, v0, v1)) return false;
      if (isBlockScalarIndicator(yamlText, v0, v1)) blockScalarIndent = indent;
    }
  }
  return true;
}

/** Parse a Markdown file with a leading `---` YAML block. Throws FrontMatterError when malformed. */
export function parseFrontMatter(text: string, path = "<input>"): Parsed {
  const normalized = text.includes("\r") ? text.replace(/\r\n?/g, "\n") : text;
  if (!normalized.startsWith("---\n")) throw new FrontMatterError(path, "missing front matter");
  const fenceRe = /\n---[ \t]*(?:\n|$)/g;
  fenceRe.lastIndex = 4;
  const fenceMatch = fenceRe.exec(normalized);
  if (!fenceMatch) throw new FrontMatterError(path, "unterminated front matter");
  const yamlText = normalized.slice(4, fenceMatch.index);
  if (FORBIDDEN_CHARS.test(yamlText)) throw new FrontMatterError(path, "control or bidirectional characters in front matter");
  let data: unknown;
  let usedNative = false;
  if (bunYamlParse && isSafeForBunYaml(yamlText)) {
    try {
      data = bunYamlParse(yamlText);
      usedNative = true;
    } catch {
      // Fall back to `yaml` for consistent error messages and full YAML 1.2 edge-case handling.
    }
  }
  if (!usedNative) {
    try {
      // YAML 1.2 core schema: no custom tags, dates stay strings.
      data = parseYaml(yamlText, { schema: "core", uniqueKeys: true, maxAliasCount: 0 });
    } catch (e) {
      throw new FrontMatterError(path, `invalid YAML: ${(e as Error).message}`);
    }
  }
  if (data === null || typeof data !== "object" || Array.isArray(data)) throw new FrontMatterError(path, "front matter is not a mapping");
  if (!usedNative) flattenStrings(data);
  const body = normalized.slice(fenceMatch.index + fenceMatch[0].length);
  return { data: data as Record<string, unknown>, body };
}

const NEVER = /\uFFFF\uFFFF\uFFFF/;

/**
 * The YAML parser builds a quoted or folded value piece by piece, and the engine keeps such a string as a tree of its
 * pieces until something reads it as a whole. With every record loaded (21,290 on 2026-12-13, 47 million characters
 * of front matter) those trees held 1.1 GB of the 1.46 GB the loaded tree took; the same strings stored flat take
 * 0.34 GB. A regular-expression search makes the engine store the string flat. The value does not change.
 */
function flattenStrings(v: unknown): void {
  if (typeof v === "string") NEVER.test(v);
  else if (Array.isArray(v)) for (const x of v) flattenStrings(x);
  else if (v && typeof v === "object") for (const x of Object.values(v)) flattenStrings(x);
}
