/**
 * Tekhnea Canonical JSON (TCJ), a profile of RFC 8785 (JSON Canonicalization Scheme).
 * See SPEC.md section 4 for the exact rules.
 */

export class CanonicalizationError extends Error {
  override name = "CanonicalizationError";
}

/** Maximum number of nested objects and arrays. The outermost container has depth 1. */
export const MAX_JSON_DEPTH = 64;
const DEPTH_MESSAGE = `JSON nesting is too deep (maximum depth ${MAX_JSON_DEPTH})`;

export class JsonDepthError extends SyntaxError {
  override name = "JsonDepthError";
  constructor() {
    super(DEPTH_MESSAGE);
  }
}

/** Check the depth of an in-memory value without recursion. */
export function checkJsonDepth(value: unknown): void {
  const stack: { value: unknown; depth: number }[] = [{ value, depth: 1 }];
  while (stack.length > 0) {
    const item = stack.pop()!;
    const v = item.value;
    if (typeof v !== "object" || v === null) continue;
    if (item.depth > MAX_JSON_DEPTH) throw new CanonicalizationError(DEPTH_MESSAGE);
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) {
        const child: unknown = v[i];
        if (typeof child === "object" && child !== null) stack.push({ value: child, depth: item.depth + 1 });
      }
    } else {
      for (const key of Object.keys(v)) {
        const child = (v as Record<string, unknown>)[key];
        if (typeof child === "object" && child !== null) stack.push({ value: child, depth: item.depth + 1 });
      }
    }
  }
}

/** Largest integer that round-trips exactly through an IEEE-754 double. */
const MAX_SAFE = Number.MAX_SAFE_INTEGER;

/**
 * Serialize a JSON value to its canonical form.
 * Throws CanonicalizationError for values that have no interoperable canonical form.
 */
export function canonicalize(value: unknown): string {
  return serialize(value, "$");
}

function serialize(value: unknown, path: string, depth = 1): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "string":
      checkString(value, path);
      return JSON.stringify(value);
    case "number":
      return serializeNumber(value, path);
    case "object":
      break;
    default:
      throw new CanonicalizationError(`${path}: ${typeof value} is not a JSON value`);
  }
  if (depth > MAX_JSON_DEPTH) throw new CanonicalizationError(DEPTH_MESSAGE);
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      if (item === undefined) throw new CanonicalizationError(`${path}[${i}]: undefined array item`);
      parts.push(serialize(item, `${path}[${i}]`, depth + 1));
    }
    return "[" + parts.join(",") + "]";
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new CanonicalizationError(`${path}: only plain objects, arrays and primitives can be canonicalized`);
  }
  const obj = value as Record<string, unknown>;
  // RFC 8785: sort property names by UTF-16 code units, which is exactly
  // what JavaScript's default string comparison does.
  const keys = Object.keys(obj).sort();
  const parts: string[] = [];
  for (const key of keys) {
    const v = obj[key];
    if (v === undefined) continue; // same as JSON.stringify: undefined properties are omitted
    checkString(key, path);
    parts.push(JSON.stringify(key) + ":" + serialize(v, `${path}.${key}`, depth + 1));
  }
  return "{" + parts.join(",") + "}";
}

function serializeNumber(n: number, path: string): string {
  if (!Number.isFinite(n)) throw new CanonicalizationError(`${path}: NaN and Infinity are not allowed`);
  if (Number.isInteger(n) && Math.abs(n) > MAX_SAFE) {
    throw new CanonicalizationError(`${path}: integers larger than 2^53-1 are not allowed; use a string`);
  }
  // JSON.stringify implements ECMAScript Number::toString, as RFC 8785 requires.
  // It also turns -0 into "0".
  return JSON.stringify(n);
}

/** Reject lone surrogates, which have no valid UTF-8 encoding. */
function checkString(s: string, path: string): void {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new CanonicalizationError(`${path}: lone high surrogate in string`);
      }
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw new CanonicalizationError(`${path}: lone low surrogate in string`);
    }
  }
}

/**
 * Parse JSON text strictly: unlike JSON.parse, duplicate object keys are
 * rejected, because two parsers could otherwise disagree about which value wins.
 */
export function parseJsonStrict(text: string): unknown {
  let i = 0;
  let depth = 0;
  const n = text.length;

  function fail(msg: string): never {
    throw new SyntaxError(`${msg} at position ${i}`);
  }
  function ws(): void {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  }
  function value(): unknown {
    ws();
    if (i >= n) fail("Unexpected end of JSON");
    const c = text[i]!;
    if (c === "{" || c === "[") {
      if (depth >= MAX_JSON_DEPTH) throw new JsonDepthError();
      depth++;
      try {
        return c === "{" ? object() : array();
      } finally {
        depth--;
      }
    }
    if (c === '"') return string();
    if (text.startsWith("true", i)) { i += 4; return true; }
    if (text.startsWith("false", i)) { i += 5; return false; }
    if (text.startsWith("null", i)) { i += 4; return null; }
    return number();
  }
  function object(): Record<string, unknown> {
    i++; // {
    const out: Record<string, unknown> = Object.create(null);
    const seen = new Set<string>();
    ws();
    if (text[i] === "}") { i++; return out; }
    for (;;) {
      ws();
      if (text[i] !== '"') fail("Expected property name");
      const key = string();
      if (seen.has(key)) fail(`Duplicate object key ${JSON.stringify(key)}`);
      seen.add(key);
      ws();
      if (text[i] !== ":") fail("Expected ':'");
      i++;
      out[key] = value();
      ws();
      const c = text[i];
      if (c === ",") { i++; continue; }
      if (c === "}") { i++; return out; }
      fail("Expected ',' or '}'");
    }
  }
  function array(): unknown[] {
    i++; // [
    const out: unknown[] = [];
    ws();
    if (text[i] === "]") { i++; return out; }
    for (;;) {
      out.push(value());
      ws();
      const c = text[i];
      if (c === ",") { i++; continue; }
      if (c === "]") { i++; return out; }
      fail("Expected ',' or ']'");
    }
  }
  function string(): string {
    const start = i;
    i++; // opening quote
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        i++;
        return JSON.parse(text.slice(start, i)) as string;
      }
      if (c < 0x20) fail("Control character in string");
      if (c === 0x5c) {
        i++;
        const e = text[i];
        if (e === "u") {
          if (!/^[0-9a-fA-F]{4}$/.test(text.slice(i + 1, i + 5))) fail("Bad unicode escape");
          i += 5;
          continue;
        }
        if (e === undefined || !'"\\/bfnrt'.includes(e)) fail("Bad escape");
      }
      i++;
    }
    fail("Unterminated string");
  }
  function number(): number {
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i));
    if (!m) fail("Unexpected token");
    i += m[0].length;
    return Number(m[0]);
  }

  const result = value();
  ws();
  if (i !== n) fail("Unexpected trailing content");
  return result;
}
