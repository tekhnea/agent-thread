/*
 * Browser verifier for Tekhnea handoff record v0.
 * GENERATED from the compiled reference verifier (src/canonical.ts, src/trusted-keys.ts, src/verify.ts, src/record.ts)
 * by src/build-browser-verifier.ts. Do not edit by hand; run npm run viewer:build.
 * Hashing and Ed25519 use WebCrypto (viewer/webcrypto-shim.js).
 */
(function (root) {
"use strict";
const FORMAT = "tekhnea.handoff/v0";
const ESCALATION_REASONS = ["money", "legal", "low_confidence", "human_request"];
const PUBLIC_KEY_PREFIX = "ed25519:";
// ---- WebCrypto replacements for the node:crypto functions used by the verifier ----
const subtle = (globalThis.crypto && globalThis.crypto.subtle) || null;
const utf8 = new TextEncoder();

async function sha256Hex(data) {
  const bytes = typeof data === "string" ? utf8.encode(data) : data;
  const digest = new Uint8Array(await subtle.digest("SHA-256", bytes));
  let s = "";
  for (let i = 0; i < digest.length; i++) s += (digest[i] < 16 ? "0" : "") + digest[i].toString(16);
  return "sha256:" + s;
}

/** sha256 over the UTF-8 bytes of the canonical JSON of value. */
async function hashCanonical(value) {
  return await sha256Hex(canonicalize(value));
}

function isHash(v) {
  return typeof v === "string" && /^sha256:[0-9a-f]{64}$/.test(v);
}

const B64URL = /^[A-Za-z0-9_-]+$/;

function b64urlToBytes(s) {
  let t = s.replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4 !== 0) t += "=";
  const bin = atob(t);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Same checks and error messages as decodePublicKey in src/crypto.ts.
function decodePublicKey(encoded) {
  if (typeof encoded !== "string" || !encoded.startsWith(PUBLIC_KEY_PREFIX)) {
    throw new Error("public key must start with 'ed25519:'");
  }
  const x = encoded.slice(PUBLIC_KEY_PREFIX.length);
  let bytes = null;
  if (B64URL.test(x)) {
    try { bytes = b64urlToBytes(x); } catch (e) { bytes = null; }
  }
  if (bytes === null || bytes.length !== 32) {
    throw new Error("public key must be 32 bytes of base64url");
  }
  return bytes;
}

function bytesToB64url(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function encodePublicKey(decoded) {
  const bytes = decoded instanceof Uint8Array ? decoded : decodePublicKey(decoded);
  if (bytes.length !== 32) throw new Error("not an Ed25519 public key");
  return PUBLIC_KEY_PREFIX + bytesToB64url(bytes);
}

let ed25519Supported = null;
async function supportsEd25519() {
  if (ed25519Supported !== null) return ed25519Supported;
  try {
    await subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    ed25519Supported = true;
  } catch (e) {
    ed25519Supported = false;
  }
  return ed25519Supported;
}

async function verifyBytes(publicKey, data, signature) {
  if (typeof signature !== "string" || !B64URL.test(signature)) return false;
  let sig;
  try { sig = b64urlToBytes(signature); } catch (e) { return false; }
  if (sig.length !== 64) return false;
  let keyBytes;
  try { keyBytes = decodePublicKey(publicKey); } catch (e) { return false; }
  if (!(await supportsEd25519())) {
    const err = new Error("This browser cannot check Ed25519 signatures. Use a current browser, or check with tekhnea-verify.");
    err.code = "ed25519_unsupported";
    throw err;
  }
  try {
    const key = await subtle.importKey("raw", keyBytes, { name: "Ed25519" }, false, ["verify"]);
    return await subtle.verify({ name: "Ed25519" }, key, sig, data);
  } catch (e) {
    return false;
  }
}

/** Domain-separated bytes signed for an event: "tekhnea.handoff/v0 event\n" + event.hash */
function eventSigningBytes(eventHash) {
  return utf8.encode("tekhnea.handoff/v0 event\n" + eventHash);
}

/** Domain-separated bytes signed for a seal: "tekhnea.handoff/v0 seal\n" + canonical({event_count, final_hash, sealed_at, sealed_by}) */
function sealSigningBytes(seal) {
  const core = { final_hash: seal.final_hash, event_count: seal.event_count, sealed_at: seal.sealed_at };
  if (seal.sealed_by !== undefined) core.sealed_by = seal.sealed_by;
  return utf8.encode("tekhnea.handoff/v0 seal\n" + canonicalize(core));
}

/**
 * Tekhnea Canonical JSON (TCJ), a profile of RFC 8785 (JSON Canonicalization Scheme).
 * See SPEC.md section 4 for the exact rules.
 */
class CanonicalizationError extends Error {
    name = "CanonicalizationError";
}
/** Maximum number of nested objects and arrays. The outermost container has depth 1. */
const MAX_JSON_DEPTH = 64;
const DEPTH_MESSAGE = `JSON nesting is too deep (maximum depth ${MAX_JSON_DEPTH})`;
class JsonDepthError extends SyntaxError {
    name = "JsonDepthError";
    constructor() {
        super(DEPTH_MESSAGE);
    }
}
/** Check the depth of an in-memory value without recursion. */
function checkJsonDepth(value) {
    const stack = [{ value, depth: 1 }];
    while (stack.length > 0) {
        const item = stack.pop();
        const v = item.value;
        if (typeof v !== "object" || v === null)
            continue;
        if (item.depth > MAX_JSON_DEPTH)
            throw new CanonicalizationError(DEPTH_MESSAGE);
        if (Array.isArray(v)) {
            for (let i = 0; i < v.length; i++) {
                const child = v[i];
                if (typeof child === "object" && child !== null)
                    stack.push({ value: child, depth: item.depth + 1 });
            }
        }
        else {
            for (const key of Object.keys(v)) {
                const child = v[key];
                if (typeof child === "object" && child !== null)
                    stack.push({ value: child, depth: item.depth + 1 });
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
function canonicalize(value) {
    return serialize(value, "$");
}
function serialize(value, path, depth = 1) {
    if (value === null)
        return "null";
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
    if (depth > MAX_JSON_DEPTH)
        throw new CanonicalizationError(DEPTH_MESSAGE);
    if (Array.isArray(value)) {
        const parts = [];
        for (let i = 0; i < value.length; i++) {
            const item = value[i];
            if (item === undefined)
                throw new CanonicalizationError(`${path}[${i}]: undefined array item`);
            parts.push(serialize(item, `${path}[${i}]`, depth + 1));
        }
        return "[" + parts.join(",") + "]";
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
        throw new CanonicalizationError(`${path}: only plain objects, arrays and primitives can be canonicalized`);
    }
    const obj = value;
    // RFC 8785: sort property names by UTF-16 code units, which is exactly
    // what JavaScript's default string comparison does.
    const keys = Object.keys(obj).sort();
    const parts = [];
    for (const key of keys) {
        const v = obj[key];
        if (v === undefined)
            continue; // same as JSON.stringify: undefined properties are omitted
        checkString(key, path);
        parts.push(JSON.stringify(key) + ":" + serialize(v, `${path}.${key}`, depth + 1));
    }
    return "{" + parts.join(",") + "}";
}
function serializeNumber(n, path) {
    if (!Number.isFinite(n))
        throw new CanonicalizationError(`${path}: NaN and Infinity are not allowed`);
    if (Number.isInteger(n) && Math.abs(n) > MAX_SAFE) {
        throw new CanonicalizationError(`${path}: integers larger than 2^53-1 are not allowed; use a string`);
    }
    // JSON.stringify implements ECMAScript Number::toString, as RFC 8785 requires.
    // It also turns -0 into "0".
    return JSON.stringify(n);
}
/** Reject lone surrogates, which have no valid UTF-8 encoding. */
function checkString(s, path) {
    for (let i = 0; i < s.length; i++) {
        const c = s.charCodeAt(i);
        if (c >= 0xd800 && c <= 0xdbff) {
            const next = s.charCodeAt(i + 1);
            if (!(next >= 0xdc00 && next <= 0xdfff)) {
                throw new CanonicalizationError(`${path}: lone high surrogate in string`);
            }
            i++;
        }
        else if (c >= 0xdc00 && c <= 0xdfff) {
            throw new CanonicalizationError(`${path}: lone low surrogate in string`);
        }
    }
}
/**
 * Parse JSON text strictly: unlike JSON.parse, duplicate object keys are
 * rejected, because two parsers could otherwise disagree about which value wins.
 */
function parseJsonStrict(text) {
    let i = 0;
    let depth = 0;
    const n = text.length;
    function fail(msg) {
        throw new SyntaxError(`${msg} at position ${i}`);
    }
    function ws() {
        while (i < n) {
            const c = text.charCodeAt(i);
            if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d)
                i++;
            else
                break;
        }
    }
    function value() {
        ws();
        if (i >= n)
            fail("Unexpected end of JSON");
        const c = text[i];
        if (c === "{" || c === "[") {
            if (depth >= MAX_JSON_DEPTH)
                throw new JsonDepthError();
            depth++;
            try {
                return c === "{" ? object() : array();
            }
            finally {
                depth--;
            }
        }
        if (c === '"')
            return string();
        if (text.startsWith("true", i)) {
            i += 4;
            return true;
        }
        if (text.startsWith("false", i)) {
            i += 5;
            return false;
        }
        if (text.startsWith("null", i)) {
            i += 4;
            return null;
        }
        return number();
    }
    function object() {
        i++; // {
        const out = Object.create(null);
        const seen = new Set();
        ws();
        if (text[i] === "}") {
            i++;
            return out;
        }
        for (;;) {
            ws();
            if (text[i] !== '"')
                fail("Expected property name");
            const key = string();
            if (seen.has(key))
                fail(`Duplicate object key ${JSON.stringify(key)}`);
            seen.add(key);
            ws();
            if (text[i] !== ":")
                fail("Expected ':'");
            i++;
            out[key] = value();
            ws();
            const c = text[i];
            if (c === ",") {
                i++;
                continue;
            }
            if (c === "}") {
                i++;
                return out;
            }
            fail("Expected ',' or '}'");
        }
    }
    function array() {
        i++; // [
        const out = [];
        ws();
        if (text[i] === "]") {
            i++;
            return out;
        }
        for (;;) {
            out.push(value());
            ws();
            const c = text[i];
            if (c === ",") {
                i++;
                continue;
            }
            if (c === "]") {
                i++;
                return out;
            }
            fail("Expected ',' or ']'");
        }
    }
    function string() {
        const start = i;
        i++; // opening quote
        while (i < n) {
            const c = text.charCodeAt(i);
            if (c === 0x22) {
                i++;
                return JSON.parse(text.slice(start, i));
            }
            if (c < 0x20)
                fail("Control character in string");
            if (c === 0x5c) {
                i++;
                const e = text[i];
                if (e === "u") {
                    if (!/^[0-9a-fA-F]{4}$/.test(text.slice(i + 1, i + 5)))
                        fail("Bad unicode escape");
                    i += 5;
                    continue;
                }
                if (e === undefined || !'"\\/bfnrt'.includes(e))
                    fail("Bad escape");
            }
            i++;
        }
        fail("Unterminated string");
    }
    function number() {
        const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i));
        if (!m)
            fail("Unexpected token");
        i += m[0].length;
        return Number(m[0]);
    }
    const result = value();
    ws();
    if (i !== n)
        fail("Unexpected trailing content");
    return result;
}


class TrustedKeysError extends Error {
    name = "TrustedKeysError";
}
function isObj(v) {
    return typeof v === "object" && v !== null && !Array.isArray(v);
}
function canonicalPublicKey(value, where) {
    if (typeof value !== "string")
        throw new TrustedKeysError(`${where} must be an ed25519: public key`);
    try {
        const encoded = encodePublicKey(decodePublicKey(value));
        if (encoded !== value)
            throw new Error("invalid key");
        return encoded;
    }
    catch {
        throw new TrustedKeysError(`${where} must be an ed25519: public key (32 bytes of base64url, no padding)`);
    }
}
function statusOf(entry, where) {
    if (entry.retired === true || entry.status === "retired") {
        if (entry.status !== undefined && entry.status !== "retired") {
            throw new TrustedKeysError(`${where}: status and retired disagree`);
        }
        return "retired";
    }
    if (entry.retired !== undefined && entry.retired !== false) {
        throw new TrustedKeysError(`${where}: retired must be true or false`);
    }
    if (entry.status === undefined || entry.status === "active")
        return "active";
    throw new TrustedKeysError(`${where}: status must be "active" or "retired"`);
}
function kidOf(entry, where, required) {
    const kid = entry.kid ?? entry.key_id;
    if (kid === undefined) {
        if (required)
            throw new TrustedKeysError(`${where} needs a key id ('kid')`);
        return null;
    }
    if (typeof kid !== "string" || kid.length === 0)
        throw new TrustedKeysError(`${where}: kid must be a non-empty string`);
    if (entry.kid !== undefined && entry.key_id !== undefined && entry.kid !== entry.key_id) {
        throw new TrustedKeysError(`${where}: kid and key_id disagree`);
    }
    return kid;
}
function parseKeyEntry(value, where, requireKid) {
    if (typeof value === "string") {
        if (requireKid)
            throw new TrustedKeysError(`${where} must be an object with kid and public_key`);
        return { kid: null, public_key: canonicalPublicKey(value, where), status: "active" };
    }
    if (!isObj(value))
        throw new TrustedKeysError(`${where} must be an ed25519: public key or a key object`);
    const publicKey = value.public_key ?? value.key;
    return {
        kid: kidOf(value, where, requireKid),
        public_key: canonicalPublicKey(publicKey, where),
        status: statusOf(value, where),
    };
}
function parseIssuerKeys(value, issuer) {
    const where = `trusted key for issuer ${JSON.stringify(issuer)}`;
    if (typeof value === "string")
        return [parseKeyEntry(value, where, false)];
    if (Array.isArray(value)) {
        if (value.length === 0)
            throw new TrustedKeysError(`${where} must list at least one key`);
        return value.map((entry, i) => parseKeyEntry(entry, `${where}[${i}]`, true));
    }
    if (!isObj(value))
        throw new TrustedKeysError(`${where} must be an ed25519: public key, a key object, or a list of keys`);
    if (Array.isArray(value.keys)) {
        if (value.keys.length === 0)
            throw new TrustedKeysError(`${where} must list at least one key`);
        return value.keys.map((entry, i) => parseKeyEntry(entry, `${where}.keys[${i}]`, true));
    }
    if (value.public_key !== undefined || value.key !== undefined || value.kid !== undefined || value.key_id !== undefined) {
        return [parseKeyEntry(value, where, true)];
    }
    throw new TrustedKeysError(`${where} must be an ed25519: public key or an object with a 'keys' list`);
}
/** Parse and normalize a trusted-keys object. Throws TrustedKeysError on invalid input. */
function normalizeTrustedKeys(input) {
    if (!isObj(input) || Object.keys(input).length === 0) {
        throw new TrustedKeysError("trusted keys must be a non-empty JSON object mapping issuer ids to keys");
    }
    const out = Object.create(null);
    for (const [issuer, value] of Object.entries(input)) {
        if (issuer.length === 0)
            throw new TrustedKeysError("trusted keys must have a non-empty issuer id");
        const keys = parseIssuerKeys(value, issuer);
        const seenKids = new Set();
        const seenKeys = new Set();
        for (const key of keys) {
            if (key.kid !== null) {
                if (seenKids.has(key.kid)) {
                    throw new TrustedKeysError(`trusted keys for issuer ${JSON.stringify(issuer)} repeat kid ${JSON.stringify(key.kid)}`);
                }
                seenKids.add(key.kid);
            }
            if (seenKeys.has(key.public_key)) {
                throw new TrustedKeysError(`trusted keys for issuer ${JSON.stringify(issuer)} repeat the same public key`);
            }
            seenKeys.add(key.public_key);
        }
        out[issuer] = keys;
    }
    return out;
}
function trustedKeysIssuerIds(keys) {
    return Object.keys(keys);
}
function lookupTrustedKeys(keys, issuer, kid) {
    if (!Object.prototype.hasOwnProperty.call(keys, issuer))
        return { keys: [] };
    const all = keys[issuer];
    if (kid === undefined)
        return { keys: all };
    const named = all.filter((k) => k.kid !== null);
    if (named.length === 0)
        return { keys: all };
    const matched = named.filter((k) => k.kid === kid);
    if (matched.length === 0) {
        return { keys: [], problem: `no trusted key with kid ${JSON.stringify(kid)} for issuer ${JSON.stringify(issuer)}` };
    }
    return { keys: matched };
}

async function headerHash(header) {
    return await hashCanonical(header);
}
async function computeEventHash(event) {
    const { hash: _h, signature: _s, ...rest } = event;
    return await hashCanonical(rest);
}
function effectiveScope(header) {
    if (header.scope === "internal" || header.scope === "external")
        return header.scope;
    if (header.scope !== undefined)
        return null;
    if (!Array.isArray(header.participants))
        return null;
    const sides = new Set(header.participants.map((p) => p?.side));
    return sides.size > 1 ? "external" : "internal";
}

const TYPE_RE = /^[a-z][a-z0-9_]*$/;
const TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
const HEADER_FIELDS = new Set(["format", "handoff_id", "created_at", "scope", "participants", "disclosure", "goal"]);
const PARTICIPANT_FIELDS = new Set(["id", "kind", "side", "display_name", "on_behalf_of", "public_key"]);
const EVENT_FIELDS = new Set([
    "seq", "type", "actor", "actor_kind", "on_behalf_of", "ts", "body", "disclosure", "prev_hash", "hash", "signature",
]);
const SEAL_FIELDS = new Set(["final_hash", "event_count", "sealed_at", "sealed_by", "signature"]);
const RECORD_FIELDS = new Set(["header", "events", "seal"]);
function isObj(v) {
    return typeof v === "object" && v !== null && !Array.isArray(v);
}
function isNonEmptyString(v) {
    return typeof v === "string" && v.length > 0;
}
function isTs(v) {
    if (typeof v !== "string")
        return false;
    const m = TS_RE.exec(v);
    if (!m || m[0] !== v)
        return false;
    const year = Number(v.slice(0, 4));
    const month = Number(v.slice(5, 7));
    const day = Number(v.slice(8, 10));
    const hour = Number(v.slice(11, 13));
    const minute = Number(v.slice(14, 16));
    const second = Number(v.slice(17, 19));
    if (month < 1 || month > 12 || day < 1)
        return false;
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
    if (day > days || hour > 23 || minute > 59 || second > 59)
        return false;
    return !Number.isNaN(Date.parse(v));
}
function short(h) {
    return typeof h === "string" ? h.slice(0, 19) + "…" : String(h);
}
class Ctx {
    errors = [];
    warnings = [];
    summary = {
        handoff_id: null,
        scope: null,
        events: 0,
        sealed: false,
        signed_events: 0,
        seal_signed: false,
        agent_disclosed: false,
        disclosure_label: null,
    };
    fail(kind, seq, message) {
        this.errors.push({ seq, kind, message });
    }
    result() {
        return { ok: this.errors.length === 0, errors: this.errors, warnings: this.warnings, summary: this.summary };
    }
}
/**
 * Verify a handoff record. Accepts the parsed record, the raw JSON text, or UTF-8 bytes.
 * Stops at the first break in the chain and classifies it as best it can.
 */
async function verifyRecord(input, options = {}) {
    const ctx = new Ctx();
    let record = input;
    if (typeof input === "string" || input instanceof Uint8Array) {
        let text;
        if (typeof input === "string") {
            text = input;
        }
        else {
            try {
                text = new TextDecoder("utf-8", { fatal: true }).decode(input);
            }
            catch {
                ctx.fail("malformed", null, "File is not valid UTF-8: invalid encoding.");
                return ctx.result();
            }
        }
        try {
            record = parseJsonStrict(text.replace(/^\uFEFF/, ""));
        }
        catch (e) {
            ctx.fail("malformed", null, e instanceof JsonDepthError ? e.message + "." : `File is not valid JSON: ${e.message}`);
            return ctx.result();
        }
    }
    let normalizedKeys;
    if (options.trustedKeys !== undefined) {
        try {
            normalizedKeys = normalizeTrustedKeys(options.trustedKeys);
        }
        catch (e) {
            ctx.fail("malformed", null, e instanceof TrustedKeysError ? e.message + "." : `Trusted keys are invalid: ${e.message}`);
            return ctx.result();
        }
    }
    try {
        if (isObj(record) && typeof input !== "string" && !(input instanceof Uint8Array))
            checkJsonDepth(record);
        await verifyInner(record, options, ctx, normalizedKeys);
    }
    catch (e) {
        if (e instanceof CanonicalizationError && e.message.startsWith("JSON nesting is too deep")) {
            ctx.fail("malformed", null, e.message + ".");
        }
        else if (e instanceof CanonicalizationError) {
            ctx.fail("malformed", null, `Record contains a value that cannot be canonicalized: ${e.message}`);
        }
        else {
            throw e;
        }
    }
    if (options.trustedKeys && isObj(record) && isObj(record.header) && Array.isArray(record.header.participants)) {
        const ids = new Set(record.header.participants.map((p) => (isObj(p) ? p.id : undefined)));
        const unmatched = Object.keys(options.trustedKeys).filter((id) => !ids.has(id));
        if (unmatched.length > 0) {
            ctx.warnings.push("WARNING: trusted key id(s) " + unmatched.map((id) => JSON.stringify(id)).join(", ") +
                " match no participant in this record and were not used. Check the participant ids for typos.");
        }
    }
    return ctx.result();
}
async function verifyInner(record, options, ctx, trustedKeys) {
    // ---- Record shape
    if (!isObj(record)) {
        ctx.fail("malformed", null, "Record must be a JSON object with 'header' and 'events'.");
        return;
    }
    for (const k of Object.keys(record)) {
        if (!RECORD_FIELDS.has(k)) {
            const name = k.length > 80 ? k.slice(0, 80) + "…" : k;
            ctx.fail("malformed", null, `Unknown top-level field '${name}': a record may only contain 'header', 'events' and 'seal'. ` +
                "Top-level fields other than these are not covered by any hash.");
            return;
        }
    }
    if (!isObj(record.header)) {
        ctx.fail("bad_header", null, "Record has no 'header' object.");
        return;
    }
    if (!Array.isArray(record.events)) {
        if (!checkHeader(record.header, ctx))
            return;
        ctx.fail("malformed", null, "Record has no 'events' array.");
        return;
    }
    const header = record.header;
    const events = record.events;
    ctx.summary.events = events.length;
    ctx.summary.sealed = record.seal !== undefined;
    // ---- Header
    if (!checkHeader(header, ctx))
        return;
    const hHash = await headerHash(header);
    const participants = new Map();
    for (const p of header.participants)
        participants.set(p.id, p);
    // ---- Seal shape (checked early so extra events after sealing can be classified)
    const sealRaw = record.seal;
    let sealedCount = null;
    if (sealRaw !== undefined) {
        if (!isObj(sealRaw)) {
            ctx.fail("malformed", null, "'seal' must be an object.");
            return;
        }
        const sealProblem = checkSealShape(sealRaw);
        if (sealProblem) {
            ctx.fail("malformed", null, `Seal: ${sealProblem}`);
            return;
        }
        sealedCount = sealRaw.event_count;
    }
    // ---- Events, in order; stop at the first break.
    const n = events.length;
    // Events beyond the sealed count were added after sealing; don't inspect them.
    const walkLimit = sealedCount !== null && sealedCount < n ? sealedCount : n;
    const seqAt = (j) => (isObj(events[j]) ? events[j].seq : undefined);
    let prevHash = hHash;
    for (let i = 0; i < walkLimit; i++) {
        const expected = i + 1;
        const raw = events[i];
        if (!isObj(raw)) {
            ctx.fail("malformed", null, `Event at position ${expected} is not a JSON object.`);
            return;
        }
        const seq = raw.seq;
        if (typeof seq !== "number" || !Number.isInteger(seq) || seq < 1) {
            ctx.fail("malformed", null, `Event at position ${expected} has a missing or invalid 'seq' (${JSON.stringify(seq)}).`);
            return;
        }
        if (seq !== expected) {
            classifySeqBreak(events, i, expected, seq, seqAt, ctx);
            return;
        }
        // seq is as expected: validate structure
        const problem = checkEventShape(raw, participants);
        if (problem) {
            ctx.fail("malformed", seq, `Event ${seq}: ${problem}`);
            return;
        }
        const ev = raw;
        // content hash
        const recomputed = await computeEventHash(ev);
        if (recomputed !== ev.hash) {
            ctx.fail("edited", seq, `Event ${seq} (${ev.type} by ${ev.actor}) was edited: its content does not match its stored hash ` +
                `(stored ${short(ev.hash)}, recomputed ${short(recomputed)}).`);
            return;
        }
        // link to previous
        if (ev.prev_hash !== prevHash) {
            // Is this event really the original successor, moved? Look for an event that links to prevHash.
            let successorElsewhere = -1;
            for (let j = i + 1; j < n; j++) {
                const o = events[j];
                if (isObj(o) && o.prev_hash === prevHash && await computeEventHash(o) === o.hash) {
                    successorElsewhere = j;
                    break;
                }
            }
            if (successorElsewhere >= 0) {
                ctx.fail("inserted", seq, `Event ${seq} (${ev.type} by ${ev.actor}) does not follow ${i === 0 ? "the header" : "event " + i}: ` +
                    `the event that does follow it is at position ${successorElsewhere + 1}. An event was inserted or replaced here.`);
            }
            else if (i === 0) {
                ctx.fail("bad_header", seq, `Event 1 does not link to the header: its prev_hash ${short(ev.prev_hash)} is not the header hash ` +
                    `${short(prevHash)}. The header was changed after the record was started, or event 1 was replaced.`);
            }
            else {
                ctx.fail("edited", seq, `Event ${seq} (${ev.type} by ${ev.actor}) does not link to event ${seq - 1}: its prev_hash ` +
                    `${short(ev.prev_hash)} is not the hash of event ${seq - 1} (${short(prevHash)}), and no later event links to it. ` +
                    `An event was removed and the numbering rewritten, or the chain was rewritten.`);
            }
            return;
        }
        // signature
        if (!await checkEventSignature(ev, participants, options, ctx, trustedKeys))
            return;
        prevHash = ev.hash;
    }
    // ---- Seal
    if (sealRaw !== undefined) {
        const seal = sealRaw;
        if (seal.event_count > n) {
            ctx.fail("truncated", n > 0 ? n : null, `Record is truncated: the seal covers ${seal.event_count} event(s) but only ${n} ${n === 1 ? "is" : "are"} present. ` +
                `${seal.event_count - n} event(s) were removed from the end.`);
            return;
        }
        if (seal.event_count < n) {
            ctx.fail("inserted", seal.event_count + 1, `Record has ${n} events but the seal covers only ${seal.event_count}: ${n - seal.event_count} event(s) were added after sealing.`);
            return;
        }
        if (seal.final_hash !== prevHash) {
            ctx.fail("edited", n > 0 ? n : null, `Seal does not match the record: seal final_hash ${short(seal.final_hash)} differs from the final hash ` +
                `${short(prevHash)} of the ${n} event(s) present, although the event count matches. The seal or the record was altered.`);
            return;
        }
        if (options.requireSeal && trustedKeys === undefined) {
            ctx.fail("bad_signature", null, "A required seal must be signed and verified against trusted keys. Pass trustedKeys (or --trusted-keys) with the seal signer's independently obtained public key.");
            return;
        }
        if (!await checkSealSignature(seal, participants, options, ctx, trustedKeys))
            return;
    }
    else {
        if (options.requireSeal) {
            ctx.fail("truncated", null, "Record is not sealed, and a seal is required. Events could have been removed from the end without detection.");
            return;
        }
        ctx.warnings.push("Record is not sealed: removal of events from the end cannot be detected.");
    }
    if (options.expectedSeal !== undefined) {
        if (sealRaw === undefined) {
            ctx.fail("truncated", null, `An expected seal (${short(options.expectedSeal)}) was given but the record is not sealed.`);
            return;
        }
        const seal = sealRaw;
        if (seal.final_hash !== options.expectedSeal) {
            ctx.fail("edited", null, `Seal final_hash ${short(seal.final_hash)} does not match the expected seal ${short(options.expectedSeal)}: ` +
                `this is not the record that was sealed and shared.`);
            return;
        }
    }
    if (ctx.summary.signed_events === 0 && !ctx.summary.seal_signed) {
        ctx.warnings.push("No signatures: the hash chain shows the record is internally consistent, but someone who rewrites the whole record can recompute it. " +
            "Compare the seal against a copy held by the other side.");
    }
}
function classifySeqBreak(events, i, expected, seq, seqAt, ctx) {
    const n = events.length;
    const positionsOf = (s) => {
        const out = [];
        for (let j = 0; j < n; j++)
            if (seqAt(j) === s)
                out.push(j + 1);
        return out;
    };
    const here = `position ${i + 1}`;
    if (seq > expected) {
        const later = positionsOf(expected).filter((p) => p > i + 1);
        if (later.length > 0) {
            ctx.fail("reordered", seq, `Events are out of order: expected event ${expected} at ${here} but found event ${seq}; event ${expected} is at position ${later[0]}.`);
        }
        else {
            const missing = [];
            for (let s = expected; s < seq; s++)
                missing.push(s);
            ctx.fail("deleted", seq, `Event(s) ${missing.join(", ")} missing: expected event ${expected} at ${here} but found event ${seq}, and ` +
                `event ${expected} does not appear anywhere in the record.`);
        }
        return;
    }
    // seq < expected
    const earlier = positionsOf(seq).filter((p) => p < i + 1);
    if (earlier.length > 0) {
        ctx.fail("inserted", seq, `Duplicate event number: event ${seq} appears at position ${earlier[0]} and again at ${here}, where event ${expected} was expected. ` +
            `An event was inserted or duplicated.`);
        return;
    }
    const laterExpected = positionsOf(expected).filter((p) => p > i + 1);
    if (laterExpected.length > 0) {
        ctx.fail("reordered", seq, `Events are out of order: expected event ${expected} at ${here} but found event ${seq}; event ${expected} is at position ${laterExpected[0]}.`);
        return;
    }
    ctx.fail("inserted", seq, `Unexpected event number: found event ${seq} at ${here}, where event ${expected} was expected, and event ${expected} does not appear later. ` +
        `An event was inserted or renumbered.`);
}
function checkHeader(header, ctx) {
    const h = header;
    const bad = (msg) => {
        ctx.fail("bad_header", null, "Header: " + msg);
        return false;
    };
    if (h.format !== FORMAT)
        return bad(`'format' must be "${FORMAT}" (got ${JSON.stringify(h.format)}).`);
    if (!isNonEmptyString(h.handoff_id))
        return bad("'handoff_id' must be a non-empty string.");
    ctx.summary.handoff_id = h.handoff_id;
    if (!isTs(h.created_at))
        return bad("'created_at' must be an RFC 3339 timestamp.");
    if (h.scope !== undefined && h.scope !== "internal" && h.scope !== "external") {
        return bad("'scope' must be 'internal' or 'external'.");
    }
    if (!Array.isArray(h.participants) || h.participants.length === 0)
        return bad("'participants' must be a non-empty array.");
    const ids = new Set();
    for (const [k, p] of h.participants.entries()) {
        if (!isObj(p))
            return bad(`participant #${k + 1} must be an object.`);
        if (!isNonEmptyString(p.id))
            return bad(`participant #${k + 1} needs a non-empty 'id'.`);
        if (ids.has(p.id))
            return bad(`duplicate participant id ${JSON.stringify(p.id)}.`);
        ids.add(p.id);
        if (p.kind !== "human" && p.kind !== "agent")
            return bad(`participant ${p.id}: 'kind' must be 'human' or 'agent'.`);
        if (!isNonEmptyString(p.side))
            return bad(`participant ${p.id}: 'side' must be a non-empty string.`);
        if (p.public_key !== undefined) {
            try {
                decodePublicKey(p.public_key);
            }
            catch (e) {
                return bad(`participant ${p.id}: invalid public_key (${e.message}).`);
            }
        }
        for (const f of Object.keys(p)) {
            if (!PARTICIPANT_FIELDS.has(f))
                ctx.warnings.push(`Header participant ${p.id}: extension field '${f}' (covered by the header hash).`);
        }
    }
    if (h.disclosure !== undefined) {
        const d = h.disclosure;
        if (!isObj(d) || typeof d.agent_involved !== "boolean" || typeof d.label !== "string") {
            return bad("'disclosure' must be an object with boolean 'agent_involved' and string 'label'.");
        }
    }
    for (const f of Object.keys(h)) {
        if (!HEADER_FIELDS.has(f))
            ctx.warnings.push(`Header: extension field '${f}' (covered by the header hash).`);
    }
    const scope = effectiveScope(header);
    ctx.summary.scope = scope;
    const sides = new Set(header.participants.map((p) => p.side));
    if (header.scope === "internal" && sides.size > 1) {
        ctx.warnings.push("Header declares scope 'internal' but participants belong to more than one side.");
    }
    const agents = header.participants.filter((p) => p.kind === "agent");
    const d = header.disclosure;
    ctx.summary.agent_disclosed = isObj(d) && d.agent_involved === true;
    ctx.summary.disclosure_label = isObj(d) && typeof d.label === "string" ? d.label : null;
    if (scope === "external" && agents.length > 0) {
        if (!isObj(d) || d.agent_involved !== true || !isNonEmptyString(d.label)) {
            return bad(`external handoff involves an agent (${agents.map((a) => a.id).join(", ")}) but has no disclosure with ` +
                `agent_involved: true and a label. External parties must be told an agent is involved.`);
        }
    }
    // Header must be canonicalizable.
    canonicalize(header);
    return true;
}
function checkEventShape(e, participants) {
    if (typeof e.type !== "string" || !TYPE_RE.test(e.type))
        return "'type' must match /^[a-z][a-z0-9_]*$/.";
    if (!isNonEmptyString(e.actor))
        return "'actor' must be a non-empty string.";
    const p = participants.get(e.actor);
    if (!p)
        return `actor ${JSON.stringify(e.actor)} is not listed in the header participants.`;
    if (e.actor_kind !== "human" && e.actor_kind !== "agent")
        return "'actor_kind' must be 'human' or 'agent'.";
    if (e.actor_kind !== p.kind)
        return `actor_kind '${e.actor_kind}' contradicts the header, where ${e.actor} is a ${p.kind}.`;
    if (!(e.on_behalf_of === null || isNonEmptyString(e.on_behalf_of)))
        return "'on_behalf_of' must be a string or null.";
    if (!isTs(e.ts))
        return "'ts' must be an RFC 3339 timestamp.";
    if (!("body" in e))
        return "'body' is required.";
    if (!isHash(e.prev_hash))
        return "'prev_hash' must be 'sha256:' followed by 64 lowercase hex characters.";
    if (!isHash(e.hash))
        return "'hash' must be 'sha256:' followed by 64 lowercase hex characters.";
    if (e.disclosure !== undefined) {
        const d = e.disclosure;
        if (!isObj(d) || typeof d.agent_involved !== "boolean" || typeof d.label !== "string") {
            return "'disclosure' must be an object with boolean 'agent_involved' and string 'label'.";
        }
    }
    if (e.type === "escalation") {
        const reason = isObj(e.body) ? e.body.reason : undefined;
        if (!ESCALATION_REASONS.includes(reason)) {
            return `escalation body.reason must be one of ${ESCALATION_REASONS.join(", ")}.`;
        }
    }
    if (e.signature !== undefined) {
        const problem = checkSignatureShape(e.signature);
        if (problem)
            return problem;
    }
    return null;
}
function checkSignatureShape(s) {
    if (!isObj(s) || s.alg !== "ed25519" || !isNonEmptyString(s.by) || typeof s.sig !== "string") {
        return "'signature' must be {alg: 'ed25519', by, sig}.";
    }
    if (s.kid !== undefined && !isNonEmptyString(s.kid))
        return "'signature.kid' must be a non-empty string.";
    return null;
}
function resolveKeys(id, kid, participants, trustedKeys) {
    if (trustedKeys && Object.prototype.hasOwnProperty.call(trustedKeys, id)) {
        const found = lookupTrustedKeys(trustedKeys, id, kid);
        return { keys: found.keys, trusted: true, ...(found.problem !== undefined ? { problem: found.problem } : {}) };
    }
    const headerKey = participants.get(id)?.public_key;
    return {
        keys: headerKey === undefined ? [] : [{ kid: null, public_key: headerKey, status: "active" }],
        trusted: false,
    };
}
async function matchSignature(candidates, bytes, sig) {
    for (const candidate of candidates) {
        if (await verifyBytes(candidate.public_key, bytes, sig.sig))
            return candidate;
    }
    return undefined;
}
async function checkEventSignature(ev, participants, options, ctx, trustedKeys) {
    const sig = ev.signature;
    const resolved = resolveKeys(ev.actor, sig?.kid, participants, trustedKeys);
    if (sig === undefined) {
        if (options.requireSignatures || (resolved.trusted && resolved.keys.length > 0)) {
            ctx.fail("bad_signature", ev.seq, `Event ${ev.seq} (${ev.type} by ${ev.actor}) is not signed, but a signature is required.`);
            return false;
        }
        return true;
    }
    if (sig.by !== ev.actor) {
        ctx.fail("bad_signature", ev.seq, `Event ${ev.seq} is signed by ${sig.by}, but its actor is ${ev.actor}.`);
        return false;
    }
    if (resolved.problem) {
        ctx.fail("bad_signature", ev.seq, `Event ${ev.seq}: ${resolved.problem}.`);
        return false;
    }
    if (resolved.keys.length === 0) {
        ctx.fail("bad_signature", ev.seq, `Event ${ev.seq} is signed by ${ev.actor}, but no public key for ${ev.actor} is available.`);
        return false;
    }
    const headerKey = participants.get(ev.actor)?.public_key;
    if (resolved.trusted && headerKey !== undefined && !resolved.keys.some((k) => k.public_key === headerKey)) {
        ctx.fail("bad_signature", ev.seq, `Event ${ev.seq}: the public key for ${ev.actor} in the header differs from the trusted key.`);
        return false;
    }
    const candidates = resolved.trusted && headerKey !== undefined
        ? resolved.keys.filter((k) => k.public_key === headerKey)
        : resolved.keys;
    const matched = await matchSignature(candidates, eventSigningBytes(ev.hash), sig);
    if (!matched) {
        ctx.fail("bad_signature", ev.seq, `Event ${ev.seq} (${ev.type} by ${ev.actor}) has an invalid signature: it was not signed by ${ev.actor}'s key, or was changed after signing.`);
        return false;
    }
    ctx.summary.signed_events++;
    return true;
}
function checkSealShape(s) {
    if (!isHash(s.final_hash))
        return "'final_hash' must be 'sha256:' followed by 64 lowercase hex characters.";
    if (typeof s.event_count !== "number" || !Number.isInteger(s.event_count) || s.event_count < 0) {
        return "'event_count' must be a non-negative integer.";
    }
    if (!isTs(s.sealed_at))
        return "'sealed_at' must be an RFC 3339 timestamp.";
    if (s.sealed_by !== undefined && !isNonEmptyString(s.sealed_by))
        return "'sealed_by' must be a non-empty string.";
    if (s.signature !== undefined) {
        const problem = checkSignatureShape(s.signature);
        if (problem)
            return problem;
    }
    return null;
}
async function checkSealSignature(seal, participants, options, ctx, trustedKeys) {
    const sig = seal.signature;
    if (sig === undefined) {
        if (options.requireSignatures || options.requireSeal) {
            ctx.fail("bad_signature", null, options.requireSeal
                ? "Seal is not signed, but --require-seal needs a seal signature that verifies against a trusted key."
                : "Seal is not signed, but signatures are required.");
            return false;
        }
        return true;
    }
    if (seal.sealed_by === undefined || sig.by !== seal.sealed_by) {
        ctx.fail("bad_signature", null, `Seal signature is by ${sig.by}, which does not match sealed_by (${String(seal.sealed_by)}).`);
        return false;
    }
    if (!participants.has(seal.sealed_by)) {
        ctx.fail("bad_signature", null, `Seal signer ${seal.sealed_by} is not a participant.`);
        return false;
    }
    const resolved = resolveKeys(seal.sealed_by, sig.kid, participants, trustedKeys);
    if (options.requireSeal && !resolved.trusted) {
        ctx.fail("bad_signature", null, `Seal is signed by ${seal.sealed_by}, but no trusted key was given for that issuer. ` +
            "A trusted-keys entry for a different issuer id does not make this seal trusted.");
        return false;
    }
    if (resolved.problem) {
        ctx.fail("bad_signature", null, `Seal: ${resolved.problem}.`);
        return false;
    }
    if (resolved.keys.length === 0) {
        ctx.fail("bad_signature", null, `Seal is signed by ${seal.sealed_by}, but no public key for that participant is available.`);
        return false;
    }
    const headerKey = participants.get(seal.sealed_by)?.public_key;
    if (resolved.trusted && headerKey !== undefined && !resolved.keys.some((k) => k.public_key === headerKey)) {
        ctx.fail("bad_signature", null, `Seal: the public key for ${seal.sealed_by} in the header differs from the trusted key.`);
        return false;
    }
    const candidates = resolved.trusted && headerKey !== undefined
        ? resolved.keys.filter((k) => k.public_key === headerKey)
        : resolved.keys;
    const matched = await matchSignature(candidates, sealSigningBytes(seal), sig);
    if (!matched) {
        ctx.fail("bad_signature", null, `Seal has an invalid signature: it was not signed by ${seal.sealed_by}'s key, or was changed after signing.`);
        return false;
    }
    ctx.summary.seal_signed = true;
    return true;
}

root.TekhneaVerifier = { verifyRecord: verifyRecord, parseJsonStrict: parseJsonStrict, canonicalize: canonicalize, effectiveScope: effectiveScope, isHash: isHash, decodePublicKey: decodePublicKey, normalizeTrustedKeys: normalizeTrustedKeys, supportsEd25519: supportsEd25519, MAX_JSON_DEPTH: MAX_JSON_DEPTH };
})(typeof globalThis !== "undefined" ? globalThis : this);
