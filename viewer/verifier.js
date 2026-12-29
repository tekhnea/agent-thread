/*
 * Browser verifier for Tekhnea handoff record v0.
 * A port of src/verify.ts, src/canonical.ts and the verification parts of src/crypto.ts,
 * using WebCrypto (SHA-256 and Ed25519) instead of node:crypto.
 * test/viewer.test.ts checks that it matches the reference verifier on every test vector.
 * Keep this file in sync with src/verify.ts.
 */
(function (root) {
  "use strict";

  var FORMAT = "tekhnea.handoff/v0";
  var ESCALATION_REASONS = ["money", "legal", "low_confidence", "human_request"];
  var TYPE_RE = /^[a-z][a-z0-9_]*$/;
  var TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
  var HASH_RE = /^sha256:[0-9a-f]{64}$/;
  var B64URL = /^[A-Za-z0-9_-]+$/;
  var MAX_SAFE = 9007199254740991;

  var HEADER_FIELDS = ["format", "handoff_id", "created_at", "scope", "participants", "disclosure", "goal"];
  var PARTICIPANT_FIELDS = ["id", "kind", "side", "display_name", "on_behalf_of", "public_key"];
  var EVENT_FIELDS = ["seq", "type", "actor", "actor_kind", "on_behalf_of", "ts", "body", "disclosure", "prev_hash", "hash", "signature"];
  var RECORD_FIELDS = ["header", "events", "seal"];

  function CanonicalizationError(msg) { this.message = msg; this.name = "CanonicalizationError"; }
  CanonicalizationError.prototype = Object.create(Error.prototype);

  function isObj(v) { return typeof v === "object" && v !== null && !Array.isArray(v); }
  function isNonEmptyString(v) { return typeof v === "string" && v.length > 0; }
  function isTs(v) { return typeof v === "string" && TS_RE.test(v) && !Number.isNaN(Date.parse(v)); }
  function isHash(v) { return typeof v === "string" && HASH_RE.test(v); }
  function short(h) { return typeof h === "string" ? h.slice(0, 19) + "…" : String(h); }
  function has(list, k) { return list.indexOf(k) >= 0; }

  function checkString(s, path) {
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff) {
        var next = s.charCodeAt(i + 1);
        if (!(next >= 0xdc00 && next <= 0xdfff)) throw new CanonicalizationError(path + ": lone high surrogate in string");
        i++;
      } else if (c >= 0xdc00 && c <= 0xdfff) {
        throw new CanonicalizationError(path + ": lone low surrogate in string");
      }
    }
  }

  function serializeNumber(n, path) {
    if (!Number.isFinite(n)) throw new CanonicalizationError(path + ": NaN and Infinity are not allowed");
    if (Number.isInteger(n) && Math.abs(n) > MAX_SAFE) {
      throw new CanonicalizationError(path + ": integers larger than 2^53-1 are not allowed; use a string");
    }
    return JSON.stringify(n);
  }

  function serialize(value, path) {
    if (value === null) return "null";
    switch (typeof value) {
      case "boolean": return value ? "true" : "false";
      case "string": checkString(value, path); return JSON.stringify(value);
      case "number": return serializeNumber(value, path);
      case "object": break;
      default: throw new CanonicalizationError(path + ": " + typeof value + " is not a JSON value");
    }
    if (Array.isArray(value)) {
      var parts = [];
      for (var i = 0; i < value.length; i++) {
        if (value[i] === undefined) throw new CanonicalizationError(path + "[" + i + "]: undefined array item");
        parts.push(serialize(value[i], path + "[" + i + "]"));
      }
      return "[" + parts.join(",") + "]";
    }
    var proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new CanonicalizationError(path + ": only plain objects, arrays and primitives can be canonicalized");
    }
    var keys = Object.keys(value).sort();
    var out = [];
    for (var k = 0; k < keys.length; k++) {
      var key = keys[k];
      var v = value[key];
      if (v === undefined) continue;
      checkString(key, path);
      out.push(JSON.stringify(key) + ":" + serialize(v, path + "." + key));
    }
    return "{" + out.join(",") + "}";
  }

  function canonicalize(value) { return serialize(value, "$"); }

  function parseJsonStrict(text) {
    var i = 0;
    var n = text.length;
    function fail(msg) { throw new SyntaxError(msg + " at position " + i); }
    function ws() {
      while (i < n) {
        var c = text.charCodeAt(i);
        if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
        else break;
      }
    }
    function value() {
      ws();
      if (i >= n) fail("Unexpected end of JSON");
      var c = text[i];
      if (c === "{") return object();
      if (c === "[") return array();
      if (c === '"') return string();
      if (text.startsWith("true", i)) { i += 4; return true; }
      if (text.startsWith("false", i)) { i += 5; return false; }
      if (text.startsWith("null", i)) { i += 4; return null; }
      return number();
    }
    function object() {
      i++;
      var out = Object.create(null);
      var seen = new Set();
      ws();
      if (text[i] === "}") { i++; return out; }
      for (;;) {
        ws();
        if (text[i] !== '"') fail("Expected property name");
        var key = string();
        if (seen.has(key)) fail("Duplicate object key " + JSON.stringify(key));
        seen.add(key);
        ws();
        if (text[i] !== ":") fail("Expected ':'");
        i++;
        out[key] = value();
        ws();
        var c = text[i];
        if (c === ",") { i++; continue; }
        if (c === "}") { i++; return out; }
        fail("Expected ',' or '}'");
      }
    }
    function array() {
      i++;
      var out = [];
      ws();
      if (text[i] === "]") { i++; return out; }
      for (;;) {
        out.push(value());
        ws();
        var c = text[i];
        if (c === ",") { i++; continue; }
        if (c === "]") { i++; return out; }
        fail("Expected ',' or ']'");
      }
    }
    function string() {
      var start = i;
      i++;
      while (i < n) {
        var c = text.charCodeAt(i);
        if (c === 0x22) { i++; return JSON.parse(text.slice(start, i)); }
        if (c < 0x20) fail("Control character in string");
        if (c === 0x5c) {
          i++;
          var e = text[i];
          if (e === "u") {
            if (!/^[0-9a-fA-F]{4}$/.test(text.slice(i + 1, i + 5))) fail("Bad unicode escape");
            i += 5;
            continue;
          }
          if (e === undefined || '"\\/bfnrt'.indexOf(e) < 0) fail("Bad escape");
        }
        i++;
      }
      fail("Unterminated string");
    }
    function number() {
      var m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i));
      if (!m) fail("Unexpected token");
      i += m[0].length;
      return Number(m[0]);
    }
    var result = value();
    ws();
    if (i !== n) fail("Unexpected trailing content");
    return result;
  }

  // ---------- WebCrypto ----------
  var subtle = (root.crypto && root.crypto.subtle) || null;
  var enc = new TextEncoder();

  function hex(buf) {
    var b = new Uint8Array(buf);
    var s = "";
    for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? "0" : "") + b[i].toString(16);
    return s;
  }

  async function sha256Hex(data) {
    var bytes = typeof data === "string" ? enc.encode(data) : data;
    return "sha256:" + hex(await subtle.digest("SHA-256", bytes));
  }
  async function hashCanonical(value) { return sha256Hex(canonicalize(value)); }

  function b64urlToBytes(s) {
    var t = s.replace(/-/g, "+").replace(/_/g, "/");
    while (t.length % 4 !== 0) t += "=";
    var bin = atob(t);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  /** Returns the 32 raw key bytes, or throws like decodePublicKey. */
  function decodePublicKey(encoded) {
    if (typeof encoded !== "string" || encoded.slice(0, 8) !== "ed25519:") throw new Error("public key must start with 'ed25519:'");
    var x = encoded.slice(8);
    if (!B64URL.test(x)) throw new Error("public key must be 32 bytes of base64url");
    var bytes;
    try { bytes = b64urlToBytes(x); } catch (e) { throw new Error("public key must be 32 bytes of base64url"); }
    if (bytes.length !== 32) throw new Error("public key must be 32 bytes of base64url");
    return bytes;
  }

  var ed25519Supported = null;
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
    var sig;
    try { sig = b64urlToBytes(signature); } catch (e) { return false; }
    if (sig.length !== 64) return false;
    var keyBytes;
    try { keyBytes = decodePublicKey(publicKey); } catch (e) { return false; }
    if (!(await supportsEd25519())) {
      var err = new Error("This browser cannot check Ed25519 signatures. Use a current browser, or check with tekhnea-verify.");
      err.code = "ed25519_unsupported";
      throw err;
    }
    try {
      var key = await subtle.importKey("raw", keyBytes, { name: "Ed25519" }, false, ["verify"]);
      return await subtle.verify({ name: "Ed25519" }, key, sig, data);
    } catch (e) {
      return false;
    }
  }

  function eventSigningBytes(eventHash) { return enc.encode("tekhnea.handoff/v0 event\n" + eventHash); }
  function sealSigningBytes(seal) {
    var core = { final_hash: seal.final_hash, event_count: seal.event_count, sealed_at: seal.sealed_at };
    if (seal.sealed_by !== undefined) core.sealed_by = seal.sealed_by;
    return enc.encode("tekhnea.handoff/v0 seal\n" + canonicalize(core));
  }

  async function headerHash(header) { return hashCanonical(header); }
  async function computeEventHash(event) {
    var rest = {};
    for (var k of Object.keys(event)) if (k !== "hash" && k !== "signature") rest[k] = event[k];
    // Keys are sorted during canonicalization, so insertion order does not matter.
    Object.setPrototypeOf(rest, Object.getPrototypeOf(event) === null ? null : Object.prototype);
    return hashCanonical(rest);
  }

  function effectiveScope(header) {
    if (header.scope === "internal" || header.scope === "external") return header.scope;
    if (header.scope !== undefined) return null;
    if (!Array.isArray(header.participants)) return null;
    var sides = new Set(header.participants.map(function (p) { return p && p.side; }));
    return sides.size > 1 ? "external" : "internal";
  }

  // ---------- verification ----------
  function Ctx() {
    this.errors = [];
    this.warnings = [];
    this.summary = { handoff_id: null, scope: null, events: 0, sealed: false, signed_events: 0, seal_signed: false, agent_disclosed: false, disclosure_label: null };
  }
  Ctx.prototype.fail = function (kind, seq, message) { this.errors.push({ seq: seq, kind: kind, message: message }); };
  Ctx.prototype.result = function () { return { ok: this.errors.length === 0, errors: this.errors, warnings: this.warnings, summary: this.summary }; };

  async function verifyRecord(input, options) {
    options = options || {};
    var ctx = new Ctx();
    var record = input;
    if (typeof input === "string" || input instanceof Uint8Array) {
      var text = typeof input === "string" ? input : new TextDecoder("utf-8", { fatal: false }).decode(input);
      try {
        record = parseJsonStrict(text.replace(/^\uFEFF/, ""));
      } catch (e) {
        ctx.fail("malformed", null, "File is not valid JSON: " + e.message);
        return ctx.result();
      }
    }
    try {
      await verifyInner(record, options, ctx);
    } catch (e) {
      if (e instanceof CanonicalizationError) {
        ctx.fail("malformed", null, "Record contains a value that cannot be canonicalized: " + e.message);
      } else {
        throw e;
      }
    }
    return ctx.result();
  }

  async function verifyInner(record, options, ctx) {
    if (!isObj(record)) {
      ctx.fail("malformed", null, "Record must be a JSON object with 'header' and 'events'.");
      return;
    }
    for (var k of Object.keys(record)) {
      if (!has(RECORD_FIELDS, k)) ctx.warnings.push("Unknown top-level field '" + k + "' is ignored (not covered by any hash).");
    }
    if (!isObj(record.header)) {
      ctx.fail("bad_header", null, "Record has no 'header' object.");
      return;
    }
    if (!Array.isArray(record.events)) {
      if (!(await checkHeader(record.header, ctx))) return;
      ctx.fail("malformed", null, "Record has no 'events' array.");
      return;
    }
    var header = record.header;
    var events = record.events;
    ctx.summary.events = events.length;
    ctx.summary.sealed = record.seal !== undefined;

    if (!(await checkHeader(header, ctx))) return;
    var hHash = await headerHash(header);
    var participants = new Map();
    for (var p of header.participants) participants.set(p.id, p);

    var sealRaw = record.seal;
    var sealedCount = null;
    if (sealRaw !== undefined) {
      if (!isObj(sealRaw)) {
        ctx.fail("malformed", null, "'seal' must be an object.");
        return;
      }
      var sealProblem = checkSealShape(sealRaw);
      if (sealProblem) {
        ctx.fail("malformed", null, "Seal: " + sealProblem);
        return;
      }
      sealedCount = sealRaw.event_count;
    }

    var n = events.length;
    var walkLimit = sealedCount !== null && sealedCount < n ? sealedCount : n;
    var seqAt = function (j) { return isObj(events[j]) ? events[j].seq : undefined; };
    var prevHash = hHash;

    for (var i = 0; i < walkLimit; i++) {
      var expected = i + 1;
      var raw = events[i];
      if (!isObj(raw)) {
        ctx.fail("malformed", null, "Event at position " + expected + " is not a JSON object.");
        return;
      }
      var seq = raw.seq;
      if (typeof seq !== "number" || !Number.isInteger(seq) || seq < 1) {
        ctx.fail("malformed", null, "Event at position " + expected + " has a missing or invalid 'seq' (" + JSON.stringify(seq) + ").");
        return;
      }
      if (seq !== expected) {
        classifySeqBreak(events, i, expected, seq, seqAt, ctx);
        return;
      }
      var problem = checkEventShape(raw, participants);
      if (problem) {
        ctx.fail("malformed", seq, "Event " + seq + ": " + problem);
        return;
      }
      var ev = raw;
      var recomputed = await computeEventHash(ev);
      if (recomputed !== ev.hash) {
        ctx.fail("edited", seq,
          "Event " + seq + " (" + ev.type + " by " + ev.actor + ") was edited: its content does not match its stored hash " +
          "(stored " + short(ev.hash) + ", recomputed " + short(recomputed) + ").");
        return;
      }
      if (ev.prev_hash !== prevHash) {
        var successorElsewhere = -1;
        for (var j = i + 1; j < n; j++) {
          var o = events[j];
          if (isObj(o) && o.prev_hash === prevHash && (await computeEventHash(o)) === o.hash) {
            successorElsewhere = j;
            break;
          }
        }
        if (successorElsewhere >= 0) {
          ctx.fail("inserted", seq,
            "Event " + seq + " (" + ev.type + " by " + ev.actor + ") does not follow " + (i === 0 ? "the header" : "event " + i) + ": " +
            "the event that does follow it is at position " + (successorElsewhere + 1) + ". An event was inserted or replaced here.");
        } else if (i === 0) {
          ctx.fail("bad_header", seq,
            "Event 1 does not link to the header: its prev_hash " + short(ev.prev_hash) + " is not the header hash " +
            short(prevHash) + ". The header was changed after the record was started, or event 1 was replaced.");
        } else {
          ctx.fail("edited", seq,
            "Event " + seq + " (" + ev.type + " by " + ev.actor + ") does not link to event " + (seq - 1) + ": its prev_hash " +
            short(ev.prev_hash) + " is not the hash of event " + (seq - 1) + " (" + short(prevHash) + "), and no later event links to it. " +
            "An event was removed and the numbering rewritten, or the chain was rewritten.");
        }
        return;
      }
      if (!(await checkEventSignature(ev, participants, options, ctx))) return;
      prevHash = ev.hash;
    }

    if (sealRaw !== undefined) {
      var seal = sealRaw;
      if (seal.event_count > n) {
        ctx.fail("truncated", n > 0 ? n : null,
          "Record is truncated: the seal covers " + seal.event_count + " event(s) but only " + n + " " + (n === 1 ? "is" : "are") + " present. " +
          (seal.event_count - n) + " event(s) were removed from the end.");
        return;
      }
      if (seal.event_count < n) {
        ctx.fail("inserted", seal.event_count + 1,
          "Record has " + n + " events but the seal covers only " + seal.event_count + ": " + (n - seal.event_count) + " event(s) were added after sealing.");
        return;
      }
      if (seal.final_hash !== prevHash) {
        ctx.fail("edited", n > 0 ? n : null,
          "Seal does not match the record: seal final_hash " + short(seal.final_hash) + " differs from the final hash " +
          short(prevHash) + " of the " + n + " event(s) present, although the event count matches. The seal or the record was altered.");
        return;
      }
      if (!(await checkSealSignature(seal, participants, options, ctx))) return;
    } else {
      if (options.requireSeal) {
        ctx.fail("truncated", null, "Record is not sealed, and a seal is required. Events could have been removed from the end without detection.");
        return;
      }
      ctx.warnings.push("Record is not sealed: removal of events from the end cannot be detected.");
    }

    if (options.expectedSeal !== undefined) {
      if (sealRaw === undefined) {
        ctx.fail("truncated", null, "An expected seal (" + short(options.expectedSeal) + ") was given but the record is not sealed.");
        return;
      }
      if (sealRaw.final_hash !== options.expectedSeal) {
        ctx.fail("edited", null,
          "Seal final_hash " + short(sealRaw.final_hash) + " does not match the expected seal " + short(options.expectedSeal) + ": " +
          "this is not the record that was sealed and shared.");
        return;
      }
    }

    if (ctx.summary.signed_events === 0 && !ctx.summary.seal_signed) {
      ctx.warnings.push(
        "No signatures: the hash chain shows the record is internally consistent, but someone who rewrites the whole record can recompute it. " +
        "Compare the seal against a copy held by the other side.");
    }
  }

  function classifySeqBreak(events, i, expected, seq, seqAt, ctx) {
    var n = events.length;
    function positionsOf(s) {
      var out = [];
      for (var j = 0; j < n; j++) if (seqAt(j) === s) out.push(j + 1);
      return out;
    }
    var here = "position " + (i + 1);
    if (seq > expected) {
      var later = positionsOf(expected).filter(function (p) { return p > i + 1; });
      if (later.length > 0) {
        ctx.fail("reordered", seq, "Events are out of order: expected event " + expected + " at " + here + " but found event " + seq + "; event " + expected + " is at position " + later[0] + ".");
      } else {
        var missing = [];
        for (var s = expected; s < seq; s++) missing.push(s);
        ctx.fail("deleted", seq, "Event(s) " + missing.join(", ") + " missing: expected event " + expected + " at " + here + " but found event " + seq + ", and " +
          "event " + expected + " does not appear anywhere in the record.");
      }
      return;
    }
    var earlier = positionsOf(seq).filter(function (p) { return p < i + 1; });
    if (earlier.length > 0) {
      ctx.fail("inserted", seq, "Duplicate event number: event " + seq + " appears at position " + earlier[0] + " and again at " + here + ", where event " + expected + " was expected. " +
        "An event was inserted or duplicated.");
      return;
    }
    var laterExpected = positionsOf(expected).filter(function (p) { return p > i + 1; });
    if (laterExpected.length > 0) {
      ctx.fail("reordered", seq, "Events are out of order: expected event " + expected + " at " + here + " but found event " + seq + "; event " + expected + " is at position " + laterExpected[0] + ".");
      return;
    }
    ctx.fail("inserted", seq, "Unexpected event number: found event " + seq + " at " + here + ", where event " + expected + " was expected, and event " + expected + " does not appear later. " +
      "An event was inserted or renumbered.");
  }

  async function checkHeader(header, ctx) {
    var h = header;
    function bad(msg) { ctx.fail("bad_header", null, "Header: " + msg); return false; }
    if (h.format !== FORMAT) return bad("'format' must be \"" + FORMAT + "\" (got " + JSON.stringify(h.format) + ").");
    if (!isNonEmptyString(h.handoff_id)) return bad("'handoff_id' must be a non-empty string.");
    ctx.summary.handoff_id = h.handoff_id;
    if (!isTs(h.created_at)) return bad("'created_at' must be an RFC 3339 timestamp.");
    if (h.scope !== undefined && h.scope !== "internal" && h.scope !== "external") return bad("'scope' must be 'internal' or 'external'.");
    if (!Array.isArray(h.participants) || h.participants.length === 0) return bad("'participants' must be a non-empty array.");
    var ids = new Set();
    for (var k = 0; k < h.participants.length; k++) {
      var p = h.participants[k];
      if (!isObj(p)) return bad("participant #" + (k + 1) + " must be an object.");
      if (!isNonEmptyString(p.id)) return bad("participant #" + (k + 1) + " needs a non-empty 'id'.");
      if (ids.has(p.id)) return bad("duplicate participant id " + JSON.stringify(p.id) + ".");
      ids.add(p.id);
      if (p.kind !== "human" && p.kind !== "agent") return bad("participant " + p.id + ": 'kind' must be 'human' or 'agent'.");
      if (!isNonEmptyString(p.side)) return bad("participant " + p.id + ": 'side' must be a non-empty string.");
      if (p.public_key !== undefined) {
        try { decodePublicKey(p.public_key); } catch (e) { return bad("participant " + p.id + ": invalid public_key (" + e.message + ")."); }
      }
      for (var f of Object.keys(p)) {
        if (!has(PARTICIPANT_FIELDS, f)) ctx.warnings.push("Header participant " + p.id + ": extension field '" + f + "' (covered by the header hash).");
      }
    }
    if (h.disclosure !== undefined) {
      var dd = h.disclosure;
      if (!isObj(dd) || typeof dd.agent_involved !== "boolean" || typeof dd.label !== "string") {
        return bad("'disclosure' must be an object with boolean 'agent_involved' and string 'label'.");
      }
    }
    for (var hf of Object.keys(h)) {
      if (!has(HEADER_FIELDS, hf)) ctx.warnings.push("Header: extension field '" + hf + "' (covered by the header hash).");
    }
    var scope = effectiveScope(header);
    ctx.summary.scope = scope;
    var sides = new Set(header.participants.map(function (p) { return p.side; }));
    if (header.scope === "internal" && sides.size > 1) {
      ctx.warnings.push("Header declares scope 'internal' but participants belong to more than one side.");
    }
    var agents = header.participants.filter(function (p) { return p.kind === "agent"; });
    var d = header.disclosure;
    ctx.summary.agent_disclosed = isObj(d) && d.agent_involved === true;
    ctx.summary.disclosure_label = isObj(d) && typeof d.label === "string" ? d.label : null;
    if (scope === "external" && agents.length > 0) {
      if (!isObj(d) || d.agent_involved !== true || !isNonEmptyString(d.label)) {
        return bad("external handoff involves an agent (" + agents.map(function (a) { return a.id; }).join(", ") + ") but has no disclosure with " +
          "agent_involved: true and a label. External parties must be told an agent is involved.");
      }
    }
    canonicalize(header);
    return true;
  }

  function checkEventShape(e, participants) {
    if (typeof e.type !== "string" || !TYPE_RE.test(e.type)) return "'type' must match /^[a-z][a-z0-9_]*$/.";
    if (!isNonEmptyString(e.actor)) return "'actor' must be a non-empty string.";
    var p = participants.get(e.actor);
    if (!p) return "actor " + JSON.stringify(e.actor) + " is not listed in the header participants.";
    if (e.actor_kind !== "human" && e.actor_kind !== "agent") return "'actor_kind' must be 'human' or 'agent'.";
    if (e.actor_kind !== p.kind) return "actor_kind '" + e.actor_kind + "' contradicts the header, where " + e.actor + " is a " + p.kind + ".";
    if (!(e.on_behalf_of === null || isNonEmptyString(e.on_behalf_of))) return "'on_behalf_of' must be a string or null.";
    if (!isTs(e.ts)) return "'ts' must be an RFC 3339 timestamp.";
    if (!("body" in e)) return "'body' is required.";
    if (!isHash(e.prev_hash)) return "'prev_hash' must be 'sha256:' followed by 64 lowercase hex characters.";
    if (!isHash(e.hash)) return "'hash' must be 'sha256:' followed by 64 lowercase hex characters.";
    if (e.disclosure !== undefined) {
      var d = e.disclosure;
      if (!isObj(d) || typeof d.agent_involved !== "boolean" || typeof d.label !== "string") {
        return "'disclosure' must be an object with boolean 'agent_involved' and string 'label'.";
      }
    }
    if (e.type === "escalation") {
      var reason = isObj(e.body) ? e.body.reason : undefined;
      if (ESCALATION_REASONS.indexOf(reason) < 0) return "escalation body.reason must be one of " + ESCALATION_REASONS.join(", ") + ".";
    }
    if (e.signature !== undefined) {
      var s = e.signature;
      if (!isObj(s) || s.alg !== "ed25519" || !isNonEmptyString(s.by) || typeof s.sig !== "string") {
        return "'signature' must be {alg: 'ed25519', by, sig}.";
      }
    }
    return null;
  }

  function keyFor(id, participants, options) {
    if (options.trustedKeys && Object.prototype.hasOwnProperty.call(options.trustedKeys, id)) {
      return { key: options.trustedKeys[id], trusted: true };
    }
    var p = participants.get(id);
    return { key: p ? p.public_key : undefined, trusted: false };
  }
  function own(o, k) { return o !== undefined && Object.prototype.hasOwnProperty.call(o, k); }

  async function checkEventSignature(ev, participants, options, ctx) {
    var sig = ev.signature;
    var kf = keyFor(ev.actor, participants, options);
    var key = kf.key, trusted = kf.trusted;
    if (sig === undefined) {
      if (options.requireSignatures || (trusted && key !== undefined)) {
        ctx.fail("bad_signature", ev.seq, "Event " + ev.seq + " (" + ev.type + " by " + ev.actor + ") is not signed, but a signature is required.");
        return false;
      }
      return true;
    }
    if (sig.by !== ev.actor) {
      ctx.fail("bad_signature", ev.seq, "Event " + ev.seq + " is signed by " + sig.by + ", but its actor is " + ev.actor + ".");
      return false;
    }
    if (key === undefined) {
      ctx.fail("bad_signature", ev.seq, "Event " + ev.seq + " is signed by " + ev.actor + ", but no public key for " + ev.actor + " is available.");
      return false;
    }
    var hp = participants.get(ev.actor);
    if (trusted && hp && hp.public_key !== undefined && hp.public_key !== key) {
      ctx.fail("bad_signature", ev.seq, "Event " + ev.seq + ": the public key for " + ev.actor + " in the header differs from the trusted key.");
      return false;
    }
    if (!(await verifyBytes(key, eventSigningBytes(ev.hash), sig.sig))) {
      ctx.fail("bad_signature", ev.seq, "Event " + ev.seq + " (" + ev.type + " by " + ev.actor + ") has an invalid signature: it was not signed by " + ev.actor + "'s key, or was changed after signing.");
      return false;
    }
    ctx.summary.signed_events++;
    return true;
  }

  function checkSealShape(s) {
    if (!isHash(s.final_hash)) return "'final_hash' must be 'sha256:' followed by 64 lowercase hex characters.";
    if (typeof s.event_count !== "number" || !Number.isInteger(s.event_count) || s.event_count < 0) return "'event_count' must be a non-negative integer.";
    if (!isTs(s.sealed_at)) return "'sealed_at' must be an RFC 3339 timestamp.";
    if (s.sealed_by !== undefined && !isNonEmptyString(s.sealed_by)) return "'sealed_by' must be a non-empty string.";
    if (s.signature !== undefined) {
      var g = s.signature;
      if (!isObj(g) || g.alg !== "ed25519" || !isNonEmptyString(g.by) || typeof g.sig !== "string") return "'signature' must be {alg: 'ed25519', by, sig}.";
    }
    return null;
  }

  async function checkSealSignature(seal, participants, options, ctx) {
    var sig = seal.signature;
    if (sig === undefined) {
      if (options.requireSignatures) {
        ctx.fail("bad_signature", null, "Seal is not signed, but signatures are required.");
        return false;
      }
      return true;
    }
    if (seal.sealed_by === undefined || sig.by !== seal.sealed_by) {
      ctx.fail("bad_signature", null, "Seal signature is by " + sig.by + ", which does not match sealed_by (" + String(seal.sealed_by) + ").");
      return false;
    }
    if (!participants.has(seal.sealed_by)) {
      ctx.fail("bad_signature", null, "Seal signer " + seal.sealed_by + " is not a participant.");
      return false;
    }
    var kf = keyFor(seal.sealed_by, participants, options);
    var key = kf.key, trusted = kf.trusted;
    if (key === undefined) {
      ctx.fail("bad_signature", null, "Seal is signed by " + seal.sealed_by + ", but no public key for that participant is available.");
      return false;
    }
    var sp = participants.get(seal.sealed_by);
    if (trusted && sp && sp.public_key !== undefined && sp.public_key !== key) {
      ctx.fail("bad_signature", null, "Seal: the public key for " + seal.sealed_by + " in the header differs from the trusted key.");
      return false;
    }
    if (!(await verifyBytes(key, sealSigningBytes(seal), sig.sig))) {
      ctx.fail("bad_signature", null, "Seal has an invalid signature: it was not signed by " + seal.sealed_by + "'s key, or was changed after signing.");
      return false;
    }
    ctx.summary.seal_signed = true;
    return true;
  }

  root.TekhneaVerifier = {
    verifyRecord: verifyRecord,
    parseJsonStrict: parseJsonStrict,
    canonicalize: canonicalize,
    hashCanonical: hashCanonical,
    effectiveScope: effectiveScope,
    supportsEd25519: supportsEd25519
  };
})(typeof globalThis !== "undefined" ? globalThis : this);
