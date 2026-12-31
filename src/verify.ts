import { CanonicalizationError, canonicalize, checkJsonDepth, JsonDepthError, parseJsonStrict } from "./canonical.js";
import { decodePublicKey, eventSigningBytes, isHash, sealSigningBytes, verifyBytes, hashCanonical } from "./crypto.js";
import { computeEventHash, effectiveScope, headerHash } from "./record.js";
import { lookupTrustedKeys, normalizeTrustedKeys, TrustedKeysError } from "./trusted-keys.js";
import {
  ESCALATION_REASONS,
  FORMAT,
  type HandoffEvent,
  type Header,
  type NormalizedTrustedKey,
  type NormalizedTrustedKeys,
  type Participant,
  type Seal,
  type Signature,
  type VerifyError,
  type VerifyOptions,
  type VerifyResult,
  type VerifySummary,
} from "./types.js";

const TYPE_RE = /^[a-z][a-z0-9_]*$/;
const TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;

const HEADER_FIELDS = new Set(["format", "handoff_id", "created_at", "scope", "participants", "disclosure", "goal"]);
const PARTICIPANT_FIELDS = new Set(["id", "kind", "side", "display_name", "on_behalf_of", "public_key"]);
const EVENT_FIELDS = new Set([
  "seq", "type", "actor", "actor_kind", "on_behalf_of", "ts", "body", "disclosure", "prev_hash", "hash", "signature",
]);
const SEAL_FIELDS = new Set(["final_hash", "event_count", "sealed_at", "sealed_by", "signature"]);
const RECORD_FIELDS = new Set(["header", "events", "seal"]);

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function isNonEmptyString(v: unknown): v is string {
  return typeof v === "string" && v.length > 0;
}
function isTs(v: unknown): boolean {
  if (typeof v !== "string") return false;
  const m = TS_RE.exec(v);
  if (!m || m[0] !== v) return false;
  const year = Number(v.slice(0, 4));
  const month = Number(v.slice(5, 7));
  const day = Number(v.slice(8, 10));
  const hour = Number(v.slice(11, 13));
  const minute = Number(v.slice(14, 16));
  const second = Number(v.slice(17, 19));
  if (month < 1 || month > 12 || day < 1) return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1]!;
  if (day > days || hour > 23 || minute > 59 || second > 59) return false;
  return !Number.isNaN(Date.parse(v));
}
function short(h: unknown): string {
  return typeof h === "string" ? h.slice(0, 19) + "…" : String(h);
}

class Ctx {
  errors: VerifyError[] = [];
  warnings: string[] = [];
  summary: VerifySummary = {
    handoff_id: null,
    scope: null,
    events: 0,
    sealed: false,
    signed_events: 0,
    seal_signed: false,
    agent_disclosed: false,
    disclosure_label: null,
  };
  fail(kind: VerifyError["kind"], seq: number | null, message: string): void {
    this.errors.push({ seq, kind, message });
  }
  result(): VerifyResult {
    return { ok: this.errors.length === 0, errors: this.errors, warnings: this.warnings, summary: this.summary };
  }
}

/**
 * Verify a handoff record. Accepts the parsed record, the raw JSON text, or UTF-8 bytes.
 * Stops at the first break in the chain and classifies it as best it can.
 */
export function verifyRecord(input: unknown, options: VerifyOptions = {}): VerifyResult {
  const ctx = new Ctx();
  let record: unknown = input;
  if (typeof input === "string" || input instanceof Uint8Array) {
    let text: string;
    if (typeof input === "string") {
      text = input;
    } else {
      try {
        text = new TextDecoder("utf-8", { fatal: true }).decode(input);
      } catch {
        ctx.fail("malformed", null, "File is not valid UTF-8: invalid encoding.");
        return ctx.result();
      }
    }
    try {
      record = parseJsonStrict(text.replace(/^\uFEFF/, ""));
    } catch (e) {
      ctx.fail("malformed", null, e instanceof JsonDepthError ? e.message + "." : `File is not valid JSON: ${(e as Error).message}`);
      return ctx.result();
    }
  }
  let normalizedKeys: NormalizedTrustedKeys | undefined;
  if (options.trustedKeys !== undefined) {
    try {
      normalizedKeys = normalizeTrustedKeys(options.trustedKeys);
    } catch (e) {
      ctx.fail("malformed", null, e instanceof TrustedKeysError ? e.message + "." : `Trusted keys are invalid: ${(e as Error).message}`);
      return ctx.result();
    }
  }
  try {
    if (isObj(record) && typeof input !== "string" && !(input instanceof Uint8Array)) checkJsonDepth(record);
    verifyInner(record, options, ctx, normalizedKeys);
  } catch (e) {
    if (e instanceof CanonicalizationError && e.message.startsWith("JSON nesting is too deep")) {
      ctx.fail("malformed", null, e.message + ".");
    } else if (e instanceof CanonicalizationError) {
      ctx.fail("malformed", null, `Record contains a value that cannot be canonicalized: ${e.message}`);
    } else {
      throw e;
    }
  }
  if (options.trustedKeys && isObj(record) && isObj(record.header) && Array.isArray(record.header.participants)) {
    const ids = new Set<unknown>(record.header.participants.map((p: unknown) => (isObj(p) ? p.id : undefined)));
    const unmatched = Object.keys(options.trustedKeys).filter((id) => !ids.has(id));
    if (unmatched.length > 0) {
      ctx.warnings.push(
        "WARNING: trusted key id(s) " + unmatched.map((id) => JSON.stringify(id)).join(", ") +
        " match no participant in this record and were not used. Check the participant ids for typos.",
      );
    }
  }
  return ctx.result();
}

function verifyInner(record: unknown, options: VerifyOptions, ctx: Ctx, trustedKeys: NormalizedTrustedKeys | undefined): void {
  // ---- Record shape
  if (!isObj(record)) {
    ctx.fail("malformed", null, "Record must be a JSON object with 'header' and 'events'.");
    return;
  }
  for (const k of Object.keys(record)) {
    if (!RECORD_FIELDS.has(k)) {
      const name = k.length > 80 ? k.slice(0, 80) + "…" : k;
      ctx.fail(
        "malformed",
        null,
        `Unknown top-level field '${name}': a record may only contain 'header', 'events' and 'seal'. ` +
          "Top-level fields other than these are not covered by any hash.",
      );
      return;
    }
  }
  if (!isObj(record.header)) {
    ctx.fail("bad_header", null, "Record has no 'header' object.");
    return;
  }
  if (!Array.isArray(record.events)) {
    if (!checkHeader(record.header as unknown as Header, ctx)) return;
    ctx.fail("malformed", null, "Record has no 'events' array.");
    return;
  }
  const header = record.header as unknown as Header;
  const events = record.events as unknown[];
  ctx.summary.events = events.length;
  ctx.summary.sealed = record.seal !== undefined;

  // ---- Header
  if (!checkHeader(header, ctx)) return;
  const hHash = headerHash(header);
  const participants = new Map<string, Participant>();
  for (const p of header.participants) participants.set(p.id, p);

  // ---- Seal shape (checked early so extra events after sealing can be classified)
  const sealRaw = record.seal;
  let sealedCount: number | null = null;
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
    sealedCount = (sealRaw as unknown as Seal).event_count;
  }

  // ---- Events, in order; stop at the first break.
  const n = events.length;
  // Events beyond the sealed count were added after sealing; don't inspect them.
  const walkLimit = sealedCount !== null && sealedCount < n ? sealedCount : n;
  const seqAt = (j: number): unknown => (isObj(events[j]) ? (events[j] as Obj).seq : undefined);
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
    const ev = raw as unknown as HandoffEvent;

    // content hash
    const recomputed = computeEventHash(ev);
    if (recomputed !== ev.hash) {
      ctx.fail(
        "edited",
        seq,
        `Event ${seq} (${ev.type} by ${ev.actor}) was edited: its content does not match its stored hash ` +
          `(stored ${short(ev.hash)}, recomputed ${short(recomputed)}).`,
      );
      return;
    }

    // link to previous
    if (ev.prev_hash !== prevHash) {
      // Is this event really the original successor, moved? Look for an event that links to prevHash.
      let successorElsewhere = -1;
      for (let j = i + 1; j < n; j++) {
        const o = events[j];
        if (isObj(o) && o.prev_hash === prevHash && computeEventHash(o) === o.hash) {
          successorElsewhere = j;
          break;
        }
      }
      if (successorElsewhere >= 0) {
        ctx.fail(
          "inserted",
          seq,
          `Event ${seq} (${ev.type} by ${ev.actor}) does not follow ${i === 0 ? "the header" : "event " + i}: ` +
            `the event that does follow it is at position ${successorElsewhere + 1}. An event was inserted or replaced here.`,
        );
      } else if (i === 0) {
        ctx.fail(
          "bad_header",
          seq,
          `Event 1 does not link to the header: its prev_hash ${short(ev.prev_hash)} is not the header hash ` +
            `${short(prevHash)}. The header was changed after the record was started, or event 1 was replaced.`,
        );
      } else {
        ctx.fail(
          "edited",
          seq,
          `Event ${seq} (${ev.type} by ${ev.actor}) does not link to event ${seq - 1}: its prev_hash ` +
            `${short(ev.prev_hash)} is not the hash of event ${seq - 1} (${short(prevHash)}), and no later event links to it. ` +
            `An event was removed and the numbering rewritten, or the chain was rewritten.`,
        );
      }
      return;
    }

    // signature
    if (!checkEventSignature(ev, participants, options, ctx, trustedKeys)) return;

    prevHash = ev.hash;
  }

  // ---- Seal
  if (sealRaw !== undefined) {
    const seal = sealRaw as unknown as Seal;
    if (seal.event_count > n) {
      ctx.fail(
        "truncated",
        n > 0 ? n : null,
        `Record is truncated: the seal covers ${seal.event_count} event(s) but only ${n} ${n === 1 ? "is" : "are"} present. ` +
          `${seal.event_count - n} event(s) were removed from the end.`,
      );
      return;
    }
    if (seal.event_count < n) {
      ctx.fail(
        "inserted",
        seal.event_count + 1,
        `Record has ${n} events but the seal covers only ${seal.event_count}: ${n - seal.event_count} event(s) were added after sealing.`,
      );
      return;
    }
    if (seal.final_hash !== prevHash) {
      ctx.fail(
        "edited",
        n > 0 ? n : null,
        `Seal does not match the record: seal final_hash ${short(seal.final_hash)} differs from the final hash ` +
          `${short(prevHash)} of the ${n} event(s) present, although the event count matches. The seal or the record was altered.`,
      );
      return;
    }
    if (options.requireSeal && trustedKeys === undefined) {
      ctx.fail(
        "bad_signature",
        null,
        "A required seal must be signed and verified against trusted keys. Pass trustedKeys (or --trusted-keys) with the seal signer's independently obtained public key.",
      );
      return;
    }
    if (!checkSealSignature(seal, participants, options, ctx, trustedKeys)) return;
  } else {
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
    const seal = sealRaw as unknown as Seal;
    if (seal.final_hash !== options.expectedSeal) {
      ctx.fail(
        "edited",
        null,
        `Seal final_hash ${short(seal.final_hash)} does not match the expected seal ${short(options.expectedSeal)}: ` +
          `this is not the record that was sealed and shared.`,
      );
      return;
    }
  }

  if (ctx.summary.signed_events === 0 && !ctx.summary.seal_signed) {
    ctx.warnings.push(
      "No signatures: the hash chain shows the record is internally consistent, but someone who rewrites the whole record can recompute it. " +
        "Compare the seal against a copy held by the other side.",
    );
  }
}

function classifySeqBreak(
  events: unknown[],
  i: number,
  expected: number,
  seq: number,
  seqAt: (j: number) => unknown,
  ctx: Ctx,
): void {
  const n = events.length;
  const positionsOf = (s: number): number[] => {
    const out: number[] = [];
    for (let j = 0; j < n; j++) if (seqAt(j) === s) out.push(j + 1);
    return out;
  };
  const here = `position ${i + 1}`;
  if (seq > expected) {
    const later = positionsOf(expected).filter((p) => p > i + 1);
    if (later.length > 0) {
      ctx.fail(
        "reordered",
        seq,
        `Events are out of order: expected event ${expected} at ${here} but found event ${seq}; event ${expected} is at position ${later[0]}.`,
      );
    } else {
      const missing: number[] = [];
      for (let s = expected; s < seq; s++) missing.push(s);
      ctx.fail(
        "deleted",
        seq,
        `Event(s) ${missing.join(", ")} missing: expected event ${expected} at ${here} but found event ${seq}, and ` +
          `event ${expected} does not appear anywhere in the record.`,
      );
    }
    return;
  }
  // seq < expected
  const earlier = positionsOf(seq).filter((p) => p < i + 1);
  if (earlier.length > 0) {
    ctx.fail(
      "inserted",
      seq,
      `Duplicate event number: event ${seq} appears at position ${earlier[0]} and again at ${here}, where event ${expected} was expected. ` +
        `An event was inserted or duplicated.`,
    );
    return;
  }
  const laterExpected = positionsOf(expected).filter((p) => p > i + 1);
  if (laterExpected.length > 0) {
    ctx.fail(
      "reordered",
      seq,
      `Events are out of order: expected event ${expected} at ${here} but found event ${seq}; event ${expected} is at position ${laterExpected[0]}.`,
    );
    return;
  }
  ctx.fail(
    "inserted",
    seq,
    `Unexpected event number: found event ${seq} at ${here}, where event ${expected} was expected, and event ${expected} does not appear later. ` +
      `An event was inserted or renumbered.`,
  );
}

function checkHeader(header: Header, ctx: Ctx): boolean {
  const h = header as unknown as Obj;
  const bad = (msg: string): false => {
    ctx.fail("bad_header", null, "Header: " + msg);
    return false;
  };
  if (h.format !== FORMAT) return bad(`'format' must be "${FORMAT}" (got ${JSON.stringify(h.format)}).`);
  if (!isNonEmptyString(h.handoff_id)) return bad("'handoff_id' must be a non-empty string.");
  ctx.summary.handoff_id = h.handoff_id;
  if (!isTs(h.created_at)) return bad("'created_at' must be an RFC 3339 timestamp.");
  if (h.scope !== undefined && h.scope !== "internal" && h.scope !== "external") {
    return bad("'scope' must be 'internal' or 'external'.");
  }
  if (!Array.isArray(h.participants) || h.participants.length === 0) return bad("'participants' must be a non-empty array.");
  const ids = new Set<string>();
  for (const [k, p] of (h.participants as unknown[]).entries()) {
    if (!isObj(p)) return bad(`participant #${k + 1} must be an object.`);
    if (!isNonEmptyString(p.id)) return bad(`participant #${k + 1} needs a non-empty 'id'.`);
    if (ids.has(p.id)) return bad(`duplicate participant id ${JSON.stringify(p.id)}.`);
    ids.add(p.id);
    if (p.kind !== "human" && p.kind !== "agent") return bad(`participant ${p.id}: 'kind' must be 'human' or 'agent'.`);
    if (!isNonEmptyString(p.side)) return bad(`participant ${p.id}: 'side' must be a non-empty string.`);
    if (p.public_key !== undefined) {
      try {
        decodePublicKey(p.public_key as string);
      } catch (e) {
        return bad(`participant ${p.id}: invalid public_key (${(e as Error).message}).`);
      }
    }
    for (const f of Object.keys(p)) {
      if (!PARTICIPANT_FIELDS.has(f)) ctx.warnings.push(`Header participant ${p.id}: extension field '${f}' (covered by the header hash).`);
    }
  }
  if (h.disclosure !== undefined) {
    const d = h.disclosure;
    if (!isObj(d) || typeof d.agent_involved !== "boolean" || typeof d.label !== "string") {
      return bad("'disclosure' must be an object with boolean 'agent_involved' and string 'label'.");
    }
  }
  for (const f of Object.keys(h)) {
    if (!HEADER_FIELDS.has(f)) ctx.warnings.push(`Header: extension field '${f}' (covered by the header hash).`);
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
      return bad(
        `external handoff involves an agent (${agents.map((a) => a.id).join(", ")}) but has no disclosure with ` +
          `agent_involved: true and a label. External parties must be told an agent is involved.`,
      );
    }
  }
  // Header must be canonicalizable.
  canonicalize(header);
  return true;
}

function checkEventShape(e: Obj, participants: Map<string, Participant>): string | null {
  if (typeof e.type !== "string" || !TYPE_RE.test(e.type)) return "'type' must match /^[a-z][a-z0-9_]*$/.";
  if (!isNonEmptyString(e.actor)) return "'actor' must be a non-empty string.";
  const p = participants.get(e.actor);
  if (!p) return `actor ${JSON.stringify(e.actor)} is not listed in the header participants.`;
  if (e.actor_kind !== "human" && e.actor_kind !== "agent") return "'actor_kind' must be 'human' or 'agent'.";
  if (e.actor_kind !== p.kind) return `actor_kind '${e.actor_kind}' contradicts the header, where ${e.actor} is a ${p.kind}.`;
  if (!(e.on_behalf_of === null || isNonEmptyString(e.on_behalf_of))) return "'on_behalf_of' must be a string or null.";
  if (!isTs(e.ts)) return "'ts' must be an RFC 3339 timestamp.";
  if (!("body" in e)) return "'body' is required.";
  if (!isHash(e.prev_hash)) return "'prev_hash' must be 'sha256:' followed by 64 lowercase hex characters.";
  if (!isHash(e.hash)) return "'hash' must be 'sha256:' followed by 64 lowercase hex characters.";
  if (e.disclosure !== undefined) {
    const d = e.disclosure;
    if (!isObj(d) || typeof d.agent_involved !== "boolean" || typeof d.label !== "string") {
      return "'disclosure' must be an object with boolean 'agent_involved' and string 'label'.";
    }
  }
  if (e.type === "escalation") {
    const reason = isObj(e.body) ? e.body.reason : undefined;
    if (!ESCALATION_REASONS.includes(reason as never)) {
      return `escalation body.reason must be one of ${ESCALATION_REASONS.join(", ")}.`;
    }
  }
  if (e.signature !== undefined) {
    const problem = checkSignatureShape(e.signature);
    if (problem) return problem;
  }
  return null;
}

function checkSignatureShape(s: unknown): string | null {
  if (!isObj(s) || s.alg !== "ed25519" || !isNonEmptyString(s.by) || typeof s.sig !== "string") {
    return "'signature' must be {alg: 'ed25519', by, sig}.";
  }
  if (s.kid !== undefined && !isNonEmptyString(s.kid)) return "'signature.kid' must be a non-empty string.";
  return null;
}

function resolveKeys(
  id: string,
  kid: string | undefined,
  participants: Map<string, Participant>,
  trustedKeys: NormalizedTrustedKeys | undefined,
): { keys: NormalizedTrustedKey[]; trusted: boolean; problem?: string } {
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

function matchSignature(
  candidates: NormalizedTrustedKey[],
  bytes: Uint8Array,
  sig: Signature,
): NormalizedTrustedKey | undefined {
  for (const candidate of candidates) {
    if (verifyBytes(candidate.public_key, bytes, sig.sig)) return candidate;
  }
  return undefined;
}

function checkEventSignature(
  ev: HandoffEvent,
  participants: Map<string, Participant>,
  options: VerifyOptions,
  ctx: Ctx,
  trustedKeys: NormalizedTrustedKeys | undefined,
): boolean {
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
  const matched = matchSignature(candidates, eventSigningBytes(ev.hash), sig);
  if (!matched) {
    ctx.fail(
      "bad_signature",
      ev.seq,
      `Event ${ev.seq} (${ev.type} by ${ev.actor}) has an invalid signature: it was not signed by ${ev.actor}'s key, or was changed after signing.`,
    );
    return false;
  }
  ctx.summary.signed_events++;
  return true;
}

function checkSealShape(s: Obj): string | null {
  if (!isHash(s.final_hash)) return "'final_hash' must be 'sha256:' followed by 64 lowercase hex characters.";
  if (typeof s.event_count !== "number" || !Number.isInteger(s.event_count) || s.event_count < 0) {
    return "'event_count' must be a non-negative integer.";
  }
  if (!isTs(s.sealed_at)) return "'sealed_at' must be an RFC 3339 timestamp.";
  if (s.sealed_by !== undefined && !isNonEmptyString(s.sealed_by)) return "'sealed_by' must be a non-empty string.";
  if (s.signature !== undefined) {
    const problem = checkSignatureShape(s.signature);
    if (problem) return problem;
  }
  return null;
}

function checkSealSignature(
  seal: Seal,
  participants: Map<string, Participant>,
  options: VerifyOptions,
  ctx: Ctx,
  trustedKeys: NormalizedTrustedKeys | undefined,
): boolean {
  const sig = seal.signature;
  if (sig === undefined) {
    if (options.requireSignatures || options.requireSeal) {
      ctx.fail(
        "bad_signature",
        null,
        options.requireSeal
          ? "Seal is not signed, but --require-seal needs a seal signature that verifies against a trusted key."
          : "Seal is not signed, but signatures are required.",
      );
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
    ctx.fail(
      "bad_signature",
      null,
      `Seal is signed by ${seal.sealed_by}, but no trusted key was given for that issuer. ` +
        "A trusted-keys entry for a different issuer id does not make this seal trusted.",
    );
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
  const matched = matchSignature(candidates, sealSigningBytes(seal), sig);
  if (!matched) {
    ctx.fail("bad_signature", null, `Seal has an invalid signature: it was not signed by ${seal.sealed_by}'s key, or was changed after signing.`);
    return false;
  }
  ctx.summary.seal_signed = true;
  return true;
}

export { hashCanonical };
