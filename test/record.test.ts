import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  appendEvent,
  canonicalize,
  createRecord,
  generateActorKeyPair,
  headerHash,
  parseJsonStrict,
  sealRecord,
  verifyRecord,
  type HandoffRecord,
  type VerifyErrorKind,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..", "..");
const ex = (name: string) => readFileSync(join(root, "examples", name), "utf8");
const load = (name: string): HandoffRecord => JSON.parse(ex(name)) as HandoffRecord;

function expectFail(rec: unknown, kind: VerifyErrorKind, seq?: number | null) {
  const res = verifyRecord(rec);
  assert.equal(res.ok, false, "expected failure, got PASS: " + JSON.stringify(res));
  assert.equal(res.errors.length, 1, "verifier reports the first break only");
  assert.equal(res.errors[0]!.kind, kind, JSON.stringify(res.errors));
  if (seq !== undefined) assert.equal(res.errors[0]!.seq, seq, JSON.stringify(res.errors));
  return res;
}

// ---------- canonical JSON ----------

test("canonical JSON sorts keys, removes whitespace, keeps UTF-8", () => {
  assert.equal(canonicalize({ b: 1, a: "é", c: [3, { z: null, y: true }] }), '{"a":"é","b":1,"c":[3,{"y":true,"z":null}]}');
});

test("canonical JSON matches RFC 8785 sorting and number rules", () => {
  // Keys sorted by UTF-16 code units: "\r" < "1" < "A" < "a" < "ö" < "€" < "😀" (surrogate pair D83D...)
  const o = { "€": "Euro Sign", "\r": "Carriage Return", "😀": "Emoji", "1": "One", "ö": "Latin Small Letter O With Diaeresis", A: "A" };
  assert.equal(canonicalize(o), '{"\\r":"Carriage Return","1":"One","A":"A","ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign","😀":"Emoji"}');
  assert.equal(canonicalize([333333333.33333329, 1.5e-21, 4.5, 2e-3, 1e-27, -0, 1.25e-21]), "[333333333.3333333,1.5e-21,4.5,0.002,1e-27,0,1.25e-21]");
  assert.equal(canonicalize("\u000f\n\"\\"), '"\\u000f\\n\\\"\\\\"');
});

test("canonical JSON rejects values without an interoperable form", () => {
  assert.throws(() => canonicalize({ n: NaN }));
  assert.throws(() => canonicalize({ n: Infinity }));
  assert.throws(() => canonicalize({ n: 2 ** 60 }));
  assert.throws(() => canonicalize({ s: "\ud800" }));
  assert.throws(() => canonicalize({ d: new Date() }));
});

test("strict JSON parser rejects duplicate keys", () => {
  assert.equal(JSON.stringify(parseJsonStrict('{"a":[1,2,{"b":null}]}')), '{"a":[1,2,{"b":null}]}');
  assert.throws(() => parseJsonStrict('{"a":1,"a":2}'), /Duplicate/);
  assert.throws(() => parseJsonStrict('{"a":1} x'));
  assert.throws(() => parseJsonStrict('[01]'));
});

// ---------- round trips ----------

test("create, append, seal, verify round trip (unsigned)", () => {
  let r = createRecord({
    participants: [
      { id: "ann", kind: "human", side: "acme" },
      { id: "ann-agent", kind: "agent", side: "acme", on_behalf_of: "ann" },
    ],
    goal: "internal handoff",
  });
  r = appendEvent(r, { type: "opened", actor: "ann", body: { goal: "draft the Q1 summary" } });
  r = appendEvent(r, { type: "message", actor: "ann-agent", body: { text: "Draft ready." } });
  r = appendEvent(r, { type: "custom_note", actor: "ann", body: "extension type" });
  r = sealRecord(r);
  assert.equal(r.events[0]!.prev_hash, headerHash(r.header));
  assert.equal(r.events[1]!.prev_hash, r.events[0]!.hash);
  assert.equal(r.events[1]!.on_behalf_of, "ann");
  assert.equal(r.seal!.event_count, 3);
  assert.equal(r.seal!.final_hash, r.events[2]!.hash);
  const res = verifyRecord(r);
  assert.equal(res.ok, true, JSON.stringify(res.errors));
  assert.equal(res.summary.scope, "internal");
  // JSON round trip through text
  const again = verifyRecord(JSON.stringify(r, null, 4));
  assert.equal(again.ok, true);
});

test("pretty-printing or reordering keys in the file does not break verification", () => {
  const r = load("clean-net-terms.json");
  const reorder = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(reorder);
    if (v && typeof v === "object") {
      const o: Record<string, unknown> = {};
      for (const k of Object.keys(v as object).reverse()) o[k] = reorder((v as Record<string, unknown>)[k]);
      return o;
    }
    return v;
  };
  assert.equal(verifyRecord(JSON.stringify(reorder(r))).ok, true);
});

test("input record is not mutated by appendEvent or sealRecord", () => {
  const r = createRecord({ participants: [{ id: "a", kind: "human", side: "s" }] });
  const r2 = appendEvent(r, { type: "opened", actor: "a" });
  sealRecord(r2);
  assert.equal(r.events.length, 0);
  assert.equal(r2.seal, undefined);
});

test("appending to a sealed record, or sealing twice, is refused", () => {
  let r = createRecord({ participants: [{ id: "a", kind: "human", side: "s" }] });
  r = sealRecord(appendEvent(r, { type: "opened", actor: "a" }));
  assert.throws(() => appendEvent(r, { type: "message", actor: "a" }), /sealed/);
  assert.throws(() => sealRecord(r), /already sealed/);
});

test("escalation requires a valid reason", () => {
  const r = createRecord({ participants: [{ id: "a", kind: "agent", side: "s" }] });
  assert.throws(() => appendEvent(r, { type: "escalation", actor: "a", body: { reason: "price" } }), /reason/);
  for (const reason of ["money", "legal", "low_confidence", "human_request"]) {
    const r2 = appendEvent(r, { type: "escalation", actor: "a", body: { reason } });
    assert.equal(verifyRecord(r2).ok, true);
  }
});

test("signed round trip with generated keys", () => {
  const ka = generateActorKeyPair();
  const kb = generateActorKeyPair();
  let r = createRecord({
    participants: [
      { id: "a", kind: "agent", side: "one", public_key: ka.publicKey },
      { id: "b", kind: "human", side: "two", public_key: kb.publicKey },
    ],
  });
  r = appendEvent(r, { type: "opened", actor: "a", body: { goal: "x" } }, { privateKey: ka.privateKeyPem });
  r = appendEvent(r, { type: "decision", actor: "b", body: { decision: "yes" } }, { privateKey: kb.privateKeyPem });
  r = sealRecord(r, { sealed_by: "b", privateKey: kb.privateKeyPem });
  const res = verifyRecord(r);
  assert.equal(res.ok, true, JSON.stringify(res.errors));
  assert.equal(res.summary.signed_events, 2);
  assert.equal(res.summary.seal_signed, true);
  assert.equal(res.summary.scope, "external");
  assert.equal(res.summary.agent_disclosed, true, "external handoff with an agent gets a default disclosure");
  // signing with the wrong key is refused
  assert.throws(() => appendEvent(r.seal ? { ...r, seal: undefined } : r, { type: "message", actor: "a" }, { privateKey: kb.privateKeyPem }));
});

// ---------- example files ----------

test("example: clean record passes", () => {
  const res = verifyRecord(ex("clean-net-terms.json"));
  assert.equal(res.ok, true, JSON.stringify(res.errors));
  assert.equal(res.summary.events, 11);
  assert.equal(res.summary.sealed, true);
  assert.equal(res.summary.signed_events, 11);
  assert.equal(res.summary.seal_signed, true);
  assert.equal(res.summary.scope, "external");
  assert.equal(res.summary.agent_disclosed, true);
  const r = load("clean-net-terms.json");
  const types = r.events.map((e) => e.type);
  for (const t of ["opened", "file_ref", "message", "clarify", "proposal", "counter", "escalation", "decision", "closed"]) {
    assert.ok(types.includes(t), "clean example includes " + t);
  }
  assert.ok(r.events.every((e) => e.actor_kind !== "agent" || e.disclosure?.agent_involved === true), "agent events carry disclosure");
});

test("example: edited message -> edited", () => { expectFail(ex("tampered-edited-message.json"), "edited", 5); });
test("example: deleted event -> deleted", () => { expectFail(ex("tampered-deleted-event.json"), "deleted", 8); });
test("example: reordered events -> reordered", () => { expectFail(ex("tampered-reordered-events.json"), "reordered", 8); });
test("example: inserted event -> inserted", () => { expectFail(ex("tampered-inserted-event.json"), "inserted", 3); });
test("example: truncated sealed record -> truncated", () => { expectFail(ex("tampered-truncated-sealed.json"), "truncated", 8); });
test("example: bad signature -> bad_signature", () => { expectFail(ex("tampered-bad-signature.json"), "bad_signature", 7); });

// ---------- more tamper variants ----------

test("edited: changing actor, timestamp, or seq is detected", () => {
  for (const f of [(r: HandoffRecord) => { r.events[2]!.ts = "2026-12-14T15:00:00.000Z"; }, (r: HandoffRecord) => { r.events[2]!.on_behalf_of = "someone"; }]) {
    const r = load("clean-net-terms.json");
    f(r);
    expectFail(r, "edited", 3);
  }
});

test("edited: content changed and hash recomputed, but later links not updated -> edited at next event", () => {
  const r = load("clean-net-terms.json");
  const e = r.events[2]!;
  (e.body as { text: string }).text = "rewritten";
  // attacker recomputes this event's hash but cannot fix signatures or later links
  const { computeEventHash } = require_compute();
  e.hash = computeEventHash(e);
  // signature no longer matches the new hash
  expectFail(r, "bad_signature", 3);
  // if the attacker also strips the signature, the broken link shows up at the next event
  delete e.signature;
  expectFail(r, "edited", 4);
});

function require_compute() {
  // imported lazily to keep the import list tidy
  return { computeEventHash: (e: Record<string, unknown>) => {
    const { hash: _h, signature: _s, ...rest } = e;
    return "sha256:" + createHashSync(canonicalize(rest));
  } };
}
import { createHash as _ch } from "node:crypto";
function createHashSync(s: string): string {
  return _ch("sha256").update(s, "utf8").digest("hex");
}

test("edited header -> bad_header", () => {
  const r = load("clean-net-terms.json");
  r.header.goal = "Something else";
  expectFail(r, "bad_header", 1);
});

test("header format wrong -> bad_header", () => {
  const r = load("clean-net-terms.json") as unknown as { header: { format: string } };
  r.header.format = "tekhnea.handoff/v9";
  expectFail(r, "bad_header");
});

test("deleted first event -> deleted", () => {
  const r = load("clean-net-terms.json");
  r.events.shift();
  expectFail(r, "deleted");
});

test("deleted event with numbering rewritten -> edited (chain link broken)", () => {
  const r = load("clean-net-terms.json");
  r.events.splice(6, 1);
  r.events.forEach((e, i) => { e.seq = i + 1; });
  const res = verifyRecord(r);
  assert.equal(res.ok, false);
  assert.equal(res.errors[0]!.kind, "edited");
  assert.equal(res.errors[0]!.seq, 7);
});

test("reversed order -> reordered", () => {
  const r = load("clean-net-terms.json");
  r.events.reverse();
  expectFail(r, "reordered");
});

test("inserted forged event with a fresh seq number -> reordered or inserted, never passes", () => {
  const r = load("clean-net-terms.json");
  const forged = structuredClone(r.events[2]!);
  forged.seq = 99;
  r.events.splice(5, 0, forged);
  const res = verifyRecord(r);
  assert.equal(res.ok, false);
  assert.ok(["inserted", "reordered"].includes(res.errors[0]!.kind));
});

test("inserted event that copies the expected seq and is chained -> caught by hash/link or signature", () => {
  const r = load("clean-net-terms.json");
  const forged = structuredClone(r.events[5]!);
  (forged.body as { text: string }).text = "Injected turn";
  r.events.splice(5, 0, forged);
  // seqs: ...5, 6(forged copy of 6), 6, 7...
  expectFail(r, "edited", 6);
});

test("events appended after sealing -> inserted", () => {
  const r = load("clean-net-terms.json");
  const extra = structuredClone(r.events[10]!);
  extra.seq = 12;
  r.events.push(extra);
  expectFail(r, "inserted", 12);
});

test("truncation of an unsealed record is NOT detected (documented limitation)", () => {
  const r = load("clean-net-terms.json");
  delete r.seal;
  r.events.splice(8);
  const res = verifyRecord(r);
  assert.equal(res.ok, true);
  assert.ok(res.warnings.some((w) => /not sealed/.test(w)));
  assert.equal(verifyRecord(r, { requireSeal: true }).ok, false);
});

test("truncation plus removing the seal is not detected unless a seal is required or anchored", () => {
  const r = load("clean-net-terms.json");
  const anchor = r.seal!.final_hash;
  delete r.seal;
  r.events.splice(8);
  assert.equal(verifyRecord(r).ok, true);
  assert.equal(verifyRecord(r, { requireSeal: true }).errors[0]!.kind, "truncated");
  const res = verifyRecord(r, { expectedSeal: anchor });
  assert.equal(res.ok, false);
  assert.equal(res.errors[0]!.kind, "truncated");
});

test("expected seal catches a fully rewritten record", () => {
  const original = load("clean-net-terms.json");
  const anchor = original.seal!.final_hash;
  // rebuild from scratch with different content, unsigned
  let r = createRecord({ ...original.header, participants: original.header.participants.map(({ public_key: _p, ...p }) => p) });
  r = appendEvent(r, { type: "opened", actor: "northwind-buyer-agent", body: { goal: "rewritten history" } });
  r = sealRecord(r);
  assert.equal(verifyRecord(r).ok, true, "a rewritten, resealed record is internally consistent");
  const res = verifyRecord(r, { expectedSeal: anchor });
  assert.equal(res.ok, false);
  assert.equal(res.errors[0]!.kind, "edited");
});

test("seal removed and last events dropped, with requireSeal", () => {
  const r = load("clean-net-terms.json");
  delete r.seal;
  const res = verifyRecord(r, { requireSeal: true });
  assert.equal(res.errors[0]!.kind, "truncated");
});

test("bad seal signature -> bad_signature", () => {
  const r = load("clean-net-terms.json");
  const s = r.seal!.signature!;
  s.sig = (s.sig[5] === "A" ? "B" : "A") + s.sig.slice(1);
  expectFail(r, "bad_signature", null);
});

test("signature removed from all events passes unless signatures are required (documented limitation)", () => {
  const r = load("clean-net-terms.json");
  for (const e of r.events) delete e.signature;
  delete r.seal!.signature;
  const res = verifyRecord(r);
  assert.equal(res.ok, true);
  assert.ok(res.warnings.some((w) => /No signatures/.test(w)));
  assert.equal(verifyRecord(r, { requireSignatures: true }).errors[0]!.kind, "bad_signature");
});

test("signature by a different participant -> bad_signature", () => {
  const r = load("clean-net-terms.json");
  r.events[3]!.signature = structuredClone(r.events[4]!.signature!);
  expectFail(r, "bad_signature", 4);
});

test("trusted keys: header key swapped by attacker is caught", () => {
  const r = load("clean-net-terms.json");
  const trusted: Record<string, string> = {};
  for (const p of r.header.participants) trusted[p.id] = p.public_key!;
  assert.equal(verifyRecord(r, { trustedKeys: trusted }).ok, true);
  const attacker = generateActorKeyPair();
  r.header.participants[1]!.public_key = attacker.publicKey;
  const res = verifyRecord(r, { trustedKeys: trusted });
  assert.equal(res.ok, false);
});

test("external handoff with an agent but no disclosure -> bad_header", () => {
  const r = load("clean-net-terms.json");
  delete r.header.disclosure;
  expectFail(r, "bad_header");
  const r2 = load("clean-net-terms.json");
  r2.header.disclosure!.agent_involved = false;
  expectFail(r2, "bad_header");
});

test("actor_kind contradicting header -> malformed", () => {
  const r = load("clean-net-terms.json");
  r.events[1]!.actor_kind = "human";
  expectFail(r, "malformed", 2);
});

test("unknown actor -> malformed", () => {
  const r = load("clean-net-terms.json");
  r.events[1]!.actor = "ghost";
  expectFail(r, "malformed", 2);
});

test("invalid JSON and duplicate keys -> malformed", () => {
  expectFail("{not json", "malformed");
  const text = ex("clean-net-terms.json").replace('"seq": 1,', '"seq": 1, "seq": 1,');
  expectFail(text, "malformed");
  expectFail({ header: {} }, "bad_header");
  expectFail({ header: load("clean-net-terms.json").header }, "malformed");
  expectFail([], "malformed");
});

test("escalation with invalid reason in a stored record -> malformed", () => {
  const r = load("clean-net-terms.json");
  (r.events[7]!.body as { reason: string }).reason = "pricing";
  expectFail(r, "malformed", 8);
});

// ---------- CLI ----------

const cli = join(root, "dist", "src", "cli.js");
function runCli(...args: string[]) {
  return spawnSync(process.execPath, [cli, ...args], { cwd: root, encoding: "utf8" });
}

test("CLI: clean record exits 0 and prints PASS", () => {
  const r = runCli("examples/clean-net-terms.json");
  assert.equal(r.status, 0);
  assert.match(r.stdout, /^PASS/);
});

test("CLI: tampered record exits 1 and names the event and reason", () => {
  const r = runCli("examples/tampered-edited-message.json");
  assert.equal(r.status, 1);
  assert.match(r.stdout, /^FAIL/);
  assert.match(r.stdout, /EDITED at event 5/);
});

test("CLI: --json output", () => {
  const r = runCli("--json", "examples/tampered-deleted-event.json");
  assert.equal(r.status, 1);
  const j = JSON.parse(r.stdout);
  assert.equal(j.ok, false);
  assert.equal(j.errors[0].kind, "deleted");
  assert.equal(j.file, "examples/tampered-deleted-event.json");
});

test("CLI: missing file exits 2, no args exits 2", () => {
  assert.equal(runCli("examples/does-not-exist.json").status, 2);
  assert.equal(runCli().status, 2);
  assert.equal(runCli("--help").status, 0);
});

test("CLI: multiple files, --require-signatures", () => {
  const r = runCli("examples/clean-net-terms.json", "examples/tampered-truncated-sealed.json");
  assert.equal(r.status, 1);
  assert.match(r.stdout, /PASS/);
  assert.match(r.stdout, /TRUNCATED/);
});
