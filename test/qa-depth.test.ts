import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { CanonicalizationError, canonicalize, computeEventHash, parseJsonStrict, verifyRecord, type HandoffRecord } from "../src/index.js";

const root = fileURLToPath(new URL("../..", import.meta.url));
const text = readFileSync(join(root, "examples", "clean-net-terms.json"), "utf8");

function nested(levels: number, objects = false): unknown {
  let v: unknown = 0;
  for (let i = 0; i < levels; i++) v = objects ? { a: v } : [v];
  return v;
}

test("QA-005: deeply nested JSON gives a bounded depth error", () => {
  const dir = mkdtempSync(join(tmpdir(), "agent-thread-depth-"));
  try {
    for (const n of [65, 1000, 5000, 100000]) {
      const input = '{"header":' + "[".repeat(n) + "]".repeat(n) + ',"events":[]}';
      assert.throws(() => parseJsonStrict(input), /JSON nesting is too deep \(maximum depth 64\)/);
      for (const value of [input, Buffer.from(input)]) {
        const res = verifyRecord(value);
        assert.equal(res.ok, false);
        assert.equal(res.errors[0]!.kind, "malformed");
        assert.equal(res.errors[0]!.message, "JSON nesting is too deep (maximum depth 64).");
      }
    }
    const file = join(dir, "deep.json");
    writeFileSync(file, '{"a":'.repeat(5000) + "0" + "}".repeat(5000));
    const r = spawnSync(process.execPath, [join(root, "dist/src/cli.js"), file], { encoding: "utf8" });
    assert.equal(r.status, 1);
    assert.match(r.stdout, /MALFORMED/);
    assert.match(r.stdout, /JSON nesting is too deep/);
    assert.doesNotMatch(r.stdout + r.stderr, /Maximum call stack|RangeError/);

    const keyRun = spawnSync(process.execPath, [join(root, "dist/src/cli.js"), "--trusted-keys", file, join(root, "examples/clean-net-terms.json")], { encoding: "utf8" });
    assert.equal(keyRun.status, 2);
    assert.match(keyRun.stderr, /JSON nesting is too deep/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-005: depth limit boundaries apply to parsed and in-memory records", () => {
  for (const objects of [false, true]) {
    for (const bodyDepth of [61, 62, 5000]) {
      const r = JSON.parse(text) as HandoffRecord;
      delete r.seal;
      r.events.pop();
      const last = r.events[r.events.length - 1]!;
      last.body = nested(bodyDepth, objects); // root -> events -> event -> body: +3
      delete last.signature;
      if (bodyDepth < 100) {
        try {
          last.hash = computeEventHash(last);
        } catch (e) {
          assert.ok(e instanceof CanonicalizationError);
        }
      }
      const saved = last.body;
      last.body = "DEPTH_PLACEHOLDER";
      const placeholder = JSON.stringify(r);
      last.body = saved;
      const serialized = placeholder.replace('"DEPTH_PLACEHOLDER"',
        (objects ? '{"a":' : "[").repeat(bodyDepth) + "0" + (objects ? "}" : "]").repeat(bodyDepth));

      for (const input of [serialized, r]) {
        const res = verifyRecord(input);
        if (bodyDepth === 61) assert.equal(res.ok, true, JSON.stringify(res.errors));
        else {
          assert.equal(res.ok, false);
          assert.equal(res.errors[0]!.kind, "malformed");
          assert.match(res.errors[0]!.message, /JSON nesting is too deep/);
        }
      }
    }
  }
  assert.doesNotThrow(() => parseJsonStrict("[".repeat(64) + "]".repeat(64)));
  assert.throws(() => parseJsonStrict("[".repeat(65) + "]".repeat(65)), /too deep/);
  assert.throws(() => canonicalize(nested(65)), CanonicalizationError);
  const brackets = '\\"' + "[{".repeat(200) + "]}";
  assert.equal(parseJsonStrict(JSON.stringify(brackets)), brackets);
  assert.equal(JSON.stringify(parseJsonStrict("[[],{},[[]],[]]")), "[[],{},[[]],[]]");

  // Depth is checked even in parts of an in-memory record that are not otherwise hashed.
  const r = JSON.parse(text) as HandoffRecord;
  r.seal!["extra"] = nested(100);
  assert.match(verifyRecord(r).errors[0]!.message, /JSON nesting is too deep/);
  const cyclic: Record<string, unknown> = {};
  cyclic.self = cyclic;
  assert.match(verifyRecord(cyclic).errors[0]!.message, /JSON nesting is too deep/);
});
